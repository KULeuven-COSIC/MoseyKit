#!/usr/bin/env python3
"""awdl_bridge.py. Presents the AWDL data path as an ordinary Linux interface,
without the open AWDL implementation `owl`.

Part of the artefact package for the monitor-mode radio route against
com.google.android.mosey (Quick Share AirDrop interoperability). This route was
built and then judged not worth completing, and nothing in this component
produced a number in the paper. Read 11_radio_tooling/README.md first.

Method:
    A TAP device is created and bound to the address given by --mac, and one
    raw AF_PACKET socket is opened on a monitor-mode adapter. Frames are
    carried between the two: an AWDL data frame heard on the radio is
    decapsulated and written to the TAP device, and an Ethernet frame read
    from the TAP device is encapsulated and transmitted. The kernel's own
    TCP/IP stack then does the rest, because as far as it is concerned awdl0
    is an ordinary interface with a link-local IPv6 address.

    This is the same architecture `owl` uses, open_tun() in daemon/io.c and
    awdl_send_data() in daemon/core.c, with the AWDL synchronisation, election
    and peer state removed, and that removal is the point. `owl`'s
    awdl_send_unicast() discards any frame whose destination is not in its peer
    table and defers transmission until that peer's availability window, so
    when `owl` misreads the handset's channel sequence the replies never leave
    and there is nothing in the log to say so. This bridge transmits
    immediately, always, on one fixed channel. What it gives up is being a
    synchronised AWDL node, which this route never needed: it needed an
    addressable link-layer endpoint that answers.

    Encapsulation, per Stute et al. figure 5 and `owl` src/frame.h, at offsets
    from the end of the 802.11 header:

        +0   aa aa 03           LLC, SNAP
        +3   00 17 f2           Apple OUI
        +6   08 00              SNAP protocol id, AWDL_LLC_PROTOCOL_ID
        +8   03 04              AWDL data header magic
        +10  ss ss              sequence number
        +12  00 00              reserved
        +14  86 dd              ethertype of the payload
        +16  ...                the IPv6 packet

    The 802.11 data header transmitted is 24 bytes with ToDS and FromDS both 0:

        0..2   frame control = 08 00, data, no QoS
        2..4   duration      = 00 00
        4..10  addr1         = destination
        10..16 addr2         = this bridge
        16..22 addr3         = 00:25:00:ff:94:73, the AWDL BSSID
        22..24 sequence control

    On receive the header length is not assumed to be 24 bytes, because Apple
    devices send QoS data, frame control byte 0 of 0x88, with a 26-byte header.
    The SNAP signature is located by search instead, which is immune both to
    that and to any variation in the address fields.

SAFETY
    This tool transmits on a licensed band. Every frame it sends is an
    ordinary AWDL data frame addressed to one peer, so it raises no prompt and
    makes no election claim, but it does put the address given by --mac on the
    air. Run it only against a device you own or hold written authorisation to
    test, in a room you have checked. The adapter's transmit power is not set
    here: it radiates at whatever the interface is already set to, so reduce
    the power first, which 01_bringup.sh does.

REQUIREMENTS
    Linux, Python 3, standard library only, and root, for /dev/net/tun and for
    a raw AF_PACKET socket. External binary: ip. An adapter already in monitor
    mode on the AWDL channel under test; this tool checks neither.

    Hardware: tier 4. One monitor-mode adapter and a handset with Quick Share
    open. There is no offline mode: the tool is a live bridge.

USAGE
    sudo ./awdl_bridge.py --mon MON [--mac MAC] [--dev DEV]

    sudo ./awdl_bridge.py --mon wlan2 --mac 02:02:02:02:02:02 --dev awdl0

    Anything that takes an interface name can then be pointed at awdl0, which
    is what makes this interchangeable with `owl`.

OUTPUT
    A line naming the interface, its address and its link-local IPv6 address at
    start-up, one line per peer as each is first heard and installed in the
    neighbour table, and a counter line every ten seconds carrying the frame
    tallies (rx_data, rx_action, rx_other, to_tap, from_tap, tx, drop) and the
    number of peers known. Runs until interrupted.
"""

import argparse
import fcntl
import os
import select
import socket
import struct
import subprocess
import sys
import time

TUNSETIFF = 0x400454CA
IFF_TAP = 0x0002
IFF_NO_PI = 0x1000

AWDL_BSSID = bytes.fromhex("002500ff9473")
SNAP = bytes.fromhex("aaaa03" "0017f2" "0800")     # 8 bytes
AWDL_DATA_MAGIC = bytes.fromhex("0304")
RADIOTAP_TX = bytes.fromhex("00000800" "00000000")
APPLE_OUI = bytes.fromhex("0017f2")


def sh(*a):
    """Run one command, raising CalledProcessError if it fails."""
    subprocess.run(list(a), check=True)


def macbytes(s):
    """Turn a colon-separated link-layer address into six raw bytes."""
    return bytes.fromhex(s.replace(":", ""))


def macstr(b):
    """Turn six raw bytes into a colon-separated link-layer address."""
    return ":".join("%02x" % x for x in b)


def rfc4291(mac):
    """Return the RFC 4291 modified EUI-64 link-local address for one address.

    This is the same derivation the kernel performs by stateless
    autoconfiguration while addr_gen_mode is 0, and it is what makes the
    bridge's address predictable to a peer that has only heard the frame.
    """
    return bytes([0xFE, 0x80, 0, 0, 0, 0, 0, 0,
                  mac[0] ^ 0x02, mac[1], mac[2], 0xFF, 0xFE,
                  mac[3], mac[4], mac[5]])


def radiotap_len(raw):
    """Length of the radiotap header, or None when the header is not usable.

    The length is a field in bytes 2 and 3, not a constant, so it is read
    rather than assumed. A value outside 8 bytes to the length of the capture
    means the header is malformed and the frame is not worth parsing.
    """
    if len(raw) < 8 or raw[0] != 0:
        return None
    (ln,) = struct.unpack_from("<H", raw, 2)
    return ln if 8 <= ln <= len(raw) else None


def open_tap(dev, mac, mtu=1450):
    """Create the TAP device, set its address and MTU, bring it up, return its fd.

    The MTU is below the usual 1500 because the AWDL encapsulation adds 16
    bytes of LLC, SNAP and AWDL data header ahead of the payload.
    """
    fd = os.open("/dev/net/tun", os.O_RDWR)
    ifr = struct.pack("16sH", dev.encode(), IFF_TAP | IFF_NO_PI)
    fcntl.ioctl(fd, TUNSETIFF, ifr)
    sh("ip", "link", "set", dev, "down")
    sh("ip", "link", "set", dev, "address", macstr(mac))
    sh("ip", "link", "set", dev, "mtu", str(mtu))
    sh("ip", "link", "set", dev, "up")
    return fd


class Bridge:
    """One TAP device on one monitor-mode adapter, and the frames between them.

    Holds the raw socket, the TAP file descriptor, the transmit sequence
    number, the set of peers heard, and the frame counters printed every ten
    seconds.
    """

    def __init__(self, a):
        """Open the raw socket and the TAP device, and pin the link-local address.

        Args:
            a: the parsed argument namespace, supplying mon, mac and dev.
        """
        self.mac = macbytes(a.mac)
        self.dev = a.dev
        self.seq = 0
        self.peers = {}
        self.stat = dict(rx_data=0, rx_action=0, rx_other=0,
                         to_tap=0, from_tap=0, tx=0, drop=0)

        self.sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                                  socket.htons(0x0003))
        self.sock.bind((a.mon, 0))
        self.sock.setblocking(False)

        self.tap = open_tap(a.dev, self.mac)
        v6 = socket.inet_ntop(socket.AF_INET6, rfc4291(self.mac))
        # The kernel will also autoconfigure this if addr_gen_mode is 0, but
        # pin it so there is exactly one address and it is the expected one.
        subprocess.run(["ip", "-6", "addr", "flush", "dev", a.dev])
        subprocess.run(["ip", "-6", "addr", "add", v6 + "/64", "dev", a.dev,
                        "scope", "link", "nodad"])
        print("bridge up: %s  mac %s  addr %s%%%s"
              % (a.dev, a.mac, v6, a.dev))
        print("monitor: %s" % a.mon)

    # ------------------------------------------------------------------ peers
    def note_peer(self, mac):
        """Record a peer heard for the first time and install its neighbour entry.

        The entry is permanent rather than learnt, because neighbour discovery
        over this bridge would have to be answered by a synchronised AWDL node
        and this one deliberately is not.
        """
        if mac in self.peers or mac == self.mac:
            return
        self.peers[mac] = time.time()
        v6 = socket.inet_ntop(socket.AF_INET6, rfc4291(mac))
        subprocess.run(["ip", "-6", "neigh", "replace", v6,
                        "lladdr", macstr(mac), "dev", self.dev,
                        "nud", "permanent"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        print("peer  %s -> %s" % (macstr(mac), v6))

    # --------------------------------------------------------------- monitor
    def on_radio(self):
        """Read one frame from the radio and, if it carries IP, write it to the TAP.

        Action frames are counted and their sender noted as a peer, which is
        what populates the neighbour table without any AWDL peer state. Data
        frames are decapsulated by locating the SNAP signature, so the 802.11
        header length is never assumed.
        """
        try:
            raw = self.sock.recv(65535)
        except BlockingIOError:
            return
        rl = radiotap_len(raw)
        if rl is None:
            return
        f = raw[rl:]
        if len(f) < 24:
            return
        ftype = f[0] & 0x0C

        if ftype == 0x00:                       # management
            if (f[16:22] == AWDL_BSSID and len(f) > 28
                    and f[24] == 0x7F and f[25:28] == APPLE_OUI):
                self.stat["rx_action"] += 1
                self.note_peer(f[10:16])
            return

        if ftype != 0x08:                       # not data
            self.stat["rx_other"] += 1
            return
        if f[16:22] != AWDL_BSSID:
            return

        src = f[10:16]
        dst = f[4:10]
        if src == self.mac:                     # our own frame looped back
            return
        self.stat["rx_data"] += 1
        self.note_peer(src)

        # locate the SNAP signature rather than assuming a header length
        i = f.find(SNAP, 22, 40)
        if i < 0:
            self.stat["drop"] += 1
            return
        body = f[i + 8:]
        if len(body) < 8 or body[0:2] != AWDL_DATA_MAGIC:
            self.stat["drop"] += 1
            return
        ethertype = body[6:8]
        payload = body[8:]

        os.write(self.tap, dst + src + ethertype + payload)
        self.stat["to_tap"] += 1

    # ------------------------------------------------------------------- tap
    def on_tap(self):
        """Read one Ethernet frame from the TAP device and transmit it as AWDL data.

        The sequence number advances on every frame, because a receiver treats
        a repeated sequence number as a retransmission.
        """
        pkt = os.read(self.tap, 65535)
        if len(pkt) < 14:
            return
        self.stat["from_tap"] += 1
        dst, src, ethertype = pkt[0:6], pkt[6:12], pkt[12:14]
        payload = pkt[14:]

        self.seq = (self.seq + 1) & 0x0FFF
        hdr = (b"\x08\x00" + b"\x00\x00" + dst + self.mac + AWDL_BSSID
               + struct.pack("<H", self.seq << 4))
        awdl = (AWDL_DATA_MAGIC + struct.pack("<H", self.seq)
                + b"\x00\x00" + ethertype)
        frame = RADIOTAP_TX + hdr + SNAP + awdl + payload
        try:
            self.sock.send(frame)
            self.stat["tx"] += 1
        except OSError as e:
            self.stat["drop"] += 1
            print("inject failed: %s" % e)

    def run(self):
        """Carry frames in both directions until interrupted, printing counters.

        The counters are the only way to tell a deaf adapter from an idle room:
        rx_data at zero with rx_other climbing means the radio hears the
        channel but no AWDL data, and tx climbing with rx_data at zero means
        nothing is answering.
        """
        last = time.time()
        while True:
            r, _, _ = select.select([self.sock, self.tap], [], [], 1.0)
            for fd in r:
                if fd is self.sock:
                    self.on_radio()
                else:
                    self.on_tap()
            if time.time() - last > 10:
                last = time.time()
                print("stats %s  peers %d" % (self.stat, len(self.peers)))


def main():
    """Parse the arguments, refuse to run without root, and start the bridge."""
    p = argparse.ArgumentParser()
    p.add_argument("--mon", required=True,
                   help="monitor-mode interface to carry the data path. It must "
                        "already be in monitor mode, on the channel under test, "
                        "with its transmit power turned down; this tool checks "
                        "none of that")
    p.add_argument("--mac", default="02:02:02:02:02:02",
                   help="link-layer address for the TAP device, which also "
                        "determines its link-local IPv6 address. Default "
                        "02:02:02:02:02:02, a locally administered address no "
                        "real device holds, which is what makes these frames "
                        "identifiable in a capture and in the handset's log. "
                        "Change it only if something else in the room uses it")
    p.add_argument("--dev", default="awdl0",
                   help="name of the TAP device to create. Default awdl0, so "
                        "that anything written against the open AWDL "
                        "implementation works unchanged against this bridge")
    a = p.parse_args()
    if os.geteuid() != 0:
        sys.exit("run me as root")
    Bridge(a).run()


if __name__ == "__main__":
    main()
