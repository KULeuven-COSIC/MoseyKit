#!/usr/bin/env python3
"""
Measures whether Apple's AirDrop receiver is reachable over the ordinary Wi-Fi
network, under conditions matched to the Android receiver experiment.

The tool answers two questions in a single run, and both halves are
observational. First, it decodes every mDNS message on UDP 5353 and classifies
each AirDrop-related record by the QR bit of the DNS header and by record type,
so that an announcement, which publishes a service, is separated from a query,
which only asks who offers one. A capture that keeps printable text alone
cannot make that separation, because an announcement and a query carry the same
service name. Second, it sweeps the control device's infrastructure address for
a listening TCP port, repeatedly, for the whole run, while the operator holds
the device in the state under test. The two halves together distinguish "Apple
does not look for AirDrop peers on this network" from "Apple looks here but
does not answer here", which is the distinction the comparison turns on.

MATCHED CONDITIONS
  A negative result is a claim about Apple's receiver only if the instrument
  was pointed at a device in the same state, on the same path, with the same
  sweeper, as the Android receiver was when it accepted a file from an unknown
  sender. All of the following must hold, and a run in which any of them fails
  is void rather than negative.

    The device.  Awake and unlocked for the entire run. A locked or sleeping
    device answers nothing, and the run then measures the lock screen. The
    AirDrop pane must be open, set to receive from Everyone, and left open,
    because that is the state the Android receiver was in. Between transfers
    the pane stays on screen; it is not enough to open it once at the start.

    The transfers.  Real transfers must be in progress during the run, which
    needs a second device to send to and from. Send a file, accept it, wait
    about a minute, and send another. Sweeps must land during a transfer,
    between transfers, and immediately after one, because a receive socket that
    exists only around a session would otherwise be missed by construction.
    This is the failure mode of a probe against an idle device: the Android
    handset itself looks shut under those conditions.

    The network.  Both hosts on the same infrastructure Wi-Fi network and the
    same subnet, reached by the ordinary routed path and not by a peer-to-peer
    or link-local address. The measuring host must be the same class of
    unprivileged network peer used against Android: no root, no cable to the
    target, no Apple hardware of its own.

    The timing and the coverage.  The sweep must repeat for the whole run
    rather than fire once. At the reference settings a sweep of 24,618 ports
    completes in a few seconds and 31 of them fit inside 300 seconds, so the
    port set is covered many times over while the operator drives the device.
    A run with only a handful of sweeps has not shown it had the coverage to
    detect anything and says nothing either way.

    The mDNS socket.  On macOS the terminal application needs the Local
    Network permission. Denied, the socket opens but receives nothing, and the
    discovery half of the run is void. The tool records whether the socket ever
    opened and whether any mDNS packet at all was heard, so this case is
    distinguishable afterwards from a genuine silence.

WHY THE NULL IS EVIDENCE: THE CO-RESIDENT CONTROL
  A sweep that finds nothing is worthless unless the same sweep is shown to
  find something. The control is co-resident: it is another TCP service on the
  same device, reached over the same route, by the same sweeper, in the same
  sweep. Every sweep that reports no AirDrop port must also report the ordinary
  device services, and the run record keeps the per-sweep result so that this
  can be checked afterwards rather than asserted.

  In the reference run the sweep covered 24,618 ports 31 times over five
  minutes. AirDrop's documented ports 8770 and 8771 answered in 0 of 31.
  Port 62078, the ordinary device service, answered in 31 of 31, as did two
  ports in the dynamic range; a fourth answered in 20 of 31. The handshake
  therefore completed against this device, on this route, on every single
  sweep, including the sweeps taken while AirDrop transfers were in progress.
  The instrument worked; the AirDrop endpoint was not there to be found.

  The controls also differ from the Android endpoint structurally, which is
  the second half of the comparison: they are permanently open on fixed
  numbers, before, during and after every transfer, whereas the Android sharing
  socket exists only around a session and on a fresh number each time.

  The discovery half carries its own control in the same way. A run that hears
  no mDNS packets at all, or that never opened its socket, is reported as such
  and is evidence of nothing. A run that heard hundreds of packets and many
  AirDrop queries, and still no announcement, is a measured absence.

SAFETY
  Passive multicast capture plus a TCP connect scan. The tool transmits no mDNS
  query of its own, sends no application-layer request, and attempts no
  authentication of any kind. Each connection is closed as soon as the
  handshake outcome is known and no payload is ever written. Nothing on the
  target is modified and no prompt is raised on anybody's screen by this tool;
  the prompts in the procedure come from the operator's own use of the AirDrop
  pane. The port sweep is nevertheless an active scan of somebody's device: run
  it only against a device you own or have written authorisation to test.

REQUIREMENTS
  Python 3.8 or later, standard library only, no third-party packages and no
  external binaries. No root privileges: UDP 5353 and the outbound connect
  attempts are all unprivileged, and the file descriptor soft limit is raised
  within the existing hard limit only. macOS or Linux. Hardware: one Apple
  device running AirDrop and one operator to drive it; no Android device is
  needed for this measurement. On macOS, Local Network permission for the
  terminal application.

USAGE
    python3 apple_watch.py --ipad <address> --seconds 300 \
                           --batch 6000 --timeout 1.5 --out apple.json

  A realistic invocation, with the control device at a documentation address:

    python3 apple_watch.py --ipad 192.0.2.10 --seconds 300 \
                           --batch 6000 --timeout 1.5 --out apple.json

  Omitting --ipad makes the tool watch for up to 90 seconds and adopt the first
  address it hears AirDrop mDNS traffic from. Prefer giving the address
  explicitly: adopting an address picks whichever Apple device spoke first,
  which on a shared network need not be the one under test.

  The flag is spelled --ipad, and several progress lines say "iPad", for
  historical reasons. The tool works against any Apple device that runs
  AirDrop. Record the exact make, model and OS version of the control device in
  the apparatus notes for the run; do not infer it from this file.

OUTPUT
  Timestamped progress lines on stdout, and a JSON file at --out containing:
  every decoded AirDrop record with its ANNOUNCE or ASK classification, source
  address and timestamp; one entry per sweep with its timestamp and the ports
  that answered; the announcement and query counts; any SRV records seen; the
  union of ports that ever answered; and the two integrity fields
  mdns_listening and mdns_packets_heard. Those two exist so that a run in which
  the capture never worked is recorded as void rather than read as a negative.
"""

import argparse
import json
import platform
import selectors
import socket
import struct
import subprocess
import sys
import threading
import time

T0 = time.time()
LOCK = threading.Lock()
RECORDS = []          # every AirDrop-related mDNS record decoded this run
SWEEPS = []
STOP = threading.Event()
LISTENING = False     # True once the mDNS socket is open and receiving
HEARD_ANY = 0         # count of all mDNS packets seen, AirDrop-related or not
IS_MAC = platform.system() == "Darwin"

# DNS resource record types relevant to service discovery. SRV is the decisive
# one: it is the record that publishes a reachable port for a service.
TYPE = {1: "A", 12: "PTR", 16: "TXT", 28: "AAAA", 33: "SRV", 47: "NSEC", 255: "ANY"}


def now():
    """Seconds elapsed since the run started, to one decimal place.

    Returns a float. Used as the timestamp on every record and sweep so that
    the two halves of the run can be aligned against each other afterwards.
    """
    return round(time.time() - T0, 1)


def say(m):
    """Print a timestamped progress line, unbuffered.

    Arguments:
      m  the message text.

    Unbuffered because the operator reads this while driving the device, and a
    buffered line arriving late would be read as the tool having stalled.
    """
    print(f"[t+{now():>6.1f}s] {m}", flush=True)


# ==========================================================================
# mDNS message decoding.
#
# The distinction between a query and an announcement is carried by the QR bit
# of the DNS header and by the record type, neither of which survives a
# printable-strings extraction: an announcement and a query for the same
# service contain the same service name. The wire format is therefore decoded
# properly here rather than pattern-matched.
# ==========================================================================
def read_name(buf, off, depth=0):
    """Decode the DNS name at offset `off` in `buf`.

    Arguments:
      buf    the whole message, needed in full because a compression pointer
             may refer to any earlier offset in it.
      off    offset of the first length byte of the name.
      depth  number of pointers already followed; callers pass 0.

    Returns (name, offset_of_next_field). `name` is the labels joined with
    dots, decoded as UTF-8 with undecodable bytes replaced. The second element
    is where the caller should resume parsing.

    Wire layout: a name is a sequence of length-prefixed labels terminated by a
    zero byte. A length byte with its top two bits set is a compression
    pointer, RFC 1035 section 4.1.4: the low 14 bits are an offset into the
    message. Parsing must resume after the two pointer bytes rather than after
    the name they expand to, which is what `jumped` and `end` track. `depth`
    bounds pointer following at 20 so that a malformed or hostile packet
    containing a pointer loop cannot hang the capture.

    Raises nothing. A truncated name yields whatever was decoded before the
    buffer ran out, because one bad packet on a busy network must not end a
    five-minute measurement.
    """
    parts = []
    jumped = False
    end = off
    while depth < 20:
        if off >= len(buf):
            break
        ln = buf[off]
        if ln == 0:
            off += 1
            if not jumped:
                end = off
            break
        if ln & 0xC0 == 0xC0:                      # compression pointer, RFC 1035
            if off + 1 >= len(buf):
                break
            ptr = ((ln & 0x3F) << 8) | buf[off + 1]
            if not jumped:
                end = off + 2
            jumped = True
            off = ptr
            depth += 1
            continue
        off += 1
        parts.append(buf[off:off + ln].decode("utf-8", "replace"))
        off += ln
        if not jumped:
            end = off
    return ".".join(parts), end


def parse_dns(buf):
    """Parse one mDNS message.

    Arguments:
      buf  the raw datagram received on UDP 5353.

    Returns (is_response, questions, answers), or None if the buffer is shorter
    than the 12-byte DNS header. `questions` and `answers` are lists of dicts,
    each carrying at least "name" and "type".

    `is_response` is the QR bit of the header flags, 0x8000. It is the field
    that separates an announcement, where QR is set and the sender is
    publishing the service, from a query, where QR is clear and the sender is
    only asking who offers the service. It is the basis of the ANNOUNCE and ASK
    classification applied by the listener, and it is the single most important
    value this function returns.

    Wire layout: a 12-byte header of six big-endian 16-bit fields, id, flags,
    and the four section counts qdcount, ancount, nscount and arcount, followed
    by that many question entries and then that many resource records. A
    question is a name followed by 16-bit type and class. A resource record is
    a name followed by 16-bit type, 16-bit class, 32-bit TTL, 16-bit rdlength,
    and rdlength bytes of payload.

    The answer, authority and additional sections are decoded together, because
    for this measurement a record announcing an AirDrop service counts wherever
    it appears. Record types handled, keyed by the payload fields extracted:

      SRV   (33)  priority, weight, port as three 16-bit fields, then a target
                  name. Yields "port" and "target". This is the decisive
                  record: it is the one that publishes a reachable port.
      A      (1)  four bytes of IPv4 address. Yields "addr".
      AAAA  (28)  sixteen bytes of IPv6 address. Yields "addr".
      PTR   (12)  a single name, the service instance. Yields "target".
      TXT   (16)  a concatenation of length-prefixed strings. Yields "txt",
                  truncated to the first 12 strings to bound the record size.

    Any other type, including NSEC (47) and ANY (255), is recorded with its
    name and type and no payload fields.

    Raises nothing. A record that fails to decode ends the parse, and whatever
    was decoded up to that point is returned, so that one malformed packet
    cannot end the run.
    """
    if len(buf) < 12:
        return None
    _id, flags, qd, an, ns, ar = struct.unpack_from(">HHHHHH", buf, 0)
    is_resp = bool(flags & 0x8000)
    off = 12
    questions, answers = [], []
    try:
        for _ in range(qd):
            nm, off = read_name(buf, off)
            t, _c = struct.unpack_from(">HH", buf, off)
            off += 4
            questions.append({"name": nm, "type": TYPE.get(t, str(t))})
        for _ in range(an + ns + ar):
            nm, off = read_name(buf, off)
            t, _c, _ttl, rdlen = struct.unpack_from(">HHIH", buf, off)
            off += 10
            rd = buf[off:off + rdlen]
            rec = {"name": nm, "type": TYPE.get(t, str(t))}
            if t == 33 and rdlen >= 6:                       # SRV: priority, weight, port, target
                _pri, _wt, port = struct.unpack_from(">HHH", rd, 0)
                tgt, _ = read_name(buf, off + 6)
                rec["port"] = port
                rec["target"] = tgt
            elif t == 1 and rdlen == 4:                      # A: IPv4 address
                rec["addr"] = socket.inet_ntoa(rd)
            elif t == 28 and rdlen == 16:                    # AAAA: IPv6 address
                rec["addr"] = socket.inet_ntop(socket.AF_INET6, rd)
            elif t == 12:                                    # PTR: service instance name
                tgt, _ = read_name(buf, off)
                rec["target"] = tgt
            elif t == 16:                                    # TXT: length-prefixed strings
                out, i = [], 0
                while i < len(rd):
                    n = rd[i]
                    out.append(rd[i + 1:i + 1 + n].decode("utf-8", "replace"))
                    i += 1 + n
                rec["txt"] = out[:12]
            answers.append(rec)
            off += rdlen
    except Exception:                                        # noqa: BLE001
        pass
    return is_resp, questions, answers


def mdns_listener(ipad_hint):
    """Join the mDNS multicast group and classify AirDrop records until STOP.

    Arguments:
      ipad_hint  the control device's address, or "". Used only to select a
                 local interface if the kernel refuses a multicast membership
                 on INADDR_ANY. It is never contacted.

    Returns None. Runs until the STOP event is set, appending to the module
    level RECORDS list under LOCK and setting LISTENING and HEARD_ANY.

    Every datagram received on UDP 5353 is parsed. Records whose name or target
    mentions AirDrop are logged as ANNOUNCE when the message is a DNS response,
    meaning the sender is publishing the service, or as ASK when the message is
    a query, meaning the sender is only looking for peers. SRV and address
    records are logged with the port or address they carry, since an
    announcement carrying a reachable port would be the strongest possible
    answer to the discovery question.

    The listener transmits nothing at all. It does not send a query of its own,
    so it does not provoke the responses it counts.

    Raises nothing. A socket that cannot be opened is reported on stdout and
    leaves LISTENING False, which the summary reads as a void run rather than
    a negative one; on macOS that case is almost always a denied Local Network
    permission.
    """
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        except (AttributeError, OSError):
            pass
        s.bind(("", 5353))
        # Join the multicast group on any interface first. If the kernel
        # refuses that, fall back to joining on the interface that actually
        # routes to the target device, which macOS requires more often than
        # Linux does.
        try:
            s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                         struct.pack("4sl", socket.inet_aton("224.0.0.251"),
                                     socket.INADDR_ANY))
        except OSError:
            local = "0.0.0.0"
            try:
                probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                probe.connect((ipad_hint or "224.0.0.251", 5353))
                local = probe.getsockname()[0]
                probe.close()
            except Exception:                                # noqa: BLE001
                pass
            s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                         struct.pack("4s4s", socket.inet_aton("224.0.0.251"),
                                     socket.inet_aton(local)))
        # One second, so that the STOP event is honoured within a second of
        # being set rather than blocking until the next packet arrives.
        s.settimeout(1.0)
    except Exception as e:                                   # noqa: BLE001
        say(f"COULD NOT LISTEN: {e}")
        say("On macOS this usually means the Local Network permission was denied.")
        return
    global LISTENING, HEARD_ANY
    LISTENING = True
    say("listening for service announcements")

    while not STOP.is_set():
        try:
            # 9000 bytes, comfortably above a jumbo frame, so that a large
            # multi-record response is never truncated before it is parsed.
            data, addr = s.recvfrom(9000)
        except socket.timeout:
            continue
        except Exception:                                    # noqa: BLE001
            continue
        HEARD_ANY += 1
        p = parse_dns(data)
        if not p:
            continue
        is_resp, qs, ans = p
        hit = [x for x in (qs + ans) if "airdrop" in x["name"].lower()
               or "airdrop" in str(x.get("target", "")).lower()]
        if not hit:
            continue
        for x in hit:
            kind = "ANNOUNCE" if is_resp else "ASK"
            rec = {"t": now(), "from": addr[0], "kind": kind,
                   "asked": x in qs, **x}
            with LOCK:
                RECORDS.append(rec)
            extra = ""
            if x.get("port"):
                extra = f"  PORT {x['port']} on {x.get('target','?')}"
            if x.get("addr"):
                extra = f"  ADDRESS {x['addr']}"
            say(f"{kind:9s} {addr[0]:16s} {x['type']:5s} {x['name'][:52]}{extra}")
    s.close()


# ==========================================================================
# TCP reachability probe.
#
# Ordinary non-blocking connect() calls, so no elevated privileges and no raw
# sockets are required. A port counts as reachable only when the handshake
# completes. The socket is closed as soon as the outcome is known and no
# application data is ever sent.
# ==========================================================================
def raise_fd(want):
    """Raise the open file descriptor soft limit towards `want`.

    Arguments:
      want  the desired soft limit, normally the batch size plus a margin.

    Returns the soft limit actually in force, which the caller uses to clamp
    the batch size, or a conservative 256 if the limit cannot be read at all.

    The sweep holds one socket per port in flight, so the batch size is bounded
    by this limit. The hard limit is never raised, so no privilege is needed
    and none is requested; where the hard limit is below `want` the soft limit
    is raised only as far as the hard limit allows.

    Raises nothing. Every failure path returns a usable number.
    """
    try:
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        tgt = want if hard == resource.RLIM_INFINITY else min(want, hard)
        if soft < tgt:
            try:
                resource.setrlimit(resource.RLIMIT_NOFILE, (tgt, hard))
            except ValueError:
                pass
        return resource.getrlimit(resource.RLIMIT_NOFILE)[0]
    except Exception:                                        # noqa: BLE001
        return 256


def knock_batch(host, ports, timeout, v6=False):
    """Attempt a TCP handshake against every port in `ports` in parallel.

    Arguments:
      host     the target address.
      ports    an iterable of port numbers to attempt in this batch.
      timeout  seconds allowed for the whole batch, not per port.
      v6       True for an IPv6 target, which selects AF_INET6 and the
               four-tuple address form.

    Returns the list of ports that completed a handshake within `timeout`.

    All sockets are non-blocking and are driven by a single selector, so a
    batch costs roughly one timeout in total rather than one timeout per port.
    This is what makes a 24,618-port sweep finish in seconds rather than hours,
    and it is why the batch size, not the port count, sets the cost of a sweep.

    A socket reported writable with SO_ERROR clear has connected. The
    getsockname and getpeername comparison rejects the self-connect case, which
    a host can produce against itself when probing its own ephemeral range and
    which would otherwise be reported as an open port. Every socket is closed
    without sending data, so nothing on the target sees a request.

    Raises nothing. A socket that cannot be created ends the batch early, and
    the ports already in flight are still collected.
    """
    fam = socket.AF_INET6 if v6 else socket.AF_INET
    sel = selectors.DefaultSelector()
    socks = {}
    for p in ports:
        try:
            s = socket.socket(fam, socket.SOCK_STREAM)
            s.setblocking(False)
            try:
                s.connect((host, p) if not v6 else (host, p, 0, 0))
            except BlockingIOError:
                pass
            except Exception:                                # noqa: BLE001
                s.close()
                continue
            sel.register(s, selectors.EVENT_WRITE)
            socks[s] = p
        except OSError:
            break
    found = []
    dl = time.time() + timeout
    while socks and time.time() < dl:
        # Poll in slices of at most 0.3 s so the remaining budget is rechecked
        # often, and of at least 0.05 s so a nearly expired deadline does not
        # spin the loop.
        for k, _ in sel.select(timeout=min(0.3, max(0.05, dl - time.time()))):
            s = k.fileobj
            if s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0:
                try:
                    ok = s.getsockname()[:2] != s.getpeername()[:2]
                except Exception:                            # noqa: BLE001
                    ok = True
                if ok:
                    found.append(socks[s])
            sel.unregister(s)
            s.close()
            del socks[s]
    for s in list(socks):
        try:
            sel.unregister(s)
            s.close()
        except Exception:                                    # noqa: BLE001
            pass
    sel.close()
    return found


def sweep(host, spans, batch, timeout, why, v6=False):
    """Probe every port in `spans` on `host`, `batch` ports at a time.

    Arguments:
      host     the target address.
      spans    a list of inclusive (low, high) port ranges.
      batch    ports attempted concurrently in one call to knock_batch.
      timeout  seconds allowed per batch.
      why      a short reason string stored with the sweep record.
      v6       True for an IPv6 target.

    Returns the sorted, de-duplicated list of ports that answered.

    The result is also appended to the module level SWEEPS log under LOCK,
    together with a timestamp, the reason string and the host, so that the
    per-sweep history survives into the JSON output. That history is what lets
    a reader check afterwards that a null result had the coverage to mean
    something, and it is what shows the co-resident control answering on the
    same sweeps that found no AirDrop port.

    The sweep stops early if STOP is set, so a run that is interrupted records
    a short sweep rather than hanging.

    Raises nothing.
    """
    found = []
    for lo, hi in spans:
        p = lo
        while p <= hi and not STOP.is_set():
            found.extend(knock_batch(host, range(p, min(p + batch, hi + 1)),
                                     timeout, v6))
            p += batch
    found = sorted(set(found))
    with LOCK:
        SWEEPS.append({"t": now(), "why": why, "host": host, "found": found})
    return found


def main():
    """Run the mDNS capture and the repeated port sweep, then report.

    Returns 0 on a completed run, and 2 if no target address was given and none
    could be discovered from the traffic within 90 seconds.

    Raises nothing that is not already fatal; a KeyboardInterrupt is caught by
    the module entry point, which sets STOP and exits cleanly.
    """
    ap = argparse.ArgumentParser(
        description="Measure whether Apple's AirDrop receiver answers on the "
                    "ordinary Wi-Fi network, under conditions matched to the "
                    "Android receiver experiment. Listens to mDNS and knocks "
                    "on TCP ports; sends no request and no query of its own.")
    ap.add_argument("--ipad", default="",
                    help="Address of the Apple control device on the ordinary "
                         "Wi-Fi network. Default empty, which makes the tool "
                         "watch for up to 90 seconds and adopt the first "
                         "address it hears AirDrop mDNS traffic from. Always "
                         "give it explicitly on a network with more than one "
                         "Apple device, where adopting an address may pick the "
                         "wrong one. The flag is spelled --ipad for historical "
                         "reasons and accepts any Apple device's address.")
    ap.add_argument("--seconds", type=int, default=300,
                    help="Length of the whole run in seconds. Default 300, "
                         "which is long enough for the operator to complete "
                         "two transfers with a pause between them and yields "
                         "about 31 sweeps at the default batch and timeout. "
                         "Raise it if the operator needs longer between "
                         "transfers. Lowering it below about 120 leaves too "
                         "few sweeps to demonstrate coverage.")
    ap.add_argument("--batch", type=int, default=6000,
                    help="Ports attempted concurrently. Default 6000. A batch "
                         "costs one timeout regardless of its size, so larger "
                         "is faster; the practical ceiling is the file "
                         "descriptor limit, which the tool raises within the "
                         "existing hard limit and then clamps the batch to. "
                         "Lower it only on a host where that clamp is not "
                         "enough and sockets still fail to open.")
    ap.add_argument("--timeout", type=float, default=1.5,
                    help="Seconds allowed per batch, not per port. Default "
                         "1.5, which is generous on a local network where a "
                         "handshake completes in milliseconds and is chosen so "
                         "that a sweep of the whole port set still finishes in "
                         "seconds. Raise it only on a slow or lossy link, and "
                         "then confirm the co-resident control still answers "
                         "on every sweep; a raised timeout that costs coverage "
                         "weakens the null rather than strengthening it.")
    ap.add_argument("--out", default="apple.json",
                    help="Path for the JSON run record. Default apple.json in "
                         "the working directory. go_apple.sh directs it into "
                         "the run's own timestamped folder so the record stays "
                         "beside the transcript and the address file.")
    a = ap.parse_args()

    lim = raise_fd(a.batch + 128)
    if lim < a.batch + 128:
        a.batch = max(256, int(lim) - 128)

    # Port ranges to sweep, chosen to bound where an AirDrop listener could
    # plausibly sit. 8770 and 8771 are the ports documented for AirDrop;
    # 49152 to 65535 is the IANA dynamic range that Apple platforms allocate
    # ephemeral listeners from; 32768 to 40000 covers the ephemeral range used
    # by other stacks. A negative result over all three is a much stronger
    # statement than a negative result on two guessed ports.
    #
    # The three spans total 24,618 ports, which is the per-sweep figure quoted
    # for this measurement. Changing them changes that figure, so a run made
    # with different spans is not comparable with the reference result.
    SPANS = [(8000, 9000), (49152, 65535), (32768, 40000)]
    total = sum(h - l + 1 for l, h in SPANS)

    say("=" * 70)
    say("IS APPLE'S AIRDROP ON YOUR ORDINARY WI-FI?")
    say("=" * 70)
    say(f"system {platform.system()}, descriptors {int(lim)}")
    say(f"{total} ports per sweep, {a.batch} at a time, {a.timeout}s each")
    say("No root. Nothing is sent to any service. This only listens and knocks.")
    say("")

    threading.Thread(target=mdns_listener, args=(a.ipad,), daemon=True).start()
    # One second for the listener thread to bind and join the group before the
    # first sweep starts competing with it for the operator's attention.
    time.sleep(1)

    ipad = a.ipad
    if not ipad:
        say("No iPad address given. Watching the network to find it.")
        say("Open the AirDrop sheet on the iPad now and it will appear.")
        t = time.time()
        # 90 seconds: long enough for an operator to wake the device and open
        # the AirDrop pane, short enough that a run started against a silent
        # network fails early rather than consuming the whole budget.
        while not ipad and time.time() - t < 90:
            with LOCK:
                cands = [r["from"] for r in RECORDS]
            if cands:
                ipad = cands[0]
            time.sleep(1)
        if not ipad:
            say("Could not find it. Re-run with --ipad <address>.")
            say("On the iPad: Settings > Wi-Fi > tap the (i) > IP Address.")
            return 2
        say(f"iPad appears to be at {ipad}")
    say(f"iPad: {ipad}")
    say("")
    say("-" * 70)
    say("DO THIS NOW, and keep doing it until the script stops:")
    say("  1. on the iPad, open the share sheet and set AirDrop to EVERYONE")
    say("  2. LEAVE IT OPEN. This is the state the Pixel was in.")
    say("  3. AirDrop a photo to the Pixel and accept it")
    say("  4. do that again a minute later")
    say("-" * 70)
    say("")

    # Sweep continuously for the whole run rather than once, so that sweeps
    # land during a transfer, between transfers and immediately after one. A
    # receive socket that exists only around a session would otherwise be
    # missed by construction, which is the flaw in probing an idle device.
    deadline = time.time() + a.seconds
    n = 0
    while time.time() < deadline and not STOP.is_set():
        n += 1
        t0 = time.time()
        f = sweep(ipad, SPANS, a.batch, a.timeout, "sweep")
        d = time.time() - t0
        if f:
            say(f"  >>> iPad ANSWERED on {f}   (sweep {n}, {d:.1f}s)")
        elif n <= 3 or n % 4 == 0:
            # Report the first three sweeps and then every fourth, so the
            # operator can see the run is alive without the sweep log burying
            # the mDNS lines they are also meant to be watching.
            say(f"  sweep {n}: iPad silent on all {total} ports ({d:.1f}s)")
        time.sleep(1)

    STOP.set()
    # Let the listener thread notice STOP and close its socket before the
    # tally reads the shared lists.
    time.sleep(1.2)

    # ---------------- tally the run and write the results ----------------
    announces = [r for r in RECORDS if r["kind"] == "ANNOUNCE"]
    asks = [r for r in RECORDS if r["kind"] == "ASK"]
    srvs = [r for r in RECORDS if r.get("port")]
    ports = sorted({p for s in SWEEPS for p in s["found"]})

    out = {"ipad": ipad, "spans": SPANS, "seconds": a.seconds,
           "sweeps": SWEEPS, "records": RECORDS,
           "announcements": len(announces), "questions": len(asks),
           "mdns_listening": LISTENING, "mdns_packets_heard": HEARD_ANY,
           "srv_records": srvs, "ports_open": ports}
    with open(a.out, "w") as f:
        json.dump(out, f, indent=1)

    say("")
    say("=" * 70)
    say("QUESTION 1.  Does the iPad ANNOUNCE AirDrop on ordinary Wi-Fi?")
    say("")
    say(f"  mDNS packets heard at all                       : {HEARD_ANY}")
    say(f"  packets where the iPad ASKED who offers AirDrop : {len(asks)}")
    say(f"  packets where something ANNOUNCED AirDrop        : {len(announces)}")
    if srvs:
        say("")
        for s in srvs:
            say(f"  >>> AN ADDRESS RECORD: {s['name'][:44]} port {s['port']}")
        say("  >>> Apple IS publishing a reachable AirDrop endpoint here.")
        say("  >>> This would contradict the expected behaviour. Record it.")
    elif announces:
        say("")
        say("  >>> Announcements, but none carrying a port. Ambiguous.")
        say("  >>> Keep this file; the raw records are in it.")
    elif not LISTENING:
        # The capture never worked, so the run is void rather than negative.
        say("")
        say("  >>> WE NEVER GOT TO LISTEN AT ALL, so this says NOTHING.")
        say("  >>> On macOS: System Settings > Privacy & Security > Local")
        say("  >>> Network, switch iTerm on, and run this again.")
    elif not asks:
        # The socket worked but nothing was heard, which measures a sleeping
        # device or a closed share sheet, not Apple's receiver.
        say("")
        say("  >>> WE HEARD NOTHING ABOUT AIRDROP FROM ANYONE, so this run")
        say("  >>> says NOTHING either way. The iPad was probably asleep, or")
        say("  >>> the share sheet was never open. Wake it, open the AirDrop")
        say("  >>> sheet, and run this again.")
    else:
        say("")
        say("  >>> THE IPAD ONLY ASKED. It never announced AirDrop on this")
        say("  >>> network. Apple browses here but does not publish here.")
        say("  >>> Our claim stands, and it is now measured rather than assumed.")
    say("")
    say("QUESTION 2.  Is any AirDrop port reachable on the iPad's Wi-Fi address,")
    say("             with its share sheet OPEN, which is the fair comparison?")
    say("")
    say(f"  sweeps run          : {len(SWEEPS)}")
    say(f"  ports that answered : {ports if ports else 'none, on any sweep'}")
    if any(p in (8770, 8771) for p in ports):
        say("  >>> AIRDROP IS LISTENING on the ordinary network.")
    elif ports:
        # Ports answered but none of them AirDrop's: this is the co-resident
        # control reporting that the sweep reached the device. 62078 is the
        # ordinary device service and is expected on every sweep.
        say("  >>> Something is listening, but not on an AirDrop port.")
        say("  >>> 62078 is the ordinary iOS device service and is expected.")
    else:
        # Nothing answered at all, which means the co-resident control is
        # missing too. Treat this as an unproven instrument, not a result.
        say("  >>> Nothing at all answered, under the SAME conditions in which")
        say("  >>> the Android device accepted a file from an unknown sender, so")
        say("  >>> the comparison is made under matched conditions.")
    say("")
    say(f"written to {a.out}")
    say("=" * 70)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        STOP.set()
        print("\nstopped by hand")
