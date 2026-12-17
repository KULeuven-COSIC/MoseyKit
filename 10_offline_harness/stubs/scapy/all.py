"""Replay-driven replacements for the three scapy names the election tools
import, so that they run with no scapy installed and no radio present.

METHOD
    ``AsyncSniffer`` reads the capture named by HARNESS_PCAP and hands every
    packet to the callback, spread over HARNESS_FEED_S seconds, so that a
    script which polls once a second sees its counters climb the way they do
    on the air. It carries its own minimal pcap reader, handling both
    endiannesses and both the microsecond and nanosecond magic numbers.

    ``conf`` is a stub carrying the one attribute the code under test sets.

    ``sendp`` writes what it was given to HARNESS_TXLOG instead of
    transmitting, as a little-endian u32 length followed by the bytes, so a
    test can count what a run would have put on the air. If HARNESS_TXLOG is
    unset it raises: a code path that reaches a real transmission
    unexpectedly must fail loudly rather than quietly appear to work.

    Nothing here opens a socket, and there is no code path in this file that
    can reach a radio.

REQUIREMENTS
    Python 3, standard library only. Not imported by hand: it is reached as
    ``scapy.all`` whenever the stubs directory precedes site-packages on
    PYTHONPATH.

    Environment: HARNESS_PCAP, the capture to replay, default none, meaning
    no packets. HARNESS_FEED_S, seconds to spread the replay over, default
    0.4. HARNESS_TXLOG, the file sendp writes to, default unset, which makes
    any attempt to transmit raise.

OUTPUT
    Whatever the callback does with the replayed packets, and the transmit
    log if one was requested. A frame in that log is a frame written to a
    file, never a frame on the air.
"""
import os
import struct
import threading
import time


class conf(object):
    """Stand-in for scapy's global configuration object.

    Only the ``iface`` attribute is read by the code under test, and nothing
    reads it back, so an attribute set to None is the whole of it.
    """

    iface = None


class _Pkt(bytes):
    """bytes(pkt) is all matrix.py does with a packet, and bytes(bytes) works."""


def _read_pcap(path):
    """Yield the raw bytes of every record in a pcap file.

    A minimal reader rather than an import, so that this stub has no
    dependency of its own. Both endiannesses and both the microsecond and
    nanosecond magic numbers are accepted, because captures in the corpus
    carry both.

    Args:
        path: the capture to read.

    Yields:
        The captured bytes of each record, radiotap header included.
        Yields nothing at all if the file is missing, too short, or does not
        start with a recognised pcap magic; a replay with no packets is a
        legitimate scenario and must not raise.
    """
    try:
        d = open(path, "rb").read()
    except OSError:
        return
    if len(d) < 24:
        return
    magic = struct.unpack("<I", d[:4])[0]
    if magic in (0xA1B2C3D4, 0xA1B23C4D):
        end = "<"
    elif magic in (0xD4C3B2A1, 0x4D3CB2A1):
        end = ">"
    else:
        return
    off = 24
    while off + 16 <= len(d):
        _, _, cap, _ = struct.unpack(end + "IIII", d[off:off + 16])
        off += 16
        if off + cap > len(d):
            return
        yield d[off:off + cap]
        off += cap


class AsyncSniffer(object):
    """Replay-driven stand-in for scapy's AsyncSniffer.

    Reads the capture named by HARNESS_PCAP and hands every packet to the
    callback, spread over HARNESS_FEED_S seconds so that a script which polls
    once a second sees its counters climb the way they do on the air.
    """

    def __init__(self, iface=None, prn=None, store=0, **kw):
        """Accept scapy's constructor signature and record the callback.

        Args:
            iface: the interface name. Recorded and never used; nothing here
                opens a socket.
            prn: the per-packet callback, which is the whole point.
            store: accepted for signature compatibility and ignored.
            **kw: any other scapy keyword, accepted and ignored.
        """
        self.iface = iface
        self.prn = prn
        self.running = False
        self._t = None
        self._stop = threading.Event()

    def _pump(self):
        """Feed every packet of the replay capture to the callback.

        An exception raised by the callback is swallowed, because a real
        sniffer thread does not take the process down when one packet fails
        to parse and the code under test is written on that assumption.
        """
        path = os.environ.get("HARNESS_PCAP", "")
        pkts = list(_read_pcap(path)) if path else []
        feed = float(os.environ.get("HARNESS_FEED_S", "0.4"))
        gap = (feed / len(pkts)) if pkts else 0.0
        for raw in pkts:
            if self._stop.is_set():
                return
            try:
                self.prn(_Pkt(raw))
            except Exception:
                pass
            if gap:
                time.sleep(gap)

    def start(self):
        """Begin the replay on a daemon thread, as scapy's does."""
        self.running = True
        self._t = threading.Thread(target=self._pump, daemon=True)
        self._t.start()

    def stop(self, join=True):
        """Stop the replay.

        Args:
            join: wait for the replay thread to finish. Default True, with a
                two-second bound so that a stuck callback cannot hang the
                run.
        """
        self._stop.set()
        self.running = False
        if join and self._t:
            self._t.join(timeout=2)


def sendp(pkt, iface=None, verbose=False, **kw):
    """Record a frame that the code under test tried to transmit.

    Nothing is transmitted. The frame is appended to the file named by
    HARNESS_TXLOG as a little-endian u32 length followed by the bytes, which
    is what lets a test count what a run would have put on the air.

    Args:
        pkt: the packet. Only bytes(pkt) is used.
        iface: the interface name, accepted and ignored.
        verbose: accepted and ignored.
        **kw: any other scapy keyword, accepted and ignored.

    Raises:
        RuntimeError: if HARNESS_TXLOG is unset. A test that reaches a real
        transmission path without having asked for a transmit log must fail
        loudly rather than quietly appear to work.
    """
    log = os.environ.get("HARNESS_TXLOG")
    if not log:
        raise RuntimeError(
            "sendp() reached with HARNESS_TXLOG unset: the code under test "
            "tried to transmit and the harness refuses to let that pass "
            "silently")
    with open(log, "ab") as f:
        b = bytes(pkt)
        f.write(struct.pack("<I", len(b)) + b)
