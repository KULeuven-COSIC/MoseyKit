"""Unit tests for the unprivileged port sweep in 05_port_search/hunt.py.

The sweep is the step that turns a wildcard bind into something an ordinary
network user can reach, so its two properties matter equally: it must find a
port that is open, and it must never report one that is not. Both are tested
here against listeners this file opens on the loopback interface, so no
handset, no radio and no network beyond 127.0.0.1 is involved.

A closed port on loopback is refused rather than dropped, which is the
opposite of what the sweep meets on a handset. That difference does not
weaken the test: the code path under test is the one that reads SO_ERROR
after the socket becomes writable, and a refusal exercises it exactly as a
timeout does, while making the test fast and deterministic.

REQUIREMENTS
    Python 3.9 or later. Standard library only. Binds and connects on
    127.0.0.1 only.
"""

import socket
import threading
import unittest

from _support import load

hunt = load("05_port_search", "hunt")

HOST = "127.0.0.1"


class Listener:
    """A loopback TCP listener that accepts and immediately closes.

    Used as a context manager so that every test closes its socket even when
    an assertion fails.
    """

    def __init__(self, backlog=16):
        """Bind an unused loopback port and start accepting.

        Args:
            backlog: the listen backlog, large enough that a batch sweep does
                not overflow it.
        """
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((HOST, 0))
        self.sock.listen(backlog)
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        """Accept and close connections until the listener is stopped."""
        self.sock.settimeout(0.2)
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            conn.close()

    def close(self):
        """Stop accepting and close the listening socket."""
        self._stop.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)

    def __enter__(self):
        """Return self, for use as a context manager."""
        return self

    def __exit__(self, *exc):
        """Close the listener on the way out."""
        self.close()
        return False


def free_port():
    """Return a loopback port number that is closed right now.

    Returns:
        A port number that was bound and released, so nothing is listening on
        it at the moment this returns. A race with an unrelated process is
        possible in principle and would show up as a test failure rather than
        as a silent pass.
    """
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind((HOST, 0))
    port = s.getsockname()[1]
    s.close()
    return port


class KnockBatch(unittest.TestCase):
    """knock_batch must report open ports and only open ports."""

    def setUp(self):
        """Make sure the module-level stop flag is clear before each test."""
        hunt.STOP.clear()

    def test_finds_a_listening_port(self):
        """A port with a listener on it is reported."""
        with Listener() as lis:
            found = hunt.knock_batch(HOST, [lis.port], timeout=2.0)
        self.assertEqual(found, [lis.port])

    def test_reports_no_false_positive_on_a_closed_port(self):
        """A closed port is never reported, which is the load-bearing half.

        A sweep that invented ports would make the port-search result an
        artefact of the tool, so this is asserted separately and directly.
        """
        found = hunt.knock_batch(HOST, [free_port()], timeout=1.0)
        self.assertEqual(found, [])

    def test_separates_open_from_closed_within_one_batch(self):
        """One batch containing both kinds returns exactly the open one."""
        closed = [free_port() for _ in range(4)]
        with Listener() as lis:
            ports = closed + [lis.port]
            found = hunt.knock_batch(HOST, ports, timeout=2.0)
        self.assertEqual(found, [lis.port])

    def test_finds_several_listeners_at_once(self):
        """Every listener in a batch is reported, not just the first."""
        with Listener() as a, Listener() as b, Listener() as c:
            ports = [a.port, b.port, c.port, free_port()]
            found = hunt.knock_batch(HOST, ports, timeout=2.0)
        self.assertEqual(sorted(found), sorted([a.port, b.port, c.port]))

    def test_an_empty_batch_is_harmless(self):
        """A batch with no ports returns immediately with nothing."""
        self.assertEqual(hunt.knock_batch(HOST, [], timeout=1.0), [])


class Sweep(unittest.TestCase):
    """sweep must cover a range in batches and de-duplicate its result."""

    def setUp(self):
        """Make sure the module-level stop flag is clear before each test."""
        hunt.STOP.clear()

    def tearDown(self):
        """Leave the stop flag clear for whatever runs next."""
        hunt.STOP.clear()

    def test_finds_a_listener_inside_the_range(self):
        """A sweep spanning the listener's port finds it and nothing else."""
        with Listener() as lis:
            lo = max(1024, lis.port - 12)
            hi = min(65535, lis.port + 12)
            found = hunt.sweep(HOST, lo, hi, batch=8, timeout=2.0)
        self.assertEqual(found, [lis.port])

    def test_crosses_batch_boundaries(self):
        """A listener found in a later batch is still reported.

        The batch size here is smaller than the range, so the listener is
        reached only if the loop advances correctly, which is the arithmetic
        worth testing.
        """
        with Listener() as lis:
            lo = max(1024, lis.port - 20)
            hi = min(65535, lis.port + 4)
            found = hunt.sweep(HOST, lo, hi, batch=3, timeout=2.0)
        self.assertIn(lis.port, found)

    def test_result_is_sorted_and_unique(self):
        """The returned list is sorted with no repeats."""
        with Listener() as a, Listener() as b:
            lo = max(1024, min(a.port, b.port) - 4)
            hi = min(65535, max(a.port, b.port) + 4)
            found = hunt.sweep(HOST, lo, hi, batch=6, timeout=2.0)
        self.assertEqual(found, sorted(set(found)))
        self.assertIn(a.port, found)
        self.assertIn(b.port, found)

    def test_an_empty_range_finds_nothing(self):
        """A range whose upper bound is below its lower bound sweeps nothing."""
        self.assertEqual(hunt.sweep(HOST, 40000, 39999, batch=8, timeout=1.0),
                         [])

    def test_the_stop_flag_ends_the_pass_early(self):
        """Setting the module's stop event ends the sweep without an error."""
        with Listener() as lis:
            hunt.STOP.set()
            found = hunt.sweep(HOST, max(1024, lis.port - 50), lis.port,
                               batch=4, timeout=2.0)
        self.assertEqual(found, [])


class Recording(unittest.TestCase):
    """record must append one sweep entry and one hit entry per port."""

    def setUp(self):
        """Empty the module's record lists so each test starts clean."""
        del hunt.SWEEPS[:]
        del hunt.HITS[:]

    def tearDown(self):
        """Leave the record lists empty for whatever runs next."""
        del hunt.SWEEPS[:]
        del hunt.HITS[:]

    def test_records_one_sweep_and_one_hit_per_port(self):
        """A sweep that found two ports yields one sweep row and two hits."""
        hunt.record([34567, 34569], 1.234, "sprint")
        self.assertEqual(len(hunt.SWEEPS), 1)
        self.assertEqual(len(hunt.HITS), 2)
        self.assertEqual(hunt.SWEEPS[0]["found"], [34567, 34569])
        self.assertEqual(hunt.SWEEPS[0]["why"], "sprint")
        self.assertEqual(hunt.SWEEPS[0]["seconds"], 1.2)
        self.assertEqual(sorted(h["port"] for h in hunt.HITS),
                         [34567, 34569])

    def test_a_barren_sweep_is_still_recorded(self):
        """A sweep that found nothing is recorded, since it is evidence too."""
        hunt.record([], 6.55, "baseline")
        self.assertEqual(len(hunt.SWEEPS), 1)
        self.assertEqual(hunt.SWEEPS[0]["found"], [])
        self.assertEqual(hunt.HITS, [])

    def test_every_entry_carries_both_clocks(self):
        """Each row carries the run-relative time and the wall-clock epoch."""
        hunt.record([40001], 0.5, "opportunistic")
        for row in hunt.SWEEPS + hunt.HITS:
            self.assertIn("t", row)
            self.assertIn("epoch", row)
            self.assertGreater(row["epoch"], 1_000_000_000)


if __name__ == "__main__":
    unittest.main()
