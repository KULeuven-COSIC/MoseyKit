"""Unit tests for the socket-table parsing in 09_supporting/door.py.

``door.py`` samples the handset's listening sockets over a debug cable and
reports when the receive endpoint is present and when it is not. Its whole
output is a claim about when the socket is absent, so two properties matter:

  * a failed read must never be reported as an absent socket, and
  * an address-specific bind must never be reported as a wildcard bind.

The second is the one the paper's reachability argument turns on, and the
difference between the two shows up as a single character in a socket table
row. Both are tested here against synthetic ``ss -ltnp`` output built in this
file, with the module's two shell helpers replaced so that nothing runs adb
and no device is contacted.

No address in this file is compared with a device's real address: the rows
below are written by the test and are read back by the parser under test.

REQUIREMENTS
    Python 3.9 or later. Standard library only.
"""

import unittest

from _support import load

door = load("09_supporting", "door")

HEADER = "State  Recv-Q  Send-Q  Local Address:Port  Peer Address:Port  Process"


def row(local, pid=None, name=None, state="LISTEN"):
    """Build one socket-table row in the shape ``ss -ltnp`` prints.

    Args:
        local: the local address and port as one string, e.g. "*:34567".
        pid: the owning process id, written into the users:(...) column.
        name: the process name, written into the same column.
        state: the connection state, "LISTEN" unless a test wants otherwise.

    Returns:
        The row as a single line of text.
    """
    proc = ""
    if pid is not None or name is not None:
        proc = '    users:(("%s",pid=%s,fd=79))' % (name or "proc", pid or 1)
    return "%-7s %-6s %-6s %-28s %-18s%s" % (state, 0, 0, local, "*:*", proc)


class SocketTableRecognition(unittest.TestCase):
    """looks_like_ss must tell a socket table from a shell complaint."""

    def test_a_populated_table_is_recognised(self):
        """Output holding a LISTEN row is a socket table."""
        self.assertTrue(door.looks_like_ss(HEADER + "\n" + row("*:34567")))

    def test_an_empty_but_genuine_table_is_recognised(self):
        """A header with no rows is still a table, and means no listener."""
        self.assertTrue(door.looks_like_ss(HEADER))

    def test_a_su_complaint_is_not_a_table(self):
        """A permission error is not an empty table, and must not read as one.

        This is the distinction the whole script depends on: a failed read
        must never be counted as a shut door.
        """
        for text in ("/system/bin/sh: su: not found",
                     "su: permission denied",
                     "error: device unauthorized"):
            with self.subTest(text=text):
                self.assertFalse(door.looks_like_ss(text))

    def test_empty_and_blank_output_is_not_a_table(self):
        """Nothing at all is not a table either."""
        self.assertFalse(door.looks_like_ss(""))
        self.assertFalse(door.looks_like_ss("   \n\t\n"))


class ListenerParsing(unittest.TestCase):
    """listeners must attribute rows correctly and read the bind form right."""

    def setUp(self):
        """Replace the two shell helpers so no adb is ever invoked."""
        self._su, self._sh = door.su, door.sh
        self.su_result = (1, "su: not found")
        self.sh_result = (0, HEADER)
        door.su = lambda cmd: self.su_result
        door.sh = lambda cmd, timeout=8: self.sh_result

    def tearDown(self):
        """Restore the shipped helpers."""
        door.su, door.sh = self._su, self._sh

    def test_a_failed_read_returns_none_not_an_empty_list(self):
        """None and [] are different answers and must stay different.

        None means "we could not look". [] means "we looked and the socket is
        gone". Collapsing the two would turn every adb failure into evidence
        that the endpoint had closed.
        """
        self.su_result = (1, "su: not found")
        self.sh_result = (1, "error: no devices/emulators found")
        self.assertIsNone(door.listeners([1234]))

    def test_an_empty_table_returns_an_empty_list(self):
        """A genuine table with no matching row means no listener."""
        self.sh_result = (0, HEADER)
        self.assertEqual(door.listeners([1234]), [])

    def test_a_wildcard_bind_is_reported_as_wildcard(self):
        """A bare * local address is a wildcard bind."""
        self.sh_result = (0, "\n".join(
            [HEADER, row("*:34567", pid=1234, name="mosey")]))
        self.assertEqual(door.listeners([1234]), [(34567, True)])

    def test_each_wildcard_spelling_is_recognised(self):
        """0.0.0.0, [::] and :: are wildcard binds as much as * is."""
        for local, port in (("0.0.0.0:34001", 34001),
                            ("[::]:34003", 34003),
                            ("*:34005", 34005)):
            with self.subTest(local=local):
                self.sh_result = (0, "\n".join(
                    [HEADER, row(local, pid=1234, name="mosey")]))
                self.assertEqual(door.listeners([1234]), [(port, True)])

    def test_a_mapped_address_is_not_a_wildcard(self):
        """An IPv4-mapped IPv6 local address is address-specific, not wildcard.

        Anchoring on the peer column is what keeps this row from being read
        as a wildcard bind, and misreading it would invert the paper's
        reachability claim, so it is asserted on its own.
        """
        self.sh_result = (0, "\n".join(
            [HEADER, row("[::ffff:10.0.0.5]:53601", pid=1234, name="mosey")]))
        self.assertEqual(door.listeners([1234]), [(53601, False)])

    def test_a_specific_ipv4_bind_is_not_a_wildcard(self):
        """A dotted-quad local address is address-specific."""
        self.sh_result = (0, "\n".join(
            [HEADER, row("10.0.0.5:40899", pid=1234, name="mosey")]))
        self.assertEqual(door.listeners([1234]), [(40899, False)])

    def test_attribution_by_package_name(self):
        """A row naming the package is ours even without a matching pid."""
        self.sh_result = (0, "\n".join(
            [HEADER, row("*:34567", pid=999, name="mosey")]))
        self.assertEqual(door.listeners([1234]), [(34567, True)])

    def test_attribution_by_pid_when_the_name_is_absent(self):
        """A degraded read giving only a pid still attributes the row."""
        self.sh_result = (0, "\n".join(
            [HEADER, row("*:34567", pid=1234, name="unknown")]))
        self.assertEqual(door.listeners([1234]), [(34567, True)])

    def test_other_processes_are_not_ours(self):
        """A row belonging to another process is left out."""
        self.sh_result = (0, "\n".join(
            [HEADER,
             row("*:22", pid=7, name="sshd"),
             row("*:5555", pid=8, name="adbd")]))
        self.assertEqual(door.listeners([1234]), [])

    def test_non_listen_rows_are_ignored(self):
        """Established connections are not listeners."""
        self.sh_result = (0, "\n".join(
            [HEADER,
             row("*:34567", pid=1234, name="mosey", state="ESTAB")]))
        self.assertEqual(door.listeners([1234]), [])

    def test_several_listeners_are_all_returned(self):
        """Every matching row is returned, with its own wildcard verdict."""
        self.sh_result = (0, "\n".join(
            [HEADER,
             row("*:34567", pid=1234, name="mosey"),
             row("[::ffff:10.0.0.5]:53601", pid=1234, name="mosey"),
             row("*:22", pid=7, name="sshd")]))
        self.assertEqual(sorted(door.listeners([1234])),
                         [(34567, True), (53601, False)])

    def test_the_rooted_read_is_preferred_when_it_works(self):
        """When su returns a table, the ordinary shell read is not needed."""
        self.su_result = (0, "\n".join(
            [HEADER, row("*:34567", pid=1234, name="mosey")]))
        self.sh_result = (0, HEADER)
        self.assertEqual(door.listeners([1234]), [(34567, True)])

    def test_the_ordinary_read_is_tried_after_su_fails(self):
        """A su that answers with a complaint falls back rather than giving up."""
        self.su_result = (0, "su: permission denied")
        self.sh_result = (0, "\n".join(
            [HEADER, row("*:34567", pid=1234, name="mosey")]))
        self.assertEqual(door.listeners([1234]), [(34567, True)])

    def test_a_row_with_no_parseable_address_is_skipped(self):
        """A malformed row is skipped rather than producing a bogus port."""
        self.sh_result = (0, "\n".join(
            [HEADER, "LISTEN   0   0   mosey nonsense with no colon pair"]))
        self.assertEqual(door.listeners([1234]), [])

    def test_no_pids_still_matches_by_name(self):
        """An empty pid list does not prevent attribution by package name."""
        self.sh_result = (0, "\n".join(
            [HEADER, row("*:34567", pid=999, name="mosey")]))
        self.assertEqual(door.listeners([]), [(34567, True)])


if __name__ == "__main__":
    unittest.main()
