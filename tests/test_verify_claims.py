"""Unit tests for the verifier's own machinery in verify_claims.py.

``verify_claims.py`` is the file a reviewer trusts to tell them whether the
paper's numbers come back out of the shipped data. That trust is only worth
something if the verifier cannot quietly turn a disagreement into a pass, so
the properties tested here are the ones that protect against exactly that:

  * a claim with no supporting file becomes NO DATA, never PASS,
  * NO DATA is not counted as a pass in the summary,
  * the exit status is non-zero when and only when something FAILed,
  * the tolerance used to compare against a figure printed to one decimal
    place is half of the last printed digit and no wider, and
  * every registered check has a unique identifier that ``--claim`` can
    select.

The checks themselves are exercised against the real shipped evidence by
running the tool, which the artefact's ``run_selftests.sh`` does as its last
stage. This file tests the frame around them, on synthetic input.

REQUIREMENTS
    Python 3.9 or later. Standard library only.
"""

import io
import json
import os
import tempfile
import unittest

from _support import ROOT, load

verify = load(".", "verify_claims")


class Outcomes(unittest.TestCase):
    """The three outcomes must stay three, and NO DATA must not pass."""

    def test_the_three_statuses_are_distinct(self):
        """PASS, FAIL and NO DATA are three different strings."""
        self.assertEqual(len({verify.PASS, verify.FAIL, verify.NO_DATA}), 3)

    def test_the_markers_are_visually_distinct_and_aligned(self):
        """Each marker is unique and all three are the same width."""
        marks = [verify._paint(s, False)
                 for s in (verify.PASS, verify.FAIL, verify.NO_DATA)]
        self.assertEqual(len(set(marks)), 3)
        self.assertEqual(len(set(len(m) for m in marks)), 1)
        self.assertIn("NO DATA", verify._paint(verify.NO_DATA, False))

    def test_no_data_is_counted_separately_from_pass(self):
        """The report's counts keep NO DATA out of the pass column."""
        results = [
            verify.Result("a", ["C1"], "t", "p", "c", verify.PASS, []),
            verify.Result("b", ["C2"], "t", "p", "c", verify.NO_DATA, []),
            verify.Result("c", ["C3"], "t", "p", "c", verify.NO_DATA, []),
            verify.Result("d", ["C4"], "t", "p", "c", verify.FAIL, []),
        ]
        npass, nfail, nnd = verify.report(results, io.StringIO(), False)
        self.assertEqual((npass, nfail, nnd), (1, 1, 2))

    def test_a_missing_file_becomes_no_data_not_a_pass(self):
        """A check raising NoData is recorded as NO DATA with its reason."""
        saved = list(verify.CHECKS)
        try:
            del verify.CHECKS[:]

            @verify.check("T-nodata", ["C00"], "a claim with no evidence")
            def _absent(pkg):
                """Raise NoData, as a check with no supporting file does."""
                raise verify.NoData("the file is not in this package")

            got = verify.run_checks(verify.Pkg(ROOT))
            self.assertEqual(len(got), 1)
            self.assertEqual(got[0].status, verify.NO_DATA)
            self.assertIn("not in this package", got[0].note)
        finally:
            del verify.CHECKS[:]
            verify.CHECKS.extend(saved)

    def test_a_crashing_check_fails_loudly_and_does_not_stop_the_run(self):
        """A defect in the verifier is reported as FAIL, not hidden as NO DATA.

        Turning a crash into NO DATA would let a broken check pass silently
        for want of a file that is in fact present, so a crash is scored as a
        failure and says so in its own words, and the remaining checks still
        run.
        """
        saved = list(verify.CHECKS)
        try:
            del verify.CHECKS[:]

            @verify.check("T-boom", ["C00"], "a check with a defect in it")
            def _boom(pkg):
                """Raise, as a check with a bug in it would."""
                raise ValueError("deliberate")

            @verify.check("T-after", ["C01"], "a check that still runs")
            def _after(pkg):
                """Return a passing result, to show the run continued."""
                return verify.Result("T-after", ["C01"], "t", "p", "c",
                                     verify.PASS, [])

            got = verify.run_checks(verify.Pkg(ROOT))
            self.assertEqual([r.ident for r in got], ["T-boom", "T-after"])
            self.assertEqual(got[0].status, verify.FAIL)
            self.assertIn("ValueError", got[0].computed)
            self.assertIn("verify_claims.py", got[0].note)
            self.assertEqual(got[1].status, verify.PASS)
        finally:
            del verify.CHECKS[:]
            verify.CHECKS.extend(saved)


class Tolerance(unittest.TestCase):
    """A value printed to one decimal place has a defined agreement window."""

    def test_half_the_last_digit_agrees(self):
        """A computed value within 0.05 of the printed one is the same number."""
        self.assertTrue(verify._within(42.96, 43.0))
        self.assertTrue(verify._within(45.65, 45.7))
        self.assertTrue(verify._within(9.35, 9.4))

    def test_more_than_half_the_last_digit_disagrees(self):
        """A value further away than half the last digit is a disagreement."""
        self.assertFalse(verify._within(43.71, 44.8))
        self.assertFalse(verify._within(2.06, 1.1))
        self.assertFalse(verify._within(9.34, 9.4))

    def test_the_window_is_not_widened_silently(self):
        """The tolerance is 0.05 and not something more forgiving."""
        self.assertLess(verify.TOL_1DP, 0.0501)
        self.assertGreaterEqual(verify.TOL_1DP, 0.05)


class Registry(unittest.TestCase):
    """Every check must be uniquely addressable by --claim."""

    def test_identifiers_are_unique(self):
        """No two registered checks share an identifier."""
        idents = [i for i, _c, _t, _f in verify.CHECKS]
        self.assertEqual(len(idents), len(set(idents)))

    def test_every_check_names_at_least_one_claim(self):
        """Each check states which paper claim it bears on."""
        for ident, claims, _t, _f in verify.CHECKS:
            with self.subTest(check=ident):
                self.assertTrue(claims)

    def test_selecting_by_exact_identifier(self):
        """--claim with a check identifier runs exactly that check."""
        ident = verify.CHECKS[0][0]
        got = verify.run_checks(verify.Pkg(ROOT), ident)
        self.assertEqual([r.ident for r in got], [ident])

    def test_selecting_by_claim_runs_the_whole_group(self):
        """--claim with a paper claim runs every check bearing on it."""
        got = verify.run_checks(verify.Pkg(ROOT), "C92")
        self.assertGreater(len(got), 1)
        for r in got:
            self.assertIn("C92", r.claims)

    def test_an_unknown_selector_is_an_error_not_an_empty_run(self):
        """A selector matching nothing exits rather than reporting success."""
        with self.assertRaises(SystemExit):
            verify.run_checks(verify.Pkg(ROOT), "not-a-claim")


class PackageAccess(unittest.TestCase):
    """Pkg turns every missing or unreadable file into NoData."""

    def test_a_missing_json_file_raises_nodata(self):
        """A path that does not exist is NoData, not FileNotFoundError."""
        with self.assertRaises(verify.NoData):
            verify.Pkg(ROOT).json("no/such/file.json")

    def test_an_empty_file_raises_nodata(self):
        """A zero-byte record is NoData: it supports nothing."""
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "empty.json"), "w").close()
            with self.assertRaises(verify.NoData):
                verify.Pkg(d).json("empty.json")

    def test_invalid_json_raises_nodata(self):
        """A corrupt record is NoData rather than a traceback."""
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "bad.json"), "w") as fh:
                fh.write("{not json")
            with self.assertRaises(verify.NoData):
                verify.Pkg(d).json("bad.json")

    def test_globs_are_returned_package_relative(self):
        """Reported paths are relative to the package, not to the reviewer."""
        got = verify.Pkg(ROOT).glob("0*/")
        self.assertTrue(got)
        for p in got:
            self.assertFalse(os.path.isabs(p))


class NumericGuard(unittest.TestCase):
    """_num must never let a JSON boolean become a measurement."""

    def test_numbers_pass_through(self):
        """Integers and floats become floats."""
        self.assertEqual(verify._num(3), 3.0)
        self.assertEqual(verify._num(2.5), 2.5)

    def test_booleans_and_none_are_refused(self):
        """True must never be counted as the number 1 in a mean."""
        self.assertIsNone(verify._num(True))
        self.assertIsNone(verify._num(False))
        self.assertIsNone(verify._num(None))

    def test_strings_are_refused(self):
        """A string field is not silently coerced into a measurement."""
        self.assertIsNone(verify._num("44.0"))


class ExitStatus(unittest.TestCase):
    """The exit status must track FAIL, and only FAIL."""

    def _run(self, argv):
        """Run main() with stdout captured.

        Args:
            argv: the argument list to pass.

        Returns:
            The process exit status main() returned.
        """
        import contextlib
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            return verify.main(argv)

    def test_a_passing_check_exits_zero(self):
        """A selector that picks only passing checks exits 0."""
        self.assertEqual(self._run(["--root", ROOT, "--claim", "C93"]), 0)

    @unittest.skipUnless(
        os.path.isdir(os.path.join(ROOT, "04_exposure_window", "results")),
        "needs the stored runs; run python3 fetch_evidence.py first")
    def test_a_failing_check_exits_one(self):
        """A selector that picks a failing check exits 1."""
        self.assertEqual(
            self._run(["--root", ROOT, "--claim", "C140-tls-range"]), 1)

    def test_no_data_alone_does_not_fail_the_run(self):
        """A NO DATA result leaves the exit status at zero.

        A reviewer cannot resolve a missing file by re-running the script, so
        a missing file is reported rather than treated as a failure.
        """
        self.assertEqual(
            self._run(["--root", ROOT, "--claim", "C11-deviations"]), 0)

    def test_a_root_that_is_not_the_package_is_refused(self):
        """Pointed at the wrong directory, the tool says so and exits 2."""
        import contextlib
        with tempfile.TemporaryDirectory() as d:
            buf = io.StringIO()
            with contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(buf):
                rc = verify.main(["--root", d])
            self.assertEqual(rc, 2)
            self.assertIn("does not look like", buf.getvalue())

    def test_the_json_output_carries_every_result(self):
        """--json writes a summary and one entry per check, with its files."""
        import contextlib
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "r.json")
            with contextlib.redirect_stdout(io.StringIO()):
                verify.main(["--root", ROOT, "--claim", "C92", "--json", out])
            with open(out, encoding="utf-8") as fh:
                doc = json.load(fh)
            self.assertIn("summary", doc)
            self.assertEqual(len(doc["results"]), doc["summary"]["checks"])
            for r in doc["results"]:
                for key in ("id", "claims", "paper", "computed", "status",
                            "files"):
                    self.assertIn(key, r)
                self.assertIn(r["status"],
                              (verify.PASS, verify.FAIL, verify.NO_DATA))


if __name__ == "__main__":
    unittest.main()
