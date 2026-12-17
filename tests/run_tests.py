#!/usr/bin/env python3
"""Run the artefact's unit test suite and report one verdict.

Discovers every ``test_*.py`` beside this file, runs them with the standard
library's ``unittest``, and exits 0 only when every test passed. The suite
exercises the pure functions of the shipped tools against synthetic input:
no handset, no radio, no Apple device, no network beyond loopback, and no
third-party package.

It can be invoked from any directory, because it locates its own directory
rather than relying on the working directory, and it puts that directory on
``sys.path`` so that the tests can import their shared helper.

Two warning classes are silenced. ``ResourceWarning`` is raised by a shipped
tool that reads a file with ``open(path, "rb").read()`` without closing it;
that is a property of the code under test, not of the tests, and the tests
must not be read as a licence to change it. ``DeprecationWarning`` from
inside the standard library is silenced for the same reason.

REQUIREMENTS
    Python 3.9 or later. Standard library only.

USAGE
    Run everything::

        python3 tests/run_tests.py

    Run one test file, or one test case, by name::

        python3 tests/run_tests.py test_03_election
        python3 tests/run_tests.py test_09_supporting.ListenerParsing

OUTPUT
    unittest's own progress output, then a count of tests run, failures and
    errors, and a single PASSED or FAILED line. Exit status is 0 on success
    and 1 otherwise.
"""

import argparse
import os
import sys
import unittest
import warnings

# Set before any test module is imported, so that running the suite leaves no
# __pycache__ directories behind anywhere in the package.
sys.dont_write_bytecode = True

HERE = os.path.dirname(os.path.abspath(__file__))


def build_suite(names=None):
    """Discover the tests to run.

    Args:
        names: None to discover every ``test_*.py`` beside this file, or a
            list of dotted names such as "test_03_election" or
            "test_09_supporting.ListenerParsing.test_a_wildcard_bind_is_"
            "reported_as_wildcard".

    Returns:
        A unittest.TestSuite.
    """
    loader = unittest.TestLoader()
    if names:
        return loader.loadTestsFromNames(names)
    return loader.discover(start_dir=HERE, pattern="test_*.py", top_level_dir=HERE)


def main(argv=None):
    """Parse arguments, run the suite and return the exit status.

    Args:
        argv: argument list, defaulting to sys.argv[1:].

    Returns:
        0 when every test passed, otherwise 1.
    """
    ap = argparse.ArgumentParser(
        prog="run_tests.py",
        description="Run the artefact's unit tests over the pure functions of "
                    "the shipped tools. Standard library only; no hardware and "
                    "no network beyond loopback.")
    ap.add_argument(
        "names", nargs="*", metavar="NAME",
        help="optional dotted test names to run instead of the whole suite, "
             "for example test_03_election or "
             "test_09_supporting.ListenerParsing. With no NAME, every "
             "test_*.py beside this script is discovered and run.")
    ap.add_argument(
        "-v", "--verbose", action="store_true",
        help="print one line per test with its name and docstring, instead of "
             "one character per test.")
    args = ap.parse_args(argv)

    if HERE not in sys.path:
        sys.path.insert(0, HERE)
    warnings.simplefilter("ignore", ResourceWarning)
    warnings.simplefilter("ignore", DeprecationWarning)

    suite = build_suite(args.names or None)
    runner = unittest.TextTestRunner(verbosity=2 if args.verbose else 1,
                                     warnings="ignore")
    result = runner.run(suite)

    total = result.testsRun
    bad = len(result.failures) + len(result.errors)
    print()
    print("tests run   : %d" % total)
    print("failures    : %d" % len(result.failures))
    print("errors      : %d" % len(result.errors))
    print("skipped     : %d" % len(result.skipped))
    print("VERDICT     : %s" % ("PASSED" if bad == 0 and total else "FAILED"))
    return 0 if (bad == 0 and total) else 1


if __name__ == "__main__":
    sys.exit(main())
