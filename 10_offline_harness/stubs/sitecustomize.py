"""Cap time.sleep in every child interpreter, so that a script written to run
for eleven minutes against hardware finishes in seconds against a file.

METHOD
    CPython imports ``sitecustomize`` automatically at interpreter start if it
    is anywhere on PYTHONPATH, which is how this reaches a subprocess without
    that subprocess being modified. It replaces ``time.sleep`` with a version
    that sleeps for the requested time or HARNESS_SLEEP_CAP, whichever is
    shorter. A 30-second listening window therefore costs 0.30 s.

    It is a cap and not a no-op deliberately. The scripts under test start
    helper processes and then sleep while those processes write files, so
    sleeping zero would race the helper and produce failures that belong to
    the harness rather than to the code.

REQUIREMENTS
    Python 3, standard library only. Not imported by hand.

    Environment: HARNESS_SLEEP_CAP, the cap in seconds, default 0.30.

OUTPUT
    None. Its only effect is on timing, and every timing in a harness run is
    therefore fabricated and is not a measurement.
"""
import os
import time

_CAP = float(os.environ.get("HARNESS_SLEEP_CAP", "0.30"))
_real_sleep = time.sleep


def _capped(seconds):
    """Sleep for the requested time or the cap, whichever is shorter.

    Args:
        seconds: the requested sleep, as passed to time.sleep.

    Returns:
        Whatever the real time.sleep returns, which is None. A value that is
        not a number is passed through to the real sleep unchanged, so that
        the resulting error is the one the caller would have seen anyway.
    """
    try:
        s = float(seconds)
    except (TypeError, ValueError):
        return _real_sleep(seconds)
    return _real_sleep(s if s < _CAP else _CAP)


time.sleep = _capped
