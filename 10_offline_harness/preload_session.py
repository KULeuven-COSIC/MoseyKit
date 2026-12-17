#!/usr/bin/env python3
"""Launch session.py under the harness, supplying the one thing it insists on
that a test cannot have: root.

METHOD
    session.py refuses to start unless it is running as root, because it puts
    a radio into monitor mode. Under the harness there is no radio and nothing
    privileged happens, so the check is the only obstacle. This wrapper
    replaces ``os.geteuid`` with a function returning 0 and then executes
    session.py in this interpreter under the name ``__main__``, so that the
    script runs exactly as it would from the command line. Nothing else about
    it is altered: no function is patched, no argument is rewritten, and the
    script's own argv is restored before it starts.

REQUIREMENTS
    Python 3, standard library only. Not intended to be run by hand; the
    harness invokes it.

USAGE
        python3 preload_session.py /path/to/session.py [args...]

OUTPUT
    Whatever session.py itself produces. This wrapper prints nothing and
    returns session.py's own exit status.
"""
import os
import runpy
import sys

target = sys.argv[1]
sys.argv = [target] + sys.argv[2:]
os.geteuid = lambda: 0          # session.py refuses to run otherwise
runpy.run_path(target, run_name="__main__")
