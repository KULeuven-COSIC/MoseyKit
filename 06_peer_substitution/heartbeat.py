"""Progress display shared by the long unattended runs in this directory.

Every tool here that waits on the handset imports this module, so that a
terminal which is sitting still is nevertheless saying something and a slow
measurement can be told apart from a hung one. Two waiting primitives are
provided. hold() waits up to a fixed number of seconds and returns early the
moment a predicate returns a truthy value, which is the shape of "wait for the
port to appear". watch() is its mirror: it counts upwards while a predicate
stays falsey, which is the shape of "measure how long this listener survives".
Both guard every display call and every predicate call, so a fault in the
display can slow a measurement down and can never fail one.

On a terminal a single line is rewritten in place with a filling bar. Through a
pipe, which is how run_campaign.sh drives everything, one line is printed every
few seconds instead, so the captured log stays readable.

REQUIREMENTS
    Python 3.8 or later, standard library only. No external binaries, no
    hardware, no root. This module has no __main__ guard and is never run
    directly.

USAGE
    Imported by chain.py, run_all.py, upload_key.py, branch_probe.py and
    second_handset_suite.py. Every importer wraps the import in try/except and
    substitutes silent no-ops, so the module is optional at runtime and its
    absence changes no measurement:

        try:
            from heartbeat import elapsed, tick, untick, bar, hold, watch, TTY
        except Exception:
            ...

    A caller waits for a port like this:

        port = hold(150.0, "reading the log for the port", until=look, poll=1.0)

    and measures a listener's lifetime like this:

        life = watch("port %d still bound" % port, 1800.0, done=gone)
"""
import sys, time

T0 = time.time()
try:
    TTY = sys.stdout.isatty()
except Exception:
    TTY = False
WIDE = 118


def elapsed():
    """Return the time since this module was imported, formatted as mm:ss.

    Returns:
        A string such as "07:42". Callers prefix log lines with it so that the
        whole run reads as a timeline.
    """
    n = int(time.time() - T0)
    return "%02d:%02d" % (n // 60, n % 60)


def bar(done, total, width=26):
    """Render a fixed-width text progress bar.

    Args:
        done: work completed so far, in the same units as total.
        total: total work. A value of zero or less renders an empty bar rather
            than raising.
        width: width of the bar in characters, excluding the brackets and the
            percentage.

    Returns:
        A string such as "|#####.....|  50%", or an empty string if the
        arguments could not be formatted. Never raises.
    """
    try:
        f = 0.0 if total <= 0 else max(0.0, min(1.0, float(done) / total))
        n = int(f * width)
        return "|%s%s| %3d%%" % ("#" * n, "." * (width - n), int(f * 100))
    except Exception:
        return ""


def tick(label, extra=""):
    """Emit one live progress line.

    On a terminal the line is rewritten in place. Through a pipe it is printed
    followed by a newline, so the log holds one line per update.

    Args:
        label: short description of what is being waited for, truncated to 38
            characters.
        extra: trailing detail, conventionally a bar() plus a countdown.

    Returns:
        None. Any failure is swallowed, because a display fault must never end
        a measurement.
    """
    try:
        text = "    [%s] %-38s %s" % (elapsed(), str(label)[:38], extra)
        if TTY:
            sys.stdout.write("\r" + text[:WIDE].ljust(WIDE))
        else:
            sys.stdout.write(text + "\n")
        sys.stdout.flush()
    except Exception:
        pass


def untick():
    """Erase the live line written by tick(), leaving the cursor at column one.

    Does nothing when standard output is not a terminal, because in that case
    tick() has already committed a complete line.

    Returns:
        None. Any failure is swallowed.
    """
    try:
        if TTY:
            sys.stdout.write("\r" + " " * WIDE + "\r")
            sys.stdout.flush()
    except Exception:
        pass


def hold(seconds, label, until=None, poll=1.0, every=5.0):
    """Wait up to `seconds`, visibly, returning early once until() is truthy.

    Args:
        seconds: maximum time to wait.
        label: description shown on the progress line.
        until: predicate polled every `poll` seconds. Its truthy value is
            returned, so it can hand back the thing it was waiting for, for
            example a port number. Exceptions raised by it are treated as a
            falsey result.
        poll: seconds between predicate calls.
        every: seconds between progress lines when standard output is not a
            terminal. Ignored on a terminal, where every poll redraws.

    Returns:
        The value returned by until() when it became truthy, or None when the
        time ran out or no predicate was given.

    Raises:
        KeyboardInterrupt, re-raised after the live line has been erased, so
        that Ctrl-C leaves a clean terminal.
    """
    t0, last, got = time.time(), -1e9, None
    while True:
        left = seconds - (time.time() - t0)
        if left <= 0:
            break
        if until is not None:
            try:
                got = until()
            except Exception:
                got = None
            if got:
                break
        now = time.time()
        if TTY or now - last >= every:
            last = now
            tick(label, "%s  %4ds left" % (bar(seconds - left, seconds), int(left)))
        try:
            time.sleep(poll)
        except KeyboardInterrupt:
            untick()
            raise
    untick()
    return got


def watch(label, total, poll=2.5, done=None, every=15.0):
    """Count upwards towards `total` seconds while done() stays falsey.

    The mirror image of hold(), used where the interesting quantity is how long
    something survives rather than how long it takes to appear.

    Args:
        label: description shown on the progress line.
        total: cap in seconds. Reaching it means the observation is
            right-censored, and the caller is expected to report the figure as
            a lower bound.
        poll: seconds between predicate calls.
        done: predicate polled every `poll` seconds; a truthy value ends the
            wait. Exceptions raised by it are ignored, so a failed read counts
            as "not finished yet" rather than as an end of life.
        every: seconds between progress lines when standard output is not a
            terminal.

    Returns:
        The seconds elapsed, as a float.
    """
    t0, last = time.time(), -1e9
    while True:
        live = time.time() - t0
        if live >= total:
            break
        if done is not None:
            try:
                if done():
                    break
            except Exception:
                pass
        if TTY or time.time() - last >= every:
            last = time.time()
            tick(label, "%s  alive %5.0fs of %.0fs" % (bar(live, total), live, total))
        time.sleep(poll)
    untick()
    return time.time() - t0
