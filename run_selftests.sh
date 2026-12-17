#!/usr/bin/env bash
#
# run_selftests.sh: everything this artefact can check without hardware.
#
# Runs, in order:
#
#   1. the seven self-tests the shipped tools already carry,
#   2. the offline regression harness in 10_offline_harness,
#   3. the unit test suite in tests/,
#  3b. the string-level static checks against the shipped application package,
#      run only when that package is present and skipped otherwise, and
#   4. verify_claims.py, which recomputes the paper's headline numbers from
#      the stored evidence.
#
# Nothing here needs a handset, an Apple device, a radio, a network beyond
# loopback, root, or any third-party package. Stage 3b additionally needs
# unzip and the application package, and says so when it skips.
#
# WHAT IT WRITES
#   This script writes one log per stage into a directory it names at the end,
#   outside the package by default. Stage 2 additionally rewrites the offline
#   harness's own scratch areas, 10_offline_harness/results.json, work/ and
#   state/, which are that tool's documented outputs. Those rewrites are
#   content-idempotent: running the harness twice leaves every file with the
#   same contents it had before. No evidence under any component's results/
#   directory is touched by anything in this script.
#
# THE VERDICT, AND WHY IT IS IN TWO PARTS
#   Stages 1 to 3 test the tooling: they answer "does the shipped code do what
#   it says". Stage 4 tests the paper: it answers "do the shipped files still
#   produce the paper's numbers". Those are different questions and a reviewer
#   needs both answers separately, so the summary reports TOOLING and CLAIMS on
#   their own lines before the overall verdict.
#
#   verify_claims.py exits non-zero when a claim's computed value disagrees
#   with the paper's stated value. Several do, and they are meant to: they are
#   real disagreements between the paper and the evidence in this package, and
#   they are named in the output rather than smoothed away. The overall verdict
#   therefore reports FAILED while every tooling stage passes, which is the
#   honest summary and not a broken artefact. Use --tooling-only to run and
#   score stages 1 to 3 alone.
#
# USAGE
#   ./run_selftests.sh              run everything, one line per stage
#   ./run_selftests.sh --verbose    stream every stage's output as it runs
#   ./run_selftests.sh --tooling-only
#                                   run stages 1 to 3 and score those alone
#   ./run_selftests.sh --logs DIR   write the per-stage logs into DIR
#   ./run_selftests.sh --help       this text
#
# EXIT STATUS
#   0 when every scored stage passed, 1 otherwise. Deliberately not set -e:
#   every stage runs even after one fails, so the summary table can say which
#   stage failed instead of stopping at the first.
#
# Works from any directory: it resolves its own location rather than trusting
# the working directory.

set -u

# --------------------------------------------------------------------------
# Locate the package, whatever directory we were invoked from and however
# many symbolic links point at this script.
# --------------------------------------------------------------------------
SELF="${BASH_SOURCE[0]}"
while [ -L "$SELF" ]; do
    LINK_DIR="$(cd -P "$(dirname "$SELF")" >/dev/null 2>&1 && pwd)"
    SELF="$(readlink "$SELF")"
    case "$SELF" in
        /*) ;;
        *) SELF="$LINK_DIR/$SELF" ;;
    esac
done
PKG="$(cd -P "$(dirname "$SELF")" >/dev/null 2>&1 && pwd)"

PYTHON="${PYTHON:-python3}"
STUBS="$PKG/10_offline_harness/stubs"
VERBOSE=0
TOOLING_ONLY=0
LOGDIR=""

# Print this file's own header comment as the help text, so the two can never
# drift apart. Stops at the first line that is not a comment.
usage() {
    awk 'NR == 1 { next }
         /^#/    { sub(/^# ?/, ""); print; next }
                 { exit }' "$SELF"
}

while [ $# -gt 0 ]; do
    case "$1" in
        -v|--verbose) VERBOSE=1; shift ;;
        --tooling-only) TOOLING_ONLY=1; shift ;;
        --logs) LOGDIR="${2:-}"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) printf 'run_selftests.sh: unknown option %s\n\n' "$1" >&2
           usage >&2; exit 2 ;;
    esac
done

if ! command -v "$PYTHON" >/dev/null 2>&1; then
    printf 'run_selftests.sh: %s is not on PATH. Set PYTHON to your Python 3 interpreter.\n' \
        "$PYTHON" >&2
    exit 2
fi

if [ -z "$LOGDIR" ]; then
    LOGDIR="$(mktemp -d "${TMPDIR:-/tmp}/mosey_selftest.XXXXXX")" || exit 2
else
    mkdir -p "$LOGDIR" || exit 2
    LOGDIR="$(cd -P "$LOGDIR" && pwd)"
fi

# Keep the package free of build artefacts: nothing this script runs needs
# cached bytecode, and a reviewer checking the package's contents should not
# have to explain away __pycache__ directories this run created.
export PYTHONDONTWRITEBYTECODE=1

# The scapy stub lives here. Prepending rather than replacing keeps any
# PYTHONPATH the reviewer already had, and the stub's sendp cannot transmit.
if [ -n "${PYTHONPATH:-}" ]; then
    export PYTHONPATH="$STUBS:$PYTHONPATH"
else
    export PYTHONPATH="$STUBS"
fi

# --------------------------------------------------------------------------
# Stage bookkeeping. Parallel indexed arrays with an explicit counter, so this
# runs on the bash 3.2 that ships with macOS as well as on anything newer:
# older bash treats ${#arr[@]} on a never-assigned array as unbound under
# set -u, so the counter is used for every length instead.
# --------------------------------------------------------------------------
STAGE_NAME=()
STAGE_STATUS=()
STAGE_NOTE=()
STAGE_LOG=()
STAGE_COUNT=0
FAILED=0
SCORED_FAILED=0

# run_stage <name> <log basename> <scored 0|1> <note command|""> -- <command...>
#
# Runs one command with its output captured, records PASS or FAIL, and never
# stops the script. "scored" says whether this stage counts towards the exit
# status; the note command, if given, is run over the log to extract one line
# of detail for the summary table.
run_stage() {
    local name="$1"; shift
    local base="$1"; shift
    local scored="$1"; shift
    local notecmd="$1"; shift
    [ "${1:-}" = "--" ] && shift

    local log="$LOGDIR/$base.log"
    printf '  %-58s ' "$name"

    local rc=0
    if [ "$VERBOSE" -eq 1 ]; then
        printf '\n'
        "$@" 2>&1 | tee "$log"
        rc=${PIPESTATUS[0]}
        printf '  %-58s ' "$name"
    else
        "$@" >"$log" 2>&1
        rc=$?
    fi

    local note=""
    if [ -n "$notecmd" ]; then
        note="$(eval "$notecmd" <"$log" 2>/dev/null | head -n 1)"
    fi

    STAGE_NAME+=("$name")
    STAGE_LOG+=("$log")
    STAGE_NOTE+=("$note")
    STAGE_COUNT=$((STAGE_COUNT + 1))
    if [ "$rc" -eq 0 ]; then
        STAGE_STATUS+=("PASS")
        printf 'PASS\n'
    else
        STAGE_STATUS+=("FAIL")
        printf 'FAIL  (exit %d)\n' "$rc"
        FAILED=$((FAILED + 1))
        [ "$scored" -eq 1 ] && SCORED_FAILED=$((SCORED_FAILED + 1))
    fi
    return 0
}

printf '==============================================================================\n'
printf 'Mosey artefact self-tests\n'
printf 'package : %s\n' "$PKG"
printf 'python  : %s\n' "$("$PYTHON" -c 'import sys;print(sys.version.split()[0])' 2>/dev/null)"
printf 'logs    : %s\n' "$LOGDIR"
printf '==============================================================================\n'

# --------------------------------------------------------------------------
# Stage 1: the self-tests the shipped tools already carry.
# --------------------------------------------------------------------------
printf '\nSTAGE 1 of 4.  Built-in self-tests of the shipped tools.\n'

run_stage "03_election/matrix.py --self-test" \
    "01_matrix" 1 "" -- \
    "$PYTHON" "$PKG/03_election/matrix.py" --self-test
run_stage "03_election/session.py --self-test" \
    "02_session" 1 "" -- \
    "$PYTHON" "$PKG/03_election/session.py" --self-test
run_stage "03_election/awdl_sr_rewrite.py --selftest" \
    "03_sr_rewrite" 1 "" -- \
    "$PYTHON" "$PKG/03_election/awdl_sr_rewrite.py" --selftest
run_stage "07_apple_comparison/country_channel.py --self-test" \
    "04_country_channel" 1 "" -- \
    "$PYTHON" "$PKG/07_apple_comparison/country_channel.py" --self-test
run_stage "09_supporting/dos_test.py --self-test" \
    "05_dos_test" 1 "" -- \
    "$PYTHON" "$PKG/09_supporting/dos_test.py" --self-test
run_stage "09_supporting/track.py --self-test" \
    "06_track" 1 "grep -o '[0-9]* checks, [0-9]* failed'" -- \
    "$PYTHON" "$PKG/09_supporting/track.py" --self-test
run_stage "09_supporting/rotate.py --self-test" \
    "07_rotate" 1 "" -- \
    "$PYTHON" "$PKG/09_supporting/rotate.py" --self-test

# --------------------------------------------------------------------------
# Stage 2: the offline harness. It must run from its own directory, and it
# rewrites its own results.json, which is its documented output.
# --------------------------------------------------------------------------
printf '\nSTAGE 2 of 4.  Offline regression harness (stubbed radio, no hardware).\n'

run_stage "10_offline_harness/harness.py" \
    "08_harness" 1 "grep -m1 'tests passed'" -- \
    bash -c 'cd "$1/10_offline_harness" && exec "$2" harness.py' _ "$PKG" "$PYTHON"

# --------------------------------------------------------------------------
# Stage 3: the unit test suite over the pure functions of the shipped tools.
# --------------------------------------------------------------------------
printf '\nSTAGE 3 of 4.  Unit tests over the shipped tools (tests/).\n'

run_stage "tests/run_tests.py" \
    "09_unit_tests" 1 "grep -m1 '^tests run'" -- \
    "$PYTHON" "$PKG/tests/run_tests.py"

# --------------------------------------------------------------------------
# Stage 3b: the string-level static checks, but only if the application
# package is present. It is restored by fetch_evidence.py rather than shipped
# in the archive, so a copy without it skips this stage instead of failing.
# --------------------------------------------------------------------------
APK="$PKG/01_corpus/build_39073/mosey_base.apk"
if [ -f "$APK" ] && command -v unzip >/dev/null 2>&1; then
    printf '\nSTAGE 3b of 4.  String-level static checks against the shipped package.\n'
    run_stage "02_static_analysis/quick_static_check.sh" \
        "09b_static_check" 1 "grep -m1 'CHECKS PASSED\|CHECK FAILED'" -- \
        bash "$PKG/02_static_analysis/quick_static_check.sh" "$APK"
elif [ ! -f "$APK" ]; then
    printf '\nSTAGE 3b of 4.  Skipped: no application package at\n'
    printf '                01_corpus/build_39073/mosey_base.apk.\n'
    printf '                Run python3 fetch_evidence.py to put it there. Skipped, not failed.\n'
else
    printf '\nSTAGE 3b of 4.  Skipped: unzip is not on PATH. Skipped, not failed.\n'
fi

# --------------------------------------------------------------------------
# Stage 4: the claim verifier. Scored only when the whole run is scored.
# --------------------------------------------------------------------------
VERIFY_LOG=""
if [ "$TOOLING_ONLY" -eq 0 ]; then
    printf '\nSTAGE 4 of 4.  verify_claims.py, the paper'\''s numbers recomputed.\n'
    run_stage "verify_claims.py" \
        "10_verify_claims" 1 "grep -m1 '^SUMMARY'" -- \
        "$PYTHON" "$PKG/verify_claims.py" --no-colour \
        --json "$LOGDIR/verify_claims.json"
    VERIFY_LOG="$LOGDIR/10_verify_claims.log"
else
    printf '\nSTAGE 4 of 4.  verify_claims.py: skipped (--tooling-only).\n'
fi

# --------------------------------------------------------------------------
# Summary table.
# --------------------------------------------------------------------------
printf '\n==============================================================================\n'
printf 'SUMMARY\n'
printf '==============================================================================\n'
printf '%-4s %-52s %-6s %s\n' "#" "stage" "result" "detail"
printf -- '------------------------------------------------------------------------------\n'

i=0
while [ "$i" -lt "$STAGE_COUNT" ]; do
    printf '%-4s %-52s %-6s %s\n' \
        "$((i + 1))" "${STAGE_NAME[$i]}" "${STAGE_STATUS[$i]}" "${STAGE_NOTE[$i]}"
    i=$((i + 1))
done
printf -- '------------------------------------------------------------------------------\n'

# The tooling verdict covers stages 1 to 3 only: the first nine rows when all
# four stages ran, and every row when --tooling-only was given.
TOOLING_FAILED=0
i=0
while [ "$i" -lt "$STAGE_COUNT" ]; do
    case "${STAGE_NAME[$i]}" in
        verify_claims.py) ;;
        *) [ "${STAGE_STATUS[$i]}" = "FAIL" ] && TOOLING_FAILED=$((TOOLING_FAILED + 1)) ;;
    esac
    i=$((i + 1))
done

if [ "$TOOLING_FAILED" -eq 0 ]; then
    printf 'TOOLING  PASS   every shipped tool behaves as documented on synthetic input\n'
else
    printf 'TOOLING  FAIL   %d tooling stage(s) failed; see the logs named above\n' \
        "$TOOLING_FAILED"
fi

if [ -n "$VERIFY_LOG" ] && [ -f "$VERIFY_LOG" ]; then
    CLAIM_SUMMARY="$(grep -m1 '^SUMMARY' "$VERIFY_LOG" 2>/dev/null)"
    printf 'CLAIMS   %s\n' "${CLAIM_SUMMARY:-not reported}"
    grep -m1 '^FAILED' "$VERIFY_LOG" 2>/dev/null | sed 's/^/         /'
    grep -m1 '^NO DATA' "$VERIFY_LOG" 2>/dev/null | sed 's/^/         /'
    printf '         A FAIL above is a real disagreement between the paper and the\n'
    printf '         evidence in this package, not a broken test. NO DATA marks a claim\n'
    printf '         whose supporting file was stripped or never recorded.\n'
fi

printf -- '------------------------------------------------------------------------------\n'
if [ "$SCORED_FAILED" -eq 0 ]; then
    printf 'OVERALL  PASS\n'
else
    printf 'OVERALL  FAIL   %d of %d stage(s) failed\n' \
        "$SCORED_FAILED" "$STAGE_COUNT"
fi
printf 'logs     %s\n' "$LOGDIR"
printf '==============================================================================\n'

[ "$SCORED_FAILED" -eq 0 ]
exit $?
