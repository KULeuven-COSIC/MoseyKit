#!/usr/bin/env bash
# run_all.sh. Wrapper that runs run_all.py from its own directory whatever the
# caller's working directory is.
#
# run_all.py resolves its payload file and its optional heartbeat.py import
# relative to its own location, so running it from elsewhere finds neither.
# This wrapper changes directory first and then replaces itself with the Python
# process, so the exit status and any signal reach the caller unchanged. Every
# argument is passed straight through.
#
# REQUIREMENTS
#   bash and python3. No root. Everything else run_all.py needs, which is a
#   handset over ADB and a macOS host: see the docstring in run_all.py.
#
# USAGE
#   bash run_all.sh [any run_all.py flag]
#
#   bash run_all.sh --rounds 5 --gap 25 --name "NOT-A-REAL-DEVICE-1"
cd "$(dirname "${BASH_SOURCE[0]}")" && exec python3 run_all.py "$@"
