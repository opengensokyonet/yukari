#!/bin/sh
# Runs the NAT lab in a user and network namespace of its own, without root.
# Takes the arguments of nat_lab.py. Exits 77 when it cannot run here.
set -eu

skip() {
    echo "SKIP: $1" >&2
    exit 77
}

command -v unshare >/dev/null || skip "the unshare command is missing"
command -v python3 >/dev/null || skip "the python3 command is missing"
python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))' || skip "Python 3.11 or later is needed"
unshare -Urn -- true || skip "cannot create a user and network namespace without root (unshare -Urn failed)"
exec unshare -Urn -- python3 -B "$(dirname -- "$0")/nat_lab.py" "$@"
