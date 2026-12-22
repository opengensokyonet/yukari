"""The NAT lab: checks on real UDP sockets behind the NAT of the Linux kernel.

It has to be run in a network namespace that nothing else uses and that it may
manage; `run.sh` gives it one without root. Exit status: 0 when the checks
passed, 1 when one failed, 2 for a wrong use, 77 when it cannot run here.
"""

import argparse
import os
import signal
import sys
import traceback
from pathlib import Path

sys.dont_write_bytecode = True

import topology  # noqa: E402
from checks import CHECKS, CheckFailed, Inconclusive  # noqa: E402

SKIPPED = 77
PROGRAM = "yukari_udp_forwarder"
REPOSITORY = Path(__file__).resolve().parents[3]


def parse():
    names = [check.name for check in CHECKS]
    parser = argparse.ArgumentParser(
        prog="run.sh",
        description="Checks real UDP sockets behind the NAT of the Linux kernel.",
        epilog="The names of the checks give the NAT of the client gateway, then "
        "of the entity gateway: masq is masquerade, random is masquerade "
        "fully-random.",
    )
    parser.add_argument(
        "--case",
        action="append",
        choices=names,
        help="run only this check; may be repeated",
    )
    parser.add_argument(
        "--forwarder",
        metavar="PATH",
        help=f"the {PROGRAM} program; by default the debug build under "
        "CARGO_TARGET_DIR, or under target/ of the repository",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="print every command, the nft rules and their counts, and what the "
        "forwarder logged",
    )
    return parser, parser.parse_args()


def find_forwarder(given):
    target = os.environ.get("CARGO_TARGET_DIR") or REPOSITORY / "target"
    program = Path(given) if given else Path(target) / "debug" / PROGRAM
    if program.is_file() and os.access(program, os.X_OK):
        return str(program.resolve())
    return None


def skip(reason):
    print(f"SKIP: {reason}")
    return SKIPPED


def main():
    parser, options = parse()
    log = (lambda line: print(line, flush=True)) if options.verbose else (lambda _: None)

    missing = topology.missing_commands()
    if missing:
        return skip(f"missing commands: {', '.join(missing)}")
    # Nothing may be changed before this.
    reason = topology.not_isolated(log)
    if reason:
        return skip(f"{reason}; start it with run.sh")
    program = find_forwarder(options.forwarder)
    if program is None:
        parser.error(
            f"no {PROGRAM} program; build it with "
            "`cargo build -p yukari_udp_network` or give --forwarder PATH"
        )
    reason = topology.unsupported(log)
    if reason:
        return skip(reason)

    counts = {"PASS": 0, "FAIL": 0}
    for check in CHECKS:
        if options.case and check.name not in options.case:
            continue
        print(f"{check.name}: expects that {check.expectation}", flush=True)
        try:
            try:
                evidence = check.run(program, log)
            except Inconclusive as inconclusive:
                # Chance does this once, not twice in a row.
                print(f"again, in a new lab: {inconclusive}", flush=True)
                evidence = check.run(program, log)
            result = "PASS"
        except (CheckFailed, Inconclusive) as failed:
            result, evidence = "FAIL", str(failed)
        except Exception as error:
            result, evidence = "FAIL", f"{type(error).__name__}: {error}"
            log(traceback.format_exc().rstrip())
        counts[result] += 1
        print(f"{result} {check.name}: {evidence}", flush=True)

    print(f"{counts['PASS']} passed, {counts['FAIL']} failed")
    return 1 if counts["FAIL"] else 0


def stop(number, _frame):
    # Unwinds, so that what the lab started is stopped.
    sys.exit(128 + number)


if __name__ == "__main__":
    for number in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
        signal.signal(number, stop)
    sys.exit(main())
