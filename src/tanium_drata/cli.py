import argparse
import json
import logging
import os
import signal
import sys
import threading
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path
from types import FrameType

from tanium_drata.config import (
    MODULES,
    load_drata_config,
    load_drata_target,
    load_tanium_config,
)
from tanium_drata.errors import ConfigError, ConnectorError
from tanium_drata.payload import DEFAULT_SCHEMA_PATH, to_json
from tanium_drata.probe import DEFAULT_SAMPLE, MAX_SAMPLE, run_probe
from tanium_drata.sync import describe_connection, run_dry_run, run_sync
from tanium_drata.tanium import TaniumClient

EXIT_OK = 0
EXIT_FAILURE = 1
EXIT_USAGE = 2

logger = logging.getLogger("tanium_drata")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tanium-drata",
        description="Push Tanium endpoint posture into a Drata custom connection.",
    )
    parser.add_argument(
        "command",
        nargs="?",
        choices=["sync", "bootstrap", "probe"],
        default="sync",
        help="sync pushes a full snapshot (default); bootstrap reads the connection and "
        "prints the IDs and schema hash to configure; probe samples Tanium and prints the "
        "real field names, values and sizes to confirm before deploying the schema",
    )
    parser.add_argument(
        "--dry-run", action="store_true", help="sync: print the payload, send nothing to Drata"
    )
    parser.add_argument(
        "--accept-shrink",
        action="store_true",
        help="sync: allow replacing Drata data with a snapshot more than 10%% smaller",
    )
    parser.add_argument(
        "--schema",
        type=Path,
        default=DEFAULT_SCHEMA_PATH,
        help="dry-run: JSON schema to validate against (default: schema/device.schema.json)",
    )
    parser.add_argument(
        "--sample",
        type=int,
        default=None,
        help=f"probe: endpoints to sample per pass, 1 to {MAX_SAMPLE} (default {DEFAULT_SAMPLE})",
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="log at debug level")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command != "sync" and (args.dry_run or args.accept_shrink):
        parser.error(f"{args.command} takes no sync options")
    if args.sample is not None and args.command != "probe":
        parser.error("--sample applies to probe only")
    args.sample = DEFAULT_SAMPLE if args.sample is None else args.sample
    if not 1 <= args.sample <= MAX_SAMPLE:
        parser.error(f"--sample must be between 1 and {MAX_SAMPLE}")
    if args.dry_run and args.accept_shrink:
        parser.error("--accept-shrink has no effect with --dry-run")
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        stream=sys.stderr,
    )
    with _sigterm_exits():
        try:
            return _dispatch(args)
        except ConfigError as exc:
            logger.error("configuration error: %s", exc)
            return EXIT_USAGE
        except ConnectorError as exc:
            logger.error("%s failed: %s", args.command, exc)
            return EXIT_FAILURE


@contextmanager
def _sigterm_exits() -> Iterator[None]:
    if threading.current_thread() is not threading.main_thread():
        yield
        return
    previous = signal.signal(signal.SIGTERM, _exit_on_sigterm)
    try:
        yield
    finally:
        signal.signal(signal.SIGTERM, signal.SIG_DFL if previous is None else previous)


def _exit_on_sigterm(signal_number: int, frame: FrameType | None) -> None:
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    raise SystemExit(EXIT_FAILURE)


def _dispatch(args: argparse.Namespace) -> int:
    if args.command == "bootstrap":
        report = describe_connection(load_drata_config(os.environ))
        sys.stdout.write(json.dumps(report, indent=2) + "\n")
        return EXIT_OK
    if args.command == "probe":
        everything = {**os.environ, "TANIUM_MODULES": ",".join(sorted(MODULES))}
        probe_config = load_tanium_config(everything)
        report = run_probe(TaniumClient(probe_config), probe_config, args.sample)
        sys.stdout.write(json.dumps(report, indent=2) + "\n")
        return EXIT_OK
    tanium_config = load_tanium_config(os.environ)
    if args.dry_run:
        for batch in run_dry_run(tanium_config, args.schema):
            sys.stdout.write(to_json({"data": batch}) + "\n")
        return EXIT_OK
    drata_config = load_drata_config(os.environ)
    target = load_drata_target(os.environ)
    run_sync(tanium_config, drata_config, target, args.accept_shrink)
    return EXIT_OK
