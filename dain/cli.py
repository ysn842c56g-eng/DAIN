import argparse
import os
import secrets
from pathlib import Path

from .db import Database
from .server import serve
from .simulator import run_simulators
from .worker import APIError, Worker


DEFAULT_DATA_DIR = Path(".dain")


def coordinator_command(args: argparse.Namespace) -> None:
    admin_password = args.admin_password or os.environ.get("DAIN_ADMIN_PASSWORD")
    generated_password = False
    if not admin_password:
        admin_password = secrets.token_urlsafe(16)
        generated_password = True
    join_token = args.join_token or os.environ.get("DAIN_JOIN_TOKEN")
    if not join_token:
        join_token = secrets.token_urlsafe(24)

    database = Database(args.database)
    created = database.initialize(args.admin_user, admin_password)
    if created:
        print("Created initial admin account: %s" % args.admin_user)
        if generated_password:
            print("Generated admin password (save it now): %s" % admin_password)
    elif args.admin_password or os.environ.get("DAIN_ADMIN_PASSWORD"):
        print("Admin already exists; the supplied password does not replace it.")
    print("Worker join token for this run: %s" % join_token)
    serve(database, join_token, args.host, args.port)


def worker_command(args: argparse.Namespace) -> None:
    worker = Worker(
        coordinator=args.coordinator,
        config_path=args.config,
        join_token=args.join_token or os.environ.get("DAIN_JOIN_TOKEN"),
        name=args.name,
        poll_seconds=args.poll_seconds,
    )
    try:
        worker.load_or_register()
        if args.once:
            if not worker.run_once():
                print("No queued jobs")
        else:
            worker.run_forever()
    except (APIError, KeyError, ValueError) as exc:
        raise SystemExit("Worker error: %s" % exc)


def simulate_command(args: argparse.Namespace) -> None:
    try:
        run_simulators(
            coordinator=args.coordinator,
            join_token=args.join_token or os.environ.get("DAIN_JOIN_TOKEN"),
            count=args.count,
            config_dir=args.config_dir,
            poll_seconds=args.poll_seconds,
            failure_rate=args.failure_rate,
        )
    except (APIError, KeyError, ValueError) as exc:
        raise SystemExit("Simulator error: %s" % exc)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python3 -m dain", description="DAIN distributed worker MVP")
    subparsers = parser.add_subparsers(dest="command", required=True)

    coordinator = subparsers.add_parser("coordinator", help="run the coordinator and admin dashboard")
    coordinator.add_argument("--host", default="127.0.0.1")
    coordinator.add_argument("--port", type=int, default=8787)
    coordinator.add_argument("--database", default=str(DEFAULT_DATA_DIR / "dain.db"))
    coordinator.add_argument("--admin-user", default="admin")
    coordinator.add_argument("--admin-password", help="initial password (or DAIN_ADMIN_PASSWORD)")
    coordinator.add_argument("--join-token", help="worker registration secret (or DAIN_JOIN_TOKEN)")
    coordinator.set_defaults(func=coordinator_command)

    worker = subparsers.add_parser("worker", help="run an allowlisted worker")
    worker.add_argument("--coordinator", default="http://127.0.0.1:8787")
    worker.add_argument("--config", default=str(DEFAULT_DATA_DIR / "worker.json"))
    worker.add_argument("--join-token", help="required only for first registration (or DAIN_JOIN_TOKEN)")
    worker.add_argument("--name")
    worker.add_argument("--poll-seconds", type=float, default=2.0)
    worker.add_argument("--once", action="store_true")
    worker.set_defaults(func=worker_command)

    simulate = subparsers.add_parser("simulate", help="run clearly labeled virtual workers locally")
    simulate.add_argument("--coordinator", default="http://127.0.0.1:8787")
    simulate.add_argument("--join-token", help="required on first run (or DAIN_JOIN_TOKEN)")
    simulate.add_argument("--count", type=int, default=3)
    simulate.add_argument("--config-dir", default=str(DEFAULT_DATA_DIR / "simulators"))
    simulate.add_argument("--poll-seconds", type=float, default=1.0)
    simulate.add_argument(
        "--failure-rate",
        type=float,
        help="random failure probability per simulated job, from 0.0 to 1.0",
    )
    simulate.set_defaults(func=simulate_command)
    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)
