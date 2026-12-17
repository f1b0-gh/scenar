"""Scenar cloud experiment commands."""

import argparse
from pathlib import Path


def add_parser(commands: argparse._SubParsersAction) -> None:
    cloud = commands.add_parser("cloud", help="Run local cloud experiments")
    actions = cloud.add_subparsers(dest="cloud_action", required=True)
    iam = actions.add_parser("scaleway-iam", help="Observe key persistence in isolated Mockway")
    iam.add_argument("--mockway-port", required=True, type=int, help="Mockway port on 127.0.0.1")
    aws = actions.add_parser("aws-sts", help="Exercise a temporary AWS role in isolated Floci")
    aws.add_argument("--floci-port", required=True, type=int, help="Floci port on 127.0.0.1")
    for action in (iam, aws):
        action.add_argument("--seed", type=int, default=17)
        action.add_argument("--output", "-o", required=True, type=Path)


def dispatch(args: argparse.Namespace) -> int:
    if args.cloud_action == "aws-sts":
        from .aws import generate

        generate(args.floci_port, args.seed, args.output)
    else:
        from .scaleway import generate

        generate(args.mockway_port, args.seed, args.output)
    print(args.output)
    return 0
