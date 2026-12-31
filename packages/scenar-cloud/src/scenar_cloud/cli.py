"""Scenar cloud experiment commands."""

import argparse
from pathlib import Path


def add_parser(commands: argparse._SubParsersAction) -> None:
    itdr = commands.add_parser("itdr", help="emit synthetic agent and cloud JSONL")
    itdr.add_argument("scenario", type=Path)
    itdr.add_argument("--seed", type=int, default=17)
    cloud = commands.add_parser("cloud", help="Run local cloud experiments")
    actions = cloud.add_subparsers(dest="cloud_action", required=True)
    iam = actions.add_parser("scaleway-iam", help="Observe key persistence in isolated Mockway")
    iam.add_argument("--mockway-port", required=True, type=int, help="Mockway port on 127.0.0.1")
    aws = actions.add_parser("aws-sts", help="Exercise a temporary AWS role in isolated Floci")
    aws.add_argument("--floci-port", required=True, type=int, help="Floci port on 127.0.0.1")
    azure = actions.add_parser("azure-blob", help="Run the isolated Armite / GNAP matrix twice")
    entra = actions.add_parser("entra", help="Emit synthetic Entra export projections")
    agents = actions.add_parser("agent-itdr", help="Emit two-agent identity and risk observations")
    for action in (iam, aws, azure, entra, agents):
        action.add_argument("--seed", type=int, default=17)
        action.add_argument("--output", "-o", required=True, type=Path)


def dispatch(args: argparse.Namespace) -> int:
    if args.command == "itdr":
        from .itdr import dispatch as dispatch_itdr

        return dispatch_itdr(args)
    if args.cloud_action == "agent-itdr":
        from .agent_itdr import generate as agents

        agents(args.seed, args.output)
    elif args.cloud_action == "entra":
        from .entra import generate as entra

        entra(args.seed, args.output)
    elif args.cloud_action == "azure-blob":
        from .azure import generate as azure

        azure(args.seed, args.output)
    elif args.cloud_action == "aws-sts":
        from .aws import generate

        generate(args.floci_port, args.seed, args.output)
    else:
        from .scaleway import generate

        generate(args.mockway_port, args.seed, args.output)
    print(args.output)
    return 0
