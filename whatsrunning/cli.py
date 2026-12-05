"""Command-line entry point.

The subcommands live in whatsrunning/commands/ (one module each, registered
in commands.ALL). Run `whatsrunning -h` for the list.
"""

from __future__ import annotations

import argparse

from . import commands


def build_parser(modules=None) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="whatsrunning",
                                     description="See what devices on your own network are talking to.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    for mod in (commands.ALL if modules is None else modules):
        mod.register(sub)
    return parser


def main(argv=None) -> None:
    args = build_parser().parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
