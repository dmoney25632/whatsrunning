"""whatsrunning ask — opt-in: ask Claude about your network (sends a summary).

Prints exactly what will be sent and asks before sending (unless --yes).
Needs ANTHROPIC_API_KEY in the environment; the key is never stored or shown.
"""

from __future__ import annotations

import os
import sys

from .. import ask
from ..store import Store
from .common import add_network_arg


def run(args) -> None:
    question = " ".join(args.question).strip()
    if not question:
        sys.exit("  Ask a question, e.g.: whatsrunning ask \"what did the TV do last night?\"")
    key = os.environ.get("ANTHROPIC_API_KEY", "").strip()
    if not key and not args.show_context:
        sys.exit("  `ask` needs a Claude API key in the ANTHROPIC_API_KEY environment variable.\n"
                 "  Get one at https://platform.claude.com, then:  export ANTHROPIC_API_KEY=...\n"
                 "  (It is read from the environment only -- never saved or printed.)\n"
                 "  To see what would be sent without a key:  whatsrunning ask --show-context ...")
    store = Store()
    try:
        context = ask.build_context(store, args.network, days=args.days,
                                    include_network_name=args.include_network_name)
    finally:
        store.close()
    body = ask.build_request(question, context, args.model)

    print("  This is exactly what will be sent to Anthropic's Claude API:\n")
    summary = dict(context, network_name_included=args.include_network_name)
    print(ask.preview(body, summary))
    print()
    if args.show_context:
        print("  (--show-context: nothing was sent.)")
        return
    if not args.yes:
        try:
            reply = input("  Send this to api.anthropic.com? [y/N] ")
        except EOFError:
            reply = ""
        if reply.strip().lower() not in ("y", "yes"):
            print("  Not sent.")
            return
    try:
        answer = ask.send(body, key)
    except ask.AskError as e:
        sys.exit(f"  {e}")
    print()
    print(answer)


def register(subparsers) -> None:
    p = subparsers.add_parser("ask", help="(opt-in, uses the Claude API) ask a question about "
                                          "your network")
    p.add_argument("question", nargs="*", help='e.g. "what did the TV do last night?"')
    add_network_arg(p)
    p.add_argument("--days", type=float, default=2,
                   help="how much history to summarize (default 2 days)")
    p.add_argument("--model", default=ask.DEFAULT_MODEL,
                   help=f"Claude model (default {ask.DEFAULT_MODEL}; "
                        f"{ask.DEEP_MODEL} for deeper questions)")
    p.add_argument("--show-context", action="store_true",
                   help="only print what would be sent; send nothing")
    p.add_argument("--include-network-name", action="store_true",
                   help="send your network's own label (often the Wi-Fi name) instead of "
                        "a generic \"Home 1\"")
    p.add_argument("--yes", "-y", action="store_true", help="send without asking to confirm")
    p.set_defaults(func=run)
