"""whatsrunning classify — look up what a domain is (knowledge base)."""

from __future__ import annotations

from .. import knowledge


def run(args) -> None:
    for host in args.domains:
        lab = knowledge.classify(host)
        if lab.known:
            meta = knowledge.category_meta(lab.category)
            print(f"  {host}")
            print(f"      company : {lab.company}")
            print(f"      category: {lab.category} ({meta.get('desc','')})")
            print(f"      risk    : {lab.risk}")
            print(f"      matched : {lab.matched}")
        else:
            print(f"  {host}\n      unclassified")


def register(subparsers) -> None:
    p = subparsers.add_parser("classify", help="look up what a domain is (uses the knowledge base)")
    p.add_argument("domains", nargs="+", help="one or more hostnames")
    p.set_defaults(func=run)
