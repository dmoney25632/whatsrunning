"""Turn what's been learned about each device into kind / os / model facts.

Runs on the capture thread but does real work at most once every
`interval` seconds: it re-identifies (identity.identify) only the devices
whose facts or vendor changed since last time, and stores the answer as
facts (source "identity"): kind, os, model, identity_confidence. It also
marks the router (`role` = "gateway") so it is identified as one.
"""

from __future__ import annotations

import time

from .. import identity

_SKIP = set(identity.OUTPUT_KEYS)


class IdentityAnalyzer:
    name = "identity"

    def __init__(self, interval: float = 10.0, clock=time.monotonic):
        self.interval = interval
        self.clock = clock
        self._next = 0.0
        self._seen: dict = {}            # ip -> signature of its inputs

    def __call__(self, pkt, ctx) -> None:
        now = self.clock()
        if now < self._next:
            return
        self._next = now + self.interval
        self.run(ctx)

    def run(self, ctx) -> None:
        stats = ctx.stats
        if ctx.gateway_ip:
            stats.set_fact(ctx.gateway_ip, "role", "gateway", "capture", mac=ctx.gateway_mac)
        for ip, (meta, facts) in stats.identity_inputs().items():
            inputs = {k: v for k, v in facts.items() if k not in _SKIP}
            sig = (meta.get("mac"), meta.get("vendor"), meta.get("name"),
                   tuple(sorted(inputs.items())))
            if self._seen.get(ip) == sig:
                continue
            if len(self._seen) > 8192:
                self._seen.clear()
            self._seen[ip] = sig
            ident = identity.identify(meta, inputs)
            for key in ("kind", "os", "model"):
                if ident[key]:
                    stats.set_fact(ip, key, ident[key], "identity")
            if ident["kind"] or ident["os"]:
                stats.set_fact(ip, "identity_confidence", f"{ident['confidence']:.2f}", "identity")
