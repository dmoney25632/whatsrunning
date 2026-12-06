# Developing

[← Back to README](../README.md) · [Setup](SETUP.md) · [Commands](COMMANDS.md) · [How it works](HOW-IT-WORKS.md)

## Run from source

```bash
git clone https://github.com/dmoney25632/whatsrunning.git
cd whatsrunning
python3 -m venv .venv
./.venv/bin/pip install -U pip        # Python 3.9's bundled pip is too old for the next step
./.venv/bin/pip install -e .
./.venv/bin/whatsrunning detect
./.venv/bin/whatsrunning ui --demo
sudo ./.venv/bin/whatsrunning spoof --ui
```

To put `whatsrunning` on your PATH (so `sudo whatsrunning` works), use
[pipx](https://pipx.pypa.io):

```bash
pipx install .
```

## Tests

```bash
./.venv/bin/pip install pytest
./.venv/bin/python -m pytest -q
```

CI runs the suite on Ubuntu, macOS and Windows with Python 3.9 and 3.12. It
also runs a smoke test of the npm launcher. See
[`.github/workflows/ci.yml`](../.github/workflows/ci.yml). Tests never touch
the real network.

## Architecture

Most new capabilities can be added as a new file plus a one-line
registration:

| Piece | Where | Extend it by |
|---|---|---|
| **Analyzers** | `whatsrunning/analyzers/` | A callable `(pkt, ctx) -> None`, run on every captured packet and registered in `DEFAULT_ANALYZERS`. A failing analyzer is counted and skipped; it never stops capture. |
| **Commands** | `whatsrunning/commands/` | One module per subcommand with `register(subparsers)`, listed in `commands.ALL`. |
| **Platform** | `whatsrunning/platform/` | Everything OS-specific: admin check, network detection, forwarding and ICMP-redirect settings, notifications. Has darwin, linux and windows modules. |
| **Dashboard API** | `server.py` | `API_ROUTES` maps `/api/<name>` to `fn(ctx, query)`. `API_POST_ROUTES` holds writes. Every route takes `network=`. |
| **Periodic checks** | `checks.py` | `PERIODIC_CHECKS` factories, run every so often during `spoof`. Used by detectors that need stored history. |
| **Alert sinks** | `alerts.py` | `ALERT_SINKS` receive every new alert. |
| **Device identity** | `identity.py` + `data/fingerprints.json` | `identify()` turns stored facts into kind, OS, model and confidence. `display_name()` is the single naming function. |
| **Insights** | `insights.py`, `digest.py`, `export.py`, `ask.py` | Read-only functions over the store that return plain dicts. |

**Data flow.** Captured packets go through the analyzers into `LiveStats`
(`stats.py`). `drain()` passes the changes to `Store.persist_delta()` every
30 seconds. The store is SQLite (schema v3) with these tables: `networks`,
`devices` (keyed by network and MAC), `device_facts`, `sessions`,
`traffic_buckets` (bytes per device per minute), `events` (the connection
feed), `dns_answers` and `alerts`. Older databases are upgraded in place.

**Dashboard.** It's a single file, `whatsrunning/dashboard.html`, with
hand-drawn SVG charts and no frameworks. Every response gets a CSP nonce, and
device-provided text is always inserted as text, never as markup. Use
`ui --demo` while working on it.

## Data files (the easiest way to contribute)

| File | What it is |
|---|---|
| [`data/domains.json`](../whatsrunning/data/domains.json) | Domain → company + category. Run `whatsrunning unknown` to find gaps. |
| [`data/apps.json`](../whatsrunning/data/apps.json) | Which domains belong to which app |
| [`data/fingerprints.json`](../whatsrunning/data/fingerprints.json) | Clue → device kind/OS rules with weights |

## Publishing a release

npm is the distribution channel. The npm package in [`npm/`](../npm/) is a
small Node launcher. It bundles the Python engine as a wheel, then creates a
private venv on the user's machine and installs that wheel into it.

1. Bump the version in `pyproject.toml`, `whatsrunning/__init__.py` and
   `npm/package.json`. All three must match.
2. Rebuild the bundled wheel:

   ```bash
   npm/sync-wheel.sh
   ```

3. Commit, tag and push:

   ```bash
   git commit -am "Release X.Y.Z"
   git tag vX.Y.Z
   git push && git push --tags
   ```

4. Publish to npm. This asks for your 2FA code:

   ```bash
   cd npm
   npm login
   npm publish
   ```

5. Check it went out:

   ```bash
   npm view whatsrunning version --prefer-online
   ```
