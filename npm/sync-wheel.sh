#!/usr/bin/env bash
# Rebuild the Python wheel and refresh the copy bundled in the npm launcher.
# Run from the repo root or anywhere; paths are resolved relative to this file.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/.." && pwd)"

echo "Building wheel from $root ..."
( cd "$root" && python3 -m build --wheel )

rm -f "$here/vendor/"*.whl
mkdir -p "$here/vendor"
cp "$root"/dist/*.whl "$here/vendor/"

echo "Bundled:"
ls -1 "$here/vendor/"
echo "Now bump npm/package.json to match pyproject.toml, then: cd npm && npm publish"
