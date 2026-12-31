#!/usr/bin/env bash
# Build the .deb and .rpm for this machine's architecture from a raivana wheel: build.sh WHEEL OUT_DIR
# Needs uv and nfpm. The dependencies come from uv.lock, with their hashes.
set -euo pipefail
umask 022
wheel=$(realpath "$1"); mkdir -p "$2"; out=$(realpath "$2")
cd "$(dirname "$0")/../.."
VERSION=$(basename "$wheel" | cut -d- -f2)
case $(uname -m) in x86_64) ARCH=amd64 ;; aarch64 | arm64) ARCH=arm64 ;; *) echo "unsupported: $(uname -m)" >&2; exit 1 ;; esac
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
uv python install --quiet --no-bin --install-dir "$work/python" 3.12
ROOT=$(echo "$work"/python/cpython-3.12.*)
rm -f "$ROOT"/lib/python3.12/EXTERNALLY-MANAGED
uv export --quiet --frozen --no-dev --no-emit-project --format requirements-txt -o "$work/requirements.txt"
uv pip install --quiet --python "$ROOT/bin/python3" --link-mode copy --require-hashes -r "$work/requirements.txt"
uv pip install --quiet --python "$ROOT/bin/python3" --link-mode copy --no-deps "$wheel"
# not needed at run time
rm -rf "$ROOT"/{include,share} "$ROOT"/lib/{tcl*,tk*,itcl*,thread*,pkgconfig} "$ROOT"/lib/python3.12/{test,idlelib,tkinter,turtledemo,ensurepip,lib2to3}
rm -rf "$ROOT"/lib/python3.12/site-packages/pip*
# only the interpreter stays in bin: installed scripts start the Python of this build's temporary folder, which anyone could
# create on the machine that has the package
find "$ROOT/bin" -mindepth 1 ! -name python ! -name python3 ! -name python3.12 -delete
find "$ROOT" -name __pycache__ -prune -exec rm -rf {} +
"$ROOT/bin/python3" -m compileall -q --invalidation-mode unchecked-hash -s "$ROOT" -p /opt/raivana "$ROOT/lib/python3.12"
export VERSION ARCH ROOT
nfpm package -f packaging/linux/nfpm.yaml -p deb -t "$out"
nfpm package -f packaging/linux/nfpm.yaml -p rpm -t "$out"
