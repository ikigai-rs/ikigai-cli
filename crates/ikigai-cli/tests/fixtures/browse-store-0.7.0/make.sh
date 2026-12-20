#!/bin/sh
# Regenerate the 0.7.0 browse-store fixture (ledger #5146): a browse store written by the
# RELEASED ikigai-cli 0.7.0 binary, which had RocksDB in every build. Run from anywhere:
#
#   sh crates/ikigai-cli/tests/fixtures/browse-store-0.7.0/make.sh [path/to/0.7.0/ikigai]
#   sh crates/ikigai-cli/tests/fixtures/browse-store-0.7.0/make.sh reopen path/to/0.8.0/ikigai
#
# The second form writes `../browse-store-0.7.0-reopened-0.8.0/`: a copy of `browse-store/`
# after ONE read of the annotation by a 0.8.0 build with `rocksdb` (built with
# `cargo build -p ikigai-cli --locked --features rocksdb`). `tests/upgrade.rs` checks that a
# reopen still leaves exactly those files, so regenerate it when RocksDB's own bookkeeping
# changes.
#
# Without an argument it installs 0.7.0 into a scratch root first (several minutes; needs
# a C++ compiler and libclang, as every 0.7.0 build did). The version is quoted because
# zsh expands a word beginning with `=`.
#
# What it does: a scratch HOME and config home, `browse.root` naming a copy of `demo/`
# (this directory's one-file repository), `browse.store` naming a scratch `browse-store`,
# then ONE `-c` run that writes an annotation on `demo/a.rs` through the browse family.
# The store that run leaves behind replaces `browse-store/` here. `tests/upgrade.rs` reads
# the annotation back (id `urn:iki:annotation:fixture-070`, body below).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
if [ "${1:-}" = reopen ]; then
    bin=$2
    "$bin" --version | grep -q '0\.8\.' || { echo "make.sh: $bin is not ikigai 0.8" >&2; exit 1; }
    mkdir -p "$scratch/home" "$scratch/config"
    cp -R "$here/demo" "$scratch/demo"
    cp -R "$here/browse-store" "$scratch/browse-store"
    cat > "$scratch/config/config.toml" <<TOML
browse.root = "$scratch/demo"
browse.store = "$scratch/browse-store"
TOML
    HOME="$scratch/home" XDG_CONFIG_HOME="$scratch/decoy" "$bin" --config-home "$scratch/config" \
        --quiet -c 'source urn:iki:annotation:fixture-070'
    out=$here/../browse-store-0.7.0-reopened-0.8.0
    rm -rf "$out"
    cp -R "$scratch/browse-store" "$out"
    rm -f "$out"/LOG "$out"/LOG.old.*
    ls -l "$out"
    exit 0
fi
if [ $# -ge 1 ]; then
    bin=$1
else
    cargo install ikigai-cli --version '=0.7.0' --locked --root "$scratch/v070"
    bin=$scratch/v070/bin/ikigai
fi
"$bin" --version | grep -q '0\.7\.0' || { echo "make.sh: $bin is not ikigai 0.7.0" >&2; exit 1; }
mkdir -p "$scratch/home" "$scratch/config"
cp -R "$here/demo" "$scratch/demo"
cat > "$scratch/config/config.toml" <<TOML
browse.root = "$scratch/demo"
browse.store = "$scratch/browse-store"
TOML
HOME="$scratch/home" XDG_CONFIG_HOME="$scratch/decoy" "$bin" --config-home "$scratch/config" \
    --quiet -c 'sink urn:iki:annotation:fixture-070 target=urn:repo:demo:file:a.rs exact=one body=written-by-0.7.0 as=application/json'
rm -rf "$here/browse-store"
cp -R "$scratch/browse-store" "$here/browse-store"
# RocksDB's info log names the machine (its host name) and the scratch path. It is not read
# on open (RocksDB starts a new one), so it is not committed. This does NOT make the fixture
# anonymous: every .sst file's properties block still records the writing machine's host name
# (`rocksdb.creating.host.identity`). A regenerated fixture carries the regenerating
# machine's name; the hub accepts that.
rm -f "$here/browse-store"/LOG "$here/browse-store"/LOG.old.*
ls -l "$here/browse-store"
