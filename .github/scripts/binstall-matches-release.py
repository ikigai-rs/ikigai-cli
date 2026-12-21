#!/usr/bin/env python3
"""The binstall template names the archive the release workflow publishes (ledger #5157).

`cargo binstall ikigai-cli` downloads the URL that `[package.metadata.binstall]` in
crates/ikigai-cli/Cargo.toml renders. The archive at that URL is made by ikigai-rs/.github's
release-binaries.yml, called from .github/workflows/release.yml. Nothing else ties the two
together, so this script does: for every target release.yml builds and a few sample tags, it
renders the binstall template the way cargo-binstall does and evaluates the archive name the
reusable workflow's `archive and sum` steps would give it, and fails on any difference. It also
checks that the archive holds the binary at its root (what `bin-dir` says) and is a gzip tar
(what `pkg-fmt` says).

Run from the repository root:

    python3 .github/scripts/binstall-matches-release.py --fetch
    python3 .github/scripts/binstall-matches-release.py --reusable path/to/release-binaries.yml

`--fetch` reads release-binaries.yml from ikigai-rs/.github at the ref release.yml's `uses:`
names, so a change to the reusable workflow's archive names fails here at the next CI run.
Standard library only (Python 3.11 or newer, for tomllib).
"""

import argparse
import re
import sys
import tomllib
import urllib.request

CRATE_MANIFEST = "crates/ikigai-cli/Cargo.toml"
WORKSPACE_MANIFEST = "Cargo.toml"
RELEASE_YML = ".github/workflows/release.yml"
REUSABLE = "ikigai-rs/.github/.github/workflows/release-binaries.yml"
RAW_URL = "https://raw.githubusercontent.com/ikigai-rs/.github/{ref}/.github/workflows/release-binaries.yml"

failures = []


def fail(message):
    failures.append(message)
    print(f"FAIL: {message}")


def one(pattern, text, what):
    found = re.findall(pattern, text, re.MULTILINE)
    if len(found) != 1:
        sys.exit(f"error: expected exactly one {what} in {RELEASE_YML}, found {len(found)}")
    return found[0]


def render(template, values):
    """cargo-binstall's template syntax: `{ key }`, spaces optional. An unknown key fails."""

    def sub(m):
        key = m.group(1)
        if key not in values:
            fail(f"the template uses {{ {key} }}, which this check does not know how to render")
            return m.group(0)
        return values[key]

    return re.sub(r"\{\s*([A-Za-z0-9_-]+)\s*\}", sub, template)


def shell_eval(expr, env):
    """Expand `$name` and `${name}` from env; anything else left with a `$` fails."""
    out = re.sub(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?", lambda m: env.get(m.group(1), m.group(0)), expr)
    if "$" in out:
        sys.exit(f"error: cannot evaluate the archive name {expr!r}: {out!r} still has a variable")
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--fetch", action="store_true", help="read release-binaries.yml from GitHub at release.yml's ref")
    src.add_argument("--reusable", metavar="PATH", help="a local copy of release-binaries.yml")
    args = ap.parse_args()

    with open(CRATE_MANIFEST, "rb") as f:
        crate = tomllib.load(f)
    with open(WORKSPACE_MANIFEST, "rb") as f:
        workspace = tomllib.load(f)
    with open(RELEASE_YML) as f:
        release = f.read()

    package = crate["package"]
    name = package["name"]
    repo = package["repository"]
    if isinstance(repo, dict) and repo.get("workspace"):
        repo = workspace["workspace"]["package"]["repository"]
    version = package["version"]
    if isinstance(version, dict) and version.get("workspace"):
        version = workspace["workspace"]["package"]["version"]
    binstall = package.get("metadata", {}).get("binstall")
    if not binstall:
        sys.exit(f"error: {CRATE_MANIFEST} has no [package.metadata.binstall]")
    for key in ("pkg-url", "bin-dir", "pkg-fmt"):
        if key not in binstall:
            sys.exit(f"error: [package.metadata.binstall] has no {key}")
    crate_bins = [b["name"] for b in crate.get("bin", [])]

    ref = one(r"^\s*uses:\s*" + re.escape(REUSABLE) + r"@(\S+)\s*$", release, "release-binaries.yml `uses:`")
    # No `targets:` means the reusable workflow's default, read below.
    listed = re.findall(r"^\s*targets:\s*(.+?)\s*$", release, re.MULTILINE)
    if len(listed) > 1:
        sys.exit(f"error: expected at most one `targets:` in {RELEASE_YML}, found {len(listed)}")
    bins = one(r"^\s*bins:\s*(.+?)\s*$", release, "`bins:`").split()
    called_package = one(r"^\s*package:\s*(\S+)\s*$", release, "`package:`")
    tag_glob = one(r"^\s*tags:\s*\[\s*\"([^\"]+)\"\s*\]\s*$", release, "tag trigger")
    if not tag_glob.endswith("*"):
        sys.exit(f"error: the tag trigger {tag_glob!r} is not a prefix glob")
    tag_prefix = tag_glob[:-1]

    if args.fetch:
        url = RAW_URL.format(ref=ref)
        print(f"reusable workflow: {url}")
        with urllib.request.urlopen(url, timeout=60) as r:
            reusable = r.read().decode()
    else:
        print(f"reusable workflow: {args.reusable}")
        with open(args.reusable) as f:
            reusable = f.read()

    if listed:
        targets = listed[0].split()
    else:
        m = re.search(r"^      targets:\n(?:        .*\n)*?        default:\s*\"([^\"]*)\"", reusable, re.MULTILINE)
        if not m:
            sys.exit("error: release.yml sets no targets, and release-binaries.yml's `targets` default was not found")
        targets = m.group(1).split()
        print(f"release.yml sets no targets; release-binaries.yml's default: {' '.join(targets)}")

    if called_package != name:
        fail(f"release.yml builds package {called_package!r}, but the binstall metadata is in {name!r}")
    for b in bins:
        if b not in crate_bins:
            fail(f"release.yml ships bin {b!r}, which {CRATE_MANIFEST} does not declare")

    # Every target the reusable workflow can build is in its plan step's HOSTS table.
    hosts = set(re.findall(r"\b([a-z0-9_]+-(?:apple-darwin|unknown-linux-gnu))=", reusable))
    for t in targets:
        if t not in hosts:
            fail(f"target {t} is not in release-binaries.yml's HOSTS table {sorted(hosts)}")

    # The archive name, as each `archive and sum` step sets it (one in `build`, one in `sign`).
    names = set(re.findall(r'^\s*name="([^"]*\.tar\.gz)"\s*$', reusable, re.MULTILINE))
    if len(names) != 1:
        sys.exit(f"error: expected one archive name pattern in release-binaries.yml, found {sorted(names)}")
    archive_pattern = names.pop()
    print(f"archive name in release-binaries.yml: {archive_pattern}")

    # The layout: every archiving tar writes "$out/$name" with "$bin" as a bare member, after
    # `-C <the binary's directory>`, so the binary is at the archive's root.
    tars = [l.strip() for l in reusable.splitlines() if re.search(r"\btar\b.*-czf\s+\"\$out/\$name\"", l)]
    if len(tars) < 2:
        fail(f"expected the build and sign jobs' archiving tar lines, found {len(tars)}: {tars}")
    for line in tars:
        if not re.search(r'-C\s+"\$dir"\s+(?:-czf\s+"\$out/\$name"\s+)?"\$bin"(\s|$)', line):
            fail(f"this tar line does not put the binary at the archive's root: {line}")
    print(f"archiving tar lines ({len(tars)}), each with the binary at the root:")
    for line in tars:
        print(f"  {line}")

    if binstall["pkg-fmt"] != "tgz":
        fail(f"pkg-fmt is {binstall['pkg-fmt']!r}, but release-binaries.yml writes gzip tars (tar -czf, .tar.gz)")

    sample_tags = [f"{tag_prefix}{version}", f"{tag_prefix}0.7.0", f"{tag_prefix}0.0.0-dryrun"]
    rows = 0
    for tag in dict.fromkeys(sample_tags):
        tag_version = tag[len(tag_prefix):]
        for target in targets:
            for b in bins:
                binary_ext = ".exe" if "windows" in target else ""
                values = {
                    "repo": repo,
                    "name": name,
                    "version": tag_version,
                    "target": target,
                    "bin": b,
                    "binary-ext": binary_ext,
                    "archive-format": "tgz",
                    "archive-suffix": ".tar.gz",
                }
                rendered = render(binstall["pkg-url"], values)
                archive = shell_eval(archive_pattern, {"bin": b, "TAG": tag, "TARGET": target})
                expected = f"{repo}/releases/download/{tag}/{archive}"
                bin_dir = render(binstall["bin-dir"], values)
                ok = rendered == expected and bin_dir == b + binary_ext
                print(f"{'ok  ' if ok else 'FAIL'} {target:28} {tag:26} {archive}")
                if rendered != expected:
                    fail(f"binstall renders {rendered}\n      the release publishes {expected}")
                if bin_dir != b + binary_ext:
                    fail(f"bin-dir renders {bin_dir!r}, but the binary is at the archive's root as {b + binary_ext!r}")
                rows += 1

    if failures:
        print(f"\n{len(failures)} problem(s); the binstall template and the release archives have drifted apart.")
        sys.exit(1)
    print(f"\n{rows} archive names match the binstall template.")


if __name__ == "__main__":
    main()
