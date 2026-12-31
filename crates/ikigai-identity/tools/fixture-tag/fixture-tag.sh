#!/usr/bin/env bash
# Write an upgrade fixture by running an old gonk tag's own binary (ledger #5518).
#
#   tools/fixture-tag/fixture-tag.sh ledger-v0.27.2 [more tags...]
#
# Run by hand, once per tag, never in CI; its output is committed under
# crates/ikigai-identity/tests/fixtures/tag/<tag>/. For each tag it:
#
#   1. checks out ikigai-rs/ikigai-gonk at the tag in a scratch directory and builds it with
#      `cargo build --locked`;
#   2. runs it with HOME and XDG_CONFIG_HOME at an empty scratch directory (its state
#      directory is <scratch>/ikigai/gonk, never this machine's) and umask 077;
#   3. makes two invites with that binary's `passkey invite`, starts `serve`, and over HTTP at
#      http://localhost:<port>/auth/{op} registers `laptop` and `phone` and signs each in
#      (laptop with a session-proof key, `proofKey`, ledger #4543) with the software
#      authenticator beside this script;
#   4. where the tag has `passkey invite --person`, enrolls a second passkey of laptop's person,
#      `tablet`, and signs it in;
#   5. runs `passkey revoke phone`, stops the binary, and copies the state directory's identity
#      files into the fixture, with tokens.json (each session's token, the only copy, so a test
#      can authenticate it) and GENERATED.md (what ran, and every step the tag lacked).
#
# Environment: GONK_REPO (default https://github.com/ikigai-rs/ikigai-gonk), WORK (a scratch
# directory; default a new one under $TMPDIR), PORT (default 18062), OUT (default the
# fixtures directory above). Needs git, cargo, curl.
set -euo pipefail
# Owner-only throughout: the tag refuses a socket or log under a directory others can write.
umask 077

here="$(cd "$(dirname "$0")" && pwd)"
crate="$(cd "$here/../.." && pwd)"
repo="${GONK_REPO:-https://github.com/ikigai-rs/ikigai-gonk}"
work="${WORK:-$(mktemp -d "${TMPDIR:-/tmp}/fixture-tag.XXXXXX")}"
port="${PORT:-18062}"
out="${OUT:-$crate/tests/fixtures/tag}"
base="http://localhost:$port"
mkdir -p "$work"
chmod 700 "$work"

[ $# -gt 0 ] || { echo "usage: $0 <tag>..." >&2; exit 2; }

echo "fixture-tag: building the authenticator"
CARGO_TARGET_DIR="$work/target-authenticator" cargo build --locked --quiet \
  --manifest-path "$here/Cargo.toml"
authn="$work/target-authenticator/debug/fixture-tag-authenticator"

[ -d "$work/gonk.git" ] || git clone --quiet --bare "$repo" "$work/gonk.git"

# POST a body to /auth/<op>; the answer's body goes to stdout, its headers to $2.
post() {
  local op="$1" headers="$2" body="$3"
  curl --silent --show-error --fail-with-body --dump-header "$headers" \
    -H 'Content-Type: application/json' --data-binary "$body" "$base/auth/$op"
}

# A sign-in's session token: from the Set-Cookie of its headers file ($1), or, at a tag from
# before the cookie, from `session` in the answer's body ($2). A sign-in with neither stops the
# run: an empty token would leave the fixture's sessions unchecked.
session_token() {
  local token
  token="$(sed -n 's/^[Ss]et-[Cc]ookie: *[A-Za-z_]*=\([^;]*\);.*/\1/p' "$1" | head -n 1 | tr -d '\r')"
  [ -n "$token" ] || token="$(sed -n 's/.*"session" *: *"\([A-Za-z0-9_-]*\)".*/\1/p' "$2" | head -n 1)"
  [ -n "$token" ] || { echo "the sign-in answered no session token; see $1" >&2; return 1; }
  printf '%s\n' "$token"
}

for tag in "$@"; do
  echo "fixture-tag: $tag"
  src="$work/src-$tag"
  rm -rf "$src"
  git --git-dir="$work/gonk.git" worktree add --quiet --force "$src" "$tag" 2>/dev/null \
    || git clone --quiet --branch "$tag" "$work/gonk.git" "$src"
  commit="$(git -C "$src" rev-parse HEAD)"
  CARGO_TARGET_DIR="$work/target-$tag" cargo build --locked --quiet --manifest-path "$src/Cargo.toml"
  gonk="$work/target-$tag/debug/ikigai-gonk"

  scratch="$work/home-$tag"
  rm -rf "$scratch"
  mkdir -p "$scratch"
  state="$scratch/ikigai/gonk"
  keys="$work/keys-$tag"
  rm -rf "$keys"
  mkdir -p "$keys"
  skipped=()
  usage="$(HOME="$scratch" XDG_CONFIG_HOME="$scratch" "$gonk" --help 2>&1 || true)"

  run() { HOME="$scratch" XDG_CONFIG_HOME="$scratch" "$gonk" "$@"; }
  invite_code() { sed -n 's/.*#invite=\([A-Za-z0-9_-]*\).*/\1/p' | head -n 1; }

  laptop_code="$(run passkey invite alice --ledger default=write --port "$port" | invite_code)"
  phone_code="$(run passkey invite bob --ledger notes=read --port "$port" | invite_code)"
  [ -n "$laptop_code" ] && [ -n "$phone_code" ] || { echo "$tag: no invite link printed" >&2; exit 1; }

  serve_flags=(serve --port "$port")
  grep -q -- '--no-quic' <<<"$usage" && serve_flags+=(--no-quic)
  grep -q -- '--no-backup' <<<"$usage" && serve_flags+=(--no-backup)
  (HOME="$scratch" XDG_CONFIG_HOME="$scratch" exec "$gonk" "${serve_flags[@]}") \
    >"$work/serve-$tag.log" 2>&1 &
  server=$!
  trap 'kill $server 2>/dev/null || true' EXIT
  for _ in $(seq 1 300); do
    curl --silent --output /dev/null "$base/" && break
    kill -0 "$server" 2>/dev/null || { echo "$tag: serve exited; see $work/serve-$tag.log" >&2; exit 1; }
    sleep 0.2
  done
  origin="$base"
  if site="$(curl --silent --fail "$base/auth/site" 2>/dev/null)"; then
    origin="$(sed -n 's/.*"origin" *: *"\([^"]*\)".*/\1/p' <<<"$site")"
  else
    skipped+=("\`GET /auth/site\` is not served at this tag: the origin used is $base")
  fi

  enroll() { # label invite
    local label="$1" code="$2"
    "$authn" key "$keys/$label.json" >/dev/null
    post register-options "$keys/h" "{\"label\":\"$label\",\"invite\":\"$code\"}" >"$keys/$label.options.json"
    post register "$keys/h" \
      "$("$authn" register "$keys/$label.json" "$keys/$label.options.json" "$origin" "$code" "$label")" >/dev/null
  }
  sign_in() { # label [proof key]
    local label="$1"
    post login-options "$keys/h" "" >"$keys/$label.login.json"
    post login "$keys/$label.headers" \
      "$("$authn" login "$keys/$label.json" "$keys/$label.login.json" "$origin" ${2:+"$2"})" >"$keys/$label.answer.json"
    session_token "$keys/$label.headers" "$keys/$label.answer.json"
  }

  enroll laptop "$laptop_code"
  enroll phone "$phone_code"
  "$authn" proof-key "$keys/proof.json" >/dev/null
  laptop_token="$(sign_in laptop "$keys/proof.json")"
  phone_token="$(sign_in phone)"
  tablet_token=""
  if grep -q -- 'invite --person' <<<"$usage"; then
    tablet_code="$(run passkey invite --person laptop --port "$port" | invite_code)"
    enroll tablet "$tablet_code"
    tablet_token="$(sign_in tablet)"
  else
    skipped+=("no \`passkey invite --person\` at this tag: no second passkey of one person")
  fi
  signed_at="$(date -u +%s)"
  run passkey revoke phone >/dev/null

  kill -TERM "$server"
  wait "$server" 2>/dev/null || true
  trap - EXIT

  dest="$out/$tag"
  rm -rf "$dest"
  mkdir -p "$dest"
  for file in clients.json grants.json invites.json sessions.json passkeys.log; do
    if [ -f "$state/$file" ]; then
      cp "$state/$file" "$dest/$file"
    else
      skipped+=("the tag wrote no \`$file\`")
    fi
  done
  {
    echo "{"
    echo "  \"signed_at\": $signed_at,"
    echo "  \"laptop\": \"$laptop_token\","
    echo "  \"phone\": \"$phone_token\","
    echo "  \"tablet\": \"$tablet_token\""
    echo "}"
  } >"$dest/tokens.json"
  {
    echo "# $tag"
    echo
    echo "Written by \`tools/fixture-tag/fixture-tag.sh $tag\`, by running that tag's own binary."
    echo
    echo "| Field | Value |"
    echo "|---|---|"
    echo "| Tag | \`$tag\` |"
    echo "| Commit | \`$commit\` |"
    echo "| Built with | \`$(cargo --version)\` |"
    echo "| Run at | $(date -u +%Y-%m-%dT%H:%M:%SZ) |"
    echo "| Served with | \`ikigai-gonk ${serve_flags[*]}\` |"
    echo "| Origin | \`$origin\` |"
    echo
    echo "What it did: invited \`alice\` (\`--ledger default=write\`) and \`bob\`"
    echo "(\`--ledger notes=read\`), registered \`laptop\` and \`phone\` from them over HTTP,"
    echo "signed \`laptop\` in with a session-proof key and \`phone\` without,"
    [ -n "$tablet_token" ] && echo "enrolled \`tablet\` as a second passkey of laptop's person (\`passkey invite --person laptop\`) and signed it in,"
    echo "ran \`passkey revoke phone\`, and stopped the binary."
    echo
    echo "\`tokens.json\` holds each sign-in's session token: the only copy, so a test can"
    echo "authenticate the session. They are a scratch run's, of throwaway keys, and name"
    echo "nothing outside this fixture. \`phone\` was revoked after its sign-in, with the binary"
    echo "still running and no request after: its session is still in \`sessions.json\`, and"
    echo "the revoke line in \`passkeys.log\` past \`log_seen\` ends it at the next open."
    echo
    echo "Steps this tag lacked:"
    echo
    if [ ${#skipped[@]} -eq 0 ]; then echo "- none"; else printf -- '- %s\n' "${skipped[@]}"; fi
  } >"$dest/GENERATED.md"
  echo "fixture-tag: $tag written to $dest"
done
