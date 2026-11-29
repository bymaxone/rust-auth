#!/usr/bin/env bash
# The feature matrix: every workspace crate, one feature at a time, plus the hasher
# combinations. Layer: CI gate, run by the `feature-matrix` job of ci.yml and by
# scripts/verify-like-ci.sh.
#
# bymax-auth-crypto and the bymax-auth facade refuse to build without a password hasher
# (`scrypt` or `argon2`, through compile_error!). So the workspace run adds `scrypt` to
# every crate that has it, and no crate is excluded. The price is that a crate with a
# hasher feature is checked only with `scrypt` there, so each such crate needs a run of
# its own, named in one of the two lists below. A crate that is in neither fails the
# script before anything is compiled.
set -euo pipefail

cd "$(dirname "$0")/.."

# Crates with a hasher feature that build without one: each feature, nothing added.
PLAIN=(bymax-auth-core)
# Crates that require a hasher: "<crate> <features whose hasher combinations are checked>".
GATED=(
  'bymax-auth-crypto scrypt,argon2,mfa'
  'bymax-auth scrypt,argon2,full'
)

fail() {
  echo "✗ $*" >&2
  exit 1
}

check_hasher_crates_have_a_run() {
  local hasher_crates crate covered
  hasher_crates=$(cargo metadata --no-deps --format-version 1 |
    jq -r '.packages[] | select(.features | has("scrypt") or has("argon2")) | .name')
  [ -n "$hasher_crates" ] || fail "no workspace crate has a hasher feature: the query is wrong"
  covered=" ${PLAIN[*]} ${GATED[*]%% *} "
  for crate in $hasher_crates; do
    case "$covered" in
      *" $crate "*) ;;
      *) fail "$crate has a hasher feature and no run of its own: add it to PLAIN or GATED" ;;
    esac
  done
}

check_hasher_crates_have_a_run

cargo hack check --workspace --each-feature \
  --features scrypt --ignore-unknown-features --locked

for crate in "${PLAIN[@]}"; do
  cargo hack check -p "$crate" --each-feature --locked
done

for entry in "${GATED[@]}"; do
  cargo hack check -p "${entry%% *}" --feature-powerset \
    --include-features "${entry#* }" --at-least-one-of scrypt,argon2 --locked
done
