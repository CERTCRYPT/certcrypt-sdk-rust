#!/usr/bin/env bash
#
# The repository checks: `bash scripts/ci.sh`. CI and the pre-push hook run this
# same script, so what CI reports is what a contributor already saw locally.
#
#   cargo fmt --check     the tree is formatted (`cargo fmt --all` fixes it)
#   clippy -D warnings    no lint is left standing
#   cargo test            including the conformance suites, which need a
#                         certcrypt-conformance checkout next to this repository
#                         or CERTCRYPT_CONFORMANCE_FIXTURES_DIR pointing at its
#                         fixtures; they FAIL when it is absent
#
# The protocol crates build from a certcrypt-protocol-core checkout next to this
# repository ([patch.crates-io] in Cargo.toml).
set -u

# A conformance suite that cannot see the vectors verifies nothing: refuse the
# escape hatch here, whatever the caller's environment says.
unset CERTCRYPT_ALLOW_MISSING_CONFORMANCE

fail=0

# `cmd | tail` returns tail's status, not the command's: run the command on its
# own, keep its status, and only then show the end of the output.
run() {
  local label="$1"; shift
  local out status
  out="$("$@" 2>&1)"
  status=$?
  if [ "$status" -eq 0 ]; then
    echo "  ✓ ${label}"
  else
    printf '%s\n' "$out" | tail -30
    echo "  ✗ ${label}"
    fail=1
  fi
}

echo "▸ formatting"; run "formatting" cargo fmt --all --check
echo "▸ clippy";     run "clippy" cargo clippy --workspace --all-targets --locked -- -D warnings
echo "▸ tests";      run "tests" cargo test --workspace --locked

echo "▸ docs";       run "docs" env RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --locked

exit "$fail"
