#!/usr/bin/env bash
# Runs every check of this repository. Keep going after a failure and exit 1 at the end.
#
# Items:
#   git sources     cargo fetch --locked; every git dependency declared in Cargo.toml is locked
#                   at exactly its declared rev (scripts/check_git_sources.py)
#   fmt             cargo fmt --all --check
#   clippy          workspace, all features and targets, -D warnings
#   test            workspace --all-features --all-targets (includes the end-to-end target `quic`)
#   doctest         workspace --all-features --doc
#   documentation   RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --all-features --no-deps
#
# All packages require std. Include yukari_connection/test-util in every build below.
#
# Environment (read by cargo, not set here): CARGO_NET_OFFLINE, CARGO_BUILD_JOBS,
# RUST_TEST_THREADS, CARGO_TARGET_DIR, RUSTFLAGS.
set -u
cd "$(dirname "${BASH_SOURCE[0]}")/.."

failed=()
run() {
  local name=$1
  shift
  echo "== $name"
  "$@"
  local status=$?
  if [ "$status" -eq 0 ]; then
    echo "ok"
  else
    echo "FAILED (exit $status)"
    failed+=("$name")
  fi
}

git_sources() {
  local metadata
  metadata=$(mktemp) || return 1
  cargo fetch --locked &&
    cargo metadata --locked --format-version 1 >"$metadata" &&
    python3 scripts/check_git_sources.py "$metadata"
  local status=$?
  rm -f "$metadata"
  return $status
}

documentation() {
  RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --all-features --no-deps
}

run "git sources" git_sources
run "fmt" cargo fmt --all --check
run "clippy" cargo clippy --locked --workspace --all-features --all-targets -- -D warnings
run "clippy yukari_connection default features" cargo clippy --locked -p yukari_connection --lib -- -D warnings
run "test" cargo test --locked --workspace --all-features --all-targets
run "doctest" cargo test --locked --workspace --all-features --doc
run "documentation" documentation

echo
if [ "${#failed[@]}" -ne 0 ]; then
  echo "FAILED items:"
  printf '  %s\n' "${failed[@]}"
  exit 1
fi
echo "all checks ok"
