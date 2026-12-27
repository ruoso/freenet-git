#!/usr/bin/env bash
# End-to-end test of storage providers against real Freenet nodes in local mode.
#
# Pushes a single-pack and a chunked bundle with a provider configured, then
# clones from, and rescues to, fresh nodes that have the repo state but none of
# the packs, as if the network had evicted them.
#
# FREENET names the node binary and FREENET_CAS the provider
# (https://github.com/ruoso/freenet-cas). The nodes use temporary directories
# and ports E2E_PORT to E2E_PORT+2, never the default node.
set -euo pipefail

cd "$(dirname "$0")/.."
freenet="${FREENET:-freenet}"
cas="${FREENET_CAS:-freenet-cas}"
port="${E2E_PORT:-17609}"
# CARGO_FLAGS can point the freenet-cas crates at a local checkout.
# shellcheck disable=SC2086
cargo build -q ${CARGO_FLAGS---locked} -j "${JOBS:-$(nproc)}" -p freenet-git --bins --example copy-repo-state
target="$(cargo metadata --format-version 1 --no-deps | sed 's/.*"target_directory":"\([^"]*\)".*/\1/')"
export PATH="$target/debug:$PATH"

work="$(mktemp -d)"
pids=()
finish() {
  local status=$?
  if ((${#pids[@]})); then
    kill "${pids[@]}" 2>/dev/null || true
    wait "${pids[@]}" 2>/dev/null || true
  fi
  if ((status)); then
    tail -n 40 "$work"/*.log >&2 || true
  fi
  rm -rf "$work"
  exit "$status"
}
trap finish EXIT

# Keep the user's own configuration and pack cache out of the test.
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
export GIT_AUTHOR_NAME=e2e GIT_AUTHOR_EMAIL=e2e@example.net
export GIT_COMMITTER_NAME=e2e GIT_COMMITTER_EMAIL=e2e@example.net
export FREENET_GIT_IDENTITY="$work/identity" FREENET_GIT_PACK_CACHE=off
export FREENET_GIT_CHUNK_SIZE=65536 FREENET_GIT_STORAGE_WAIT_SECS=30
export FREENET_GIT_WS_TIMEOUT_SECS=20

ws() { echo "ws://127.0.0.1:$((port + $1))/v1/contract/command?encodingProtocol=native"; }
wait_until() { # description command...
  local what=$1
  shift
  for _ in $(seq 100); do
    if "$@" 2>/dev/null; then return; fi
    sleep 0.2
  done
  echo "timed out: $what" >&2
  return 1
}
listening() { (exec 3<>"/dev/tcp/127.0.0.1/$1"); }
use_node() { # start node N and point the tools at it
  mkdir -p "$work/node$1"/{config,data,log}
  "$freenet" local --ws-api-address 127.0.0.1 --ws-api-port "$((port + $1))" \
    --config-dir "$work/node$1/config" --data-dir "$work/node$1/data" \
    --log-dir "$work/node$1/log" --telemetry-enabled=false --disable-auto-update \
    >"$work/node$1.log" 2>&1 &
  pids+=($!)
  wait_until "node $1 starts" listening "$((port + $1))"
  FREENET_GIT_WS_URL="$(ws "$1")"
  export FREENET_GIT_WS_URL FREENET_CAS_NODE="$FREENET_GIT_WS_URL"
}
start_provider() { # N
  "$cas" provider run "$work/provider" --interval 1 >"$work/provider$1.log" 2>&1 &
  provider_pid=$!
  pids+=("$provider_pid")
  wait_until "provider starts" grep -q serving "$work/provider$1.log"
}
stop_provider() {
  kill "$provider_pid"
  wait "$provider_pid" 2>/dev/null || true
}
expect_failure() {
  if "$@" >"$work/unexpected.log" 2>&1; then
    echo "should have failed: $*" >&2
    return 1
  fi
}

echo "== publish a repo and give it a provider"
use_node 0
provider="$("$cas" provider init "$work/provider")"
start_provider 0
freenet-git init-identity --name e2e --email e2e@example.net --no-passphrase >/dev/null
freenet-git create --name e2e --publish-to "$FREENET_GIT_WS_URL" >"$work/create.out"
url="$(sed -n 's/^  git URL: *//p' "$work/create.out")"
repo="${url#freenet::}"
git init -q -b main "$work/src"
git -C "$work/src" remote add freenet "$url"
echo one >"$work/src/before-provider"
git -C "$work/src" add . && git -C "$work/src" commit -q -m one
git -C "$work/src" push -q freenet main
freenet-git storage add "$repo" "$provider" | tee "$work/add.out"
account="$(sed -n 's/^  \([1-9A-HJ-NP-Za-km-z]\{40,\}\)$/\1/p' "$work/add.out")"

echo "== an unregistered account only costs a warning"
echo two >"$work/src/unregistered"
git -C "$work/src" add . && git -C "$work/src" commit -q -m two
FREENET_GIT_STORAGE_WAIT_SECS=3 git -C "$work/src" push freenet main 2>&1 |
  tee "$work/push.log" | grep "warning: the push succeeded"
expect_failure freenet-git storage status "$repo"

echo "== a push interrupted while waiting for the provider has still happened"
"$cas" provider set-account "$work/provider" "$account" --max-bytes 10000000
wait_until "the account is registered" freenet-git storage pin "$repo"
kill -STOP "$provider_pid"
echo three >"$work/src/interrupted"
git -C "$work/src" add . && git -C "$work/src" commit -q -m interrupted
setsid git -C "$work/src" push freenet main >"$work/interrupted.log" 2>&1 &
push_pid=$!
wait_until "the push reaches the provider" grep -q "to keep" "$work/interrupted.log"
sleep 1
kill -TERM -- "-$push_pid"
wait "$push_pid" 2>/dev/null || true
kill -CONT "$provider_pid"
[[ "$(git -C "$work/src" rev-parse main)" == "$(git -C "$work/src" rev-parse freenet/main)" ]]

echo "== pin what exists, then push a chunked bundle"
freenet-git storage pin "$repo"
head -c 200000 /dev/urandom >"$work/src/large"
git -C "$work/src" add . && git -C "$work/src" commit -q -m three
git -C "$work/src" push freenet main
freenet-git storage status "$repo" | tee "$work/status.out"
[[ "$(grep -c 'blob:.*held until' "$work/status.out")" == 3 ]]
[[ "$(grep -c 'manifest:.*held until' "$work/status.out")" == 1 ]]
stop_provider

echo "== clone when the packs are gone"
use_node 1
"$target/debug/examples/copy-repo-state" "$repo" "$(ws 0)" "$(ws 1)"
expect_failure git clone -q "$url" "$work/no-provider"
start_provider 1
git clone "$url" "$work/clone"
diff -r --exclude=.git "$work/src" "$work/clone"
stop_provider

echo "== rescue when the packs are gone"
use_node 2
"$target/debug/examples/copy-repo-state" "$repo" "$(ws 0)" "$(ws 2)"
start_provider 2
freenet-git rescue "$repo" --ws-url "$FREENET_GIT_WS_URL" --timeout-secs 20
stop_provider
git clone -q "$url" "$work/rescued"
diff -r --exclude=.git "$work/src" "$work/rescued"

echo "== remove the provider"
freenet-git storage remove "$repo" "$provider"
expect_failure freenet-git storage status "$repo"
grep -q "no storage providers" "$work/unexpected.log"

echo "== all good"
