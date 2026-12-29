#!/usr/bin/env bash
set -euo pipefail

# Deterministic protobuf + gRPC Go binding generator for agentlive.v1.
# Normal `go build` / `go test` uses checked-in bindings under gen/agentlive/v1
# and does not require protoc or network access.
#
# Usage:
#   ./scripts/gen-proto.sh          # regenerate gen/agentlive/v1 from proto/
#   ./scripts/gen-proto.sh --check  # verify checked-in bindings have zero drift

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROTO_DIR="$ROOT/proto"
GEN_DIR="$ROOT/gen"
CHECK_ONLY=0

if [[ "${1:-}" == "--check" ]]; then
  CHECK_ONLY=1
elif [[ $# -gt 0 ]]; then
  echo "usage: $0 [--check]" >&2
  exit 2
fi

for tool in protoc protoc-gen-go protoc-gen-go-grpc; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "missing required tool: $tool" >&2
    exit 1
  fi
done

run_protoc() {
  local out_dir="$1"
  mkdir -p "$out_dir"
  protoc \
    -I "$PROTO_DIR" \
    --go_out="$out_dir" \
    --go_opt=module=github.com/ndx-au/agent-live/gen \
    --go-grpc_out="$out_dir" \
    --go-grpc_opt=module=github.com/ndx-au/agent-live/gen \
    "$PROTO_DIR/agentlive/v1/chat.proto"
}

if [[ "$CHECK_ONLY" -eq 1 ]]; then
  TMP_OUT="$(mktemp -d "${TMPDIR:-/tmp}/alchat-proto-check.XXXXXXXX")"
  trap 'rm -rf "$TMP_OUT"' EXIT
  run_protoc "$TMP_OUT"
  if ! diff -ruN "$GEN_DIR/agentlive/v1/chat.pb.go" "$TMP_OUT/agentlive/v1/chat.pb.go" || \
     ! diff -ruN "$GEN_DIR/agentlive/v1/chat_grpc.pb.go" "$TMP_OUT/agentlive/v1/chat_grpc.pb.go"; then
    echo "protobuf bindings under gen/agentlive/v1 are out of sync with proto/agentlive/v1/chat.proto" >&2
    exit 1
  fi
  echo "protobuf bindings match proto/agentlive/v1/chat.proto"
else
  run_protoc "$GEN_DIR"
fi
