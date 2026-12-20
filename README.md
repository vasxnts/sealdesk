# sealdesk

HTTP/1.1 security gateway for LLM prompts and tool calls, written in C++20. Links only OpenSSL (`libssl`, `libcrypto`) and `pthread`.

## Build

Requires CMake 3.20+, a C++20 compiler, and OpenSSL 3.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
```

## Run

```sh
export SEALDESK_HMAC_KEY="change-this-to-a-long-secret-key"
export SEALDESK_POLICY_FILE="policy.json"
./build/sealdesk
```

Open `http://127.0.0.1:8081` for the local UI.

Environment variables:

- `SEALDESK_HMAC_KEY` - HMAC key for the audit chain and HS256 demo JWTs (min 16 bytes; if unset, a random key is saved to `data/.hmac_key` with mode `0600`)
- `SEALDESK_DATA_DIR` - directory for `audit.jsonl`, `audit.head`, `approvals.jsonl`, `ledger.jsonl`, and `taint.jsonl` (default: `data`)
- `SEALDESK_POLICY_FILE` - JSON policy file loaded on startup and on reload (defaults to `policy.json` if present)
- `SEALDESK_PORT` - listen port on `127.0.0.1` (default: `8081`)
- `SEALDESK_WORKERS` - worker thread count, 1..64 (default: `8`)
- `SEALDESK_UPSTREAM_URL` - OpenAI-compatible chat completions URL (default: `https://openrouter.ai/api/v1/chat/completions`)
- `SEALDESK_UPSTREAM_KEY` - API key for the upstream LLM (if unset, chat stays on the local mock)
- `SEALDESK_UPSTREAM_TIMEOUT` - upstream socket timeout in seconds, 1..120 (default: `15`)

## Docker

```sh
docker build -t sealdesk .
docker run -p 8081:8081 -e SEALDESK_HMAC_KEY="change-this-to-a-long-secret-key" sealdesk
```

## Routes

- `GET /` - local dashboard
- `GET /health` - liveness and audit chain check
- `GET /api/policy` - active policy version, hash, and kill switch state
- `POST /api/policy/reload` - reload `SEALDESK_POLICY_FILE` live (RBAC-checked)
- `GET /api/audit/verify` - full HMAC chain verification
- `GET /api/audit/tail` - last 30 audit records
- `GET /api/approvals` - pending and historical approval records
- `POST /api/approvals/decide` - approve or deny (`{"id":"...","approve":true}`)
- `POST /api/kill-switch` - stop or resume an agent (`{"agent_id":"...","stopped":true}`)
- `POST /api/sso/token` - issue a demo HS256 JWT for a directory user (`u-104`, `u-209`, `u-317`, `u-402`)
- `POST /v1/chat/completions` - guarded prompt endpoint with output PII, secret, and canary checks
- `POST /v1/tools/call` - guarded tool execution endpoint
- `POST /mcp` - JSON-RPC 2.0 MCP endpoint (`initialize`, `tools/list`, `tools/call`)

## Tests and benchmark

```sh
./build/test_sealdesk
./build/bench_sealdesk
```

Latest Release run on Linux (5,000 mixed `Gateway::inspect()` calls):

- tests: `passed=52 failed=0`
- throughput: `32387 req/s`
- latency: `p50=36.5 us`, `p95=57.7 us`, `p99=97.0 us`
- max RSS: `7.5 MB`

## Layout

- `models.hpp` - core types, transparent string hash helpers, masking
- `policy.hpp` - policy structs, SHA-256 hash/key matching, snapshot store
- `policy_loader.hpp` - flat JSON policy loader for `policy.json`
- `audit.hpp` - append-only HMAC-SHA256 hash chain with strict canonical parser
- `identity.hpp` - JWT parsing/verification (HS256, RS256 JWK) and RBAC resolution
- `guardrails.hpp` - linear-time PII/secret/base64 scanners, checksums, typo-tolerant injection checks
- `governance.hpp` - four-eyes approvals, loop guard, persistent ledger, persistent taint store
- `upstream.hpp` - OpenSSL TLS HTTPS client with chunked decoding and circuit breaker
- `mcp.hpp` - JSON-RPC 2.0 MCP handler routed through `Gateway::tool_call()`
- `gateway.hpp` - request/tool pipeline, output scanning, and demo tool fixtures
- `ui.hpp` - embedded HTML/CSS/JS dashboard
- `main.cpp` - POSIX HTTP/1.1 server, bounded worker pool, signal shutdown

## Current limitations

- Upstream completions are non-streaming (no SSE chunk inspection yet).
- Grey-zone semantic judge falls back to offline heuristics when no upstream judge is wired.
- Tools run against hardcoded demo fixtures.
- `policy.json` overrides flat scalar fields; full agent/role/tool definitions remain compiled in `PolicyStore::default_banking()`.
