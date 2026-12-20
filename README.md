# sealdesk

HTTP/1.1 security gateway for LLM prompts and tool calls, written in C++20. Links only OpenSSL (`libcrypto`) and `pthread`.

## Build

Requires CMake 3.20+, a C++20 compiler, and OpenSSL 3.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
```

## Run

```sh
export SEALDESK_HMAC_KEY="change-this-to-a-long-secret-key"
./build/sealdesk
```

Open `http://127.0.0.1:8081` for the local UI.

Environment variables:

- `SEALDESK_HMAC_KEY` - HMAC key for the audit chain and HS256 demo JWTs (min 16 bytes; generates an ephemeral key if unset, which will fail verification on restart if `data/audit.jsonl` already exists)
- `SEALDESK_DATA_DIR` - directory for `audit.jsonl`, `audit.head`, and `approvals.jsonl` (default: `data`)
- `SEALDESK_PORT` - listen port on `127.0.0.1` (default: `8081`)
- `SEALDESK_WORKERS` - worker thread count, 1..64 (default: `8`)

## Routes

- `GET /` - local dashboard
- `GET /health` - liveness and audit chain check
- `GET /api/policy` - active policy version, hash, and kill switch state
- `GET /api/audit/verify` - full HMAC chain verification
- `GET /api/audit/tail` - last 30 audit records
- `GET /api/approvals` - pending and historical approval records
- `POST /api/sso/token` - issue a demo HS256 JWT for a directory user (`u-104`, `u-209`, `u-317`, `u-402`)
- `POST /api/approvals/decide` - approve or deny (`{"id":"...","approve":true}`)
- `POST /api/kill-switch` - stop or resume an agent (`{"agent_id":"...","stopped":true}`)
- `POST /v1/chat/completions` - guarded prompt endpoint
- `POST /v1/tools/call` - guarded tool execution endpoint

## Tests and benchmark

```sh
./build/test_sealdesk
./build/bench_sealdesk
```

Latest Release run on Linux (5,000 mixed `Gateway::inspect()` calls):

- tests: `passed=43 failed=0`
- throughput: `32365 req/s`
- latency: `p50=35.9 us`, `p95=60.2 us`, `p99=103.9 us`
- max RSS: `7.5 MB`

## Layout

- `models.hpp` - core types, transparent string hash helpers, masking
- `policy.hpp` - policy structs, SHA-256 hash/key matching, snapshot store
- `audit.hpp` - append-only HMAC-SHA256 hash chain with strict canonical parser
- `identity.hpp` - JWT parsing/verification (HS256, RS256 JWK) and RBAC resolution
- `guardrails.hpp` - linear-time PII/secret/base64 scanners, checksums, typo-tolerant injection checks
- `governance.hpp` - four-eyes approvals (`approvals.jsonl` replay), loop guard, sliding-window ledger, taint store
- `gateway.hpp` - request/tool pipeline and mock tool runner
- `ui.hpp` - embedded HTML/CSS/JS dashboard
- `main.cpp` - POSIX HTTP/1.1 server, bounded worker pool, signal shutdown

## Current limitations

- Chat upstream is mocked (no OpenRouter/OpenAI HTTPS client or SSE streaming yet).
- Tools run against hardcoded demo fixtures.
- Policy is compiled in (`PolicyStore::default_banking()`); there is no file loader yet.
- `Ledger` and `TaintStore` stay in memory and reset on restart.
