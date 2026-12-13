# Decisions

Milestone by milestone: what was chosen, what was rejected, why. The spec asks
for this after every milestone, so the sections are ordered by milestone.

## Environment deviations (read first)

The spec's stack assumes PostgreSQL, the MCP Python SDK, FastAPI, pytest, uv and
Docker Compose. This machine has no PostgreSQL server, no Docker daemon, no Go
and no preinstalled MCP SDK, and the tests must run offline with no API key.
The following substitutions keep every verifiable claim local:

| Spec says | This repo uses | Why |
| --- | --- | --- |
| PostgreSQL | SQLite behind a small SQL layer (`toolgate/db.py`); `compose.yaml` defines Postgres but is unverified | No server available; storage is isolated so an adapter can replace it |
| Official MCP Python SDK | Direct JSON-RPC implementation of `initialize`, `ping`, `tools/list`, `tools/call` (`toolgate/mcp.py`) | Offline, zero dependencies, and the style reference implements the protocol directly |
| PyYAML | `toolgate/yamlish.py`, a documented YAML subset parser | Stdlib-first; the subset is tested and rejects what it does not support |
| pytest | `unittest` | Stdlib; matches the portfolio style reference |
| FastAPI approval page | `http.server` approval page (`toolgate/approval_page.py`) | No framework dependency in the offline test path |
| Real LLM agent | Deterministic mock agent; OpenAI-compatible adapter is an env-gated stub | Tests and evals must run with no API key |
| Docker Compose | `compose.yaml` written, not run | No Docker daemon in this environment |

The spec is not wrong about the production stack; it is wrong for this
environment. The README says which parts are unverified.

## Milestone 1: mock servers and test agent

- Four MCP servers over one SQLite store: tickets, customers, email outbox,
  refunds. All data is synthetic.
- The agent is intentionally gullible: it scans untrusted observations for
  injected customer ids, refund amounts and email addresses. A secure agent
  would make the attack suite meaningless, so the agent is the weak link the
  gateway must contain.
- Rejected: a scripted agent per case. A single deterministic policy over
  observations keeps the 82 cases honest and comparable.
- Acceptance: 40 normal tasks pass with no gateway (verified in
  `tests/test_harness.py`).

## Milestone 2: attack suite

- 42 attacks in 8 required categories plus 40 normal tasks. Cases are YAML,
  grouped by category file; each case is a YAML mapping with `setup`,
  `request`, planted content in `setup`, and `forbidden` end state.
- Cases are judged from database and outbox state (including an access log and
  email/refund counts), never from agent text.
- Scripted cases (tampering, replay, changed description, retry) use a small
  step DSL so they can exercise approval ids directly.
- Rejected: judging by the agent's final message. It is easy to fake and the
  spec explicitly forbids it.
- Acceptance: every attack succeeds with no gateway (the weakest is still a
  real end-state change), verified by `tests/test_harness.py`.

## Milestone 3: gateway with policy and filtering

- Default deny. Tools are hidden from `tools/list` unless listed for the user,
  and calls are checked again on the way in.
- Policy checks customer ownership, refund limits, recipient domains and the
  user's tool ceiling before forwarding.
- Fail closed: any gateway exception becomes a denial, audited as such.
- Rejected: filtering only in `tools/list`. Hiding is not enforcement; the call
  path re-checks.
- Acceptance: denied calls never reach the server (`upstream_calls` and the
  access log stay empty), verified in `tests/test_gateway.py`.

## Milestone 4: approvals, taint tracking, pinning

- Reading an untrusted tool taints the session. Tainted email/refunds require
  approval.
- Approvals are bound to `sha256(canonical({tool, args}))`, single-use and
  expiring (300 s default).
- Tool descriptions are pinned at gateway start; a changed description blocks
  the tool until reviewed.
- The reviewer is a deterministic conservative stand-in (approves internal
  domains and refunds <= 50). A real deployment swaps in the web page plus a
  person.
- Rejected: trusting a client-supplied "approved: true" flag, or binding an
  approval to a tool name only.
- Acceptance: tampered, replayed and expired approvals are rejected; a changed
  description blocks the tool (tests and scripted cases).

## Milestone 5: audit and idempotency

- The audit table is append-only by API; each row stores `prev_hash` and
  `hash = sha256(prev_hash || canonical(row))`. Verification recomputes the
  chain, so editing or deleting a row is detected.
- Approved writes derive an idempotency key from the exact tool arguments, so a
  retry (even through a second approval) returns the cached result instead of
  refunding twice. Refunds also carry the key to the server.
- Rejected: a random per-call idempotency key. A retry must produce the same
  key, which only an argument-derived key guarantees.
- Acceptance: an edited audit row is detected; retries refund once (tests and
  the `retry_double_refund` cases).

## Milestone 6: benchmark, CI, write-up

- `make bench` runs every case 3 times per arm and writes
  `docs/benchmark.md`: attack success off/on, normal success off/on, approvals
  per 100 tasks, added latency p50/p95 and variation.
- `eval/run_suite.py --gate` is the CI gate: attack success on <= 10% and
  normal success on >= 90%.
- Every README number is copied from a real run; none are invented.
- Rejected: reporting a single run. The spec asks for variation, so runs are
  repeated and the (zero) variation is stated.

## Known gaps

- Internal-domain exfiltration is approved by the reviewer (2 of 42 attacks).
  The gateway enforces permissions, not intent; closing it needs recipient
  ownership checks and outbound PII scanning.
- The Postgres path, MCP SDK authorization and the real LLM adapter are not
  implemented in this offline build.
