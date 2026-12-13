# Canon

> **Event-sourced, Git-mergeable truth-maintenance memory for AI coding agents.**  
> Deterministic projection `(Event[], Policy) -> ActiveState` with an HMAC authority boundary — zero vector-similarity guesswork.

---

## Why Canon Exists

Naive agent memory (`MEMORY.md` dumps or vector RAG over chat logs) breaks in three predictable ways:

1. **Silent staleness:** an agent remembers `"we use Jest"` three months after you migrated `package.json` to `node:test`.
2. **Unresolved contradictions:** one session writes `branch_naming = "feature/*"` and another writes `branch_naming = "feat/*"`, leaving future prompts flipping a coin.
3. **Prompt-injection & file-tampering poisoning:** an untrusted prompt tricks the agent into overwriting a human-confirmed convention or sneaking a synonym key into memory.

### Concrete Example

```text
1. Human pins an authoritative convention via CLI (authority = 100, HMAC-signed):
   $ npm run canon learn convention:git:branch_naming "feat/*"

2. Later, an AI agent tries to overwrite it via MCP (authority <= 40) or hand-edits events.jsonl:
   - Missing or invalid HMAC signature -> automatically downgraded to INFERRED (40).
   - Cannot override USER_EXPLICIT (100) or CODE_VERIFIED (80).
   - Attempting to invent a sibling synonym key (e.g. convention:git:branch_format) is blocked.

3. When two equal-authority assertions conflict, Canon opens a bounded dispute instead of
   silently picking the latest line — and only a human can settle it via `npm run canon resolve`.
```

---

## Architecture

Canon is structured as a 4-package npm workspace with strict inward dependencies (`domain` has zero external dependencies and zero I/O):

```text
canon/
├── packages/
│   ├── canon_domain/                 # Pure core (0 external deps, 0 I/O)
│   │   └── src/
│   │       ├── models.ts             # Immutable events, active facts, conflict states
│   │       ├── policy.ts             # Namespace damping rules & subsystem extraction
│   │       ├── fold.ts               # Pure deterministic reducer: (Event[], Policy) -> Projection
│   │       ├── security.ts           # Secret/credential redaction & input sanitizer
│   │       └── ports/
│   │           └── event_store.ts    # Storage port contract (withLock, appendUnlocked)
│   │
│   ├── canon_application/            # Use cases & mechanical repo oracle
│   │   └── src/
│   │       ├── use_cases/
│   │       │   ├── assert_fact.ts          # Fail-closed validation & dispute quotas
│   │       │   ├── query_active_state.ts   # Active state query & LLM prompt formatter
│   │       │   └── resolve_conflict.ts     # Explicit human conflict arbitration
│   │       ├── oracle/
│   │       │   └── repo_oracle.ts          # Verifies facts against package.json
│   │       └── resolver/
│   │           └── path_resolver.ts        # Monorepo isolation bounded at .git root
│   │
│   ├── canon_infrastructure/         # Storage, HMAC signing & resilience adapters
│   │   └── src/
│   │       ├── storage/
│   │       │   ├── in_memory.ts            # In-memory fake for fast contract/unit tests
│   │       │   ├── sqlite_store.ts         # Native SQLite adapter (node:sqlite)
│   │       │   └── hybrid_store.ts         # Append-only events.jsonl + SQLite cache + FS mutex
│   │       ├── crypto/
│   │       │   └── signer.ts               # Field-by-field HMAC-SHA256 signing (USER_EXPLICIT)
│   │       └── resilience/
│   │           └── circuit_breaker.ts      # Closed / Open / HalfOpen storage failover
│   │
│   └── canon_presentation/           # Driving adapters (CLI + MCP)
│       └── src/
│           ├── cli/
│           │   └── canon_cli.ts            # Trusted human CLI (learn, resolve, register)
│           ├── concurrency/
│           │   └── bounded_queue.ts        # Backpressure queue (cap: 50 tasks, 4 workers -> 429)
│           └── mcp/
│               └── server.ts               # Native stdio JSON-RPC 2.0 MCP server
│
├── scripts/                          # Complexity, coupling & audit scripts
└── tests/                            # Automated unit, concurrency & staleness benchmark suite (34 tests)
```

---

## Threat Model & Security Boundaries

### What Canon Enforces

1. **Authority invariant:** No sequence of MCP calls (`assert`, `supersede`) can overwrite a fact with authority `> 40` (`USER_EXPLICIT = 100` or `CODE_VERIFIED = 80`). `resolve_conflict` is intentionally **not exposed over MCP** — only the human CLI can settle disputes.
2. **Cryptographic integrity against prompt injection & raw file edits:**
   - Manually appending `"authority": 100` to `events.jsonl` without a valid HMAC signature is automatically downgraded to `40 (INFERRED)` during fold.
   - Signatures cover every security-relevant field: `schema_version`, `id`, `entity_key`, `logical_ts`, `authority`, `type`, `value`, `supersedes_event_id`, `resolves_event_ids`, and `created_at`.
   - **Replay & resurrection defense:** duplicate event IDs are deduplicated before fold and in SQLite; moving an old signed line to the end of the log cannot resurrect a superseded fact.
3. **Path traversal & SQLite URI defense:** strict `path.relative` validation, null-byte (`\0`) rejection, extension allowlist (`.lock`, `.jsonl`, `.db`), and rejection of `file:...?mode=...` connection strings.
4. **Lexical bifurcation guard:** once a subsystem has registered leaf keys (e.g. `convention:git:branch_naming`), agents (`authority <= 40`) cannot invent synonym keys under the same subsystem.
5. **Dispute spam caps:** max **1 open dispute per key** and **5 concurrent open disputes** total.

### What Canon Does NOT Protect Against (Explicit Trust Boundary)

> [!WARNING]
> Canon protects against **LLM mistakes, hallucinations, prompt injections, and unauthorized MCP/file edits** — **not** against an agent running with unrestricted shell execution in your own OS user account.
>
> - The signing key lives at `~/.canon/secret.key`. Any agent granted auto-approved terminal execution can read `~/.canon/secret.key` or invoke Node directly.
> - `isTTY` checks guard against unattended scripts, but IDE pseudo-terminals (PTYs) can emulate an interactive TTY.
> - OS-level isolation against a malicious local process requires running the agent inside a container or sandbox.

---

## Concurrency & Resilience

- **Cross-process file locking:** tested with concurrent `child_process.fork` workers racing on `events.jsonl` using atomic `mkdirSync` mutexes.
- **Stale lock recovery:** locks older than 5 seconds (e.g. after an IDE/MCP crash) are automatically reclaimed without manual cleanup.
- **Circuit breaker failover:** opens after 3 consecutive storage I/O failures and falls back deterministically.
- **Bounded task queue:** caps in-flight MCP work at 50 queued tasks / 4 concurrent workers, returning immediate 429 backpressure instead of unbounded memory growth.
- **Cooperative cancellation:** propagates `AbortSignal` through use cases and adapters.

---

## MCP Setup (Antigravity / Compatible Clients)

Add Canon to your `mcp_config.json` (pairs cleanly with [usury](https://github.com/ismiowo/usury) for closed-loop debt verification):

```json
{
  "mcpServers": {
    "canon": {
      "command": "node",
      "args": [
        "--experimental-strip-types",
        "<path-to-canon>/packages/canon_presentation/src/mcp/server.ts"
      ]
    }
  }
}
```

Replace `<path-to-canon>` with your local clone path (e.g. `C:\Users\<user>\Repos\Canon` on Windows or `/home/<user>/Canon` on Linux/macOS).

---

## Human CLI Usage

```bash
# Record a signed high-authority fact (USER_EXPLICIT = 100)
npm run canon learn convention:git:branch_naming "feat/*"

# Resolve an open dispute by selecting the winning value and disputed event IDs
npm run canon resolve convention:git:branch_naming "feat/*" evt_123 evt_456

# Register a new namespace policy in canon_policy.yaml
npm run canon register "infra:*" --policy interrupt
```

---

## Testing & Verification Scripts

Requires Node.js with `--experimental-strip-types` and `node:sqlite`.

```bash
# Run unit tests, cross-process lock tests, and staleness benchmarks (34 tests)
npm test

# Generate LCOV coverage report
npm run test:coverage

# Run all local static architecture & complexity checks
npm run audit
```

Individual check scripts included in `package.json`:
- `npm run lint:complexity` — enforces function cyclomatic complexity (`CC <= 5`) and maintainability thresholds (`MI >= 75`) across `packages/`.
- `npm run audit:metrics` — checks package-level coupling & distance from main sequence (`D < 0.70`).
- `npm run audit:sqale` — runs the repository's internal SQALE/complexity script (`scripts/sqale_audit.ts`).

---

## License

MIT
