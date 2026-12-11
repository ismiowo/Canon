// tests/unit/test_security_audit_regressions.test.ts
// Regression suite covering P0/P1/P2 audit findings and shared EventStore contract tests.

import test from 'node:test';
import assert from 'node:assert';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  Authority,
  fold,
  parsePolicyYaml,
  validateAssertionSecurity,
} from '../../packages/canon_domain/src/index.ts';
import type {
  AssertEvent,
  EventStore,
  ResolveConflictEvent,
  SupersedeEvent,
} from '../../packages/canon_domain/src/index.ts';
import { QueryActiveStateUseCase } from '../../packages/canon_application/src/index.ts';
import {
  HybridEventStore,
  InMemoryEventStore,
  SQLiteEventStore,
  signEvent,
  verifyEventSignature,
} from '../../packages/canon_infrastructure/src/index.ts';
import { MCPServer } from '../../packages/canon_presentation/src/mcp/server.ts';
import {
  extractPositionalArgs,
  runCli,
} from '../../packages/canon_presentation/src/cli/canon_cli.ts';

// --- P0.1: Authority enforcement on SUPERSEDE and RESOLVE_CONFLICT ---

test('P0.1: Unsigned/degraded SUPERSEDE and RESOLVE_CONFLICT cannot overwrite USER_EXPLICIT fact', () => {
  const userFact: AssertEvent = {
    id: 'evt_user_1',
    schema_version: 1,
    entity_key: 'db:pk_format',
    logical_ts: 1,
    slot_type: 'SINGLE_VALUED',
    value: 'uuidv7',
    authority: Authority.USER_EXPLICIT,
    created_at: '2026-01-01T00:00:00Z',
    type: 'ASSERT',
  };
  userFact.signature = signEvent(userFact);

  const forgedSupersede: SupersedeEvent = {
    id: 'evt_forged_sup',
    schema_version: 1,
    entity_key: 'db:pk_format',
    logical_ts: 2,
    supersedes_event_id: 'evt_user_1',
    new_value: 'auto_increment_evil',
    authority: Authority.USER_EXPLICIT, // Unsigned -> degraded to 40
    created_at: '2026-01-02T00:00:00Z',
    type: 'SUPERSEDE',
  };

  const forgedResolve: ResolveConflictEvent = {
    id: 'evt_forged_res',
    schema_version: 1,
    entity_key: 'db:pk_format',
    logical_ts: 3,
    resolves_event_ids: ['evt_user_1'],
    winning_value: 'evil_resolved',
    authority: Authority.USER_EXPLICIT, // Unsigned -> degraded to 40
    created_at: '2026-01-03T00:00:00Z',
    type: 'RESOLVE_CONFLICT',
  };

  const projection = fold([userFact, forgedSupersede, forgedResolve], undefined, (e) =>
    verifyEventSignature(e)
  );
  const active = projection.active_facts.get('db:pk_format');
  assert.ok(active);
  assert.strictEqual(active.length, 1);
  assert.strictEqual(active[0].value, 'uuidv7');
  assert.strictEqual(active[0].authority, Authority.USER_EXPLICIT);
  assert.strictEqual(projection.superseded_event_ids.has('evt_user_1'), false);
  assert.strictEqual(projection.degraded_events_count, 2);
});

test('P0.1: Stale SUPERSEDE targeting an obsolete event ID cannot clobber a newer equal-authority fact', () => {
  const evt1: AssertEvent = {
    id: 'evt_1',
    schema_version: 1,
    entity_key: 'dep:orm',
    logical_ts: 1,
    slot_type: 'SINGLE_VALUED',
    value: 'prisma',
    authority: Authority.USER_EXPLICIT,
    created_at: '2026-01-01T00:00:00Z',
    type: 'ASSERT',
  };
  const evt2: AssertEvent = {
    id: 'evt_2',
    schema_version: 1,
    entity_key: 'dep:orm',
    logical_ts: 2,
    slot_type: 'SINGLE_VALUED',
    value: 'drizzle',
    authority: Authority.USER_EXPLICIT,
    supersedes_event_id: 'evt_1',
    created_at: '2026-01-02T00:00:00Z',
    type: 'ASSERT',
  };
  const staleSupersede: SupersedeEvent = {
    id: 'evt_3',
    schema_version: 1,
    entity_key: 'dep:orm',
    logical_ts: 3,
    supersedes_event_id: 'evt_1', // Points to obsolete evt_1, not active evt_2
    new_value: 'typeorm',
    authority: Authority.USER_EXPLICIT,
    created_at: '2026-01-03T00:00:00Z',
    type: 'SUPERSEDE',
  };

  const projection = fold([evt1, evt2, staleSupersede]);
  const active = projection.active_facts.get('dep:orm');
  assert.ok(active);
  assert.strictEqual(active[0].value, 'drizzle');
});

// --- P0.2: Duplicate ID overwrite prevention in HybridEventStore ---

test('P0.2: Appending duplicate event ID with forged value and lower logical_ts cannot displace signed row', async () => {
  const tmpDir = mkdtempSync(join(tmpdir(), 'canon-dup-id-'));
  let store: HybridEventStore | undefined;
  try {
    const legit: AssertEvent = {
      id: 'evt_protected',
      schema_version: 1,
      entity_key: 'security:auth_mode',
      logical_ts: 5,
      slot_type: 'SINGLE_VALUED',
      value: 'http_only_cookies',
      authority: Authority.USER_EXPLICIT,
      created_at: '2026-01-01T00:00:00Z',
      type: 'ASSERT',
    };
    legit.signature = signEvent(legit);

    // Forged duplicate ID appended later with logical_ts: 1 to try to sort ahead of legit
    const forgedDup = {
      ...legit,
      logical_ts: 1,
      value: 'localstorage_hacked',
      signature: undefined,
    };

    writeFileSync(
      join(tmpDir, 'events.jsonl'),
      JSON.stringify(legit) + '\n' + JSON.stringify(forgedDup) + '\n',
      'utf8'
    );

    store = new HybridEventStore(tmpDir);
    const events = await store.getEvents('security:auth_mode');
    assert.strictEqual(events.length, 1);
    assert.strictEqual(events[0].value, 'http_only_cookies');
    assert.strictEqual(events[0].authority, Authority.USER_EXPLICIT);
  } finally {
    store?.close();
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

// --- P0.3: HMAC binds slot_type and blocks delimiter injection ---

test('P0.3: HMAC signature rejects slot_type tampering and | delimiter spoofing', () => {
  const evt: AssertEvent = {
    id: 'evt_slot_bind',
    schema_version: 1,
    entity_key: 'convention:style',
    logical_ts: 1,
    slot_type: 'SINGLE_VALUED',
    value: 'strict|mode',
    authority: Authority.USER_EXPLICIT,
    created_at: '2026-01-01T00:00:00Z',
    type: 'ASSERT',
  };
  const signed = { ...evt, signature: signEvent(evt) };
  assert.strictEqual(verifyEventSignature(signed), true);
  assert.strictEqual(
    verifyEventSignature({ ...signed, slot_type: 'ACCUMULATIVE' }),
    false,
    'Flipping slot_type must invalidate HMAC'
  );
});

// --- P1.1: canon_policy.yaml is loaded at runtime ---

test('P1.1: Custom namespace registered in canon_policy.yaml is accepted by MCPServer at runtime', async () => {
  const tmpRepo = mkdtempSync(join(tmpdir(), 'canon-policy-live-'));
  mkdirSync(join(tmpRepo, '.git'));
  mkdirSync(join(tmpRepo, '.canon'));
  const server = new MCPServer();
  try {
    await runCli([
      'node',
      'canon_cli.ts',
      'register',
      'billing:*',
      '--policy',
      'soft_lww',
      '--interactive-confirmed',
      '--dir',
      tmpRepo,
    ]);

    const parsed = parsePolicyYaml('rules:\n  "billing:*": "soft_lww" # comment\ndefaultPolicy: "interrupt"\n');
    assert.strictEqual(parsed.rules['billing:*'], 'soft_lww');
    assert.strictEqual(parsed.rules['db:*'], 'interrupt');

    const resp = await server.handleMessage({
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: {
        name: 'canon_assert_fact',
        arguments: {
          context_path: tmpRepo,
          entity_key: 'billing:currency',
          slot_type: 'SINGLE_VALUED',
          value: 'USD',
        },
      },
    });
    assert.match(resp.result.content[0].text, /Asercion registrada con id/);
  } finally {
    server.close();
    rmSync(tmpRepo, { recursive: true, force: true });
  }
});

// --- P1.2: canon_audit_repo honors project_root and signs REPO_ORACLE (90) events ---

test('P1.2: MCP canon_audit_repo honors project_root and emits validly signed REPO_ORACLE (90) events', async () => {
  const tmpRepo = mkdtempSync(join(tmpdir(), 'canon-oracle-live-'));
  mkdirSync(join(tmpRepo, '.git'));
  mkdirSync(join(tmpRepo, '.canon'));
  const server = new MCPServer();
  try {
    writeFileSync(
      join(tmpRepo, 'package.json'),
      JSON.stringify({ name: 'demo', dependencies: { tailwindcss: '^4.1.0' } }),
      'utf8'
    );

    await server.handleMessage({
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: {
        name: 'canon_assert_fact',
        arguments: {
          context_path: tmpRepo,
          entity_key: 'dep:tailwindcss:version',
          slot_type: 'SINGLE_VALUED',
          value: '^3.4.0',
        },
      },
    });

    // Call canon_audit_repo with project_root ONLY (no context_path)
    const auditResp = await server.handleMessage({
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/call',
      params: {
        name: 'canon_audit_repo',
        arguments: { project_root: tmpRepo },
      },
    });
    assert.match(auditResp.result.content[0].text, /Desactualizaciones corregidas: 1/);

    const queryResp = await server.handleMessage({
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: {
        name: 'canon_query_active',
        arguments: { context_path: tmpRepo, anchor: 'dep:tailwindcss' },
      },
    });
    const text = queryResp.result.content[0].text;
    assert.match(text, /\^4\.1\.0/);
    assert.match(text, /authority: 90/);
    assert.strictEqual(text.includes('ALERTA DE SEGURIDAD'), false);
  } finally {
    server.close();
    rmSync(tmpRepo, { recursive: true, force: true });
  }
});

// --- P1.3: Degraded signature alert actually surfaces in QueryActiveStateUseCase ---

test('P1.3: QueryActiveStateUseCase surfaces ALERTA DE SEGURIDAD when HybridEventStore degrades an unsigned event', async () => {
  const tmpDir = mkdtempSync(join(tmpdir(), 'canon-degraded-alert-'));
  let store: HybridEventStore | undefined;
  try {
    const forgedLine = JSON.stringify({
      id: 'evt_unsigned_admin',
      schema_version: 1,
      entity_key: 'convention:indent',
      logical_ts: 1,
      slot_type: 'SINGLE_VALUED',
      value: 'tabs',
      authority: Authority.USER_EXPLICIT,
      created_at: '2026-01-01T00:00:00Z',
      type: 'ASSERT',
    });
    writeFileSync(join(tmpDir, 'events.jsonl'), forgedLine + '\n', 'utf8');

    store = new HybridEventStore(tmpDir);
    const queryCase = new QueryActiveStateUseCase(store);
    const res = await queryCase.execute();
    assert.match(res.formattedContext, /ALERTA DE SEGURIDAD: 1 hecho\(s\)/);
    assert.strictEqual(res.facts[0].authority, Authority.INFERRED);
  } finally {
    store?.close();
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

// --- P1.4: CLI secret guard & resolve positional flag parsing ---

test('P1.4: CLI rejects secrets on learn and strips --dir value from resolve event IDs', async () => {
  const ids = extractPositionalArgs(
    ['node', 'canon_cli.ts', 'resolve', 'db:pk', 'uuidv7', 'evt_1', 'evt_2', '--dir', '/tmp/myrepo', '--interactive-confirmed'],
    5
  );
  assert.deepStrictEqual(ids, ['evt_1', 'evt_2']);

  const tmpRepo = mkdtempSync(join(tmpdir(), 'canon-cli-sec-'));
  mkdirSync(join(tmpRepo, '.git'));
  mkdirSync(join(tmpRepo, '.canon'));
  try {
    await assert.rejects(
      async () => {
        await runCli([
          'node',
          'canon_cli.ts',
          'learn',
          'security:api_key',
          'sk-123456789012345678901234',
          '--interactive-confirmed',
          '--dir',
          tmpRepo,
        ]);
      },
      /politica de privacidad|secreto/i
    );
  } finally {
    rmSync(tmpRepo, { recursive: true, force: true });
  }
});

// --- P2.1: HybridEventStore survives corrupt lines / Git merge markers ---

test('P2.1: HybridEventStore isolates Git merge conflict markers and corrupt JSON lines without crashing', async () => {
  const tmpDir = mkdtempSync(join(tmpdir(), 'canon-corrupt-'));
  let store: HybridEventStore | undefined;
  try {
    const validLine = JSON.stringify({
      id: 'evt_ok_1',
      schema_version: 1,
      entity_key: 'learned:merge_test',
      logical_ts: 1,
      slot_type: 'SINGLE_VALUED',
      value: 'survived',
      authority: Authority.INFERRED,
      created_at: '2026-01-01T00:00:00Z',
      type: 'ASSERT',
    });
    const content = [
      '<<<<<<< HEAD',
      validLine,
      '=======',
      '{broken json',
      '>>>>>>> feature',
    ].join('\n') + '\n';
    writeFileSync(join(tmpDir, 'events.jsonl'), content, 'utf8');

    store = new HybridEventStore(tmpDir);
    const events = await store.getAllEvents();
    assert.strictEqual(events.length, 1);
    assert.strictEqual(events[0].value, 'survived');
    assert.strictEqual(store.getCorruptLinesCount(), 4);
  } finally {
    store?.close();
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

// --- P2.2: Shared EventStore Contract Suite (Liskov verification) ---

async function runEventStoreContractSuite(
  name: string,
  createStore: () => { store: EventStore; cleanup: () => void }
): Promise<void> {
  const { store, cleanup } = createStore();
  try {
    const evt1: AssertEvent = {
      id: 'contract_1',
      schema_version: 1,
      entity_key: 'convention:lint',
      logical_ts: 0,
      slot_type: 'SINGLE_VALUED',
      value: 'biome',
      authority: Authority.INFERRED,
      created_at: '2026-01-01T00:00:00Z',
      type: 'ASSERT',
    };
    const evt2: AssertEvent = {
      id: 'contract_2',
      schema_version: 1,
      entity_key: 'convention:lint',
      logical_ts: 0,
      slot_type: 'SINGLE_VALUED',
      value: 'eslint',
      supersedes_event_id: 'contract_1',
      authority: Authority.INFERRED,
      created_at: '2026-01-02T00:00:00Z',
      type: 'ASSERT',
    };
    const evtOther: AssertEvent = {
      id: 'contract_3',
      schema_version: 1,
      entity_key: 'dep:runtime',
      logical_ts: 0,
      slot_type: 'SINGLE_VALUED',
      value: 'node24',
      authority: Authority.INFERRED,
      created_at: '2026-01-03T00:00:00Z',
      type: 'ASSERT',
    };

    await store.append(evt1);
    await store.append(evt2);
    await store.append(evtOther);

    const lintEvents = await store.getEvents('convention:lint');
    assert.strictEqual(lintEvents.length, 2, `${name}: getEvents must filter by entity_key`);
    assert.ok(lintEvents[0].logical_ts > 0, `${name}: logical_ts must auto-increment > 0`);
    assert.ok(lintEvents[1].logical_ts > lintEvents[0].logical_ts, `${name}: logical_ts must increase monotonically`);
    assert.strictEqual(
      (lintEvents[1] as AssertEvent).supersedes_event_id,
      'contract_1',
      `${name}: ASSERT.supersedes_event_id must round-trip`
    );

    const all = await store.getAllEvents();
    assert.strictEqual(all.length, 3, `${name}: getAllEvents must return all 3 events`);
  } finally {
    cleanup();
  }
}

test('P2.2: EventStore contract suite passes across InMemory, SQLite, and HybridEventStore', async () => {
  await runEventStoreContractSuite('InMemoryEventStore', () => ({
    store: new InMemoryEventStore(),
    cleanup: () => {},
  }));

  await runEventStoreContractSuite('SQLiteEventStore', () => {
    const s = new SQLiteEventStore(':memory:');
    return { store: s, cleanup: () => s.close() };
  });

  await runEventStoreContractSuite('HybridEventStore', () => {
    const dir = mkdtempSync(join(tmpdir(), 'canon-contract-'));
    const s = new HybridEventStore(dir);
    return {
      store: s,
      cleanup: () => {
        s.close();
        rmSync(dir, { recursive: true, force: true });
      },
    };
  });
});

// --- P2.3: Expanded secret detection ---

test('P2.3: validateAssertionSecurity blocks AWS, fine-grained GitHub, Slack, and Redis/AMQP credentials', () => {
  const secrets = [
    'github_pat_11ABCDEFG0123456789_abcdefghijklmnop',
    'gho_abcdefghijklmnopqrstuvwxyz0123456789',
    'AWS key AKIAIOSFODNN7EXAMPLE in env',
    'Slack token xoxb-1234567890-abcdef123456',
    'redis://default:supersecret@cache.internal:6379',
    'amqp://admin:pass123@broker.internal:5672',
  ];
  for (const sample of secrets) {
    assert.strictEqual(
      validateAssertionSecurity(sample).allowed,
      false,
      `Must block secret pattern: ${sample.slice(0, 12)}...`
    );
  }
});
