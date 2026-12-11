// packages/canon_infrastructure/src/storage/hybrid_store.ts
// Almacenamiento hibrido de alta concurrencia y resiliencia:
// 1. events.jsonl: FUENTE DE VERDAD inmutable versionable en Git (append-only de texto plano).
// 2. cache.db: Proyeccion SQLite local efimera (ignorada en Git), invalidada por hash SHA-256.
// 3. Mutex atomico en filesystem con recuperacion automatica de stale locks huerfanos.
// 4. Soporte de AbortSignal para corte de transacciones (Seccion 5.4).
// Complejidad ciclomatica <= 5 por funcion garantizada.

import {
  existsSync,
  mkdirSync,
  readFileSync,
  appendFileSync,
  rmdirSync,
  statSync,
} from 'node:fs';
import { resolve, basename, dirname, relative, normalize } from 'node:path';
import { createHash } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import type { MemoryEvent, ConflictState, EventStore, PolicyConfig } from '../../../canon_domain/src/index.ts';
import { fold, deduplicateEvents, sortEvents, DEFAULT_POLICY_CONFIG } from '../../../canon_domain/src/index.ts';
import { verifyEventSignature } from '../crypto/signer.ts';

export function isInvalidChildName(name: string): boolean {
  if (!name || name === '.' || name === '..') return true;
  return !/^[a-zA-Z0-9_\-\.]+$/.test(name);
}

// Sanitizador defensivo contra Path Traversal y Connection String Injection
export function assertSafeChildPath(baseDir: string, expectedFileName: string): string {
  if (isInvalidChildName(expectedFileName)) {
    throw new Error(`Path traversal: invalid child filename: ${expectedFileName}`);
  }
  const safeBase = resolve(baseDir);
  if (safeBase.includes('\0')) {
    throw new Error('Path traversal: null byte detected in base directory');
  }
  const safeChild = resolve(safeBase, expectedFileName);
  const rel = relative(safeBase, safeChild);
  if (rel !== expectedFileName) {
    throw new Error(`Path traversal: child path escapes base directory: ${expectedFileName}`);
  }
  return safeChild;
}

export function assertNoNullByte(path: string, label: string): void {
  if (!path || path.includes('\0')) {
    throw new Error(`Path traversal: null byte detected or empty ${label} path`);
  }
}

export function validateCanonDirPath(rawCanonDir: string): string {
  assertNoNullByte(rawCanonDir, 'directory');
  const safeDir = resolve(normalize(rawCanonDir));
  const parentDir = dirname(safeDir);
  const dirName = basename(safeDir);
  if (relative(parentDir, safeDir) !== dirName) {
    throw new Error('Path traversal: invalid directory path');
  }
  return safeDir;
}

export function isInvalidLockBase(base: string): boolean {
  if (!base.endsWith('.lock')) return true;
  return isInvalidChildName(base);
}

export function validateLockPath(rawLockPath: string): string {
  assertNoNullByte(rawLockPath, 'lock');
  const safeLock = resolve(normalize(rawLockPath));
  const base = basename(safeLock);
  if (isInvalidLockBase(base)) {
    throw new Error('Path traversal: lock path must be a valid .lock file');
  }
  if (relative(dirname(safeLock), safeLock) !== base) {
    throw new Error('Path traversal: lock path escapes parent directory');
  }
  return safeLock;
}

export function cleanupStaleLockIfExpired(rawLockPath: string): boolean {
  try {
    const safeLockPath = validateLockPath(rawLockPath);
    const s = statSync(safeLockPath);
    if (Date.now() - s.mtimeMs > 5000) {
      rmdirSync(safeLockPath);
      return true;
    }
  } catch {}
  return false;
}

export function tryCreateLockDirectory(rawLockPath: string): (() => void) | null {
  try {
    const safeLockPath = validateLockPath(rawLockPath);
    mkdirSync(safeLockPath);
    return () => {
      try {
        rmdirSync(safeLockPath);
      } catch {}
    };
  } catch {
    return null;
  }
}

export function isDisallowedDatabaseUri(path: string): boolean {
  if (!path.endsWith('.db')) return true;
  return path.startsWith('file:') || path.includes('?');
}

export function validateDatabasePath(rawPath: string): string {
  assertNoNullByte(rawPath, 'database');
  if (rawPath === ':memory:') return ':memory:';
  if (isDisallowedDatabaseUri(rawPath)) {
    throw new Error('Invalid database path: URI parameters and non-db paths are rejected to prevent connection string injection');
  }
  const safePath = resolve(normalize(rawPath));
  const base = basename(safePath);
  if (relative(dirname(safePath), safePath) !== base) {
    throw new Error('Path traversal: database path escapes parent directory');
  }
  return safePath;
}

export function extractCacheRowParams(evt: MemoryEvent): {
  slotType: string | null;
  value: string;
  supersedesId: string | null;
  resolvesIds: string | null;
  effectiveAuthority: number;
  signatureDegraded: boolean;
} {
  const slotType = evt.type === 'ASSERT' ? evt.slot_type : null;
  const value = evt.type === 'SUPERSEDE' ? evt.new_value : evt.type === 'RESOLVE_CONFLICT' ? evt.winning_value : evt.value;
  const supersedesId = (evt.type === 'SUPERSEDE' || evt.type === 'ASSERT') ? evt.supersedes_event_id ?? null : null;
  const resolvesIds = evt.type === 'RESOLVE_CONFLICT' ? JSON.stringify(evt.resolves_event_ids) : null;

  const signatureDegraded = evt.authority > 40 && !verifyEventSignature(evt);
  const effectiveAuthority = signatureDegraded ? 40 : evt.authority;

  return { slotType, value, supersedesId, resolvesIds, effectiveAuthority, signatureDegraded };
}

export function tryParseEventLine(line: string): MemoryEvent | null {
  try {
    const parsed = JSON.parse(line);
    if (!parsed || typeof parsed.id !== 'string' || typeof parsed.entity_key !== 'string') {
      return null;
    }
    return parsed as MemoryEvent;
  } catch {
    return null;
  }
}

export class HybridEventStore implements EventStore {
  private readonly canonDir: string;
  private readonly jsonlPath: string;
  private readonly lockPath: string;
  private readonly db: DatabaseSync;
  private readonly policy: PolicyConfig;
  private corruptLinesCount: number = 0;

  constructor(canonDir: string, policy: PolicyConfig = DEFAULT_POLICY_CONFIG) {
    const safeCanonDir = validateCanonDirPath(canonDir);
    this.canonDir = safeCanonDir;
    this.policy = policy;
    this.jsonlPath = assertSafeChildPath(safeCanonDir, 'events.jsonl');
    this.lockPath = assertSafeChildPath(safeCanonDir, 'events.jsonl.lock');
    const dbPath = validateDatabasePath(assertSafeChildPath(safeCanonDir, 'cache.db'));

    if (!existsSync(safeCanonDir)) {
      mkdirSync(safeCanonDir, { recursive: true });
    }

    this.db = new DatabaseSync(dbPath);
    try {
      this.db.exec(`PRAGMA busy_timeout = 5000;`);
    } catch {}
    this.initCacheSchema();
    this.syncCache();
  }

  getCorruptLinesCount(): number {
    return this.corruptLinesCount;
  }

  private tryInitSchemaStep(): boolean {
    try {
      this.db.exec(`
        PRAGMA busy_timeout = 5000;
        PRAGMA journal_mode = WAL;
        CREATE TABLE IF NOT EXISTS cache_meta (
          key TEXT PRIMARY KEY,
          value TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS memory_events (
          id TEXT PRIMARY KEY,
          schema_version INTEGER NOT NULL DEFAULT 1,
          entity_key TEXT NOT NULL,
          logical_ts INTEGER NOT NULL,
          event_type TEXT NOT NULL,
          slot_type TEXT,
          value TEXT NOT NULL,
          authority INTEGER NOT NULL,
          signature TEXT,
          signature_degraded INTEGER NOT NULL DEFAULT 0,
          supersedes_event_id TEXT,
          resolves_event_ids TEXT,
          source_session_id TEXT,
          created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_events_key ON memory_events(entity_key);
        CREATE INDEX IF NOT EXISTS idx_events_ts ON memory_events(logical_ts);
      `);
      return true;
    } catch (err: any) {
      if (err.message?.includes('locked') || err.message?.includes('busy')) {
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 50);
        return false;
      }
      throw err;
    }
  }

  private applyCacheMigrations(): void {
    const migrations = [
      `ALTER TABLE memory_events ADD COLUMN schema_version INTEGER NOT NULL DEFAULT 1;`,
      `ALTER TABLE memory_events ADD COLUMN signature TEXT;`,
      `ALTER TABLE memory_events ADD COLUMN signature_degraded INTEGER NOT NULL DEFAULT 0;`,
    ];
    for (const sql of migrations) {
      try {
        this.db.exec(sql);
      } catch {}
    }
  }

  private initCacheSchema(): void {
    let retries = 5;
    while (retries > 0) {
      if (this.tryInitSchemaStep()) break;
      retries--;
    }
    this.applyCacheMigrations();
  }

  syncCache(): { reloaded: boolean; conflicts: ConflictState[] } {
    if (!existsSync(this.jsonlPath)) {
      return { reloaded: false, conflicts: [] };
    }

    const fileContent = readFileSync(this.jsonlPath);
    const currentHash = createHash('sha256').update(fileContent).digest('hex');

    const metaStmt = this.db.prepare(`SELECT value FROM cache_meta WHERE key = 'source_sha256'`);
    const metaRow = metaStmt.get() as { value: string } | undefined;

    if (metaRow && metaRow.value === currentHash) {
      return { reloaded: false, conflicts: [] };
    }

    // Deduplicate in disk append order BEFORE sorting so a forged duplicate ID appended later
    // with a lower logical_ts can never displace the original signed event.
    const uniqueEvents = deduplicateEvents(this.readEventsFromDisk());
    const events = sortEvents(uniqueEvents);

    this.rebuildCacheDb(events, currentHash);

    const projection = fold(events, this.policy, (e) => verifyEventSignature(e));
    return { reloaded: true, conflicts: Array.from(projection.conflicts.values()) };
  }

  private insertCacheRows(events: MemoryEvent[]): void {
    const insertStmt = this.db.prepare(`
      INSERT OR IGNORE INTO memory_events (
        id, schema_version, entity_key, logical_ts, event_type, slot_type, value, authority,
        signature, signature_degraded, supersedes_event_id, resolves_event_ids, source_session_id, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    for (const evt of events) {
      const p = extractCacheRowParams(evt);
      insertStmt.run(
        evt.id,
        evt.schema_version ?? 1,
        evt.entity_key,
        evt.logical_ts ?? 0,
        evt.type,
        p.slotType,
        p.value,
        p.effectiveAuthority,
        evt.signature ?? null,
        p.signatureDegraded ? 1 : 0,
        p.supersedesId,
        p.resolvesIds,
        evt.source_session_id ?? null,
        evt.created_at
      );
    }
  }

  private rebuildCacheDb(events: MemoryEvent[], currentHash: string): void {
    this.db.exec('BEGIN IMMEDIATE;');
    try {
      this.db.exec(`DELETE FROM memory_events;`);
      this.insertCacheRows(events);
      const updateMetaStmt = this.db.prepare(`
        INSERT INTO cache_meta (key, value) VALUES ('source_sha256', ?)
        ON CONFLICT(key) DO UPDATE SET value = excluded.value
      `);
      updateMetaStmt.run(currentHash);
      this.db.exec('COMMIT;');
    } catch (err) {
      try {
        this.db.exec('ROLLBACK;');
      } catch {}
      throw err;
    }
  }

  async withLock<T>(action: () => Promise<T>, signal?: AbortSignal): Promise<T> {
    if (signal?.aborted) throw new Error('Operación cancelada por AbortSignal');
    const releaseLock = await this.acquireLock(20, 25, signal);
    try {
      return await action();
    } finally {
      releaseLock();
    }
  }

  appendUnlocked(event: MemoryEvent): void {
    const diskEvents = this.readEventsFromDisk();
    if (!event.logical_ts || event.logical_ts === 0) {
      const currentMaxTs = diskEvents.reduce((max, e) => Math.max(max, e.logical_ts ?? 0), 0);
      event.logical_ts = currentMaxTs + 1;
    }
    event.schema_version = event.schema_version ?? 1;

    const line = JSON.stringify(event) + '\n';
    appendFileSync(this.jsonlPath, line, 'utf8');

    this.syncCache();
  }

  async append(event: MemoryEvent, signal?: AbortSignal): Promise<void> {
    if (signal?.aborted) throw new Error('Operación cancelada por AbortSignal');
    await this.withLock(async () => {
      this.appendUnlocked(event);
    }, signal);
  }

  async getEvents(entityKey: string, signal?: AbortSignal): Promise<MemoryEvent[]> {
    if (signal?.aborted) throw new Error('Operación cancelada por AbortSignal');
    this.syncCache();
    const stmt = this.db.prepare(`
      SELECT * FROM memory_events WHERE entity_key = ? ORDER BY logical_ts ASC
    `);
    const rows = stmt.all(entityKey) as any[];
    return rows.map((r) => this.mapRowToEvent(r));
  }

  async getAllEvents(signal?: AbortSignal): Promise<MemoryEvent[]> {
    if (signal?.aborted) throw new Error('Operación cancelada por AbortSignal');
    this.syncCache();
    const stmt = this.db.prepare(`
      SELECT * FROM memory_events ORDER BY logical_ts ASC
    `);
    const rows = stmt.all() as any[];
    return rows.map((r) => this.mapRowToEvent(r));
  }

  close(): void {
    this.db.close();
  }

  private readEventsFromDisk(): MemoryEvent[] {
    if (!existsSync(this.jsonlPath)) {
      this.corruptLinesCount = 0;
      return [];
    }
    const content = readFileSync(this.jsonlPath, 'utf8');
    const lines = content.split('\n').filter((l) => l.trim().length > 0);
    const parsed: MemoryEvent[] = [];
    let corrupt = 0;
    for (const line of lines) {
      const evt = tryParseEventLine(line);
      if (evt) {
        parsed.push(evt);
      } else {
        corrupt++;
      }
    }
    this.corruptLinesCount = corrupt;
    return parsed;
  }

  private async acquireLock(
    maxRetries: number = 20,
    delayMs: number = 25,
    signal?: AbortSignal
  ): Promise<() => void> {
    for (let i = 0; i < maxRetries; i++) {
      if (signal?.aborted) throw new Error('Operación cancelada por AbortSignal');
      const release = tryCreateLockDirectory(this.lockPath);
      if (release) return release;
      if (cleanupStaleLockIfExpired(this.lockPath)) continue;
      await new Promise((res) => setTimeout(res, delayMs + (i % 5) * 5));
    }
    throw new Error(`Timeout al adquirir lock en ${this.lockPath}`);
  }

  private mapRowToEvent(row: any): MemoryEvent {
    const base = {
      id: row.id,
      schema_version: row.schema_version ?? 1,
      entity_key: row.entity_key,
      logical_ts: row.logical_ts,
      authority: row.authority,
      signature: row.signature ?? undefined,
      signature_degraded: row.signature_degraded === 1 ? true : undefined,
      source_session_id: row.source_session_id ?? undefined,
      created_at: row.created_at,
    };

    if (row.event_type === 'ASSERT') {
      return {
        ...base,
        type: 'ASSERT',
        slot_type: row.slot_type ?? 'SINGLE_VALUED',
        value: row.value,
        supersedes_event_id: row.supersedes_event_id ?? undefined,
      };
    }

    if (row.event_type === 'SUPERSEDE') {
      return {
        ...base,
        type: 'SUPERSEDE',
        supersedes_event_id: row.supersedes_event_id ?? '',
        new_value: row.value,
      };
    }

    return {
      ...base,
      type: 'RESOLVE_CONFLICT',
      resolves_event_ids: row.resolves_event_ids ? JSON.parse(row.resolves_event_ids) : [],
      winning_value: row.value,
    };
  }
}
