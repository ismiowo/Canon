// packages/canon_domain/src/policy.ts
// Politicas de amortiguacion de conflictos y gobernanza de claves.
// Fail-closed por diseño: namespaces desconocidos interrumpen o se rechazan.

export type ConflictPolicy = 'interrupt' | 'soft_lww' | 'auto_latest';

export interface PolicyConfig {
  rules: Record<string, ConflictPolicy>;
  defaultPolicy: ConflictPolicy;
}

export const DEFAULT_POLICY_CONFIG: PolicyConfig = {
  rules: {
    'db:*': 'interrupt',
    'security:*': 'interrupt',
    'convention:*': 'soft_lww',
    'dev_local:*': 'auto_latest',
    'dep:*': 'soft_lww',
    'learned:*': 'soft_lww',
  },
  defaultPolicy: 'interrupt', // FAIL-CLOSED: nada desconocido pasa en silencio
};

// Resuelve la politica comparando prefijos con wildcard simple.
export function resolvePolicy(entityKey: string, config: PolicyConfig = DEFAULT_POLICY_CONFIG): ConflictPolicy {
  for (const [pattern, policy] of Object.entries(config.rules)) {
    if (pattern.endsWith('*')) {
      const prefix = pattern.slice(0, -1);
      if (entityKey.startsWith(prefix)) {
        return policy;
      }
    } else if (entityKey === pattern) {
      return policy;
    }
  }
  return config.defaultPolicy;
}

// Verifica si la clave pertenece a un namespace/regla explicita
export function isKeyRegistered(entityKey: string, config: PolicyConfig = DEFAULT_POLICY_CONFIG): boolean {
  for (const pattern of Object.keys(config.rules)) {
    if (pattern.endsWith('*')) {
      const prefix = pattern.slice(0, -1);
      if (entityKey.startsWith(prefix)) {
        return true;
      }
    } else if (entityKey === pattern) {
      return true;
    }
  }
  return false;
}

// Extrae el subsistema de una clave jerarquica (ej: 'convention:git:branch_naming' -> 'convention:git')
export function extractSubsystemAndLeaf(entityKey: string): { subsystem: string; leaf: string; hasSubsystem: boolean } {
  const parts = entityKey.split(':');
  if (parts.length <= 2) {
    return { subsystem: parts[0], leaf: parts[1] ?? parts[0], hasSubsystem: false };
  }
  // Mas de 2 partes: los primeros N-1 son subsistema, el ultimo es la hoja
  const leaf = parts[parts.length - 1];
  const subsystem = parts.slice(0, parts.length - 1).join(':');
  return { subsystem, leaf, hasSubsystem: true };
}

function isValidConflictPolicy(val: string): val is ConflictPolicy {
  return val === 'interrupt' || val === 'soft_lww' || val === 'auto_latest';
}

function stripYamlComment(line: string): string {
  const hashIdx = line.indexOf('#');
  return (hashIdx === -1 ? line : line.slice(0, hashIdx)).trim();
}

function unquoteYamlToken(raw: string): string {
  const trimmed = raw.trim();
  if ((trimmed.startsWith('"') && trimmed.endsWith('"')) || (trimmed.startsWith("'") && trimmed.endsWith("'"))) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

function parseRuleEntry(cleaned: string): [string, ConflictPolicy] | null {
  const lastColon = cleaned.lastIndexOf(':');
  if (lastColon === -1) return null;
  const key = unquoteYamlToken(cleaned.slice(0, lastColon));
  const val = unquoteYamlToken(cleaned.slice(lastColon + 1));
  if (!key || !isValidConflictPolicy(val)) return null;
  return [key, val];
}

interface PolicyParseState {
  rules: Record<string, ConflictPolicy>;
  defaultPolicy: ConflictPolicy;
  inRules: boolean;
}

function applyDefaultPolicyLine(cleaned: string, state: PolicyParseState): void {
  state.inRules = false;
  const val = unquoteYamlToken(cleaned.slice('defaultPolicy:'.length));
  if (isValidConflictPolicy(val)) {
    state.defaultPolicy = val;
  }
}

function applyPolicyLine(cleaned: string, state: PolicyParseState): void {
  if (cleaned === 'rules:') {
    state.inRules = true;
    return;
  }
  if (cleaned.startsWith('defaultPolicy:')) {
    applyDefaultPolicyLine(cleaned, state);
    return;
  }
  if (!state.inRules) return;
  const entry = parseRuleEntry(cleaned);
  if (entry) state.rules[entry[0]] = entry[1];
}

// Pure parser for canon_policy.yaml so domain stays I/O-free while projects can register custom namespaces.
// Merges parsed rules on top of DEFAULT_POLICY_CONFIG so a minimal file from `canon register` doesn't wipe built-ins.
export function parsePolicyYaml(content: string): PolicyConfig {
  const state: PolicyParseState = {
    rules: { ...DEFAULT_POLICY_CONFIG.rules },
    defaultPolicy: DEFAULT_POLICY_CONFIG.defaultPolicy,
    inRules: false,
  };

  for (const rawLine of content.split('\n')) {
    const cleaned = stripYamlComment(rawLine);
    if (cleaned) applyPolicyLine(cleaned, state);
  }

  return { rules: state.rules, defaultPolicy: state.defaultPolicy };
}
