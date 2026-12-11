// packages/canon_application/src/resolver/policy_loader.ts
// Loads project-level canon_policy.yaml when present, falling back to DEFAULT_POLICY_CONFIG.

import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { PolicyConfig } from '../../../canon_domain/src/index.ts';
import { DEFAULT_POLICY_CONFIG, parsePolicyYaml } from '../../../canon_domain/src/index.ts';

export function loadProjectPolicy(rootDir: string): PolicyConfig {
  if (!rootDir || rootDir === ':memory:') {
    return DEFAULT_POLICY_CONFIG;
  }
  const policyPath = join(rootDir, 'canon_policy.yaml');
  if (!existsSync(policyPath)) {
    return DEFAULT_POLICY_CONFIG;
  }
  try {
    return parsePolicyYaml(readFileSync(policyPath, 'utf8'));
  } catch {
    return DEFAULT_POLICY_CONFIG;
  }
}
