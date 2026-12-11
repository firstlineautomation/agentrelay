import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export const DEFAULT_PORT = 4310;
export const DEFAULT_HOST = '127.0.0.1';
export const DEFAULT_AGENT_TTL_SECONDS = 1800; // 30 minutes
export const DEFAULT_CLAIM_TTL_SECONDS = 1800; // 30 minutes
export const DEFAULT_WORKSPACE = 'default';

export function resolveDbPath(overridePath) {
  if (overridePath) {
    if (overridePath === ':memory:') return ':memory:';
    const resolved = path.resolve(overridePath);
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    return resolved;
  }

  if (process.env.AGENTRELAY_DB) {
    if (process.env.AGENTRELAY_DB === ':memory:') return ':memory:';
    const resolved = path.resolve(process.env.AGENTRELAY_DB);
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    return resolved;
  }

  const baseDir = path.join(os.homedir(), '.agentrelay');
  fs.mkdirSync(baseDir, { recursive: true });
  return path.join(baseDir, 'relay.db');
}
