import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

function loadHubVersion(): string {
  const moduleDir = path.dirname(fileURLToPath(import.meta.url));
  const candidates = [
    path.resolve(moduleDir, '../package.json'),
    path.resolve(moduleDir, '../../package.json'),
  ];

  for (const candidate of candidates) {
    try {
      const raw = fs.readFileSync(candidate, 'utf8');
      const parsed = JSON.parse(raw) as { name?: unknown; version?: unknown };
      if (
        parsed.name === 't3-hub' &&
        typeof parsed.version === 'string' &&
        parsed.version.trim().length > 0
      ) {
        return parsed.version.trim();
      }
    } catch {
      // Try next candidate path (e.g. compiled output directory layout)
    }
  }

  throw new Error('Unable to resolve t3-hub version from package.json');
}

export const HUB_VERSION: string = loadHubVersion();
