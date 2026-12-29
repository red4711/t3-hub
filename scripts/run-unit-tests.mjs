#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const testsDir = path.join(repoRoot, 'tests');

const suites = fs
  .readdirSync(testsDir, { withFileTypes: true })
  .filter(
    (entry) =>
      entry.isFile() &&
      entry.name.endsWith('.test.ts') &&
      !entry.name.endsWith('.integration.test.ts'),
  )
  .map((entry) => path.posix.join('tests', entry.name))
  .sort();

if (suites.length === 0) {
  console.error('No non-integration unit test suites found in tests/.');
  process.exit(1);
}

console.log(`Discovered ${suites.length} unit test suites:`);
for (const suite of suites) {
  console.log(`  - ${suite}`);
}

const extraArgs = process.argv.slice(2);
const result = spawnSync(process.execPath, ['--test', ...extraArgs, ...suites], {
  cwd: repoRoot,
  stdio: 'inherit',
});

if (result.error) {
  console.error(result.error);
  process.exit(1);
}

process.exit(result.status ?? 1);
