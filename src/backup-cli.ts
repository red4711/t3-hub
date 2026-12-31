#!/usr/bin/env node
import fs from 'node:fs';
import { pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';
import { parseMasterKeyMaterial } from './config.ts';
import {
  createOfflineBackupEnvelope,
  restoreBackupEnvelope,
  verifyBackupEnvelope,
} from './core/backup.ts';
import { CoreError } from './ops/types.ts';
import { redactString, sanitizeErrorMessage } from './redact.ts';
import { HUB_VERSION } from './version.ts';

export class BackupCliError extends Error {
  public readonly exitCode: number;
  public readonly errorCode: string;

  constructor(errorCode: string, message: string, exitCode = 2) {
    super(redactString(message));
    this.name = 'BackupCliError';
    this.errorCode = errorCode;
    this.exitCode = exitCode;
  }
}

function printHelp(): void {
  process.stdout.write(`t3-hub-backup — Standalone Offline Backup, Verification & Restore Tool

Commands:
  create  --db <path> --master-key-file <path> --out <file> --passphrase-file <path>
  verify  <file> --passphrase-file <path> [--human]
  restore <file> --passphrase-file <path> --db-out <path> --master-key-out <path> [--force]

Flags:
  --passphrase-file <path>    Path to 0600/0400 passphrase file (never pass --passphrase in argv)
  --allow-insecure-perms      Skip 0600/0400 permission check on passphrase/master-key files
  --force                     Overwrite existing --db-out / --master-key-out targets on restore
  --human                     Print human-readable summary instead of JSON
  -V, --version               Show t3-hub-backup version and exit
  -h, --help                  Show this help
`);
}

function asString(v: unknown): string | undefined {
  if (typeof v === 'string' && v.trim() !== '') return v.trim();
  return undefined;
}

function assertSecureInputFile(
  filePath: string,
  label: string,
  allowInsecurePerms: boolean,
): void {
  if (!fs.existsSync(filePath)) {
    throw new BackupCliError('file_not_found', `${label} does not exist: ${filePath}`, 2);
  }
  const st = fs.statSync(filePath);
  if (!st.isFile()) {
    throw new BackupCliError('file_invalid', `${label} is not a regular file: ${filePath}`, 2);
  }
  if (!allowInsecurePerms && process.platform !== 'win32') {
    const mode = st.mode & 0o777;
    if ((mode & 0o077) !== 0) {
      throw new BackupCliError(
        'insecure_file_perms',
        `${label} ${filePath} has overly permissive mode 0${mode.toString(8)} (expected 0600 or 0400; run chmod 600)`,
        2,
      );
    }
  }
}

function readPassphraseFile(filePath: string, allowInsecurePerms: boolean): string {
  assertSecureInputFile(filePath, 'Passphrase file', allowInsecurePerms);
  const raw = fs.readFileSync(filePath, 'utf8').replace(/\r?\n$/, '');
  if (!raw) {
    throw new BackupCliError('empty_passphrase_file', `Passphrase file is empty: ${filePath}`, 2);
  }
  return raw;
}

function readMasterKeyFile(filePath: string, allowInsecurePerms: boolean): Buffer {
  assertSecureInputFile(filePath, 'Master key file', allowInsecurePerms);
  try {
    return parseMasterKeyMaterial(fs.readFileSync(filePath));
  } catch (err) {
    throw new BackupCliError(
      'invalid_master_key_file',
      `Failed to parse master key file: ${sanitizeErrorMessage(err)}`,
      2,
    );
  }
}

function reserveOutputFile0600(filePath: string): {
  writeAndClose(content: string): void;
  abortAndCleanup(): void;
} {
  let fd: number;
  try {
    fd = fs.openSync(
      filePath,
      fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY,
      0o600,
    );
  } catch (err) {
    const code =
      err && typeof err === 'object' && 'code' in err ? String((err as { code?: unknown }).code) : '';
    if (code === 'EEXIST') {
      throw new BackupCliError(
        'out_file_exists',
        `Refusing to overwrite existing output file: ${filePath}`,
        2,
      );
    }
    throw new BackupCliError(
      'out_file_open_failed',
      `Failed to open output file ${filePath}: ${sanitizeErrorMessage(err)}`,
      2,
    );
  }
  let closed = false;
  return {
    writeAndClose(content: string): void {
      if (closed) return;
      try {
        fs.writeFileSync(fd, `${content.trim()}\n`, { encoding: 'utf8' });
        fs.fchmodSync(fd, 0o600);
        fs.fsyncSync(fd);
      } finally {
        closed = true;
        fs.closeSync(fd);
      }
    },
    abortAndCleanup(): void {
      if (!closed) {
        closed = true;
        try {
          fs.closeSync(fd);
        } catch {
          // ignore
        }
      }
      try {
        fs.unlinkSync(filePath);
      } catch {
        // ignore
      }
    },
  };
}

export async function runBackupCli(argv: string[]): Promise<number> {
  if (argv.length === 0 || argv[0] === '--help' || argv[0] === '-h' || argv[0] === 'help') {
    printHelp();
    return 0;
  }

  for (const arg of argv) {
    if (arg === '--passphrase' || arg.startsWith('--passphrase=')) {
      throw new BackupCliError(
        'secret_on_argv_forbidden',
        'Passing raw backup passphrases via --passphrase on argv is forbidden (leaks in ps). Use --passphrase-file (0600/0400).',
        2,
      );
    }
  }

  const parsed = parseArgs({
    args: argv,
    allowPositionals: true,
    strict: false,
    options: {
      help: { type: 'boolean', short: 'h' },
      version: { type: 'boolean', short: 'V' },
      'passphrase-file': { type: 'string' },
      'allow-insecure-perms': { type: 'boolean' },
      'db-out': { type: 'string' },
      'master-key-out': { type: 'string' },
      db: { type: 'string' },
      'master-key-file': { type: 'string' },
      out: { type: 'string' },
      force: { type: 'boolean' },
      human: { type: 'boolean' },
    },
  });

  const v = parsed.values;
  const pos = parsed.positionals;
  if (v['version'] === true || pos[0] === 'version') {
    process.stdout.write(`t3-hub-backup ${HUB_VERSION}\n`);
    return 0;
  }
  if (v['help'] === true || pos.length === 0) {
    printHelp();
    return 0;
  }

  const cmd = pos[0]!;
  const allowInsecurePerms = v['allow-insecure-perms'] === true;
  const wantHuman = v['human'] === true;

  if (cmd === 'verify') {
    const file = pos[1];
    const passphraseFile = asString(v['passphrase-file']);
    if (!file || !passphraseFile) {
      throw new BackupCliError(
        'missing_argument',
        'Usage: t3-hub-backup verify <file> --passphrase-file <0600-path>',
        2,
      );
    }
    if (!fs.existsSync(file)) {
      throw new BackupCliError('file_not_found', `Backup file does not exist: ${file}`, 2);
    }
    const passphrase = readPassphraseFile(passphraseFile, allowInsecurePerms);
    const envelopeBytes = fs.readFileSync(file);
    const result = verifyBackupEnvelope(envelopeBytes, passphrase);

    if (wantHuman) {
      const c = result.header.counts;
      process.stdout.write(
        [
          `Backup VERIFIED (${result.header.formatVersion})`,
          `  Created:        ${result.header.createdAt}`,
          `  Schema Version: ${result.header.schemaUserVersion}`,
          `  DB SHA-256:     ${result.header.dbSha256}`,
          `  Integrity:      ${result.integrityCheck}`,
          `  Decrypted Envs: ${result.decryptedEnvSecretCount}`,
          `  Counts:         envs=${c.environments} endpoints=${c.environment_endpoints} passkeys=${c.passkeys} tokens=${c.agent_tokens} edges=${c.mesh_edges} pending=${c.pending_revocations}`,
        ].join('\n') + '\n',
      );
    } else {
      process.stdout.write(`${JSON.stringify(result)}\n`);
    }
    return 0;
  }

  if (cmd === 'restore') {
    const file = pos[1];
    const passphraseFile = asString(v['passphrase-file']);
    const dbOutPath = asString(v['db-out']);
    const masterKeyOutPath = asString(v['master-key-out']);
    if (!file || !passphraseFile || !dbOutPath || !masterKeyOutPath) {
      throw new BackupCliError(
        'missing_argument',
        'Usage: t3-hub-backup restore <file> --passphrase-file <0600-path> --db-out <path> --master-key-out <path> [--force]',
        2,
      );
    }
    if (!fs.existsSync(file)) {
      throw new BackupCliError('file_not_found', `Backup file does not exist: ${file}`, 2);
    }
    const passphrase = readPassphraseFile(passphraseFile, allowInsecurePerms);
    const envelopeBytes = fs.readFileSync(file);
    const result = restoreBackupEnvelope(envelopeBytes, passphrase, {
      dbOutPath,
      masterKeyOutPath,
      force: v['force'] === true,
    });

    if (wantHuman) {
      process.stdout.write(
        [
          `Backup RESTORED (${result.header.formatVersion})`,
          `  Database:       ${result.dbOutPath}`,
          `  Master Key:     ${result.masterKeyOutPath} (0600)`,
          `  DB SHA-256:     ${result.header.dbSha256}`,
          `  Decrypted Envs: ${result.decryptedEnvSecretCount}`,
          `  Integrity:      ${result.integrityCheck}`,
        ].join('\n') + '\n',
      );
    } else {
      process.stdout.write(`${JSON.stringify(result)}\n`);
    }
    return 0;
  }

  if (cmd === 'create') {
    const dbPath = asString(v['db']);
    const masterKeyFile = asString(v['master-key-file']);
    const outFile = asString(v['out']);
    const passphraseFile = asString(v['passphrase-file']);
    if (!dbPath || !masterKeyFile || !outFile || !passphraseFile) {
      throw new BackupCliError(
        'missing_argument',
        'Usage: t3-hub-backup create --db <path> --master-key-file <0600-path> --out <file> --passphrase-file <0600-path>',
        2,
      );
    }
    const passphrase = readPassphraseFile(passphraseFile, allowInsecurePerms);
    const masterKey = readMasterKeyFile(masterKeyFile, allowInsecurePerms);
    const reserved = reserveOutputFile0600(outFile);
    try {
      const created = createOfflineBackupEnvelope({
        dbPath,
        masterKey,
        passphrase,
      });
      reserved.writeAndClose(created.envelopeJson);
      const output = {
        filename: created.filename,
        outPath: outFile,
        header: created.header,
      };
      if (wantHuman) {
        process.stdout.write(
          `Offline backup created: ${outFile} (dbSha256=${created.header.dbSha256})\n`,
        );
      } else {
        process.stdout.write(`${JSON.stringify(output)}\n`);
      }
      return 0;
    } catch (err) {
      reserved.abortAndCleanup();
      throw err;
    } finally {
      masterKey.fill(0);
    }
  }

  throw new BackupCliError(
    'unknown_command',
    `Unknown command "${cmd}". Run "t3-hub-backup --help" for usage.`,
    2,
  );
}

export function formatBackupCliError(err: unknown): {
  exitCode: number;
  errorCode: string;
  message: string;
} {
  if (err instanceof BackupCliError) {
    return { exitCode: err.exitCode, errorCode: err.errorCode, message: err.message };
  }
  if (err instanceof CoreError) {
    const exitCode = err.statusCode === 409 ? 5 : 2;
    return { exitCode, errorCode: err.code, message: err.message };
  }
  return {
    exitCode: 1,
    errorCode: 'internal_error',
    message: sanitizeErrorMessage(err),
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(fs.realpathSync(process.argv[1])).href) {
  runBackupCli(process.argv.slice(2))
    .then((code) => {
      process.exit(code);
    })
    .catch((err) => {
      const { exitCode, errorCode, message } = formatBackupCliError(err);
      if (!process.stdout.isTTY) {
        process.stderr.write(`${JSON.stringify({ error: errorCode, message, exitCode })}\n`);
      } else {
        process.stderr.write(`Error [${errorCode}]: ${message}\n`);
      }
      process.exit(exitCode);
    });
}
