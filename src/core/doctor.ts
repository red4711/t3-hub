import fs from 'node:fs';
import type { HubConfig } from '../config.ts';
import {
  CURRENT_SCHEMA_VERSION,
  type EnvironmentEndpointRecord,
  type EnvironmentRecord,
  type HubDatabase,
} from '../db.ts';
import {
  classifyEndpointHealth,
  DEFAULT_ROUTE_VERIFY_TTL_MS,
  isEnvironmentVersionAllowed,
  isRouteAuthVerificationFresh,
  parseEnvironmentEgressZones,
  requiredEgressZoneForTransport,
  ROUTE_DEMOTION_FAILURE_THRESHOLD,
} from '../mesh/policy.ts';
import { CoreError, type Actor } from '../ops/types.ts';
import { redactString, sanitizeErrorMessage } from '../redact.ts';
import { POOL_HEARTBEAT_STALE_MS, computePoolScaleIntent } from './pools.ts';

export type DoctorStatus = 'pass' | 'warn' | 'fail';

export type DoctorCategory =
  | 'runtime'
  | 'storage'
  | 'auth'
  | 'environment'
  | 'route'
  | 'mesh'
  | 'pool';

export interface DoctorCheck {
  id: string;
  category: DoctorCategory;
  status: DoctorStatus;
  target?: string;
  summary: string;
  detail: string;
  remediation?: string;
}

export interface DoctorReport {
  generatedAt: string;
  overallStatus: DoctorStatus;
  summary: {
    pass: number;
    warn: number;
    fail: number;
  };
  checks: DoctorCheck[];
}

export interface DoctorDependencies {
  config: HubConfig;
  db: HubDatabase;
  tailscaledStatusFn?: () => Promise<string | null>;
  nowFn?: () => number;
}

export interface DoctorOptions {
  envId?: string;
  actor: Actor;
}

const WAL_SIZE_WARN_BYTES = 50 * 1024 * 1024; // 50 MiB
const AGENT_TOKEN_EXPIRY_WARN_MS = 7 * 24 * 60 * 60 * 1000; // 7 days
const DPOP_WINDOW_EXPIRY_WARN_MS = 48 * 60 * 60 * 1000; // 48 hours
const DPOP_TOKEN_EXPIRY_WARN_MS = 15 * 60 * 1000; // 15 minutes (matching proactive renewal threshold)
const PENDING_REVOCATION_AGE_WARN_MS = 60 * 60 * 1000; // 1 hour

function formatDurationShort(ms: number): string {
  const abs = Math.max(0, Math.floor(ms));
  if (abs < 60_000) return `${Math.round(abs / 1000)}s`;
  if (abs < 3_600_000) return `${Math.round(abs / 60_000)}m`;
  if (abs < 86_400_000) return `${(abs / 3_600_000).toFixed(1)}h`;
  return `${(abs / 86_400_000).toFixed(1)}d`;
}

function formatBytesShort(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
}

function makeCheck(check: DoctorCheck): DoctorCheck {
  return {
    id: check.id,
    category: check.category,
    status: check.status,
    ...(check.target !== undefined ? { target: redactString(check.target) } : {}),
    summary: redactString(check.summary),
    detail: redactString(check.detail),
    ...(check.remediation !== undefined
      ? { remediation: redactString(check.remediation) }
      : {}),
  };
}

function runStorageChecks(db: HubDatabase, checks: DoctorCheck[]): void {
  // 1. PRAGMA quick_check === 'ok'
  try {
    const rows = db.db.prepare('PRAGMA quick_check').all() as unknown as Array<
      Record<string, unknown>
    >;
    const values = rows
      .map((r) => String(Object.values(r)[0] ?? ''))
      .filter((v) => v.length > 0);
    const ok = values.length === 1 && values[0] === 'ok';
    checks.push(
      makeCheck({
        id: 'storage.quick_check',
        category: 'storage',
        status: ok ? 'pass' : 'fail',
        summary: ok ? 'SQLite quick_check passed' : 'SQLite quick_check reported corruption',
        detail: ok ? 'PRAGMA quick_check returned ok' : `PRAGMA quick_check returned: ${values.join('; ')}`,
        ...(ok
          ? {}
          : {
              remediation:
                'Stop t3-hub.service and restore from a verified encrypted backup via t3-hub-backup restore',
            }),
      }),
    );
  } catch (err) {
    checks.push(
      makeCheck({
        id: 'storage.quick_check',
        category: 'storage',
        status: 'fail',
        summary: 'SQLite quick_check failed to execute',
        detail: sanitizeErrorMessage(err),
        remediation: 'Inspect database permissions and storage health, or restore from an encrypted backup',
      }),
    );
  }

  // 2. PRAGMA synchronous === 2 (FULL)
  try {
    const syncRow = db.db.prepare('PRAGMA synchronous').get() as unknown as {
      synchronous?: number;
    };
    const syncVal = Number(syncRow?.synchronous ?? -1);
    const isFull = syncVal === 2;
    checks.push(
      makeCheck({
        id: 'storage.synchronous',
        category: 'storage',
        status: isFull ? 'pass' : syncVal === 0 ? 'fail' : 'warn',
        summary: isFull
          ? 'SQLite synchronous mode is FULL (2)'
          : `SQLite synchronous mode is ${syncVal} (expected 2 / FULL)`,
        detail: `PRAGMA synchronous = ${syncVal}`,
        ...(isFull
          ? {}
          : {
              remediation:
                'Restart t3-hub.service so HubDatabase enforces PRAGMA synchronous = FULL for power-loss durability',
            }),
      }),
    );
  } catch (err) {
    checks.push(
      makeCheck({
        id: 'storage.synchronous',
        category: 'storage',
        status: 'fail',
        summary: 'Failed to read PRAGMA synchronous',
        detail: sanitizeErrorMessage(err),
      }),
    );
  }

  // 3. PRAGMA user_version >= 18
  try {
    const userVersion = db.getSchemaVersion();
    const ok = userVersion >= CURRENT_SCHEMA_VERSION;
    checks.push(
      makeCheck({
        id: 'storage.schema_version',
        category: 'storage',
        status: ok ? 'pass' : 'fail',
        summary: ok
          ? `SQLite schema user_version is ${userVersion}`
          : `SQLite schema user_version ${userVersion} is below minimum ${CURRENT_SCHEMA_VERSION}`,
        detail: `PRAGMA user_version = ${userVersion} (required >= ${CURRENT_SCHEMA_VERSION})`,
        ...(ok
          ? {}
          : {
              remediation: 'Restart t3-hub.service to run idempotent schema migrations',
            }),
      }),
    );
  } catch (err) {
    checks.push(
      makeCheck({
        id: 'storage.schema_version',
        category: 'storage',
        status: 'fail',
        summary: 'Failed to read PRAGMA user_version',
        detail: sanitizeErrorMessage(err),
      }),
    );
  }

  // 4. WAL file size warning (> 50 MiB)
  if (db.dbPath !== ':memory:') {
    const walPath = `${db.dbPath}-wal`;
    try {
      if (fs.existsSync(walPath)) {
        const walSize = fs.statSync(walPath).size;
        const oversized = walSize > WAL_SIZE_WARN_BYTES;
        checks.push(
          makeCheck({
            id: 'storage.wal_size',
            category: 'storage',
            status: oversized ? 'warn' : 'pass',
            summary: oversized
              ? `SQLite WAL file exceeds 50 MiB (${formatBytesShort(walSize)})`
              : `SQLite WAL file size is healthy (${formatBytesShort(walSize)})`,
            detail: `WAL size: ${walSize} bytes (warning threshold: ${WAL_SIZE_WARN_BYTES} bytes)`,
            ...(oversized
              ? {
                  remediation:
                    'Check for long-running readers and restart t3-hub.service during maintenance to checkpoint WAL',
                }
              : {}),
          }),
        );
      } else {
        checks.push(
          makeCheck({
            id: 'storage.wal_size',
            category: 'storage',
            status: 'pass',
            summary: 'SQLite WAL file size is healthy (0 B)',
            detail: 'No uncheckpointed WAL file present on disk',
          }),
        );
      }
    } catch (err) {
      checks.push(
        makeCheck({
          id: 'storage.wal_size',
          category: 'storage',
          status: 'warn',
          summary: 'Could not stat SQLite WAL file',
          detail: sanitizeErrorMessage(err),
        }),
      );
    }
  }

  // 5. Master-key decrypt canary on stored encrypted fields
  const allEnvs = db.listEnvironments();
  const failedLabels: string[] = [];
  for (const env of allEnvs) {
    try {
      const secrets = db.getEnvironmentSecrets(env);
      if (!secrets.privateJwk || typeof secrets.accessToken !== 'string' || !secrets.accessToken) {
        failedLabels.push(env.label);
      }
    } catch {
      failedLabels.push(env.label);
    }
  }
  if (failedLabels.length > 0) {
    checks.push(
      makeCheck({
        id: 'storage.master_key_canary',
        category: 'storage',
        status: 'fail',
        summary: `Master key failed to decrypt ${failedLabels.length}/${allEnvs.length} environment secret record(s)`,
        detail: `Failed environments: ${failedLabels.join(', ')}`,
        remediation:
          'Verify CREDENTIALS_DIRECTORY/master.key or T3_HUB_MASTER_KEY_FILE matches hub.db, or restore a verified backup via t3-hub-backup restore',
      }),
    );
  } else {
    checks.push(
      makeCheck({
        id: 'storage.master_key_canary',
        category: 'storage',
        status: 'pass',
        summary:
          allEnvs.length > 0
            ? `Master key verified against all ${allEnvs.length} encrypted environment record(s)`
            : 'Master key loaded (no encrypted environment records yet)',
        detail:
          allEnvs.length > 0
            ? `Successfully decrypted dpop_private_jwk_enc and dpop_access_token_enc for ${allEnvs.length} environment(s)`
            : 'Enroll an environment to exercise per-row AES-256-GCM envelope decryption',
      }),
    );
  }
}

function runAuthChecks(
  config: HubConfig,
  db: HubDatabase,
  nowMs: number,
  checks: DoctorCheck[],
): void {
  const passkeys = db.listWebAuthnCredentials();
  const passkeyCount = passkeys.length;

  checks.push(
    makeCheck({
      id: 'auth.passkeys',
      category: 'auth',
      status: passkeyCount >= 1 ? 'pass' : 'warn',
      summary:
        passkeyCount >= 1
          ? `${passkeyCount} owner WebAuthn passkey(s) registered`
          : 'No owner WebAuthn passkeys registered',
      detail:
        passkeyCount >= 1
          ? `Owner login "${config.ownerLogin}" has ${passkeyCount} registered passkey(s)`
          : `Owner login "${config.ownerLogin}" has 0 registered passkeys`,
      ...(passkeyCount === 0
        ? {
            remediation:
              'Open /hub and register your first hardware WebAuthn passkey using the bootstrap token',
          }
        : {}),
    }),
  );

  const hasBootstrapToken = Boolean(config.bootstrapToken && config.bootstrapToken.trim().length > 0);
  if (hasBootstrapToken && passkeyCount >= 1) {
    checks.push(
      makeCheck({
        id: 'auth.bootstrap_token',
        category: 'auth',
        status: 'warn',
        summary: 'Leftover bootstrap token is still configured after passkey registration',
        detail: `bootstrapToken is set while ${passkeyCount} passkey(s) are already registered`,
        remediation:
          'Remove /etc/credstore.encrypted/t3-hub-bootstrap.token (or unset T3_HUB_BOOTSTRAP_TOKEN / T3_HUB_BOOTSTRAP_TOKEN_FILE) and restart t3-hub.service',
      }),
    );
  } else {
    checks.push(
      makeCheck({
        id: 'auth.bootstrap_token',
        category: 'auth',
        status: 'pass',
        summary: hasBootstrapToken
          ? 'Bootstrap token present for initial passkey onboarding'
          : 'No leftover bootstrap token configured',
        detail: hasBootstrapToken
          ? '0 passkeys registered yet; remove bootstrap token immediately after registering your first passkey'
          : 'Bootstrap token is unset',
      }),
    );
  }

  const allTokens = db.listAgentTokens(false);
  const activeTokens = allTokens.filter(
    (t) =>
      t.revoked_at === null &&
      (t.expires_at === null || Date.parse(t.expires_at) > nowMs),
  );
  const expiringSoon = activeTokens.filter((t) => {
    if (t.expires_at === null) return false;
    const expMs = Date.parse(t.expires_at);
    return !Number.isNaN(expMs) && expMs > nowMs && expMs - nowMs < AGENT_TOKEN_EXPIRY_WARN_MS;
  });

  if (expiringSoon.length > 0) {
    const labels = expiringSoon
      .map((t) => `${t.label} (expires in ${formatDurationShort(Date.parse(t.expires_at!) - nowMs)})`)
      .join(', ');
    checks.push(
      makeCheck({
        id: 'auth.agent_tokens',
        category: 'auth',
        status: 'warn',
        summary: `${expiringSoon.length} of ${activeTokens.length} active agent token(s) expire within 7 days`,
        detail: `Expiring soon: ${labels}`,
        remediation:
          'Mint replacement tokens with `t3-hub token create` and revoke expiring tokens once rotated',
      }),
    );
  } else {
    checks.push(
      makeCheck({
        id: 'auth.agent_tokens',
        category: 'auth',
        status: 'pass',
        summary: `${activeTokens.length} active agent token(s); none expiring within 7 days`,
        detail: `Active non-revoked agent tokens: ${activeTokens.length}`,
      }),
    );
  }
}

async function runRuntimeChecks(
  deps: DoctorDependencies,
  checks: DoctorCheck[],
): Promise<void> {
  if (!deps.tailscaledStatusFn) return;
  let backendState: string | null = null;
  try {
    backendState = await deps.tailscaledStatusFn();
  } catch {
    backendState = 'Unavailable';
  }
  if (backendState === null) return;

  if (backendState === 'Running') {
    checks.push(
      makeCheck({
        id: 'runtime.tailscale',
        category: 'runtime',
        status: 'pass',
        summary: 'Tailscale LocalAPI BackendState is Running',
        detail: `tailscaled reported BackendState=${backendState}`,
      }),
    );
  } else {
    const isFail =
      backendState === 'Stopped' ||
      backendState === 'NeedsLogin' ||
      backendState === 'NoState' ||
      backendState === 'Unavailable';
    checks.push(
      makeCheck({
        id: 'runtime.tailscale',
        category: 'runtime',
        status: isFail ? 'fail' : 'warn',
        summary: `Tailscale LocalAPI BackendState is ${backendState}`,
        detail: `Expected BackendState=Running for tailnet reachability and WhoIs auth (observed: ${backendState})`,
        remediation: 'Run `tailscale status` on the hub host and restore tailscaled connectivity',
      }),
    );
  }
}

function runEnvironmentAndRouteChecks(
  config: HubConfig,
  db: HubDatabase,
  envs: readonly EnvironmentRecord[],
  isOwner: boolean,
  nowMs: number,
  checks: DoctorCheck[],
): void {
  const routeVerifyTtlMs = config.routeVerifyTtlMs ?? DEFAULT_ROUTE_VERIFY_TTL_MS;

  for (const env of envs) {
    const versionAllowed = isEnvironmentVersionAllowed(env, config.allowedT3Versions);

    // 1. Environment status & online health
    if (env.status === 'quarantined') {
      const reason = env.quarantine_reason ?? 'unspecified';
      const isSecurityQuarantine =
        reason === 'lost_host' || reason === 'environment_id_mismatch';
      checks.push(
        makeCheck({
          id: `env.${env.id}.status`,
          category: 'environment',
          status: isSecurityQuarantine ? 'fail' : 'warn',
          target: env.label,
          summary: `Environment "${env.label}" is quarantined (${reason})`,
          detail: `status=quarantined, quarantineReason=${reason}, online=${env.online === 1}`,
          remediation: isSecurityQuarantine
            ? `Verify host identity and incident containment before clearing quarantine via \`t3-hub env update ${env.label} --status active\``
            : `Approve and activate host via \`t3-hub env update ${env.label} --status active --tier workstation\``,
        }),
      );
    } else if (env.status === 'needs_reauth') {
      checks.push(
        makeCheck({
          id: `env.${env.id}.status`,
          category: 'environment',
          status: 'fail',
          target: env.label,
          summary: `Environment "${env.label}" requires re-authentication (needs_reauth)`,
          detail: `status=needs_reauth, lastError=${env.last_error ?? 'none'}`,
          remediation: `Decommission and re-enroll "${env.label}" with a fresh pairing code`,
        }),
      );
    } else if (env.status === 'decommissioning') {
      checks.push(
        makeCheck({
          id: `env.${env.id}.status`,
          category: 'environment',
          status: 'warn',
          target: env.label,
          summary: `Environment "${env.label}" is decommissioning`,
          detail: `status=decommissioning, online=${env.online === 1}`,
          remediation: 'Run `t3-hub mesh reconcile` to finish pending peer unlinks and cleanup',
        }),
      );
    } else if (env.status === 'observe_only') {
      const detail = versionAllowed
        ? `status=observe_only (online=${env.online === 1})`
        : `status=observe_only due to version/protocol mismatch: serverVersion=${env.server_version ?? 'unknown'}, orchestrationProto=${String(env.orchestration_proto ?? 'unknown')}, allowed=[${config.allowedT3Versions.join(', ')}]`;
      checks.push(
        makeCheck({
          id: `env.${env.id}.status`,
          category: 'environment',
          status: 'warn',
          target: env.label,
          summary: versionAllowed
            ? `Environment "${env.label}" is in observe_only mode`
            : `Environment "${env.label}" is observe_only (unallowed T3 version ${env.server_version ?? 'unknown'})`,
          detail,
          remediation: versionAllowed
            ? `Promote to active via \`t3-hub env update ${env.label} --status active\``
            : 'Upgrade/align T3 server version or update T3_HUB_ALLOWED_T3_VERSIONS after validating compatibility',
        }),
      );
    } else if (env.online === 0) {
      const offlineSince = env.offline_since_at
        ? `offline since ${env.offline_since_at} (${formatDurationShort(nowMs - Date.parse(env.offline_since_at))})`
        : 'offline (offlineSinceAt unset)';
      checks.push(
        makeCheck({
          id: `env.${env.id}.status`,
          category: 'environment',
          status: 'warn',
          target: env.label,
          summary: `Environment "${env.label}" is offline`,
          detail: `status=${env.status}, ${offlineSince}, lastError=${env.last_error ?? 'none'}`,
          remediation: `Verify "${env.label}" is powered on and reachable, then run \`t3-hub env route probe ${env.label}\``,
        }),
      );
    } else if (!versionAllowed) {
      checks.push(
        makeCheck({
          id: `env.${env.id}.status`,
          category: 'environment',
          status: 'warn',
          target: env.label,
          summary: `Environment "${env.label}" version ${env.server_version ?? 'unknown'} is not on allowlist`,
          detail: `serverVersion=${env.server_version ?? 'unknown'}, orchestrationProto=${String(env.orchestration_proto ?? 'unknown')}, allowed=[${config.allowedT3Versions.join(', ')}]`,
          remediation: 'Verify version compatibility or update T3_HUB_ALLOWED_T3_VERSIONS',
        }),
      );
    } else {
      checks.push(
        makeCheck({
          id: `env.${env.id}.status`,
          category: 'environment',
          status: 'pass',
          target: env.label,
          summary: `Environment "${env.label}" is active and online`,
          detail: `status=active, online=true, trustTier=${env.trust_tier}, transport=${env.transport_class}, version=${env.server_version ?? 'unknown'}`,
        }),
      );
    }

    // 2. DPoP token expiry & renewal window expiry
    const tokenExpMs = Date.parse(env.dpop_token_expires_at);
    const winExpMs = Date.parse(env.dpop_window_expires_at);
    const tokenRemMs = Number.isNaN(tokenExpMs) ? -1 : tokenExpMs - nowMs;
    const winRemMs = Number.isNaN(winExpMs) ? -1 : winExpMs - nowMs;

    if (winRemMs <= 0) {
      checks.push(
        makeCheck({
          id: `env.${env.id}.dpop`,
          category: 'environment',
          status: 'fail',
          target: env.label,
          summary: `DPoP renewal window expired for "${env.label}"`,
          detail: `dpopWindowExpiresAt=${env.dpop_window_expires_at}, dpopTokenExpiresAt=${env.dpop_token_expires_at}`,
          remediation: `Re-enroll "${env.label}" with a fresh pairing code (sliding renewal window expired)`,
        }),
      );
    } else if (tokenRemMs <= 0) {
      checks.push(
        makeCheck({
          id: `env.${env.id}.dpop`,
          category: 'environment',
          status: 'fail',
          target: env.label,
          summary: `DPoP access token expired for "${env.label}"`,
          detail: `dpopTokenExpiresAt=${env.dpop_token_expires_at} (window expires in ${formatDurationShort(winRemMs)})`,
          remediation: `Run \`t3-hub env renew ${env.label}\` to rotate the DPoP access token`,
        }),
      );
    } else if (winRemMs < DPOP_WINDOW_EXPIRY_WARN_MS) {
      checks.push(
        makeCheck({
          id: `env.${env.id}.dpop`,
          category: 'environment',
          status: 'warn',
          target: env.label,
          summary: `DPoP renewal window expiring in ${formatDurationShort(winRemMs)} for "${env.label}"`,
          detail: `dpopWindowExpiresAt=${env.dpop_window_expires_at} (<48h threshold), dpopTokenExpiresAt=${env.dpop_token_expires_at}`,
          remediation: `Run \`t3-hub env renew ${env.label}\` while host is online to extend its sliding DPoP window`,
        }),
      );
    } else if (tokenRemMs < DPOP_TOKEN_EXPIRY_WARN_MS) {
      checks.push(
        makeCheck({
          id: `env.${env.id}.dpop`,
          category: 'environment',
          status: 'warn',
          target: env.label,
          summary: `DPoP access token expiring in ${formatDurationShort(tokenRemMs)} for "${env.label}"`,
          detail: `dpopTokenExpiresAt=${env.dpop_token_expires_at}, dpopWindowExpiresAt=${env.dpop_window_expires_at}`,
          remediation: `Run \`t3-hub env renew ${env.label}\` or ensure reconciler is running`,
        }),
      );
    } else {
      checks.push(
        makeCheck({
          id: `env.${env.id}.dpop`,
          category: 'environment',
          status: 'pass',
          target: env.label,
          summary: `DPoP credentials healthy for "${env.label}"`,
          detail: `Token expires in ${formatDurationShort(tokenRemMs)}; renewal window expires in ${formatDurationShort(winRemMs)}`,
        }),
      );
    }

    // 3. tailscale_stable_id missing on tailnet env
    if (env.transport_class === 'tailnet') {
      if (!env.tailscale_stable_id) {
        checks.push(
          makeCheck({
            id: `env.${env.id}.tailscale_identity`,
            category: 'environment',
            status: 'warn',
            target: env.label,
            summary: `Missing tailscale_stable_id on tailnet environment "${env.label}"`,
            detail:
              'Primary probe WhoIs backfill has not recorded tailscale_stable_id yet; non-control tailnet alternates fail closed until backfilled',
            remediation: `Run \`t3-hub env route probe ${env.label}\` or \`t3-hub mesh reconcile\` to backfill tailscale_stable_id`,
          }),
        );
      } else {
        checks.push(
          makeCheck({
            id: `env.${env.id}.tailscale_identity`,
            category: 'environment',
            status: 'pass',
            target: env.label,
            summary: `Tailscale identity pinned for "${env.label}"`,
            detail: `tailscaleStableId=${env.tailscale_stable_id}`,
          }),
        );
      }
    }

    // 4. Per-route diagnostics (honoring H-18 / R-1 visibility rules)
    const allEndpoints = db.listEnvironmentEndpoints(env.id);
    const visibleEndpoints: EnvironmentEndpointRecord[] = isOwner
      ? allEndpoints
      : allEndpoints.filter((ep) => ep.purpose !== 'human' && ep.approval_status === 'approved');

    for (const ep of visibleEndpoints) {
      const routeTarget = `${env.label}:${ep.url}`;
      const health = classifyEndpointHealth(ep, {
        nowMs,
        probeStaleTtlMs: config.probeStaleTtlMs,
        failureThreshold: ROUTE_DEMOTION_FAILURE_THRESHOLD,
      });

      if (ep.approval_status === 'pending') {
        checks.push(
          makeCheck({
            id: `route.${env.id}.${ep.id}`,
            category: 'route',
            status: 'warn',
            target: routeTarget,
            summary: `Route "${ep.url}" (${ep.purpose}) on "${env.label}" is pending owner approval`,
            detail: `endpointId=${ep.id}, purpose=${ep.purpose}, transport=${ep.transport_class}, approvalStatus=pending`,
            remediation: `t3-hub env route approve ${env.label} ${ep.id}`,
          }),
        );
        continue;
      }

      if (ep.consecutive_failures >= ROUTE_DEMOTION_FAILURE_THRESHOLD) {
        checks.push(
          makeCheck({
            id: `route.${env.id}.${ep.id}`,
            category: 'route',
            status: ep.purpose === 'control' ? 'fail' : 'warn',
            target: routeTarget,
            summary: `Route "${ep.url}" (${ep.purpose}) on "${env.label}" has ${ep.consecutive_failures} consecutive probe failures`,
            detail: `endpointId=${ep.id}, health=${health}, consecutiveFailures=${ep.consecutive_failures}, lastProbeError=${ep.last_probe_error ?? 'none'}`,
            remediation: `Check reachability of ${ep.url} and run \`t3-hub env route probe ${env.label}\``,
          }),
        );
        continue;
      }

      if (
        (ep.purpose === 'mesh' || ep.purpose === 'all') &&
        !isRouteAuthVerificationFresh(ep.last_auth_verified_at, nowMs, routeVerifyTtlMs)
      ) {
        checks.push(
          makeCheck({
            id: `route.${env.id}.${ep.id}`,
            category: 'route',
            status: 'warn',
            target: routeTarget,
            summary: `Route "${ep.url}" (${ep.purpose}) on "${env.label}" has stale or missing DPoP auth verification`,
            detail: `endpointId=${ep.id}, lastAuthVerifiedAt=${ep.last_auth_verified_at ?? 'never'} (freshness TTL: ${formatDurationShort(routeVerifyTtlMs)})`,
            remediation: `Run \`t3-hub env route approve ${env.label} ${ep.id}\` or \`t3-hub mesh reconcile\` to refresh DPoP verification`,
          }),
        );
        continue;
      }

      checks.push(
        makeCheck({
          id: `route.${env.id}.${ep.id}`,
          category: 'route',
          status: 'pass',
          target: routeTarget,
          summary: `Route "${ep.url}" (${ep.purpose}) on "${env.label}" is healthy`,
          detail: `endpointId=${ep.id}, transport=${ep.transport_class}, health=${health}, consecutiveFailures=${ep.consecutive_failures}`,
        }),
      );
    }
  }
}

function runMeshAndRevocationChecks(
  db: HubDatabase,
  allEnvs: readonly EnvironmentRecord[],
  scopedEnvId: string | null,
  nowMs: number,
  checks: DoctorCheck[],
): void {
  // Policy v1A compile integrity check (fail-closed alerting)
  if (!scopedEnvId) {
    const loadedPolicy = db.loadActiveCompiledPolicy();
    if (loadedPolicy.ok) {
      checks.push(
        makeCheck({
          id: 'mesh.policy',
          category: 'mesh',
          status: 'pass',
          summary: `Active mesh policy Rev #${loadedPolicy.revision.revision} compiled cleanly`,
          detail: `revision=${loadedPolicy.revision.revision}, etag=${loadedPolicy.revision.etag}, defaultEnvPreset=${loadedPolicy.policy.defaults.environment.preset}`,
        }),
      );
    } else {
      const lkg = db.findLastKnownGoodPolicyRevision(loadedPolicy.revision?.revision);
      checks.push(
        makeCheck({
          id: 'mesh.policy',
          category: 'mesh',
          status: 'fail',
          summary: `Active mesh policy failed to compile (fail-closed mode active)`,
          detail: `revision=${loadedPolicy.revision?.revision ?? 'none'}, error=${loadedPolicy.error}`,
          remediation: lkg
            ? `Rollback to last known good Rev #${lkg.revision} via \`t3-hub mesh policy rollback ${lkg.revision}\` or the Policy Cockpit alert banner`
            : 'Repair and apply a valid mesh policy via `t3-hub mesh policy apply`',
        }),
      );
    }
  }

  const envById = new Map(allEnvs.map((e) => [e.id, e]));
  const allEdges = db.listMeshEdgeState();
  const edges = scopedEnvId
    ? allEdges.filter((e) => e.source_env_id === scopedEnvId || e.target_env_id === scopedEnvId)
    : allEdges;

  for (const edge of edges) {
    const src = envById.get(edge.source_env_id);
    const dst = envById.get(edge.target_env_id);
    const srcLabel = src?.label ?? edge.source_env_id;
    const dstLabel = dst?.label ?? edge.target_env_id;
    const edgeTarget = `${srcLabel} -> ${dstLabel}`;
    const checkId = `mesh.edge.${edge.source_env_id}.${edge.target_env_id}`;

    if (edge.state === 'BACKOFF_ERROR') {
      checks.push(
        makeCheck({
          id: checkId,
          category: 'mesh',
          status: 'fail',
          target: edgeTarget,
          summary: `Mesh edge ${edgeTarget} is in BACKOFF_ERROR`,
          detail: `desired=${edge.desired_access}, attemptCount=${edge.attempt_count}, retryAfter=${edge.retry_after ?? 'none'}, lastError=${edge.last_error ?? 'unknown'}`,
          remediation: `Inspect host connectivity/auth for ${edgeTarget}, then run \`t3-hub mesh reconcile\``,
        }),
      );
    } else if (edge.state === 'UNREACHABLE_ZONE') {
      const srcZones = src ? parseEnvironmentEgressZones(src) : [];
      const dstEndpoints = dst
        ? db
            .listEnvironmentEndpoints(dst.id)
            .filter(
              (ep) =>
                ep.approval_status === 'approved' &&
                (ep.purpose === 'control' || ep.purpose === 'mesh' || ep.purpose === 'all'),
            )
        : [];
      const targetTransports = [...new Set(dstEndpoints.map((ep) => ep.transport_class))];
      const requiredZones = [
        ...new Set(targetTransports.map((tc) => requiredEgressZoneForTransport(tc))),
      ];
      const missingZones = requiredZones.filter((z) => !srcZones.includes(z));

      checks.push(
        makeCheck({
          id: checkId,
          category: 'mesh',
          status: 'warn',
          target: edgeTarget,
          summary: `Mesh edge ${edgeTarget} is UNREACHABLE_ZONE`,
          detail: `Source "${srcLabel}" egressZones=[${srcZones.join(', ')}] is missing required zone(s) [${missingZones.join(', ')}] for target "${dstLabel}" route transport(s) [${targetTransports.join(', ')}]`,
          remediation: `Add missing egress zone(s) [${missingZones.join(', ')}] to "${srcLabel}" via \`t3-hub env update ${srcLabel} --egress-zones ...\` or add a mutually reachable route on "${dstLabel}"`,
        }),
      );
    } else if (
      edge.state === 'CONVERGED' ||
      (edge.desired_access === 'none' && (edge.state === 'UNLINKED' || edge.state === 'NONE'))
    ) {
      checks.push(
        makeCheck({
          id: checkId,
          category: 'mesh',
          status: 'pass',
          target: edgeTarget,
          summary: `Mesh edge ${edgeTarget} is ${edge.state}`,
          detail: `desired=${edge.desired_access}, observed=${edge.observed_access ?? 'none'}`,
        }),
      );
    } else {
      checks.push(
        makeCheck({
          id: checkId,
          category: 'mesh',
          status: 'warn',
          target: edgeTarget,
          summary: `Mesh edge ${edgeTarget} is ${edge.state}`,
          detail: `desired=${edge.desired_access}, observed=${edge.observed_access ?? 'none'}, lastError=${edge.last_error ?? 'none'}`,
          remediation: `Run \`t3-hub mesh reconcile\` once both hosts are online and compatible`,
        }),
      );
    }
  }

  // Stage 20: Surface active/expired time-boxed mesh edge overrides
  const allPolicies = db.listMeshEdgePolicies();
  const scopedPolicies = scopedEnvId
    ? allPolicies.filter(
        (p) => p.source_env_id === scopedEnvId || p.target_env_id === scopedEnvId,
      )
    : allPolicies;
  const timedPolicies = scopedPolicies.filter(
    (p) => p.access_override !== null && p.override_expires_at !== null,
  );
  if (timedPolicies.length > 0) {
    const expiredOverrides = timedPolicies.filter((p) => {
      const expMs = Date.parse(p.override_expires_at!);
      return !Number.isNaN(expMs) && expMs <= nowMs;
    });
    const activeExpiring = timedPolicies.filter((p) => {
      const expMs = Date.parse(p.override_expires_at!);
      return !Number.isNaN(expMs) && expMs > nowMs;
    });

    if (expiredOverrides.length > 0) {
      const labels = expiredOverrides
        .map((p) => {
          const s = envById.get(p.source_env_id)?.label ?? p.source_env_id;
          const d = envById.get(p.target_env_id)?.label ?? p.target_env_id;
          return `${s}->${d} (${p.access_override}, expired ${p.override_expires_at})`;
        })
        .join(', ');
      checks.push(
        makeCheck({
          id: 'mesh.expiring_overrides',
          category: 'mesh',
          status: 'warn',
          summary: `${expiredOverrides.length} expired time-boxed mesh override(s) awaiting reconcile`,
          detail: `Expired overrides: ${labels}`,
          remediation: 'Run `t3-hub mesh reconcile` to clear expired overrides and downgrade live peer links',
        }),
      );
    } else if (activeExpiring.length > 0) {
      let soonestMs = Number.POSITIVE_INFINITY;
      let soonestLabel = '';
      for (const p of activeExpiring) {
        const expMs = Date.parse(p.override_expires_at!);
        if (expMs < soonestMs) {
          soonestMs = expMs;
          const s = envById.get(p.source_env_id)?.label ?? p.source_env_id;
          const d = envById.get(p.target_env_id)?.label ?? p.target_env_id;
          soonestLabel = `${s}->${d} (${p.access_override})`;
        }
      }
      checks.push(
        makeCheck({
          id: 'mesh.expiring_overrides',
          category: 'mesh',
          status: 'pass',
          summary: `${activeExpiring.length} active time-boxed mesh override(s); soonest expires in ${formatDurationShort(soonestMs - nowMs)}`,
          detail: `count=${activeExpiring.length}, soonest=${soonestLabel}, soonestExpiresAt=${new Date(soonestMs).toISOString()}`,
        }),
      );
    }
  }

  // Open pending_revocations backlog count & oldest age (>1h warn)
  const openActions = db.listPendingActions(true, scopedEnvId ?? undefined);
  if (openActions.length === 0) {
    checks.push(
      makeCheck({
        id: 'mesh.pending_revocations',
        category: 'mesh',
        status: 'pass',
        summary: 'No open pending revocations',
        detail: 'pending_revocations backlog is 0',
      }),
    );
  } else {
    let oldestMs = nowMs;
    let oldestIso = openActions[0]!.created_at;
    for (const action of openActions) {
      const ts = Date.parse(action.created_at);
      if (!Number.isNaN(ts) && ts < oldestMs) {
        oldestMs = ts;
        oldestIso = action.created_at;
      }
    }
    const oldestAgeMs = Math.max(0, nowMs - oldestMs);
    const stale = oldestAgeMs > PENDING_REVOCATION_AGE_WARN_MS;
    checks.push(
      makeCheck({
        id: 'mesh.pending_revocations',
        category: 'mesh',
        status: stale ? 'warn' : 'pass',
        summary: stale
          ? `${openActions.length} open pending revocation(s); oldest queued ${formatDurationShort(oldestAgeMs)} ago`
          : `${openActions.length} open pending revocation(s) (oldest ${formatDurationShort(oldestAgeMs)} ago)`,
        detail: `openCount=${openActions.length}, oldestCreatedAt=${oldestIso}, oldestAge=${formatDurationShort(oldestAgeMs)}`,
        ...(stale
          ? {
              remediation:
                'Bring offline target environment(s) online and run `t3-hub mesh reconcile` to drain pending revocations',
            }
          : {}),
      }),
    );
  }
}

function runWorkerPoolChecks(
  db: HubDatabase,
  nowMs: number,
  checks: DoctorCheck[],
): void {
  const pools = db.listWorkerPools();
  if (pools.length === 0) return;

  for (const pool of pools) {
    const checkId = `pool.${pool.name}.heartbeat`;
    if (pool.enabled !== 1) {
      checks.push(
        makeCheck({
          id: checkId,
          category: 'pool',
          status: 'pass',
          target: pool.name,
          summary: `Worker pool "${pool.name}" is disabled`,
          detail: `enabled=false, observedRunning=${pool.observed_running}, observedIdle=${pool.observed_idle}`,
        }),
      );
      continue;
    }

    const intent = computePoolScaleIntent(pool);
    if (!pool.last_agent_heartbeat_at) {
      checks.push(
        makeCheck({
          id: checkId,
          category: 'pool',
          status: 'warn',
          target: pool.name,
          summary: `Worker pool "${pool.name}" has no external pool agent heartbeat yet`,
          detail: `minIdle=${pool.min_idle}, maxTotal=${pool.max_total}, desiredDelta=${intent.desiredDelta}, lastAgentHeartbeatAt=none`,
          remediation: `Start an external pool agent posting to POST /hub/api/v1/pools/${pool.id}/heartbeat or disable pool "${pool.name}"`,
        }),
      );
      continue;
    }

    const hbMs = Date.parse(pool.last_agent_heartbeat_at);
    const ageMs = Number.isNaN(hbMs) ? Number.POSITIVE_INFINITY : Math.max(0, nowMs - hbMs);
    const stale = ageMs > POOL_HEARTBEAT_STALE_MS;
    checks.push(
      makeCheck({
        id: checkId,
        category: 'pool',
        status: stale ? 'warn' : 'pass',
        target: pool.name,
        summary: stale
          ? `Worker pool "${pool.name}" agent heartbeat is stale (${formatDurationShort(ageMs)} old)`
          : `Worker pool "${pool.name}" agent heartbeat is fresh (${formatDurationShort(ageMs)} ago)`,
        detail: `agentNode=${pool.last_agent_node ?? 'unknown'}, lastAgentHeartbeatAt=${pool.last_agent_heartbeat_at}, observed=${pool.observed_running} running / ${pool.observed_idle} idle, desiredDelta=${intent.desiredDelta}`,
        ...(stale
          ? {
              remediation: `Inspect external pool agent (${pool.last_agent_node ?? 'unknown'}) and verify connectivity to POST /hub/api/v1/pools/${pool.id}/heartbeat`,
            }
          : {}),
      }),
    );
  }
}

/**
 * Layer 1 read-only diagnostic runner (`hub.doctor`).
 * Performs ZERO external network probes and emits ZERO secrets.
 */
export async function runDoctor(
  deps: DoctorDependencies,
  opts: DoctorOptions,
): Promise<DoctorReport> {
  const nowMs = (deps.nowFn ?? Date.now)();
  const isOwner = opts.actor.kind !== 'agent-token';
  const allEnvs = deps.db.listEnvironments();

  let targetEnvs: EnvironmentRecord[] = allEnvs;
  let scopedEnvId: string | null = null;
  if (opts.envId !== undefined && opts.envId.trim() !== '') {
    const query = opts.envId.trim();
    const resolved =
      deps.db.getEnvironmentById(query) ?? deps.db.getEnvironmentByLabel(query);
    if (!resolved) {
      throw new CoreError('NOT_FOUND', 'env_not_found', `Environment "${query}" not found`, 404);
    }
    targetEnvs = [resolved];
    scopedEnvId = resolved.id;
  }

  const checks: DoctorCheck[] = [];

  await runRuntimeChecks(deps, checks);
  runStorageChecks(deps.db, checks);
  runAuthChecks(deps.config, deps.db, nowMs, checks);
  runEnvironmentAndRouteChecks(deps.config, deps.db, targetEnvs, isOwner, nowMs, checks);
  runMeshAndRevocationChecks(deps.db, allEnvs, scopedEnvId, nowMs, checks);
  if (!scopedEnvId) {
    runWorkerPoolChecks(deps.db, nowMs, checks);
  }

  let pass = 0;
  let warn = 0;
  let fail = 0;
  for (const c of checks) {
    if (c.status === 'pass') pass += 1;
    else if (c.status === 'warn') warn += 1;
    else fail += 1;
  }

  const overallStatus: DoctorStatus = fail > 0 ? 'fail' : warn > 0 ? 'warn' : 'pass';

  return {
    generatedAt: new Date(nowMs).toISOString(),
    overallStatus,
    summary: { pass, warn, fail },
    checks,
  };
}
