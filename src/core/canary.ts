import crypto from 'node:crypto';
import type { AuditLogger } from '../audit.ts';
import type { HubConfig } from '../config.ts';
import type { HubDatabase } from '../db.ts';
import { isEnvironmentVersionAllowed } from '../mesh/policy.ts';
import type { MeshReconciler } from '../mesh/reconciler.ts';
import { CoreError, type Actor } from '../ops/types.ts';
import { redactString, sanitizeErrorMessage } from '../redact.ts';
import type { DpopAuthContext, ExecutionEnvironmentDescriptor, T3Client } from '../t3/client.ts';
import { ORCHESTRATION_PROTOCOL_VERSION } from '../t3/dpop.ts';

export type CanaryCheckId =
  | 'descriptor'
  | 'version_allowlist'
  | 'dpop_http'
  | 'ws_effect_rpc'
  | 'pairing_roundtrip';

export type CanaryCheckStatus = 'pass' | 'warn' | 'fail';

export interface CanaryCheck {
  id: CanaryCheckId;
  status: CanaryCheckStatus;
  durationMs: number;
  summary: string;
  detail: string;
  remediation?: string;
}

export interface CanaryReport {
  envId: string;
  label: string;
  serverVersion: string | null;
  protocolVersion: number | null;
  overallStatus: CanaryCheckStatus;
  durationMs: number;
  checkedAt: string;
  checks: CanaryCheck[];
}

export interface CanaryDependencies {
  config: HubConfig;
  db: HubDatabase;
  audit: AuditLogger;
  t3Client: T3Client;
  reconciler: MeshReconciler;
  activeCanaries: Map<string, Promise<CanaryReport>>;
  lastCanaryAtMs: Map<string, number>;
  nowFn?: () => number;
}

export interface CanaryOptions {
  envId: string;
  actor: Actor;
}

export const DEFAULT_CANARY_COOLDOWN_MS = 15_000;

function makeCanaryCheck(check: CanaryCheck): CanaryCheck {
  return {
    id: check.id,
    status: check.status,
    durationMs: Math.max(0, Math.round(check.durationMs)),
    summary: redactString(check.summary),
    detail: redactString(check.detail),
    ...(check.remediation !== undefined
      ? { remediation: redactString(check.remediation) }
      : {}),
  };
}

/**
 * Layer 1 — Safe, non-destructive 5-check T3 Code upgrade compatibility canary (`canary.run`).
 * Never touches live mesh edges or existing peer sessions, and always revokes its ephemeral
 * read-only pairing link in `finally` so zero pairing links leak.
 */
export async function runCanary(
  deps: CanaryDependencies,
  opts: CanaryOptions,
): Promise<CanaryReport> {
  const nowFn = deps.nowFn ?? Date.now;
  const query = opts.envId.trim();
  if (!query) {
    throw new CoreError('VALIDATION', 'invalid_env_id', 'envId is required', 400);
  }

  const env = deps.db.getEnvironmentById(query) ?? deps.db.getEnvironmentByLabel(query);
  if (!env) {
    throw new CoreError('NOT_FOUND', 'env_not_found', `Environment "${query}" not found`, 404);
  }

  if (env.status === 'quarantined' || env.status === 'decommissioning') {
    throw new CoreError(
      'CONFLICT',
      'env_ineligible_for_canary',
      `Cannot run canary against "${env.label}" while status is "${env.status}"`,
      409,
    );
  }

  // Per-env single-flight coalescing
  const inFlight = deps.activeCanaries.get(env.id);
  if (inFlight) {
    return inFlight;
  }

  // Per-env cooldown check (default 15s; configurable via canaryCooldownMs)
  const cooldownMs = deps.config.canaryCooldownMs ?? DEFAULT_CANARY_COOLDOWN_MS;
  const lastAt = deps.lastCanaryAtMs.get(env.id);
  const startWallMs = nowFn();
  if (cooldownMs > 0 && lastAt !== undefined && startWallMs - lastAt < cooldownMs) {
    const remainingSec = Math.max(1, Math.ceil((cooldownMs - (startWallMs - lastAt)) / 1000));
    throw new CoreError(
      'VALIDATION',
      'canary_cooldown_active',
      `Canary cooldown active for "${env.label}" (${remainingSec}s remaining)`,
      429,
    );
  }

  const execute = async (): Promise<CanaryReport> => {
    const startedPerf = Date.now();
    const controlUrl = deps.reconciler.resolveControlUrl(env);
    const checks: CanaryCheck[] = [];

    let descriptor: ExecutionEnvironmentDescriptor | null = null;
    let serverVersion: string | null = null;
    let protocolVersion: number | null = null;
    let envIdMismatch = false;

    // 1. descriptor — DNS-pinned /.well-known/t3/environment probe
    {
      const t0 = Date.now();
      try {
        descriptor = await deps.t3Client.probeWellKnown(controlUrl);
        serverVersion =
          typeof descriptor.serverVersion === 'string' && descriptor.serverVersion.trim().length > 0
            ? descriptor.serverVersion.trim()
            : null;
        protocolVersion =
          typeof descriptor.orchestrationProtocolVersion === 'number'
            ? descriptor.orchestrationProtocolVersion
            : null;

        const failures: string[] = [];
        if (descriptor.environmentId !== env.environment_id) {
          envIdMismatch = true;
          failures.push(
            `environmentId mismatch (expected ${env.environment_id}, got ${descriptor.environmentId})`,
          );
        }
        if (!serverVersion) {
          failures.push('missing serverVersion');
        }
        if (protocolVersion !== ORCHESTRATION_PROTOCOL_VERSION) {
          failures.push(
            `orchestrationProtocolVersion=${String(protocolVersion)} (expected ${ORCHESTRATION_PROTOCOL_VERSION})`,
          );
        }
        const caps =
          descriptor.capabilities && typeof descriptor.capabilities === 'object'
            ? descriptor.capabilities
            : {};
        if (caps['peerLinks'] !== true) {
          failures.push('capabilities.peerLinks !== true');
        }
        if (caps['linkClientPairing'] !== true) {
          failures.push('capabilities.linkClientPairing !== true');
        }

        if (failures.length > 0) {
          checks.push(
            makeCanaryCheck({
              id: 'descriptor',
              status: 'fail',
              durationMs: Date.now() - t0,
              summary: `Descriptor validation failed for "${env.label}"`,
              detail: failures.join('; '),
              remediation: envIdMismatch
                ? 'Verify target host identity immediately; do not approve or route credentials to an unexpected environmentId'
                : 'Ensure target runs a compatible T3 Code server supporting orchestration protocol v2, peerLinks, and linkClientPairing',
            }),
          );
        } else {
          checks.push(
            makeCanaryCheck({
              id: 'descriptor',
              status: 'pass',
              durationMs: Date.now() - t0,
              summary: `Descriptor verified (${serverVersion}, proto v${protocolVersion})`,
              detail: `environmentId=${descriptor.environmentId}, serverVersion=${serverVersion}, protocolVersion=${protocolVersion}, capabilities={peerLinks:true, linkClientPairing:true}`,
            }),
          );
        }
      } catch (err) {
        checks.push(
          makeCanaryCheck({
            id: 'descriptor',
            status: 'fail',
            durationMs: Date.now() - t0,
            summary: `Descriptor probe failed for "${env.label}"`,
            detail: sanitizeErrorMessage(err),
            remediation: `Verify "${env.label}" is reachable at ${controlUrl}`,
          }),
        );
      }
    }

    // 2. version_allowlist — check descriptor.serverVersion against T3_HUB_ALLOWED_T3_VERSIONS
    {
      const t0 = Date.now();
      if (!descriptor) {
        checks.push(
          makeCanaryCheck({
            id: 'version_allowlist',
            status: 'fail',
            durationMs: Date.now() - t0,
            summary: 'Version allowlist check skipped (descriptor probe failed)',
            detail: 'Cannot verify serverVersion without a valid /.well-known/t3/environment response',
          }),
        );
      } else if (!serverVersion) {
        checks.push(
          makeCanaryCheck({
            id: 'version_allowlist',
            status: 'fail',
            durationMs: Date.now() - t0,
            summary: 'Descriptor omitted serverVersion',
            detail: `allowed=[${deps.config.allowedT3Versions.join(', ')}]`,
            remediation: 'Verify T3 Code server health and version metadata',
          }),
        );
      } else if (!deps.config.allowedT3Versions.includes(serverVersion)) {
        checks.push(
          makeCanaryCheck({
            id: 'version_allowlist',
            status: 'warn',
            durationMs: Date.now() - t0,
            summary: `T3 server version "${serverVersion}" is not on the allowlist`,
            detail: `observed=${serverVersion}, allowed=[${deps.config.allowedT3Versions.join(', ')}]`,
            remediation: `Add "${serverVersion}" to T3_HUB_ALLOWED_T3_VERSIONS after verifying canary checks pass`,
          }),
        );
      } else if (
        !isEnvironmentVersionAllowed(
          { server_version: serverVersion, orchestration_proto: protocolVersion },
          deps.config.allowedT3Versions,
        )
      ) {
        checks.push(
          makeCanaryCheck({
            id: 'version_allowlist',
            status: 'fail',
            durationMs: Date.now() - t0,
            summary: `Version "${serverVersion}" reported unsupported orchestration protocol ${String(protocolVersion)}`,
            detail: `observedProto=${String(protocolVersion)}, expectedProto=${ORCHESTRATION_PROTOCOL_VERSION}`,
            remediation: `Ensure T3 Code server speaks orchestration protocol v${ORCHESTRATION_PROTOCOL_VERSION}`,
          }),
        );
      } else {
        checks.push(
          makeCanaryCheck({
            id: 'version_allowlist',
            status: 'pass',
            durationMs: Date.now() - t0,
            summary: `Version "${serverVersion}" is allowlisted`,
            detail: `serverVersion=${serverVersion} matches T3_HUB_ALLOWED_T3_VERSIONS`,
          }),
        );
      }
    }

    // Acquire valid DPoP auth context ONLY when identity pinning did not mismatch
    let auth: DpopAuthContext | null = null;
    let authLoadError: unknown = null;
    if (!envIdMismatch) {
      try {
        auth = (await deps.reconciler.getValidAuthContext(env)).auth;
      } catch (err) {
        authLoadError = err;
      }
    }

    // 3. dpop_http — Authenticated DPoP HTTP read confirming hub DPoP session is accepted
    {
      const t0 = Date.now();
      if (envIdMismatch) {
        checks.push(
          makeCanaryCheck({
            id: 'dpop_http',
            status: 'fail',
            durationMs: Date.now() - t0,
            summary: 'Skipped DPoP HTTP check due to environmentId mismatch',
            detail: 'Refused to transmit hub DPoP credentials to a host with mismatched environmentId',
          }),
        );
      } else if (!auth) {
        checks.push(
          makeCanaryCheck({
            id: 'dpop_http',
            status: 'fail',
            durationMs: Date.now() - t0,
            summary: 'Failed to prepare hub DPoP credentials',
            detail: sanitizeErrorMessage(authLoadError),
            remediation: `Renew or re-enroll "${env.label}" via \`t3-hub env renew ${env.label}\``,
          }),
        );
      } else {
        try {
          const session = await deps.t3Client.getAuthSession(controlUrl, auth);
          if (session.authenticated !== true) {
            checks.push(
              makeCanaryCheck({
                id: 'dpop_http',
                status: 'fail',
                durationMs: Date.now() - t0,
                summary: 'DPoP HTTP session endpoint returned unauthenticated',
                detail: `authenticated=${String(session.authenticated)}, method=${String(session.sessionMethod ?? 'unknown')}`,
                remediation: `Run \`t3-hub env renew ${env.label}\` or re-enroll "${env.label}"`,
              }),
            );
          } else {
            checks.push(
              makeCanaryCheck({
                id: 'dpop_http',
                status: 'pass',
                durationMs: Date.now() - t0,
                summary: 'Authenticated DPoP HTTP read succeeded',
                detail: `authenticated=true, sessionMethod=${String(session.sessionMethod ?? 'dpop')}`,
              }),
            );
          }
        } catch (err) {
          checks.push(
            makeCanaryCheck({
              id: 'dpop_http',
              status: 'fail',
              durationMs: Date.now() - t0,
              summary: 'Authenticated DPoP HTTP read failed',
              detail: sanitizeErrorMessage(err),
              remediation: `Verify hub DPoP session on "${env.label}" and check server auth logs`,
            }),
          );
        }
      }
    }

    // 4. ws_effect_rpc — Authenticated Effect WS RPC round-trip (peerLinks.list)
    {
      const t0 = Date.now();
      if (envIdMismatch) {
        checks.push(
          makeCanaryCheck({
            id: 'ws_effect_rpc',
            status: 'fail',
            durationMs: Date.now() - t0,
            summary: 'Skipped Effect WS RPC check due to environmentId mismatch',
            detail: 'Refused to open authenticated WebSocket against mismatched environmentId',
          }),
        );
      } else if (!auth) {
        checks.push(
          makeCanaryCheck({
            id: 'ws_effect_rpc',
            status: 'fail',
            durationMs: Date.now() - t0,
            summary: 'Skipped Effect WS RPC check (missing valid DPoP credentials)',
            detail: sanitizeErrorMessage(authLoadError),
          }),
        );
      } else {
        try {
          const rpc = await deps.t3Client.openRpcSession(controlUrl, auth);
          try {
            const listRes = await rpc.listPeerLinks();
            if (!Array.isArray(listRes?.links)) {
              throw new Error('peerLinks.list did not return a links array');
            }
            checks.push(
              makeCanaryCheck({
                id: 'ws_effect_rpc',
                status: 'pass',
                durationMs: Date.now() - t0,
                summary: `Effect WS RPC peerLinks.list succeeded (${rpc.transportMode})`,
                detail: `transportMode=${rpc.transportMode}, peerLinksCount=${listRes.links.length}`,
              }),
            );
          } finally {
            rpc.close();
          }
        } catch (err) {
          checks.push(
            makeCanaryCheck({
              id: 'ws_effect_rpc',
              status: 'fail',
              durationMs: Date.now() - t0,
              summary: 'Effect WS RPC round-trip (peerLinks.list) failed',
              detail: sanitizeErrorMessage(err),
              remediation: 'Verify WSS /ws Effect RPC framing and orchestration protocol v2 compatibility',
            }),
          );
        }
      }
    }

    // 5. pairing_roundtrip — Mint ephemeral read-only pairing link, verify via snapshot, and ALWAYS revoke in finally
    {
      const t0 = Date.now();
      if (envIdMismatch) {
        checks.push(
          makeCanaryCheck({
            id: 'pairing_roundtrip',
            status: 'fail',
            durationMs: Date.now() - t0,
            summary: 'Skipped pairing round-trip due to environmentId mismatch',
            detail: 'Refused to mint pairing link against mismatched environmentId',
          }),
        );
      } else if (!auth) {
        checks.push(
          makeCanaryCheck({
            id: 'pairing_roundtrip',
            status: 'fail',
            durationMs: Date.now() - t0,
            summary: 'Skipped pairing round-trip (missing valid DPoP credentials)',
            detail: sanitizeErrorMessage(authLoadError),
          }),
        );
      } else {
        const canaryLabel = `t3hub-canary-${crypto.randomBytes(8).toString('hex')}`;
        let createdId: string | null = null;
        let snapshotMatched = false;
        let roundtripErr: unknown = null;
        let revokeOk = false;
        let revokeErr: unknown = null;

        try {
          const created = await deps.t3Client.createPairingToken(controlUrl, auth, {
            label: canaryLabel,
            scopes: ['orchestration:read'],
          });
          createdId = created.id;

          const snap = await deps.t3Client.getAuthAccessSnapshot(controlUrl, auth);
          snapshotMatched = snap.pairingLinks.some(
            (p) => p['id'] === created.id && p['label'] === canaryLabel,
          );
          if (!snapshotMatched) {
            roundtripErr = new Error(
              `Ephemeral pairing link "${canaryLabel}" was not observed in subscribeAuthAccess().pairingLinks`,
            );
          }
        } catch (err) {
          roundtripErr = err;
        } finally {
          if (createdId) {
            try {
              const rev = await deps.t3Client.revokePairingLink(controlUrl, auth, createdId);
              revokeOk = rev.revoked === true;
              if (!revokeOk) {
                revokeErr = new Error('revokePairingLink returned revoked !== true');
              }
            } catch (err) {
              revokeErr = err;
            }
          }
        }

        if (roundtripErr || !snapshotMatched || !revokeOk || revokeErr) {
          const parts: string[] = [];
          if (roundtripErr) parts.push(`roundtrip: ${sanitizeErrorMessage(roundtripErr)}`);
          if (createdId && !revokeOk) {
            parts.push(
              `revoke: ${revokeErr ? sanitizeErrorMessage(revokeErr) : 'revocation unconfirmed'}`,
            );
          }
          checks.push(
            makeCanaryCheck({
              id: 'pairing_roundtrip',
              status: 'fail',
              durationMs: Date.now() - t0,
              summary: 'Ephemeral pairing link round-trip failed',
              detail: parts.join('; ') || 'Pairing mint/verify/revoke check failed',
              remediation:
                createdId && !revokeOk
                  ? `Inspect active pairing links on "${env.label}" and manually revoke "${canaryLabel}" if present`
                  : 'Verify /api/auth/pairing-token, subscribeAuthAccess, and /api/auth/pairing-links/revoke compatibility',
            }),
          );
        } else {
          checks.push(
            makeCanaryCheck({
              id: 'pairing_roundtrip',
              status: 'pass',
              durationMs: Date.now() - t0,
              summary: 'Ephemeral read-only pairing link minted, verified, and revoked cleanly',
              detail: `label=${canaryLabel}, observedInSnapshot=true, revoked=true (0 leaked links)`,
            }),
          );
        }
      }
    }

    const overallStatus: CanaryCheckStatus = checks.some((c) => c.status === 'fail')
      ? 'fail'
      : checks.some((c) => c.status === 'warn')
        ? 'warn'
        : 'pass';
    const durationMs = Math.max(0, Date.now() - startedPerf);
    const checkedAt = new Date(nowFn()).toISOString();

    const report: CanaryReport = {
      envId: env.id,
      label: env.label,
      serverVersion,
      protocolVersion,
      overallStatus,
      durationMs,
      checkedAt,
      checks,
    };

    deps.audit.record({
      actor: opts.actor.id,
      action: 'canary.run',
      target: env.id,
      outcome: overallStatus === 'fail' ? 'error' : 'ok',
      detail: {
        envId: env.id,
        label: env.label,
        serverVersion,
        protocolVersion,
        overallStatus,
        durationMs,
      },
    });

    return report;
  };

  const promise = execute().finally(() => {
    deps.lastCanaryAtMs.set(env.id, nowFn());
    if (deps.activeCanaries.get(env.id) === promise) {
      deps.activeCanaries.delete(env.id);
    }
  });

  deps.activeCanaries.set(env.id, promise);
  return promise;
}
