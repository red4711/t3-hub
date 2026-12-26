import type { HubDatabase } from '../db.ts';
import type { MeshReconciler } from '../mesh/reconciler.ts';
import { redactString } from '../redact.ts';
import { computePoolScaleIntent } from './pools.ts';

export const PROMETHEUS_CONTENT_TYPE = 'text/plain; version=0.0.4; charset=utf-8';

export interface PrometheusMetricsDeps {
  db: HubDatabase;
  reconciler: Pick<MeshReconciler, 'getStatus'>;
  nowFn?: () => number;
  uptimeSecondsFn?: () => number;
}

const VALID_ENV_STATUSES = new Set([
  'quarantined',
  'active',
  'observe_only',
  'needs_reauth',
  'decommissioning',
]);
const VALID_TRUST_TIERS = new Set(['core', 'workstation', 'worker', 'sandbox']);
const VALID_TRANSPORT_CLASSES = new Set([
  'tailnet',
  't3-relay',
  'public-https',
  'lan-https',
  'loopback-test',
]);
const VALID_PURPOSES = new Set(['control', 'mesh', 'human', 'all']);
const VALID_APPROVAL_STATUSES = new Set(['approved', 'pending']);
const VALID_PROBE_HEALTHS = new Set(['ok', 'error', 'unknown']);

function escapePrometheusLabelValue(raw: string): string {
  return raw.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, '\\n');
}

function sanitizeBoundedEnum(raw: string | null | undefined, allowed: ReadonlySet<string>, fallback: string): string {
  if (!raw) return fallback;
  const normalized = raw.trim();
  return allowed.has(normalized) ? normalized : fallback;
}

function sanitizeEdgeState(raw: string | null | undefined): string {
  if (!raw) return 'UNKNOWN';
  const cleaned = raw
    .trim()
    .toUpperCase()
    .replace(/[^A-Z0-9_]/g, '_')
    .slice(0, 32);
  return cleaned || 'UNKNOWN';
}

function sanitizeEnvLabel(label: string | null | undefined, fallbackId: string): string {
  const candidate = redactString((label || fallbackId).trim())
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/[^\x20-\x7e]/g, '')
    .trim()
    .slice(0, 64);
  return candidate || fallbackId.slice(0, 36);
}

function formatLabels(labels: Record<string, string>): string {
  const entries = Object.entries(labels);
  if (entries.length === 0) return '';
  const body = entries
    .map(([k, v]) => `${k}="${escapePrometheusLabelValue(v)}"`)
    .join(',');
  return `{${body}}`;
}

function formatMetricNumber(value: number): string {
  if (!Number.isFinite(value)) return '0';
  return String(value);
}

/**
 * Layer 1 pure read-only Prometheus exposition formatter (0.0.4).
 * Zero HTTP/UI/CLI/MCP dependencies; enforces bounded label cardinality and zero secret/URL/email leakage.
 */
export function renderPrometheusMetrics(deps: PrometheusMetricsDeps): string {
  const nowMs = (deps.nowFn ?? Date.now)();
  const uptimeSeconds = Math.max(
    0,
    Math.floor((deps.uptimeSecondsFn ?? (() => process.uptime()))()),
  );

  const envs = deps.db.listEnvironments();
  const endpoints = deps.db.listEnvironmentEndpoints();
  const edgeStates = deps.db.listMeshEdgeState();
  const edgePolicies = deps.db.listMeshEdgePolicies();
  const pendingOpen = deps.db.listPendingActions(true).length;
  const recStatus = deps.reconciler.getStatus();
  const auditTotal = deps.db.countAuditLog();
  const pools = deps.db.listWorkerPools();

  const lines: string[] = [];

  const pushHeader = (name: string, help: string, type: 'gauge' | 'counter') => {
    lines.push(`# HELP ${name} ${help}`);
    lines.push(`# TYPE ${name} ${type}`);
  };

  // 1. Hub liveness & uptime
  pushHeader('t3_hub_up', 'Whether the t3-hub control plane is up (1 = up).', 'gauge');
  lines.push('t3_hub_up 1');

  pushHeader('t3_hub_uptime_seconds', 'Process uptime of the t3-hub control plane in seconds.', 'gauge');
  lines.push(`t3_hub_uptime_seconds ${formatMetricNumber(uptimeSeconds)}`);

  // 2. Environments grouped by bounded enum labels
  const envCounts = new Map<string, { status: string; trust_tier: string; transport_class: string; count: number }>();
  let envsOnline = 0;
  let envsOffline = 0;

  for (const env of envs) {
    if (env.online === 1) envsOnline += 1;
    else envsOffline += 1;

    const status = sanitizeBoundedEnum(env.status, VALID_ENV_STATUSES, 'other');
    const trust_tier = sanitizeBoundedEnum(env.trust_tier, VALID_TRUST_TIERS, 'other');
    const transport_class = sanitizeBoundedEnum(env.transport_class, VALID_TRANSPORT_CLASSES, 'other');
    const key = `${status}|${trust_tier}|${transport_class}`;
    const existing = envCounts.get(key);
    if (existing) {
      existing.count += 1;
    } else {
      envCounts.set(key, { status, trust_tier, transport_class, count: 1 });
    }
  }

  pushHeader(
    't3_hub_environments_total',
    'Total enrolled environments partitioned by status, trust_tier, and transport_class.',
    'gauge',
  );
  for (const [, row] of [...envCounts.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    lines.push(
      `t3_hub_environments_total${formatLabels({
        status: row.status,
        trust_tier: row.trust_tier,
        transport_class: row.transport_class,
      })} ${row.count}`,
    );
  }

  pushHeader('t3_hub_environments_online', 'Number of currently online enrolled environments.', 'gauge');
  lines.push(`t3_hub_environments_online ${envsOnline}`);

  pushHeader('t3_hub_environments_offline', 'Number of currently offline enrolled environments.', 'gauge');
  lines.push(`t3_hub_environments_offline ${envsOffline}`);

  // 3. Routes grouped by bounded enum labels
  const routeCounts = new Map<
    string,
    {
      transport_class: string;
      purpose: string;
      approval_status: string;
      health: string;
      count: number;
    }
  >();

  for (const ep of endpoints) {
    const transport_class = sanitizeBoundedEnum(ep.transport_class, VALID_TRANSPORT_CLASSES, 'other');
    const purpose = sanitizeBoundedEnum(ep.purpose, VALID_PURPOSES, 'other');
    const approval_status = sanitizeBoundedEnum(ep.approval_status, VALID_APPROVAL_STATUSES, 'other');
    const health = sanitizeBoundedEnum(ep.last_probe_status ?? 'unknown', VALID_PROBE_HEALTHS, 'unknown');
    const key = `${transport_class}|${purpose}|${approval_status}|${health}`;
    const existing = routeCounts.get(key);
    if (existing) {
      existing.count += 1;
    } else {
      routeCounts.set(key, { transport_class, purpose, approval_status, health, count: 1 });
    }
  }

  pushHeader(
    't3_hub_routes_total',
    'Total environment routes partitioned by transport_class, purpose, approval_status, and health.',
    'gauge',
  );
  for (const [, row] of [...routeCounts.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    lines.push(
      `t3_hub_routes_total${formatLabels({
        transport_class: row.transport_class,
        purpose: row.purpose,
        approval_status: row.approval_status,
        health: row.health,
      })} ${row.count}`,
    );
  }

  // 4. Mesh edge state counts
  const edgeStateCounts = new Map<string, number>();
  for (const edge of edgeStates) {
    const state = sanitizeEdgeState(edge.state);
    edgeStateCounts.set(state, (edgeStateCounts.get(state) ?? 0) + 1);
  }

  pushHeader('t3_hub_mesh_edges_total', 'Total directed mesh edge state rows partitioned by state.', 'gauge');
  for (const [state, count] of [...edgeStateCounts.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    lines.push(`t3_hub_mesh_edges_total${formatLabels({ state })} ${count}`);
  }

  // 5. Expiring (time-boxed) mesh overrides
  const expiringOverrides = edgePolicies.filter((p) => {
    if (p.access_override === null || !p.override_expires_at) return false;
    const expMs = Date.parse(p.override_expires_at);
    return !Number.isNaN(expMs) && expMs > nowMs;
  }).length;

  pushHeader(
    't3_hub_mesh_expiring_overrides',
    'Number of active time-boxed mesh edge access overrides with an expiration timestamp.',
    'gauge',
  );
  lines.push(`t3_hub_mesh_expiring_overrides ${expiringOverrides}`);

  // 6. Open pending revocations
  pushHeader(
    't3_hub_pending_revocations_open',
    'Number of open durable pending revocation actions awaiting execution.',
    'gauge',
  );
  lines.push(`t3_hub_pending_revocations_open ${pendingOpen}`);

  // 7. Reconciler cycle telemetry
  pushHeader(
    't3_hub_reconcile_cycles_total',
    'Total completed mesh reconciliation cycles since daemon start.',
    'counter',
  );
  lines.push(`t3_hub_reconcile_cycles_total ${Math.max(0, Math.floor(recStatus.cyclesTotal))}`);

  pushHeader(
    't3_hub_reconcile_last_duration_ms',
    'Duration of the most recently completed mesh reconciliation cycle in milliseconds.',
    'gauge',
  );
  lines.push(`t3_hub_reconcile_last_duration_ms ${Math.max(0, Math.floor(recStatus.lastDurationMs))}`);

  pushHeader(
    't3_hub_reconcile_drift_count',
    'Current number of active drift reasons detected by the reconciler.',
    'gauge',
  );
  lines.push(`t3_hub_reconcile_drift_count ${recStatus.driftReasons.length}`);

  // 8. Per-environment DPoP expiry countdown (sliding window expiry)
  pushHeader(
    't3_hub_env_dpop_expires_in_seconds',
    'Seconds remaining until each environment DPoP renewal window expires.',
    'gauge',
  );
  const sortedEnvs = [...envs].sort((a, b) => a.label.localeCompare(b.label) || a.id.localeCompare(b.id));
  const usedEnvLabels = new Set<string>();
  for (const env of sortedEnvs) {
    let envLabel = sanitizeEnvLabel(env.label, env.id);
    if (usedEnvLabels.has(envLabel)) {
      envLabel = `${envLabel.slice(0, 54)}-${env.id.slice(0, 8)}`;
    }
    usedEnvLabels.add(envLabel);

    const winMs = Date.parse(env.dpop_window_expires_at);
    const tokMs = Date.parse(env.dpop_token_expires_at);
    const targetMs = !Number.isNaN(winMs) ? winMs : tokMs;
    const remSeconds = Number.isNaN(targetMs)
      ? 0
      : Math.max(0, Math.floor((targetMs - nowMs) / 1000));
    lines.push(`t3_hub_env_dpop_expires_in_seconds${formatLabels({ env: envLabel })} ${remSeconds}`);
  }

  // 9. Audit log row total
  pushHeader('t3_hub_audit_events_total', 'Total rows currently stored in the local audit log.', 'gauge');
  lines.push(`t3_hub_audit_events_total ${Math.max(0, Math.floor(auditTotal))}`);

  // 10. Declarative worker pools & per-pool scale intent delta
  pushHeader(
    't3_hub_worker_pools_total',
    'Total configured declarative worker pools.',
    'gauge',
  );
  lines.push(`t3_hub_worker_pools_total ${pools.length}`);

  pushHeader(
    't3_hub_worker_pool_desired_delta',
    'Declarative desired worker count delta computed for each worker pool.',
    'gauge',
  );
  const sortedPools = [...pools].sort((a, b) => a.name.localeCompare(b.name) || a.id.localeCompare(b.id));
  for (const pool of sortedPools) {
    const poolLabel = sanitizeEnvLabel(pool.name, pool.id);
    const intent = computePoolScaleIntent(pool);
    lines.push(
      `t3_hub_worker_pool_desired_delta${formatLabels({ pool: poolLabel })} ${formatMetricNumber(intent.desiredDelta)}`,
    );
  }

  return `${lines.join('\n')}\n`;
}
