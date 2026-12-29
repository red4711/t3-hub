import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { decryptEnvelopeUtf8, encryptEnvelope } from './crypto.ts';
import { CoreError } from './ops/types.ts';
import { ORCHESTRATION_PROTOCOL_VERSION } from './t3/dpop.ts';

export type EnvironmentLifecycle = 'persistent' | 'ephemeral';
export type TrustTier = 'core' | 'workstation' | 'worker' | 'sandbox';
export type TransportClass =
  | 'tailnet'
  | 't3-relay'
  | 'public-https'
  | 'lan-https'
  | 'loopback-test';
export type EgressZone = 'tailnet' | 'internet' | 'lan';
export type EndpointPurpose = 'control' | 'mesh' | 'human' | 'all';
export type EndpointProbeStatus = 'ok' | 'error';
export type EndpointApprovalStatus = 'approved' | 'pending';
export type EnvironmentStatus =
  | 'quarantined'
  | 'active'
  | 'observe_only'
  | 'needs_reauth'
  | 'decommissioning';
export type QuarantineReason = 'lost_host' | 'environment_id_mismatch' | 'lane1_pending';
export type PeerAccessLevel =
  | 'none'
  | 'read-only'
  | 'approval-required'
  | 'auto-accept-edits'
  | 'auto'
  | 'full-access';

export interface EnvironmentEndpointRecord {
  id: string;
  env_id: string;
  url: string;
  label: string | null;
  transport_class: TransportClass;
  purpose: EndpointPurpose;
  priority: number;
  approval_status: EndpointApprovalStatus;
  approved_by: string | null;
  added_by: string | null;
  last_auth_verified_at: string | null;
  last_probe_status: EndpointProbeStatus | null;
  last_probe_latency_ms: number | null;
  last_probed_at: string | null;
  last_probe_error: string | null;
  consecutive_failures: number;
  created_at: string;
}

export interface EnvironmentEndpointDto {
  id: string;
  envId: string;
  url: string;
  label: string | null;
  transportClass: TransportClass;
  purpose: EndpointPurpose;
  priority: number;
  approvalStatus: EndpointApprovalStatus;
  approvedBy: string | null;
  addedBy: string | null;
  lastAuthVerifiedAt: string | null;
  lastProbeStatus: EndpointProbeStatus | null;
  lastProbeLatencyMs: number | null;
  lastProbedAt: string | null;
  lastProbeError: string | null;
  consecutiveFailures: number;
  createdAt: string;
}

export interface EnvironmentRecord {
  id: string;
  environment_id: string;
  label: string;
  primary_url: string;
  alternate_urls_json: string;
  transport_class: TransportClass;
  egress_zones_json: string;
  tailscale_stable_id: string | null;
  os: string | null;
  server_version: string | null;
  orchestration_proto: number | null;
  always_on: number | null;
  lifecycle: EnvironmentLifecycle;
  reap_after_minutes: number | null;
  trust_tier: TrustTier;
  mesh_enabled: number;
  status: EnvironmentStatus;
  quarantine_reason: QuarantineReason | null;
  pre_reauth_status: EnvironmentStatus | null;
  pre_reauth_quarantine_reason: QuarantineReason | null;
  linked_env_enabled: number | null;
  capabilities_json: string;
  hub_scopes_json: string;
  dpop_thumbprint: string;
  dpop_session_id: string | null;
  dpop_private_jwk_enc: Uint8Array;
  dpop_access_token_enc: Uint8Array;
  dpop_token_expires_at: string;
  dpop_window_expires_at: string;
  online: number;
  offline_since_at: string | null;
  last_seen_at: string | null;
  last_error: string | null;
  created_at: string;
  updated_at: string;
}

export interface SanitizedEnvironmentDto {
  id: string;
  environmentId: string;
  label: string;
  primaryUrl: string;
  alternateUrls: string[];
  humanUrls?: string[];
  transportClass: TransportClass;
  egressZones: EgressZone[];
  endpoints: EnvironmentEndpointDto[];
  tailscaleStableId: string | null;
  os: string | null;
  serverVersion: string | null;
  orchestrationProto: number | null;
  alwaysOn: boolean | null;
  lifecycle: EnvironmentLifecycle;
  reapAfterMinutes: number | null;
  trustTier: TrustTier;
  meshEnabled: boolean;
  status: EnvironmentStatus;
  quarantineReason: QuarantineReason | null;
  linkedEnvEnabled: boolean | null;
  capabilities: Record<string, unknown>;
  hubScopes: string[];
  dpopThumbprint?: string;
  dpopSessionId?: string | null;
  dpopTokenExpiresAt: string;
  dpopWindowExpiresAt: string;
  online: boolean;
  offlineSinceAt: string | null;
  lastSeenAt: string | null;
  lastError: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface EnvironmentSecrets {
  privateJwk: Record<string, unknown>;
  accessToken: string;
}

export interface InsertEnvironmentInput {
  id: string;
  environmentId: string;
  label: string;
  primaryUrl: string;
  alternateUrls?: string[];
  transportClass?: TransportClass;
  egressZones?: EgressZone[];
  tailscaleStableId?: string | null;
  os?: string | null;
  serverVersion?: string | null;
  orchestrationProto?: number | null;
  alwaysOn?: boolean | null;
  lifecycle: EnvironmentLifecycle;
  reapAfterMinutes?: number | null;
  trustTier: TrustTier;
  meshEnabled: boolean;
  status: EnvironmentStatus;
  quarantineReason?: QuarantineReason | null;
  linkedEnvEnabled?: boolean | null;
  capabilities?: Record<string, unknown>;
  hubScopes?: string[];
  dpopThumbprint: string;
  dpopSessionId?: string | null;
  dpopPrivateJwk: Record<string, unknown>;
  dpopAccessToken: string;
  dpopTokenExpiresAt: string;
  dpopWindowExpiresAt: string;
  online?: boolean;
  lastSeenAt?: string | null;
}

export interface WebAuthnCredentialRecord {
  id: string;
  owner_login: string;
  label: string;
  public_key_cose: Uint8Array;
  counter: number;
  transports_json: string;
  created_at: string;
  last_used_at: string | null;
}

export interface WebAuthnSessionRecord {
  id: string;
  token_hash: string;
  owner_login: string;
  credential_id: string;
  created_at: string;
  expires_at: string;
  last_seen_at: string;
  revoked_at: string | null;
}

export interface AuditLogRecord {
  id: number;
  ts: string;
  actor: string;
  action: string;
  target: string | null;
  outcome: 'ok' | 'denied' | 'error';
  detail_json: string;
}

export interface ProtectedSessionRecord {
  env_id: string;
  session_id: string;
  reason: string;
  created_by: string;
  created_at: string;
}

export type PendingActionType =
  | 'revoke_session'
  | 'unlink_peer'
  | 'revoke_peer_session'
  | 'revoke_all_non_protected'
  | 'revoke_pairing_link';

export interface PendingActionRecord {
  id: string;
  env_id: string;
  action_type: PendingActionType;
  payload_json: string;
  created_by: string;
  created_at: string;
  not_before: string | null;
  completed_at: string | null;
  last_error: string | null;
}

export interface MeshEdgePolicyRecord {
  source_env_id: string;
  target_env_id: string;
  access_override: PeerAccessLevel | null;
  override_expires_at: string | null;
  approved_by: string | null;
  updated_at: string;
}

export type MeshEdgeRow = MeshEdgePolicyRecord;

export interface MeshEdgeDto {
  sourceEnvId: string;
  targetEnvId: string;
  accessOverride: PeerAccessLevel | null;
  overrideExpiresAt: string | null;
  approvedBy: string | null;
  updatedAt: string;
}

export interface MeshEdgeStateRecord {
  source_env_id: string;
  target_env_id: string;
  desired_access: PeerAccessLevel;
  observed_access: PeerAccessLevel | null;
  target_session_id: string | null;
  state: string;
  observed_expires_at: string | null;
  observed_urls_json: string | null;
  last_linked_url: string | null;
  retry_after: string | null;
  attempt_count: number;
  last_reconciled_at: string | null;
  last_error: string | null;
}

export type DeviceSurface = 'desktop' | 'mobile' | 'browser';
export type ScopeProfile = 'full' | 'operate' | 'read-only';

export interface DeviceRecord {
  id: string;
  label: string;
  surface: DeviceSurface;
  default_profile: ScopeProfile;
  created_at: string;
}

export interface IssuedSessionRecord {
  env_id: string;
  session_id: string;
  kind: 'human' | 'peer-link';
  device_id: string | null;
  source_env_id: string | null;
  created_at: string;
  revoked_at: string | null;
}

export interface MintedPairingLinkRecord {
  env_id: string;
  pairing_link_id: string;
  endpoint_id: string | null;
  device_id: string | null;
  created_by: string;
  created_at: string;
  revoked_at: string | null;
}

export type WorkerTrustTier = 'worker' | 'sandbox';
export type WorkerOutboundAccess = 'none' | 'read-only';
export type WorkerInboundCoreAccess =
  | 'read-only'
  | 'approval-required'
  | 'auto-accept-edits'
  | 'auto'
  | 'full-access';

export interface WorkerJoinTokenRecord {
  id: string;
  token_hash: string;
  allowed_tag: string;
  trust_tier: WorkerTrustTier;
  lifecycle: EnvironmentLifecycle;
  outbound_access: WorkerOutboundAccess;
  inbound_from_core: WorkerInboundCoreAccess;
  inbound_from_ws: PeerAccessLevel;
  reap_after_minutes: number;
  max_uses: number;
  uses_count: number;
  created_by: string;
  expires_at: string;
  revoked_at: string | null;
}

export type AgentTokenBindingType = 'stable_id' | 'tag' | 'owner_login';

export type WorkspaceRecipeTrustTier = 'worker' | 'sandbox';

export interface WorkspaceRecipeRecord {
  id: string;
  name: string;
  description: string | null;
  trust_tier: WorkspaceRecipeTrustTier;
  ephemeral: number;
  providers_json: string;
  repos_json: string;
  ttl_seconds: number;
  created_by: string;
  created_at: string;
  updated_at: string;
}

export interface WorkspaceRecipeDto {
  id: string;
  name: string;
  description: string | null;
  trustTier: WorkspaceRecipeTrustTier;
  ephemeral: boolean;
  providers: string[];
  repos: string[];
  ttlSeconds: number;
  createdBy: string;
  createdAt: string;
  updatedAt: string;
}

export interface WorkerPoolRecord {
  id: string;
  name: string;
  recipe_id: string;
  min_idle: number;
  max_total: number;
  enabled: number;
  observed_running: number;
  observed_idle: number;
  last_agent_heartbeat_at: string | null;
  last_agent_node: string | null;
  created_by: string;
  created_at: string;
  updated_at: string;
}

export interface WorkerPoolDto {
  id: string;
  name: string;
  recipeId: string;
  minIdle: number;
  maxTotal: number;
  enabled: boolean;
  observedRunning: number;
  observedIdle: number;
  lastAgentHeartbeatAt: string | null;
  lastAgentNode: string | null;
  createdBy: string;
  createdAt: string;
  updatedAt: string;
}

export interface AgentTokenRecord {
  id: string;
  label: string;
  salt: string;
  secret_hash: string;
  scopes_json: string;
  binding_type: AgentTokenBindingType;
  binding_value: string;
  parent_token_id: string | null;
  created_by: string;
  created_at: string;
  expires_at: string | null;
  revoked_at: string | null;
  revoked_by: string | null;
  last_used_at: string | null;
  last_used_ip: string | null;
}

export interface SanitizedAgentTokenDto {
  id: string;
  label: string;
  scopes: string[];
  bindingType: AgentTokenBindingType;
  bindingValue: string;
  parentTokenId: string | null;
  createdBy: string;
  createdAt: string;
  expiresAt: string | null;
  revokedAt: string | null;
  revokedBy: string | null;
  lastUsedAt: string | null;
  lastUsedIp: string | null;
  active: boolean;
}

const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS webauthn_credentials (
  id                     TEXT PRIMARY KEY,
  owner_login            TEXT NOT NULL,
  label                  TEXT NOT NULL,
  public_key_cose        BLOB NOT NULL,
  counter                INTEGER NOT NULL,
  transports_json        TEXT NOT NULL DEFAULT '[]',
  created_at             TEXT NOT NULL,
  last_used_at           TEXT
);

CREATE TABLE IF NOT EXISTS webauthn_sessions (
  id                     TEXT PRIMARY KEY,
  token_hash             TEXT UNIQUE NOT NULL,
  owner_login            TEXT NOT NULL,
  credential_id          TEXT NOT NULL REFERENCES webauthn_credentials(id) ON DELETE CASCADE,
  created_at             TEXT NOT NULL,
  expires_at             TEXT NOT NULL,
  last_seen_at           TEXT NOT NULL,
  revoked_at             TEXT
);

CREATE INDEX IF NOT EXISTS idx_webauthn_sessions_expires
  ON webauthn_sessions(expires_at);

CREATE TABLE IF NOT EXISTS environments (
  id                     TEXT PRIMARY KEY,
  environment_id         TEXT UNIQUE NOT NULL,
  label                  TEXT UNIQUE NOT NULL,
  primary_url            TEXT NOT NULL,
  alternate_urls_json    TEXT NOT NULL DEFAULT '[]',
  transport_class        TEXT NOT NULL DEFAULT 'tailnet' CHECK (transport_class IN ('tailnet','t3-relay','public-https','lan-https','loopback-test')),
  egress_zones_json      TEXT NOT NULL DEFAULT '["tailnet","internet"]',
  tailscale_stable_id    TEXT,
  os                     TEXT,
  server_version         TEXT,
  orchestration_proto    INTEGER,
  always_on              INTEGER,
  lifecycle              TEXT NOT NULL CHECK (lifecycle IN ('persistent','ephemeral')),
  reap_after_minutes     INTEGER,
  trust_tier             TEXT NOT NULL CHECK (trust_tier IN ('core','workstation','worker','sandbox')),
  mesh_enabled           INTEGER NOT NULL DEFAULT 0,
  status                 TEXT NOT NULL CHECK (status IN ('quarantined','active','observe_only','needs_reauth','decommissioning')),
  quarantine_reason      TEXT CHECK (quarantine_reason IS NULL OR quarantine_reason IN ('lost_host','environment_id_mismatch','lane1_pending')),
  pre_reauth_status      TEXT CHECK (pre_reauth_status IS NULL OR pre_reauth_status IN ('quarantined','active','observe_only','needs_reauth','decommissioning')),
  pre_reauth_quarantine_reason TEXT CHECK (pre_reauth_quarantine_reason IS NULL OR pre_reauth_quarantine_reason IN ('lost_host','environment_id_mismatch','lane1_pending')),
  linked_env_enabled     INTEGER,
  capabilities_json      TEXT NOT NULL DEFAULT '{}',
  hub_scopes_json        TEXT NOT NULL DEFAULT '[]',
  dpop_thumbprint        TEXT NOT NULL,
  dpop_session_id        TEXT,
  dpop_private_jwk_enc   BLOB NOT NULL,
  dpop_access_token_enc  BLOB NOT NULL,
  dpop_token_expires_at  TEXT NOT NULL,
  dpop_window_expires_at TEXT NOT NULL,
  online                 INTEGER NOT NULL DEFAULT 0,
  offline_since_at       TEXT,
  last_seen_at           TEXT,
  last_error             TEXT,
  created_at             TEXT NOT NULL,
  updated_at             TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS environment_endpoints (
  id                     TEXT PRIMARY KEY,
  env_id                 TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
  url                    TEXT NOT NULL,
  label                  TEXT,
  transport_class        TEXT NOT NULL CHECK (transport_class IN ('tailnet','t3-relay','public-https','lan-https','loopback-test')),
  purpose                TEXT NOT NULL CHECK (purpose IN ('control','mesh','human','all')),
  priority               INTEGER NOT NULL DEFAULT 100,
  approval_status        TEXT NOT NULL DEFAULT 'approved' CHECK (approval_status IN ('approved','pending')),
  approved_by            TEXT,
  added_by               TEXT,
  last_auth_verified_at  TEXT,
  last_probe_status      TEXT CHECK (last_probe_status IS NULL OR last_probe_status IN ('ok','error')),
  last_probe_latency_ms  INTEGER,
  last_probed_at         TEXT,
  last_probe_error       TEXT,
  consecutive_failures   INTEGER NOT NULL DEFAULT 0,
  created_at             TEXT NOT NULL,
  UNIQUE (env_id, url, purpose)
);

CREATE INDEX IF NOT EXISTS idx_environment_endpoints_env
  ON environment_endpoints(env_id, priority ASC);

CREATE TABLE IF NOT EXISTS mesh_edges (
  source_env_id          TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
  target_env_id          TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
  access_override        TEXT CHECK (access_override IN ('none','read-only','approval-required','auto-accept-edits','auto','full-access')),
  override_expires_at    TEXT,
  approved_by            TEXT,
  updated_at             TEXT NOT NULL,
  PRIMARY KEY (source_env_id, target_env_id),
  CHECK (source_env_id <> target_env_id)
);

CREATE TABLE IF NOT EXISTS mesh_edge_state (
  source_env_id          TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
  target_env_id          TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
  desired_access         TEXT NOT NULL,
  observed_access        TEXT,
  target_session_id      TEXT,
  state                  TEXT NOT NULL,
  observed_expires_at    TEXT,
  observed_urls_json     TEXT,
  last_linked_url        TEXT,
  retry_after            TEXT,
  attempt_count          INTEGER NOT NULL DEFAULT 0,
  last_reconciled_at     TEXT,
  last_error             TEXT,
  PRIMARY KEY (source_env_id, target_env_id),
  CHECK (source_env_id <> target_env_id)
);

CREATE TABLE IF NOT EXISTS devices (
  id                     TEXT PRIMARY KEY,
  label                  TEXT UNIQUE NOT NULL,
  surface                TEXT NOT NULL CHECK (surface IN ('desktop','mobile','browser')),
  default_profile        TEXT NOT NULL CHECK (default_profile IN ('full','operate','read-only')),
  created_at             TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS issued_sessions (
  env_id                 TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
  session_id             TEXT NOT NULL,
  kind                   TEXT NOT NULL CHECK (kind IN ('human','peer-link')),
  device_id              TEXT REFERENCES devices(id) ON DELETE SET NULL,
  source_env_id          TEXT REFERENCES environments(id) ON DELETE SET NULL,
  created_at             TEXT NOT NULL,
  revoked_at             TEXT,
  PRIMARY KEY (env_id, session_id)
);

CREATE TABLE IF NOT EXISTS minted_pairing_links (
  env_id                 TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
  pairing_link_id        TEXT NOT NULL,
  endpoint_id            TEXT,
  device_id              TEXT REFERENCES devices(id) ON DELETE SET NULL,
  created_by             TEXT NOT NULL,
  created_at             TEXT NOT NULL,
  revoked_at             TEXT,
  PRIMARY KEY (env_id, pairing_link_id)
);

CREATE TABLE IF NOT EXISTS protected_sessions (
  env_id                 TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
  session_id             TEXT NOT NULL,
  reason                 TEXT NOT NULL,
  created_by             TEXT NOT NULL,
  created_at             TEXT NOT NULL,
  PRIMARY KEY (env_id, session_id)
);

CREATE TABLE IF NOT EXISTS worker_join_tokens (
  id                     TEXT PRIMARY KEY,
  token_hash             TEXT UNIQUE NOT NULL,
  allowed_tag            TEXT NOT NULL DEFAULT 'tag:t3-worker',
  trust_tier             TEXT NOT NULL DEFAULT 'worker' CHECK (trust_tier IN ('worker','sandbox')),
  lifecycle              TEXT NOT NULL CHECK (lifecycle IN ('ephemeral','persistent')),
  outbound_access        TEXT NOT NULL CHECK (outbound_access IN ('none','read-only')),
  inbound_from_core      TEXT NOT NULL CHECK (inbound_from_core IN ('read-only','approval-required','auto-accept-edits','auto','full-access')),
  inbound_from_ws        TEXT NOT NULL CHECK (inbound_from_ws IN ('none','read-only','approval-required','auto-accept-edits','auto','full-access')),
  reap_after_minutes     INTEGER NOT NULL DEFAULT 15,
  max_uses               INTEGER NOT NULL DEFAULT 1,
  uses_count             INTEGER NOT NULL DEFAULT 0,
  created_by             TEXT NOT NULL,
  expires_at             TEXT NOT NULL,
  revoked_at             TEXT
);

CREATE TABLE IF NOT EXISTS pending_revocations (
  id                     TEXT PRIMARY KEY,
  env_id                 TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
  action_type            TEXT NOT NULL CHECK (action_type IN ('revoke_session','unlink_peer','revoke_peer_session','revoke_all_non_protected','revoke_pairing_link')),
  payload_json           TEXT NOT NULL,
  created_by             TEXT NOT NULL,
  created_at             TEXT NOT NULL,
  not_before             TEXT,
  completed_at           TEXT,
  last_error             TEXT
);

CREATE INDEX IF NOT EXISTS idx_pending_revocations_open
  ON pending_revocations(env_id) WHERE completed_at IS NULL;

CREATE TABLE IF NOT EXISTS audit_log (
  id                     INTEGER PRIMARY KEY AUTOINCREMENT,
  ts                     TEXT NOT NULL,
  actor                  TEXT NOT NULL,
  action                 TEXT NOT NULL,
  target                 TEXT,
  outcome                TEXT NOT NULL CHECK (outcome IN ('ok','denied','error')),
  detail_json            TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_log_ts ON audit_log(ts DESC);

CREATE TABLE IF NOT EXISTS agent_tokens (
  id                     TEXT PRIMARY KEY,
  label                  TEXT UNIQUE NOT NULL,
  salt                   TEXT NOT NULL,
  secret_hash            TEXT NOT NULL,
  scopes_json            TEXT NOT NULL,
  binding_type           TEXT NOT NULL CHECK (binding_type IN ('stable_id','tag','owner_login')),
  binding_value          TEXT NOT NULL,
  parent_token_id        TEXT,
  created_by             TEXT NOT NULL,
  created_at             TEXT NOT NULL,
  expires_at             TEXT,
  revoked_at             TEXT,
  revoked_by             TEXT,
  last_used_at           TEXT,
  last_used_ip           TEXT
);

CREATE INDEX IF NOT EXISTS idx_agent_tokens_active
  ON agent_tokens(revoked_at, expires_at);

CREATE TABLE IF NOT EXISTS settings_kv (
  key                    TEXT PRIMARY KEY,
  value_json             TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS workspace_recipes (
  id                     TEXT PRIMARY KEY,
  name                   TEXT UNIQUE NOT NULL,
  description            TEXT,
  trust_tier             TEXT NOT NULL CHECK (trust_tier IN ('worker','sandbox')),
  ephemeral              INTEGER NOT NULL DEFAULT 1,
  providers_json         TEXT NOT NULL DEFAULT '[]',
  repos_json             TEXT NOT NULL DEFAULT '[]',
  ttl_seconds            INTEGER NOT NULL DEFAULT 3600,
  created_by             TEXT NOT NULL,
  created_at             TEXT NOT NULL,
  updated_at             TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS worker_pools (
  id                     TEXT PRIMARY KEY,
  name                   TEXT UNIQUE NOT NULL,
  recipe_id              TEXT NOT NULL REFERENCES workspace_recipes(id) ON DELETE RESTRICT,
  min_idle               INTEGER NOT NULL DEFAULT 0,
  max_total              INTEGER NOT NULL DEFAULT 4,
  enabled                INTEGER NOT NULL DEFAULT 1,
  observed_running       INTEGER NOT NULL DEFAULT 0,
  observed_idle          INTEGER NOT NULL DEFAULT 0,
  last_agent_heartbeat_at TEXT,
  last_agent_node        TEXT,
  created_by             TEXT NOT NULL,
  created_at             TEXT NOT NULL,
  updated_at             TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_worker_pools_recipe
  ON worker_pools(recipe_id);
`;

function safeParseJson<T>(raw: string, fallback: T): T {
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

export function inferTransportClassFromUrl(rawUrl: string): TransportClass {
  try {
    const u = new URL(rawUrl);
    const host = u.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
    if (u.protocol === 'http:' && host === '127.0.0.1') return 'loopback-test';
    if (host.endsWith('.t3coderelay.com')) return 't3-relay';
    if (net.isIP(host) !== 0) return 'lan-https';
    return 'tailnet';
  } catch {
    return 'tailnet';
  }
}

export function defaultPriorityForTransport(transportClass: TransportClass): number {
  switch (transportClass) {
    case 'tailnet':
    case 'loopback-test':
      return 10;
    case 'lan-https':
      return 20;
    case 'public-https':
      return 30;
    case 't3-relay':
      return 40;
  }
}

export function defaultEgressZonesForDbTransport(transportClass: TransportClass): EgressZone[] {
  switch (transportClass) {
    case 'tailnet':
    case 'loopback-test':
      return ['tailnet', 'internet'];
    case 't3-relay':
    case 'public-https':
      return ['internet'];
    case 'lan-https':
      return ['lan'];
  }
}

export function toEndpointDto(row: EnvironmentEndpointRecord): EnvironmentEndpointDto {
  return {
    id: row.id,
    envId: row.env_id,
    url: row.url,
    label: row.label ?? null,
    transportClass: row.transport_class,
    purpose: row.purpose,
    priority: row.priority,
    approvalStatus: row.approval_status ?? 'approved',
    approvedBy: row.approved_by ?? null,
    addedBy: row.added_by ?? null,
    lastAuthVerifiedAt: row.last_auth_verified_at ?? null,
    lastProbeStatus: row.last_probe_status ?? null,
    lastProbeLatencyMs: row.last_probe_latency_ms ?? null,
    lastProbedAt: row.last_probed_at ?? null,
    lastProbeError: row.last_probe_error ?? null,
    consecutiveFailures: typeof row.consecutive_failures === 'number' ? row.consecutive_failures : 0,
    createdAt: row.created_at,
  };
}

/**
 * Computes peer-routable alternate URLs (H-18 / H-01):
 * includes ONLY `approval_status === 'approved'` endpoints with `purpose` in `('mesh', 'all')`
 * (NEVER `control`, NEVER `human`-only, NEVER `pending`), sorted by priority ASC.
 */
export function computeAlternateUrlsFromEndpoints(
  primaryUrl: string,
  endpoints: readonly EnvironmentEndpointRecord[],
): string[] {
  const sorted = [...endpoints].sort((a, b) => {
    if (a.priority !== b.priority) return a.priority - b.priority;
    return a.created_at.localeCompare(b.created_at);
  });
  const seen = new Set<string>([primaryUrl]);
  const alternates: string[] = [];
  for (const ep of sorted) {
    if (ep.approval_status !== 'approved') continue;
    if (ep.purpose !== 'mesh' && ep.purpose !== 'all') continue;
    if (!ep.url || seen.has(ep.url)) continue;
    seen.add(ep.url);
    alternates.push(ep.url);
  }
  return alternates;
}

export function computeHumanUrlsFromEndpoints(
  primaryUrl: string,
  endpoints: readonly EnvironmentEndpointRecord[],
): string[] {
  const sorted = [...endpoints].sort((a, b) => {
    if (a.priority !== b.priority) return a.priority - b.priority;
    return a.created_at.localeCompare(b.created_at);
  });
  const seen = new Set<string>([primaryUrl]);
  const humanUrls: string[] = [];
  for (const ep of sorted) {
    if (ep.approval_status !== 'approved') continue;
    if (ep.purpose !== 'human') continue;
    if (!ep.url || seen.has(ep.url)) continue;
    seen.add(ep.url);
    humanUrls.push(ep.url);
  }
  return humanUrls;
}

export function toSanitizedAgentTokenDto(
  row: AgentTokenRecord,
  nowMs = Date.now(),
): SanitizedAgentTokenDto {
  const scopes = safeParseJson<string[]>(row.scopes_json, []);
  const active =
    row.revoked_at === null &&
    (row.expires_at === null || Date.parse(row.expires_at) > nowMs);
  return {
    id: row.id,
    label: row.label,
    scopes: Array.isArray(scopes) ? scopes : [],
    bindingType: row.binding_type,
    bindingValue: row.binding_value,
    parentTokenId: row.parent_token_id ?? null,
    createdBy: row.created_by,
    createdAt: row.created_at,
    expiresAt: row.expires_at,
    revokedAt: row.revoked_at,
    revokedBy: row.revoked_by,
    lastUsedAt: row.last_used_at,
    lastUsedIp: row.last_used_ip,
    active,
  };
}

export function toSanitizedEnvironmentDto(
  row: EnvironmentRecord,
  endpoints: readonly EnvironmentEndpointRecord[] = [],
  opts: { includeHumanUrls?: boolean; isOwner?: boolean } = {},
): SanitizedEnvironmentDto {
  const isOwner = opts.isOwner !== false;
  const transportClass = (row.transport_class || inferTransportClassFromUrl(row.primary_url)) as TransportClass;
  const parsedZones = safeParseJson<EgressZone[]>(
    row.egress_zones_json || '[]',
    defaultEgressZonesForDbTransport(transportClass),
  );
  const alternateUrls =
    endpoints.length > 0
      ? computeAlternateUrlsFromEndpoints(row.primary_url, endpoints)
      : safeParseJson<string[]>(row.alternate_urls_json, []).filter((u, idx, arr) => {
          return typeof u === 'string' && u !== row.primary_url && arr.indexOf(u) === idx;
        });
  const humanUrls =
    isOwner && opts.includeHumanUrls
      ? computeHumanUrlsFromEndpoints(row.primary_url, endpoints)
      : undefined;
  // R-1 / H-18: Non-owner actors MUST NOT see human-only or unapproved/pending endpoints,
  // nor dpopSessionId / dpopThumbprint!
  const visibleEndpoints = isOwner
    ? endpoints
    : endpoints.filter((ep) => ep.purpose !== 'human' && ep.approval_status === 'approved');
  return {
    id: row.id,
    environmentId: row.environment_id,
    label: row.label,
    primaryUrl: row.primary_url,
    alternateUrls,
    ...(humanUrls !== undefined ? { humanUrls } : {}),
    transportClass,
    egressZones: Array.isArray(parsedZones) ? parsedZones : defaultEgressZonesForDbTransport(transportClass),
    endpoints: visibleEndpoints.map(toEndpointDto),
    tailscaleStableId: row.tailscale_stable_id,
    os: row.os,
    serverVersion: row.server_version,
    orchestrationProto: row.orchestration_proto,
    alwaysOn: row.always_on === null ? null : row.always_on === 1,
    lifecycle: row.lifecycle,
    reapAfterMinutes: row.reap_after_minutes,
    trustTier: row.trust_tier,
    meshEnabled: row.mesh_enabled === 1,
    status: row.status,
    quarantineReason: row.quarantine_reason ?? null,
    linkedEnvEnabled: row.linked_env_enabled === null ? null : row.linked_env_enabled === 1,
    capabilities: safeParseJson<Record<string, unknown>>(row.capabilities_json, {}),
    hubScopes: safeParseJson<string[]>(row.hub_scopes_json, []),
    ...(isOwner
      ? {
          dpopThumbprint: row.dpop_thumbprint,
          dpopSessionId: row.dpop_session_id,
        }
      : {}),
    dpopTokenExpiresAt: row.dpop_token_expires_at,
    dpopWindowExpiresAt: row.dpop_window_expires_at,
    online: row.online === 1,
    offlineSinceAt: row.offline_since_at,
    lastSeenAt: row.last_seen_at,
    lastError: row.last_error,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export function toWorkspaceRecipeDto(row: WorkspaceRecipeRecord): WorkspaceRecipeDto {
  const providers = safeParseJson<string[]>(row.providers_json, []);
  const repos = safeParseJson<string[]>(row.repos_json, []);
  return {
    id: row.id,
    name: row.name,
    description: row.description ?? null,
    trustTier: row.trust_tier,
    ephemeral: row.ephemeral === 1,
    providers: Array.isArray(providers) ? providers : [],
    repos: Array.isArray(repos) ? repos : [],
    ttlSeconds: row.ttl_seconds,
    createdBy: row.created_by,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export function toWorkerPoolDto(row: WorkerPoolRecord): WorkerPoolDto {
  return {
    id: row.id,
    name: row.name,
    recipeId: row.recipe_id,
    minIdle: row.min_idle,
    maxTotal: row.max_total,
    enabled: row.enabled === 1,
    observedRunning: row.observed_running,
    observedIdle: row.observed_idle,
    lastAgentHeartbeatAt: row.last_agent_heartbeat_at ?? null,
    lastAgentNode: row.last_agent_node ?? null,
    createdBy: row.created_by,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export const CURRENT_SCHEMA_VERSION = 20;

export class HubDatabase {
  public readonly db: DatabaseSync;
  public readonly dbPath: string;
  private readonly masterKey: Buffer;
  private txDepth = 0;
  private closed = false;

  constructor(dbPath: string, masterKey: Buffer) {
    if (masterKey.length !== 32) {
      throw new Error('HubDatabase requires a 32-byte master key');
    }
    this.dbPath = dbPath;
    this.masterKey = Buffer.from(masterKey);

    if (dbPath !== ':memory:') {
      const dir = path.dirname(dbPath);
      fs.mkdirSync(dir, { recursive: true, mode: 0o750 });
    }

    this.db = new DatabaseSync(dbPath);
    this.db.exec('PRAGMA journal_mode = WAL;');
    this.db.exec('PRAGMA foreign_keys = ON;');
    // H-36: Durable commits on power loss in WAL mode (tiny write volume)
    this.db.exec('PRAGMA synchronous = FULL;');
    this.db.exec('PRAGMA busy_timeout = 5000;');
    this.db.exec(SCHEMA_SQL);
    this.runMigrations();

    this.enforcePermissions();
  }

  public getSchemaVersion(): number {
    const row = this.db.prepare('PRAGMA user_version').get() as unknown as {
      user_version?: number;
    };
    return Number(row?.user_version ?? 0);
  }

  public isClosed(): boolean {
    return this.closed;
  }

  /**
   * Synchronous atomic transaction helper (H-06 / H-20 / H-34 / H-35).
   * Uses `BEGIN IMMEDIATE` for outer transactions and `SAVEPOINT` for nested transactions,
   * tracking `committed` so post-COMMIT errors NEVER trigger a double ROLLBACK.
   */
  public transaction<T>(fn: () => T): T {
    const isOuter = this.txDepth === 0;
    const savepointName = `sp_${this.txDepth}`;
    let committed = false;

    if (isOuter) {
      this.db.exec('BEGIN IMMEDIATE;');
    } else {
      this.db.exec(`SAVEPOINT ${savepointName};`);
    }
    this.txDepth += 1;

    try {
      const result = fn();
      if (isOuter) {
        this.db.exec('COMMIT;');
      } else {
        this.db.exec(`RELEASE SAVEPOINT ${savepointName};`);
      }
      committed = true;
      return result;
    } catch (err) {
      if (!committed) {
        try {
          if (isOuter) {
            this.db.exec('ROLLBACK;');
          } else {
            this.db.exec(`ROLLBACK TO SAVEPOINT ${savepointName};`);
            this.db.exec(`RELEASE SAVEPOINT ${savepointName};`);
          }
        } catch {
          // Guarded rollback: never mask the original error
        }
      }
      throw err;
    } finally {
      this.txDepth = Math.max(0, this.txDepth - 1);
    }
  }

  private runMigrations(): void {
    const workerCols = this.db
      .prepare('PRAGMA table_info(worker_join_tokens)')
      .all() as unknown as Array<{ name: string }>;
    if (!workerCols.some((c) => c.name === 'trust_tier')) {
      this.db.exec(
        "ALTER TABLE worker_join_tokens ADD COLUMN trust_tier TEXT NOT NULL DEFAULT 'worker' CHECK (trust_tier IN ('worker','sandbox'));",
      );
    }

    const envCols = this.db
      .prepare('PRAGMA table_info(environments)')
      .all() as unknown as Array<{ name: string }>;
    if (!envCols.some((c) => c.name === 'transport_class')) {
      this.db.exec(
        "ALTER TABLE environments ADD COLUMN transport_class TEXT NOT NULL DEFAULT 'tailnet' CHECK (transport_class IN ('tailnet','t3-relay','public-https','lan-https','loopback-test'));",
      );
    }
    if (!envCols.some((c) => c.name === 'egress_zones_json')) {
      this.db.exec(
        `ALTER TABLE environments ADD COLUMN egress_zones_json TEXT NOT NULL DEFAULT '["tailnet","internet"]';`,
      );
    }
    if (!envCols.some((c) => c.name === 'quarantine_reason')) {
      this.db.exec(
        `ALTER TABLE environments ADD COLUMN quarantine_reason TEXT CHECK (quarantine_reason IS NULL OR quarantine_reason IN ('lost_host','environment_id_mismatch','lane1_pending'));`,
      );
    }
    if (!envCols.some((c) => c.name === 'pre_reauth_status')) {
      this.db.exec(
        `ALTER TABLE environments ADD COLUMN pre_reauth_status TEXT CHECK (pre_reauth_status IS NULL OR pre_reauth_status IN ('quarantined','active','observe_only','needs_reauth','decommissioning'));`,
      );
    }
    if (!envCols.some((c) => c.name === 'pre_reauth_quarantine_reason')) {
      this.db.exec(
        `ALTER TABLE environments ADD COLUMN pre_reauth_quarantine_reason TEXT CHECK (pre_reauth_quarantine_reason IS NULL OR pre_reauth_quarantine_reason IN ('lost_host','environment_id_mismatch','lane1_pending'));`,
      );
    }

    const tokenCols = this.db
      .prepare('PRAGMA table_info(agent_tokens)')
      .all() as unknown as Array<{ name: string }>;
    if (!tokenCols.some((c) => c.name === 'parent_token_id')) {
      this.db.exec('ALTER TABLE agent_tokens ADD COLUMN parent_token_id TEXT;');
    }
    this.db.exec(
      'CREATE INDEX IF NOT EXISTS idx_agent_tokens_parent ON agent_tokens(parent_token_id);',
    );

    // Idempotent Stage 15 migration for environment_endpoints:
    // Expand purpose CHECK constraint to allow 'all' and add label + last_probe_* columns.
    const epTableMeta = this.db
      .prepare("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'environment_endpoints'")
      .get() as unknown as { sql?: string } | undefined;
    const epColsBefore = this.db
      .prepare('PRAGMA table_info(environment_endpoints)')
      .all() as unknown as Array<{ name: string }>;
    const epColNames = new Set(epColsBefore.map((c) => c.name));

    if (epTableMeta?.sql && !epTableMeta.sql.includes("'all'")) {
      const selLabel = epColNames.has('label') ? 'label' : 'NULL';
      const selStatus = epColNames.has('last_probe_status') ? 'last_probe_status' : 'NULL';
      const selLatency = epColNames.has('last_probe_latency_ms') ? 'last_probe_latency_ms' : 'NULL';
      const selProbedAt = epColNames.has('last_probed_at') ? 'last_probed_at' : 'NULL';
      const selError = epColNames.has('last_probe_error') ? 'last_probe_error' : 'NULL';

      this.db.exec('BEGIN IMMEDIATE;');
      try {
        this.db.exec(`
          CREATE TABLE environment_endpoints_v15 (
            id                     TEXT PRIMARY KEY,
            env_id                 TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
            url                    TEXT NOT NULL,
            label                  TEXT,
            transport_class        TEXT NOT NULL CHECK (transport_class IN ('tailnet','t3-relay','public-https','lan-https','loopback-test')),
            purpose                TEXT NOT NULL CHECK (purpose IN ('control','mesh','human','all')),
            priority               INTEGER NOT NULL DEFAULT 100,
            last_probe_status      TEXT CHECK (last_probe_status IS NULL OR last_probe_status IN ('ok','error')),
            last_probe_latency_ms  INTEGER,
            last_probed_at         TEXT,
            last_probe_error       TEXT,
            created_at             TEXT NOT NULL,
            UNIQUE (env_id, url, purpose)
          );
          INSERT INTO environment_endpoints_v15 (
            id, env_id, url, label, transport_class, purpose, priority,
            last_probe_status, last_probe_latency_ms, last_probed_at, last_probe_error, created_at
          )
          SELECT
            id, env_id, url, ${selLabel}, transport_class, purpose, priority,
            ${selStatus}, ${selLatency}, ${selProbedAt}, ${selError}, created_at
          FROM environment_endpoints;
          DROP TABLE environment_endpoints;
          ALTER TABLE environment_endpoints_v15 RENAME TO environment_endpoints;
          CREATE INDEX IF NOT EXISTS idx_environment_endpoints_env
            ON environment_endpoints(env_id, priority ASC);
        `);
        this.db.exec('COMMIT;');
      } catch (err) {
        this.db.exec('ROLLBACK;');
        throw err;
      }
    } else {
      if (!epColNames.has('label')) {
        this.db.exec('ALTER TABLE environment_endpoints ADD COLUMN label TEXT;');
      }
      if (!epColNames.has('last_probe_status')) {
        this.db.exec(
          "ALTER TABLE environment_endpoints ADD COLUMN last_probe_status TEXT CHECK (last_probe_status IS NULL OR last_probe_status IN ('ok','error'));",
        );
      }
      if (!epColNames.has('last_probe_latency_ms')) {
        this.db.exec('ALTER TABLE environment_endpoints ADD COLUMN last_probe_latency_ms INTEGER;');
      }
      if (!epColNames.has('last_probed_at')) {
        this.db.exec('ALTER TABLE environment_endpoints ADD COLUMN last_probed_at TEXT;');
      }
      if (!epColNames.has('last_probe_error')) {
        this.db.exec('ALTER TABLE environment_endpoints ADD COLUMN last_probe_error TEXT;');
      }
    }

    // Idempotent Wave 1 (H-01) migration for environment_endpoints approval & auth verification columns.
    // Existing pre-migration rows stay 'approved' so existing deployments experience zero breakage.
    const epColsAfter = this.db
      .prepare('PRAGMA table_info(environment_endpoints)')
      .all() as unknown as Array<{ name: string }>;
    const epColNamesAfter = new Set(epColsAfter.map((c) => c.name));
    if (!epColNamesAfter.has('approval_status')) {
      this.db.exec(
        "ALTER TABLE environment_endpoints ADD COLUMN approval_status TEXT NOT NULL DEFAULT 'approved' CHECK (approval_status IN ('approved','pending'));",
      );
    }
    if (!epColNamesAfter.has('approved_by')) {
      this.db.exec('ALTER TABLE environment_endpoints ADD COLUMN approved_by TEXT;');
    }
    if (!epColNamesAfter.has('added_by')) {
      this.db.exec('ALTER TABLE environment_endpoints ADD COLUMN added_by TEXT;');
    }
    if (!epColNamesAfter.has('last_auth_verified_at')) {
      this.db.exec('ALTER TABLE environment_endpoints ADD COLUMN last_auth_verified_at TEXT;');
    }
    // Idempotent Wave 2 (H-08) migration for consecutive probe failure tracking
    if (!epColNamesAfter.has('consecutive_failures')) {
      this.db.exec(
        'ALTER TABLE environment_endpoints ADD COLUMN consecutive_failures INTEGER NOT NULL DEFAULT 0;',
      );
    }

    // Idempotent Stage 18 (R-3) migration for mesh_edge_state.last_linked_url
    const edgeStateCols = this.db
      .prepare('PRAGMA table_info(mesh_edge_state)')
      .all() as unknown as Array<{ name: string }>;
    if (!edgeStateCols.some((c) => c.name === 'last_linked_url')) {
      this.db.exec('ALTER TABLE mesh_edge_state ADD COLUMN last_linked_url TEXT;');
    }

    // Idempotent Stage 18 (R-2) legacy non-control endpoint provenance migration:
    // Any existing non-control endpoint upgraded from Stage 15 or earlier (approved_by IS NULL AND added_by IS NULL)
    // is checked against audit_log for the most recent `env.endpoint.add` matching its env/url:
    // - Owner provenance (passkey:*, local-admin, or registered WebAuthn owner_login) -> keep approved & backfill approved_by/added_by
    // - Agent (`token:*`) or unknown provenance -> fail closed to `pending`, clear approved_by/last_auth_verified_at, and resync alternate_urls_json!
    const legacyNonControlEps = this.db
      .prepare(`
        SELECT id, env_id, url, approval_status
        FROM environment_endpoints
        WHERE purpose <> 'control' AND approved_by IS NULL AND added_by IS NULL
      `)
      .all() as unknown as Array<{
      id: string;
      env_id: string;
      url: string;
      approval_status: string;
    }>;

    if (legacyNonControlEps.length > 0) {
      const knownOwnerLogins = new Set<string>(
        (
          this.db
            .prepare('SELECT DISTINCT LOWER(owner_login) AS login FROM webauthn_credentials')
            .all() as unknown as Array<{ login: string }>
        )
          .map((r) => r.login)
          .filter((v): v is string => typeof v === 'string' && v.length > 0),
      );
      const isOwnerAuditActor = (actor: string): boolean => {
        if (!actor || actor.startsWith('token:')) return false;
        if (actor === 'local-admin' || actor.startsWith('passkey:')) return true;
        return knownOwnerLogins.has(actor.toLowerCase());
      };

      const auditByEnvStmt = this.db.prepare(`
        SELECT actor, detail_json
        FROM audit_log
        WHERE action = 'env.endpoint.add' AND target = ? AND outcome = 'ok'
        ORDER BY id DESC
      `);
      const markOwnerApprovedStmt = this.db.prepare(`
        UPDATE environment_endpoints
        SET approval_status = 'approved',
            approved_by = ?,
            added_by = ?
        WHERE id = ?
      `);
      const demotePendingStmt = this.db.prepare(`
        UPDATE environment_endpoints
        SET approval_status = 'pending',
            approved_by = NULL,
            last_auth_verified_at = NULL
        WHERE id = ?
      `);

      this.transaction(() => {
        const envsToResync = new Set<string>();
        const auditCache = new Map<string, Array<{ actor: string; detail_json: string }>>();

        for (const ep of legacyNonControlEps) {
          let auditRows = auditCache.get(ep.env_id);
          if (!auditRows) {
            auditRows = auditByEnvStmt.all(ep.env_id) as unknown as Array<{
              actor: string;
              detail_json: string;
            }>;
            auditCache.set(ep.env_id, auditRows);
          }

          let matchedActor: string | null = null;
          for (const row of auditRows) {
            const detail = safeParseJson<Record<string, unknown>>(row.detail_json, {});
            if (detail['url'] === ep.url || detail['endpointId'] === ep.id) {
              matchedActor = row.actor;
              break;
            }
          }

          if (matchedActor && isOwnerAuditActor(matchedActor)) {
            markOwnerApprovedStmt.run(matchedActor, matchedActor, ep.id);
          } else {
            demotePendingStmt.run(ep.id);
            envsToResync.add(ep.env_id);
          }
        }

        for (const envId of envsToResync) {
          this.syncEnvironmentAlternateUrls(envId);
        }
      });
    }

    // Idempotent Wave 2 (H-37 / H-39) migration for pending_revocations:
    // Expand action_type CHECK to allow 'revoke_pairing_link', add not_before, and create partial index.
    const prTableMeta = this.db
      .prepare("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'pending_revocations'")
      .get() as unknown as { sql?: string } | undefined;
    const prCols = this.db
      .prepare('PRAGMA table_info(pending_revocations)')
      .all() as unknown as Array<{ name: string }>;
    const prColNames = new Set(prCols.map((c) => c.name));

    if (prTableMeta?.sql && !prTableMeta.sql.includes("'revoke_pairing_link'")) {
      const selNotBefore = prColNames.has('not_before') ? 'not_before' : 'NULL';
      this.transaction(() => {
        this.db.exec(`
          CREATE TABLE pending_revocations_v17 (
            id                     TEXT PRIMARY KEY,
            env_id                 TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
            action_type            TEXT NOT NULL CHECK (action_type IN ('revoke_session','unlink_peer','revoke_peer_session','revoke_all_non_protected','revoke_pairing_link')),
            payload_json           TEXT NOT NULL,
            created_by             TEXT NOT NULL,
            created_at             TEXT NOT NULL,
            not_before             TEXT,
            completed_at           TEXT,
            last_error             TEXT
          );
          INSERT INTO pending_revocations_v17 (
            id, env_id, action_type, payload_json, created_by, created_at, not_before, completed_at, last_error
          )
          SELECT
            id, env_id, action_type, payload_json, created_by, created_at, ${selNotBefore}, completed_at, last_error
          FROM pending_revocations;
          DROP TABLE pending_revocations;
          ALTER TABLE pending_revocations_v17 RENAME TO pending_revocations;
        `);
      });
    } else if (!prColNames.has('not_before')) {
      this.db.exec('ALTER TABLE pending_revocations ADD COLUMN not_before TEXT;');
    }

    this.db.exec(
      'CREATE INDEX IF NOT EXISTS idx_pending_revocations_open ON pending_revocations(env_id) WHERE completed_at IS NULL;',
    );

    // Idempotent backfill of existing environments.primary_url rows into environment_endpoints
    const existingEnvs = this.db
      .prepare('SELECT id, primary_url, transport_class, created_at FROM environments')
      .all() as unknown as Array<{
      id: string;
      primary_url: string;
      transport_class: TransportClass | null;
      created_at: string;
    }>;

    const hasControlStmt = this.db.prepare(
      "SELECT 1 AS ok FROM environment_endpoints WHERE env_id = ? AND url = ? AND purpose = 'control'",
    );
    const insertEpStmt = this.db.prepare(`
      INSERT OR IGNORE INTO environment_endpoints (id, env_id, url, transport_class, purpose, priority, created_at)
      VALUES (?, ?, ?, ?, 'control', ?, ?)
    `);

    for (const env of existingEnvs) {
      const exists = hasControlStmt.get(env.id, env.primary_url) as unknown as { ok: number } | undefined;
      if (!exists) {
        const tc = env.transport_class || inferTransportClassFromUrl(env.primary_url);
        insertEpStmt.run(
          crypto.randomUUID(),
          env.id,
          env.primary_url,
          tc,
          defaultPriorityForTransport(tc),
          env.created_at || new Date().toISOString(),
        );
      }
    }

    // Stage 20: idempotent override_expires_at column on mesh_edges for time-boxed elevations
    const meshEdgeCols = this.db
      .prepare('PRAGMA table_info(mesh_edges)')
      .all() as unknown as Array<{ name: string }>;
    const meshEdgeColNames = new Set(meshEdgeCols.map((c) => c.name));
    if (!meshEdgeColNames.has('override_expires_at')) {
      this.db.exec('ALTER TABLE mesh_edges ADD COLUMN override_expires_at TEXT;');
    }

    // H-42: Track schema version cleanly via PRAGMA user_version after all idempotent migrations
    this.db.exec(`PRAGMA user_version = ${CURRENT_SCHEMA_VERSION};`);
  }

  public enforcePermissions(): void {
    if (this.dbPath === ':memory:') return;
    for (const file of [this.dbPath, `${this.dbPath}-wal`, `${this.dbPath}-shm`]) {
      if (fs.existsSync(file)) {
        fs.chmodSync(file, 0o600);
      }
    }
  }

  public close(): void {
    if (this.closed) return;
    this.closed = true;
    this.db.close();
    this.masterKey.fill(0);
  }

  // ---- Environments ----

  public insertEnvironment(input: InsertEnvironmentInput): EnvironmentRecord {
    const now = new Date().toISOString();
    const privateJwkEnc = encryptEnvelope(
      this.masterKey,
      JSON.stringify(input.dpopPrivateJwk),
      { table: 'environments', id: input.id, field: 'dpop_private_jwk_enc' },
    );
    const accessTokenEnc = encryptEnvelope(
      this.masterKey,
      input.dpopAccessToken,
      { table: 'environments', id: input.id, field: 'dpop_access_token_enc' },
    );

    const transportClass = input.transportClass ?? inferTransportClassFromUrl(input.primaryUrl);
    const egressZones = input.egressZones ?? defaultEgressZonesForDbTransport(transportClass);
    const quarantineReason =
      input.quarantineReason !== undefined
        ? input.quarantineReason
        : input.status === 'quarantined'
          ? 'lane1_pending'
          : null;

    const stmt = this.db.prepare(`
      INSERT INTO environments (
        id, environment_id, label, primary_url, alternate_urls_json,
        transport_class, egress_zones_json,
        tailscale_stable_id, os, server_version, orchestration_proto, always_on,
        lifecycle, reap_after_minutes, trust_tier, mesh_enabled, status, quarantine_reason,
        linked_env_enabled, capabilities_json, hub_scopes_json,
        dpop_thumbprint, dpop_session_id, dpop_private_jwk_enc, dpop_access_token_enc,
        dpop_token_expires_at, dpop_window_expires_at,
        online, offline_since_at, last_seen_at, last_error, created_at, updated_at
      ) VALUES (
        ?, ?, ?, ?, ?,
        ?, ?,
        ?, ?, ?, ?, ?,
        ?, ?, ?, ?, ?, ?,
        ?, ?, ?,
        ?, ?, ?, ?,
        ?, ?,
        ?, ?, ?, ?, ?, ?
      )
    `);

    this.transaction(() => {
      stmt.run(
        input.id,
        input.environmentId,
        input.label,
        input.primaryUrl,
        JSON.stringify(input.alternateUrls ?? []),
        transportClass,
        JSON.stringify(egressZones),
        input.tailscaleStableId ?? null,
        input.os ?? null,
        input.serverVersion ?? null,
        input.orchestrationProto ?? null,
        input.alwaysOn === undefined || input.alwaysOn === null ? null : input.alwaysOn ? 1 : 0,
        input.lifecycle,
        input.reapAfterMinutes ?? null,
        input.trustTier,
        input.meshEnabled ? 1 : 0,
        input.status,
        quarantineReason,
        input.linkedEnvEnabled === undefined || input.linkedEnvEnabled === null
          ? null
          : input.linkedEnvEnabled
            ? 1
            : 0,
        JSON.stringify(input.capabilities ?? {}),
        JSON.stringify(input.hubScopes ?? []),
        input.dpopThumbprint,
        input.dpopSessionId ?? null,
        privateJwkEnc,
        accessTokenEnc,
        input.dpopTokenExpiresAt,
        input.dpopWindowExpiresAt,
        input.online ? 1 : 0,
        null,
        input.lastSeenAt ?? now,
        null,
        now,
        now,
      );

      // Register primary control endpoint in environment_endpoints
      this.db
        .prepare(`
          INSERT OR IGNORE INTO environment_endpoints (
            id, env_id, url, transport_class, purpose, priority, approval_status, created_at
          ) VALUES (?, ?, ?, ?, 'control', ?, 'approved', ?)
        `)
        .run(
          crypto.randomUUID(),
          input.id,
          input.primaryUrl,
          transportClass,
          defaultPriorityForTransport(transportClass),
          now,
        );
    });

    this.enforcePermissions();
    const row = this.getEnvironmentById(input.id);
    if (!row) throw new Error('Failed to load newly inserted environment');
    return row;
  }

  public getEnvironmentById(id: string): EnvironmentRecord | null {
    const row = this.db
      .prepare('SELECT * FROM environments WHERE id = ?')
      .get(id) as unknown as EnvironmentRecord | undefined;
    return row ?? null;
  }

  public getEnvironmentByT3Id(environmentId: string): EnvironmentRecord | null {
    const row = this.db
      .prepare('SELECT * FROM environments WHERE environment_id = ?')
      .get(environmentId) as unknown as EnvironmentRecord | undefined;
    return row ?? null;
  }

  public getEnvironmentByLabel(label: string): EnvironmentRecord | null {
    const row = this.db
      .prepare('SELECT * FROM environments WHERE label = ?')
      .get(label) as unknown as EnvironmentRecord | undefined;
    return row ?? null;
  }

  public getEnvironmentByTailscaleStableId(stableId: string): EnvironmentRecord | null {
    const row = this.db
      .prepare('SELECT * FROM environments WHERE tailscale_stable_id = ?')
      .get(stableId) as unknown as EnvironmentRecord | undefined;
    return row ?? null;
  }

  public listEnvironments(): EnvironmentRecord[] {
    return this.db
      .prepare('SELECT * FROM environments ORDER BY created_at ASC')
      .all() as unknown as EnvironmentRecord[];
  }

  public getEnvironmentSecrets(env: EnvironmentRecord): EnvironmentSecrets {
    const jwkJson = decryptEnvelopeUtf8(this.masterKey, env.dpop_private_jwk_enc, {
      table: 'environments',
      id: env.id,
      field: 'dpop_private_jwk_enc',
    });
    const accessToken = decryptEnvelopeUtf8(this.masterKey, env.dpop_access_token_enc, {
      table: 'environments',
      id: env.id,
      field: 'dpop_access_token_enc',
    });
    return {
      privateJwk: JSON.parse(jwkJson) as Record<string, unknown>,
      accessToken,
    };
  }

  public updateEnvironmentTokens(
    id: string,
    update: {
      accessToken: string;
      tokenExpiresAt: string;
      windowExpiresAt: string;
      sessionId?: string | null;
      hubScopes?: string[];
    },
  ): void {
    const now = new Date().toISOString();
    const accessTokenEnc = encryptEnvelope(this.masterKey, update.accessToken, {
      table: 'environments',
      id,
      field: 'dpop_access_token_enc',
    });
    this.db
      .prepare(`
        UPDATE environments
        SET dpop_access_token_enc = ?,
            dpop_token_expires_at = ?,
            dpop_window_expires_at = ?,
            dpop_session_id = COALESCE(?, dpop_session_id),
            hub_scopes_json = COALESCE(?, hub_scopes_json),
            online = 1,
            offline_since_at = NULL,
            last_seen_at = ?,
            last_error = NULL,
            updated_at = ?
        WHERE id = ?
      `)
      .run(
        accessTokenEnc,
        update.tokenExpiresAt,
        update.windowExpiresAt,
        update.sessionId ?? null,
        update.hubScopes ? JSON.stringify(update.hubScopes) : null,
        now,
        now,
        id,
      );
  }

  public updateEnvironmentPolicy(
    id: string,
    patch: {
      label?: string;
      trustTier?: TrustTier;
      meshEnabled?: boolean;
      status?: EnvironmentStatus;
      quarantineReason?: QuarantineReason | null;
      preReauthStatus?: EnvironmentStatus | null;
      preReauthQuarantineReason?: QuarantineReason | null;
      alwaysOn?: boolean | null;
      reapAfterMinutes?: number | null;
      linkedEnvEnabled?: boolean | null;
      egressZones?: EgressZone[];
    },
  ): EnvironmentRecord | null {
    const existing = this.getEnvironmentById(id);
    if (!existing) return null;
    const now = new Date().toISOString();
    const nextStatus = patch.status ?? existing.status;
    // H-05: NEVER clear quarantine_reason when transitioning to needs_reauth!
    const nextQuarantineReason: QuarantineReason | null =
      patch.quarantineReason !== undefined
        ? patch.quarantineReason
        : nextStatus === 'quarantined' || nextStatus === 'needs_reauth'
          ? existing.quarantine_reason ?? null
          : null;
    const nextPreReauthStatus: EnvironmentStatus | null =
      patch.preReauthStatus !== undefined
        ? patch.preReauthStatus
        : nextStatus === 'needs_reauth'
          ? existing.pre_reauth_status ?? null
          : null;
    const nextPreReauthQuarantineReason: QuarantineReason | null =
      patch.preReauthQuarantineReason !== undefined
        ? patch.preReauthQuarantineReason
        : nextStatus === 'needs_reauth'
          ? existing.pre_reauth_quarantine_reason ?? null
          : null;
    const nextAlwaysOn =
      patch.alwaysOn === undefined
        ? existing.always_on
        : patch.alwaysOn === null
          ? null
          : patch.alwaysOn
            ? 1
            : 0;
    const nextReap =
      patch.reapAfterMinutes === undefined
        ? existing.reap_after_minutes
        : patch.reapAfterMinutes;
    const nextLinked =
      patch.linkedEnvEnabled === undefined
        ? existing.linked_env_enabled
        : patch.linkedEnvEnabled === null
          ? null
          : patch.linkedEnvEnabled
            ? 1
            : 0;
    const nextEgressZonesJson =
      patch.egressZones !== undefined
        ? JSON.stringify(patch.egressZones)
        : existing.egress_zones_json;
    this.db
      .prepare(`
        UPDATE environments
        SET label = ?,
            trust_tier = ?,
            mesh_enabled = ?,
            status = ?,
            quarantine_reason = ?,
            pre_reauth_status = ?,
            pre_reauth_quarantine_reason = ?,
            always_on = ?,
            reap_after_minutes = ?,
            linked_env_enabled = ?,
            egress_zones_json = ?,
            updated_at = ?
        WHERE id = ?
      `)
      .run(
        patch.label ?? existing.label,
        patch.trustTier ?? existing.trust_tier,
        patch.meshEnabled !== undefined ? (patch.meshEnabled ? 1 : 0) : existing.mesh_enabled,
        nextStatus,
        nextQuarantineReason,
        nextPreReauthStatus,
        nextPreReauthQuarantineReason,
        nextAlwaysOn,
        nextReap,
        nextLinked,
        nextEgressZonesJson,
        now,
        id,
      );
    return this.getEnvironmentById(id);
  }

  /**
   * H-05: Compare-and-set transition into `needs_reauth`.
   * - Persists `pre_reauth_status` and `pre_reauth_quarantine_reason` durably.
   * - NEVER clears `quarantine_reason`.
   * - NEVER overwrites a concurrent transition to `quarantined` or `decommissioning`.
   */
  public transitionEnvironmentToNeedsReauth(
    id: string,
    expectedCurrentStatus: EnvironmentStatus,
    nowIso = new Date().toISOString(),
  ): boolean {
    if (expectedCurrentStatus === 'quarantined' || expectedCurrentStatus === 'decommissioning') {
      return false;
    }
    const res = this.db
      .prepare(`
        UPDATE environments
        SET pre_reauth_status = CASE
              WHEN status = 'needs_reauth' THEN pre_reauth_status
              ELSE status
            END,
            pre_reauth_quarantine_reason = CASE
              WHEN status = 'needs_reauth' THEN pre_reauth_quarantine_reason
              ELSE quarantine_reason
            END,
            status = 'needs_reauth',
            updated_at = ?
        WHERE id = ?
          AND status = ?
          AND status NOT IN ('quarantined', 'decommissioning')
      `)
      .run(nowIso, id, expectedCurrentStatus);
    return Number(res.changes) > 0;
  }

  /**
   * H-05: Shared recovery helper used by BOTH `MeshReconciler` and `HubCore` (`env.renew`).
   * Restores `pre_reauth_status` + `pre_reauth_quarantine_reason` durably, defaulting to
   * `'observe_only'` when prior status is unknown — NEVER blindly promoting to `'active'`.
   */
  public restoreEnvironmentFromNeedsReauth(
    id: string,
    allowedT3Versions: readonly string[],
    nowIso = new Date().toISOString(),
  ): EnvironmentRecord | null {
    return this.transaction(() => {
      const env = this.getEnvironmentById(id);
      if (!env || env.status !== 'needs_reauth') {
        return env;
      }

      const savedReason = env.pre_reauth_quarantine_reason ?? env.quarantine_reason ?? null;
      const wasQuarantined = env.pre_reauth_status === 'quarantined' || savedReason !== null;

      let restoredStatus: EnvironmentStatus;
      let restoredReason: QuarantineReason | null = null;
      let nextMeshEnabled = env.mesh_enabled;

      if (wasQuarantined) {
        restoredStatus = 'quarantined';
        restoredReason = savedReason ?? 'lost_host';
        nextMeshEnabled = 0;
      } else if (env.pre_reauth_status === 'active') {
        const versionOk =
          env.server_version !== null &&
          allowedT3Versions.includes(env.server_version) &&
          env.orchestration_proto === ORCHESTRATION_PROTOCOL_VERSION;
        restoredStatus = versionOk ? 'active' : 'observe_only';
        if (!versionOk) nextMeshEnabled = 0;
      } else if (
        env.pre_reauth_status === 'observe_only' ||
        env.pre_reauth_status === 'decommissioning'
      ) {
        restoredStatus = env.pre_reauth_status;
        nextMeshEnabled = 0;
      } else {
        // Unknown prior status -> safe default observe_only (NEVER blindly 'active'!)
        restoredStatus = 'observe_only';
        nextMeshEnabled = 0;
      }

      this.db
        .prepare(`
          UPDATE environments
          SET status = ?,
              quarantine_reason = ?,
              mesh_enabled = ?,
              pre_reauth_status = NULL,
              pre_reauth_quarantine_reason = NULL,
              updated_at = ?
          WHERE id = ? AND status = 'needs_reauth'
        `)
        .run(restoredStatus, restoredReason, nextMeshEnabled, nowIso, id);

      return this.getEnvironmentById(id);
    });
  }

  public quarantineEnvironmentOnMismatch(
    id: string,
    reason = 'environment_id_mismatch',
    nowIso = new Date().toISOString(),
  ): void {
    this.db
      .prepare(`
        UPDATE environments
        SET status = 'quarantined',
            quarantine_reason = 'environment_id_mismatch',
            mesh_enabled = 0,
            online = 0,
            offline_since_at = COALESCE(offline_since_at, ?),
            last_error = ?,
            updated_at = ?
        WHERE id = ?
      `)
      .run(nowIso, reason, nowIso, id);
  }

  // ---- Environment Endpoints ----

  public listEnvironmentEndpoints(envId?: string): EnvironmentEndpointRecord[] {
    if (envId) {
      return this.db
        .prepare(
          'SELECT * FROM environment_endpoints WHERE env_id = ? ORDER BY priority ASC, created_at ASC',
        )
        .all(envId) as unknown as EnvironmentEndpointRecord[];
    }
    return this.db
      .prepare('SELECT * FROM environment_endpoints ORDER BY env_id, priority ASC, created_at ASC')
      .all() as unknown as EnvironmentEndpointRecord[];
  }

  public getEnvironmentEndpointById(id: string): EnvironmentEndpointRecord | null {
    const row = this.db
      .prepare('SELECT * FROM environment_endpoints WHERE id = ?')
      .get(id) as unknown as EnvironmentEndpointRecord | undefined;
    return row ?? null;
  }

  public insertEnvironmentEndpoint(input: {
    id?: string;
    envId: string;
    url: string;
    label?: string | null;
    transportClass: TransportClass;
    purpose: EndpointPurpose;
    priority?: number;
    approvalStatus?: EndpointApprovalStatus;
    approvedBy?: string | null;
    addedBy?: string | null;
    lastAuthVerifiedAt?: string | null;
  }): EnvironmentEndpointRecord {
    const id = input.id ?? crypto.randomUUID();
    const now = new Date().toISOString();
    const priority = input.priority ?? defaultPriorityForTransport(input.transportClass);
    const label = input.label && input.label.trim().length > 0 ? input.label.trim() : null;
    const approvalStatus: EndpointApprovalStatus = input.approvalStatus ?? 'approved';
    const approvedBy = input.approvedBy ?? null;
    const addedBy = input.addedBy ?? null;
    const lastAuthVerifiedAt = input.lastAuthVerifiedAt ?? null;

    this.transaction(() => {
      this.db
        .prepare(`
          INSERT INTO environment_endpoints (
            id, env_id, url, label, transport_class, purpose, priority,
            approval_status, approved_by, added_by, last_auth_verified_at, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        `)
        .run(
          id,
          input.envId,
          input.url,
          label,
          input.transportClass,
          input.purpose,
          priority,
          approvalStatus,
          approvedBy,
          addedBy,
          lastAuthVerifiedAt,
          now,
        );
      this.syncEnvironmentAlternateUrls(input.envId);
    });
    const row = this.getEnvironmentEndpointById(id);
    if (!row) throw new Error('Failed to load newly inserted environment endpoint');
    return row;
  }

  public deleteEnvironmentEndpoint(envId: string, endpointId: string): boolean {
    return this.transaction(() => {
      const res = this.db
        .prepare('DELETE FROM environment_endpoints WHERE env_id = ? AND id = ?')
        .run(envId, endpointId);
      const deleted = Number(res.changes) > 0;
      if (deleted) {
        this.syncEnvironmentAlternateUrls(envId);
      }
      return deleted;
    });
  }

  public approveEnvironmentEndpoint(
    envId: string,
    endpointId: string,
    opts: { approvedBy: string; lastAuthVerifiedAt?: string | null },
  ): EnvironmentEndpointRecord | null {
    return this.transaction(() => {
      const existing = this.getEnvironmentEndpointById(endpointId);
      if (!existing || existing.env_id !== envId) return null;
      this.db
        .prepare(`
          UPDATE environment_endpoints
          SET approval_status = 'approved',
              approved_by = ?,
              last_auth_verified_at = COALESCE(?, last_auth_verified_at)
          WHERE env_id = ? AND id = ?
        `)
        .run(opts.approvedBy, opts.lastAuthVerifiedAt ?? null, envId, endpointId);
      this.syncEnvironmentAlternateUrls(envId);
      return this.getEnvironmentEndpointById(endpointId);
    });
  }

  public markEndpointAuthVerified(
    envId: string,
    endpointId: string,
    verifiedAtIso = new Date().toISOString(),
  ): void {
    this.db
      .prepare(`
        UPDATE environment_endpoints
        SET last_auth_verified_at = ?
        WHERE env_id = ? AND id = ?
      `)
      .run(verifiedAtIso, envId, endpointId);
  }

  public updateEnvironmentEndpointProbe(
    envId: string,
    endpointId: string,
    probe: {
      status: EndpointProbeStatus;
      latencyMs: number | null;
      probedAt: string;
      error: string | null;
    },
  ): EnvironmentEndpointRecord | null {
    if (probe.status === 'ok') {
      this.db
        .prepare(`
          UPDATE environment_endpoints
          SET last_probe_status = 'ok',
              last_probe_latency_ms = ?,
              last_probed_at = ?,
              last_probe_error = NULL,
              consecutive_failures = 0
          WHERE env_id = ? AND id = ?
        `)
        .run(probe.latencyMs, probe.probedAt, envId, endpointId);
    } else {
      this.db
        .prepare(`
          UPDATE environment_endpoints
          SET last_probe_status = 'error',
              last_probe_latency_ms = ?,
              last_probed_at = ?,
              last_probe_error = ?,
              consecutive_failures = consecutive_failures + 1
          WHERE env_id = ? AND id = ?
        `)
        .run(probe.latencyMs, probe.probedAt, probe.error, envId, endpointId);
    }
    return this.getEnvironmentEndpointById(endpointId);
  }

  public updateControlEndpointProbeByUrl(
    envId: string,
    primaryUrl: string,
    probe: {
      status: EndpointProbeStatus;
      latencyMs: number | null;
      probedAt: string;
      error: string | null;
    },
  ): void {
    if (probe.status === 'ok') {
      this.db
        .prepare(`
          UPDATE environment_endpoints
          SET last_probe_status = 'ok',
              last_probe_latency_ms = ?,
              last_probed_at = ?,
              last_probe_error = NULL,
              consecutive_failures = 0
          WHERE env_id = ? AND url = ? AND purpose = 'control'
        `)
        .run(probe.latencyMs, probe.probedAt, envId, primaryUrl);
    } else {
      this.db
        .prepare(`
          UPDATE environment_endpoints
          SET last_probe_status = 'error',
              last_probe_latency_ms = ?,
              last_probed_at = ?,
              last_probe_error = ?,
              consecutive_failures = consecutive_failures + 1
          WHERE env_id = ? AND url = ? AND purpose = 'control'
        `)
        .run(probe.latencyMs, probe.probedAt, probe.error, envId, primaryUrl);
    }
  }

  public syncEnvironmentAlternateUrls(envId: string): string[] {
    const env = this.getEnvironmentById(envId);
    if (!env) return [];
    const endpoints = this.listEnvironmentEndpoints(envId);
    const alternates = computeAlternateUrlsFromEndpoints(env.primary_url, endpoints);
    this.db
      .prepare('UPDATE environments SET alternate_urls_json = ? WHERE id = ?')
      .run(JSON.stringify(alternates), envId);
    return alternates;
  }

  public promoteEnvironmentEndpoint(
    envId: string,
    endpointId: string,
    probe?: {
      status: EndpointProbeStatus;
      latencyMs: number | null;
      probedAt: string;
      error: string | null;
    },
    precheck?: {
      expectedUrl?: string;
      authVerifiedAt?: string;
    },
  ): {
    environment: EnvironmentRecord;
    promotedEndpoint: EnvironmentEndpointRecord;
    previousControlEndpoint: EnvironmentEndpointRecord | null;
  } {
    const now = new Date().toISOString();
    const { targetId, oldControlId } = this.transaction(() => {
      const env = this.getEnvironmentById(envId);
      if (!env) {
        throw new CoreError('NOT_FOUND', 'not_found', 'Environment not found', 404);
      }
      const target = this.getEnvironmentEndpointById(endpointId);
      if (!target || target.env_id !== envId) {
        throw new CoreError('NOT_FOUND', 'endpoint_not_found', 'Endpoint not found', 404);
      }

      // H-15: Re-verify ALL preconditions atomically inside BEGIN IMMEDIATE!
      if (env.status === 'quarantined' || env.status === 'decommissioning') {
        throw new CoreError(
          'CONFLICT',
          'promote_conflict',
          `Cannot promote route on environment in status "${env.status}"`,
          409,
        );
      }
      if (target.purpose === 'control' || target.purpose === 'human') {
        throw new CoreError(
          'CONFLICT',
          'promote_conflict',
          `Endpoint with purpose "${target.purpose}" cannot be promoted to primary control`,
          409,
        );
      }
      if (target.approval_status !== 'approved') {
        throw new CoreError(
          'CONFLICT',
          'promote_conflict',
          'Pending/unapproved endpoint cannot be promoted to primary control',
          409,
        );
      }
      if (precheck?.expectedUrl !== undefined && target.url !== precheck.expectedUrl) {
        throw new CoreError(
          'CONFLICT',
          'promote_conflict',
          'Endpoint URL changed concurrently during promote',
          409,
        );
      }
      if (
        target.transport_class === 't3-relay' &&
        env.trust_tier !== 'workstation' &&
        env.trust_tier !== 'sandbox'
      ) {
        throw new CoreError(
          'CONFLICT',
          'promote_conflict',
          `Cannot promote "${target.transport_class}" route on environment with trust tier "${env.trust_tier}"`,
          409,
        );
      }

      const allEps = this.listEnvironmentEndpoints(envId);
      const oldControl = allEps.find((ep) => ep.purpose === 'control' && ep.id !== target.id) ?? null;

      let nextPromotedPriority = target.priority;
      let nextOldControlPriority = oldControl?.priority ?? 100;
      if (oldControl) {
        if (target.priority > oldControl.priority) {
          nextPromotedPriority = oldControl.priority;
          nextOldControlPriority = target.priority;
        } else if (target.priority === oldControl.priority) {
          nextOldControlPriority = Math.min(1000, oldControl.priority + 10);
        }

        const existingAllSameUrl = allEps.find(
          (ep) => ep.id !== oldControl.id && ep.url === oldControl.url && ep.purpose === 'all',
        );
        if (existingAllSameUrl) {
          this.db
            .prepare('DELETE FROM environment_endpoints WHERE id = ? AND env_id = ?')
            .run(oldControl.id, envId);
        } else {
          this.db
            .prepare(
              "UPDATE environment_endpoints SET purpose = 'all', priority = ? WHERE id = ? AND env_id = ?",
            )
            .run(nextOldControlPriority, oldControl.id, envId);
        }
      }

      const authVerifiedAt = precheck?.authVerifiedAt ?? probe?.probedAt ?? null;
      if (probe) {
        this.db
          .prepare(`
            UPDATE environment_endpoints
            SET purpose = 'control',
                priority = ?,
                last_auth_verified_at = COALESCE(?, last_auth_verified_at),
                last_probe_status = ?,
                last_probe_latency_ms = ?,
                last_probed_at = ?,
                last_probe_error = ?
            WHERE id = ? AND env_id = ?
          `)
          .run(
            nextPromotedPriority,
            authVerifiedAt,
            probe.status,
            probe.latencyMs,
            probe.probedAt,
            probe.error,
            target.id,
            envId,
          );
      } else {
        this.db
          .prepare(
            "UPDATE environment_endpoints SET purpose = 'control', priority = ?, last_auth_verified_at = COALESCE(?, last_auth_verified_at) WHERE id = ? AND env_id = ?",
          )
          .run(nextPromotedPriority, authVerifiedAt, target.id, envId);
      }

      const updatedEndpoints = this.listEnvironmentEndpoints(envId);
      const alternates = computeAlternateUrlsFromEndpoints(target.url, updatedEndpoints);
      this.db
        .prepare(`
          UPDATE environments
          SET primary_url = ?,
              transport_class = ?,
              alternate_urls_json = ?,
              updated_at = ?
          WHERE id = ?
        `)
        .run(target.url, target.transport_class, JSON.stringify(alternates), now, envId);

      return { targetId: target.id, oldControlId: oldControl?.id ?? null };
    });

    // H-20: Reload AFTER transaction commit so any post-COMMIT error surfaces cleanly without ROLLBACK
    const updatedEnv = this.getEnvironmentById(envId);
    const promotedEndpoint = this.getEnvironmentEndpointById(targetId);
    const previousControlEndpoint = oldControlId ? this.getEnvironmentEndpointById(oldControlId) : null;
    if (!updatedEnv || !promotedEndpoint) {
      throw new Error('Failed to reload promoted environment endpoint');
    }
    return {
      environment: updatedEnv,
      promotedEndpoint,
      previousControlEndpoint,
    };
  }

  public toEnvironmentDto(
    row: EnvironmentRecord,
    opts?: { includeHumanUrls?: boolean; isOwner?: boolean },
  ): SanitizedEnvironmentDto {
    return toSanitizedEnvironmentDto(row, this.listEnvironmentEndpoints(row.id), opts);
  }

  public updateEnvironmentTailscaleStableId(id: string, tailscaleStableId: string): boolean {
    const now = new Date().toISOString();
    const res = this.db
      .prepare(`
        UPDATE environments
        SET tailscale_stable_id = ?,
            updated_at = ?
        WHERE id = ? AND tailscale_stable_id IS NULL
      `)
      .run(tailscaleStableId, now, id);
    return Number(res.changes) > 0;
  }

  public updateEnvironmentProbeOnline(
    id: string,
    probe: {
      os?: string | null;
      serverVersion?: string | null;
      orchestrationProto?: number | null;
      alwaysOn?: boolean | null;
      capabilities?: Record<string, unknown>;
      status?: EnvironmentStatus;
      meshEnabled?: boolean;
      nowIso?: string;
    },
  ): void {
    const existing = this.getEnvironmentById(id);
    if (!existing) return;
    const now = probe.nowIso ?? new Date().toISOString();
    // Preserve explicit always_on setting (e.g. sleeping laptop = 0) unless previously unknown
    const nextAlwaysOn =
      existing.always_on !== null
        ? existing.always_on
        : probe.alwaysOn === undefined || probe.alwaysOn === null
          ? null
          : probe.alwaysOn
            ? 1
            : 0;
    this.db
      .prepare(`
        UPDATE environments
        SET os = COALESCE(?, os),
            server_version = COALESCE(?, server_version),
            orchestration_proto = COALESCE(?, orchestration_proto),
            always_on = ?,
            capabilities_json = COALESCE(?, capabilities_json),
            status = COALESCE(?, status),
            mesh_enabled = COALESCE(?, mesh_enabled),
            online = 1,
            offline_since_at = NULL,
            last_seen_at = ?,
            last_error = NULL,
            updated_at = ?
        WHERE id = ?
      `)
      .run(
        probe.os ?? null,
        probe.serverVersion ?? null,
        probe.orchestrationProto ?? null,
        nextAlwaysOn,
        probe.capabilities ? JSON.stringify(probe.capabilities) : null,
        probe.status ?? null,
        probe.meshEnabled !== undefined ? (probe.meshEnabled ? 1 : 0) : null,
        now,
        now,
        id,
      );
  }

  public updateEnvironmentOffline(
    id: string,
    lastError: string,
    nowIso = new Date().toISOString(),
  ): void {
    this.db
      .prepare(`
        UPDATE environments
        SET online = 0,
            offline_since_at = COALESCE(offline_since_at, ?),
            last_error = ?,
            updated_at = ?
        WHERE id = ?
      `)
      .run(nowIso, lastError, nowIso, id);
  }

  public updateEnvironmentLinkedEnabled(id: string, enabled: boolean): void {
    const now = new Date().toISOString();
    this.db
      .prepare('UPDATE environments SET linked_env_enabled = ?, updated_at = ? WHERE id = ?')
      .run(enabled ? 1 : 0, now, id);
  }

  public deleteEnvironment(id: string): boolean {
    const res = this.db.prepare('DELETE FROM environments WHERE id = ?').run(id);
    return Number(res.changes) > 0;
  }

  // ---- WebAuthn Credentials & Sessions ----

  public countWebAuthnCredentials(): number {
    const row = this.db
      .prepare('SELECT COUNT(*) AS cnt FROM webauthn_credentials')
      .get() as unknown as { cnt: number };
    return Number(row.cnt);
  }

  public listWebAuthnCredentials(ownerLogin?: string): WebAuthnCredentialRecord[] {
    if (ownerLogin) {
      return this.db
        .prepare('SELECT * FROM webauthn_credentials WHERE owner_login = ? ORDER BY created_at ASC')
        .all(ownerLogin) as unknown as WebAuthnCredentialRecord[];
    }
    return this.db
      .prepare('SELECT * FROM webauthn_credentials ORDER BY created_at ASC')
      .all() as unknown as WebAuthnCredentialRecord[];
  }

  public getWebAuthnCredentialById(id: string): WebAuthnCredentialRecord | null {
    const row = this.db
      .prepare('SELECT * FROM webauthn_credentials WHERE id = ?')
      .get(id) as unknown as WebAuthnCredentialRecord | undefined;
    return row ?? null;
  }

  public insertWebAuthnCredential(input: {
    id: string;
    ownerLogin: string;
    label: string;
    publicKeyCose: Uint8Array;
    counter: number;
    transports: string[];
  }): void {
    const now = new Date().toISOString();
    this.db
      .prepare(`
        INSERT INTO webauthn_credentials (
          id, owner_login, label, public_key_cose, counter, transports_json, created_at, last_used_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
      `)
      .run(
        input.id,
        input.ownerLogin,
        input.label,
        input.publicKeyCose,
        input.counter,
        JSON.stringify(input.transports),
        now,
        now,
      );
  }

  public updateWebAuthnCredentialCounter(id: string, counter: number): void {
    const now = new Date().toISOString();
    this.db
      .prepare('UPDATE webauthn_credentials SET counter = ?, last_used_at = ? WHERE id = ?')
      .run(counter, now, id);
  }

  public insertWebAuthnSession(input: {
    id: string;
    tokenHash: string;
    ownerLogin: string;
    credentialId: string;
    expiresAt: string;
  }): void {
    const now = new Date().toISOString();
    this.db
      .prepare(`
        INSERT INTO webauthn_sessions (
          id, token_hash, owner_login, credential_id, created_at, expires_at, last_seen_at, revoked_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL)
      `)
      .run(input.id, input.tokenHash, input.ownerLogin, input.credentialId, now, input.expiresAt, now);
  }

  public getActiveWebAuthnSessionByHash(tokenHash: string, nowIso = new Date().toISOString()): WebAuthnSessionRecord | null {
    const row = this.db
      .prepare(`
        SELECT * FROM webauthn_sessions
        WHERE token_hash = ?
          AND revoked_at IS NULL
          AND expires_at > ?
      `)
      .get(tokenHash, nowIso) as unknown as WebAuthnSessionRecord | undefined;
    return row ?? null;
  }

  public touchWebAuthnSession(id: string, lastSeenAt: string): void {
    this.db
      .prepare('UPDATE webauthn_sessions SET last_seen_at = ? WHERE id = ?')
      .run(lastSeenAt, id);
  }

  public revokeWebAuthnSession(tokenHash: string): boolean {
    const now = new Date().toISOString();
    const res = this.db
      .prepare('UPDATE webauthn_sessions SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL')
      .run(now, tokenHash);
    return Number(res.changes) > 0;
  }

  public pruneExpiredWebAuthnSessions(nowIso = new Date().toISOString()): number {
    const res = this.db
      .prepare('DELETE FROM webauthn_sessions WHERE expires_at <= ? OR revoked_at IS NOT NULL')
      .run(nowIso);
    return Number(res.changes);
  }

  // ---- Audit Log ----

  public appendAuditLog(entry: {
    ts?: string;
    actor: string;
    action: string;
    target?: string | null;
    outcome: 'ok' | 'denied' | 'error';
    detailJson: string;
  }): AuditLogRecord {
    const ts = entry.ts ?? new Date().toISOString();
    const res = this.db
      .prepare(`
        INSERT INTO audit_log (ts, actor, action, target, outcome, detail_json)
        VALUES (?, ?, ?, ?, ?, ?)
      `)
      .run(ts, entry.actor, entry.action, entry.target ?? null, entry.outcome, entry.detailJson);
    return {
      id: Number(res.lastInsertRowid),
      ts,
      actor: entry.actor,
      action: entry.action,
      target: entry.target ?? null,
      outcome: entry.outcome,
      detail_json: entry.detailJson,
    };
  }

  public listAuditLog(opts: { limit?: number; beforeId?: number } = {}): AuditLogRecord[] {
    const limit = Math.max(1, Math.min(opts.limit ?? 50, 200));
    if (opts.beforeId !== undefined) {
      return this.db
        .prepare('SELECT * FROM audit_log WHERE id < ? ORDER BY id DESC LIMIT ?')
        .all(opts.beforeId, limit) as unknown as AuditLogRecord[];
    }
    return this.db
      .prepare('SELECT * FROM audit_log ORDER BY id DESC LIMIT ?')
      .all(limit) as unknown as AuditLogRecord[];
  }

  public listAuditLogSince(sinceId: number, limit = 200): AuditLogRecord[] {
    const safeLimit = Math.max(1, Math.min(Math.floor(limit), 200));
    const safeSince = Number.isFinite(sinceId) ? Math.max(0, Math.floor(sinceId)) : 0;
    return this.db
      .prepare(`
        SELECT * FROM (
          SELECT * FROM audit_log WHERE id > ? ORDER BY id DESC LIMIT ?
        ) ORDER BY id ASC
      `)
      .all(safeSince, safeLimit) as unknown as AuditLogRecord[];
  }

  public countAuditLog(): number {
    const row = this.db
      .prepare('SELECT COUNT(*) AS count FROM audit_log')
      .get() as unknown as { count: number } | undefined;
    return Number(row?.count ?? 0);
  }

  // ---- Settings KV & Milestone 2 Seams ----

  public getSetting<T = unknown>(key: string): T | null {
    const row = this.db
      .prepare('SELECT value_json FROM settings_kv WHERE key = ?')
      .get(key) as unknown as { value_json: string } | undefined;
    if (!row) return null;
    return JSON.parse(row.value_json) as T;
  }

  public setSetting(key: string, value: unknown): void {
    this.db
      .prepare(`
        INSERT INTO settings_kv (key, value_json) VALUES (?, ?)
        ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json
      `)
      .run(key, JSON.stringify(value));
  }

  // ---- Mesh Edge Policies & State ----

  public listMeshEdgePolicies(): MeshEdgePolicyRecord[] {
    return this.db
      .prepare('SELECT * FROM mesh_edges ORDER BY source_env_id, target_env_id')
      .all() as unknown as MeshEdgePolicyRecord[];
  }

  public getMeshEdgePolicy(
    sourceEnvId: string,
    targetEnvId: string,
  ): MeshEdgePolicyRecord | null {
    const row = this.db
      .prepare('SELECT * FROM mesh_edges WHERE source_env_id = ? AND target_env_id = ?')
      .get(sourceEnvId, targetEnvId) as unknown as MeshEdgePolicyRecord | undefined;
    return row ?? null;
  }

  public upsertMeshEdgePolicy(input: {
    sourceEnvId: string;
    targetEnvId: string;
    accessOverride: PeerAccessLevel | null;
    overrideExpiresAt?: string | null;
    approvedBy?: string | null;
  }): MeshEdgePolicyRecord {
    const now = new Date().toISOString();
    const effectiveExpiresAt =
      input.accessOverride === null ? null : (input.overrideExpiresAt ?? null);
    this.db
      .prepare(`
        INSERT INTO mesh_edges (source_env_id, target_env_id, access_override, override_expires_at, approved_by, updated_at)
        VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(source_env_id, target_env_id) DO UPDATE SET
          access_override = excluded.access_override,
          override_expires_at = excluded.override_expires_at,
          approved_by = excluded.approved_by,
          updated_at = excluded.updated_at
      `)
      .run(
        input.sourceEnvId,
        input.targetEnvId,
        input.accessOverride,
        effectiveExpiresAt,
        input.approvedBy ?? null,
        now,
      );
    const row = this.getMeshEdgePolicy(input.sourceEnvId, input.targetEnvId);
    if (!row) throw new Error('Failed to load upserted mesh edge policy');
    return row;
  }

  public expireMeshEdgeOverride(
    sourceEnvId: string,
    targetEnvId: string,
    expectedExpiresAt: string,
    nowIso = new Date().toISOString(),
  ): boolean {
    const res = this.db
      .prepare(`
        UPDATE mesh_edges
        SET access_override = NULL,
            override_expires_at = NULL,
            approved_by = NULL,
            updated_at = ?
        WHERE source_env_id = ?
          AND target_env_id = ?
          AND override_expires_at IS NOT NULL
          AND override_expires_at = ?
      `)
      .run(nowIso, sourceEnvId, targetEnvId, expectedExpiresAt);
    return Number(res.changes) > 0;
  }

  public deleteMeshEdgePolicy(sourceEnvId: string, targetEnvId: string): boolean {
    const res = this.db
      .prepare('DELETE FROM mesh_edges WHERE source_env_id = ? AND target_env_id = ?')
      .run(sourceEnvId, targetEnvId);
    return Number(res.changes) > 0;
  }

  public listMeshEdgeState(): MeshEdgeStateRecord[] {
    return this.db
      .prepare('SELECT * FROM mesh_edge_state ORDER BY source_env_id, target_env_id')
      .all() as unknown as MeshEdgeStateRecord[];
  }

  public getMeshEdgeState(
    sourceEnvId: string,
    targetEnvId: string,
  ): MeshEdgeStateRecord | null {
    const row = this.db
      .prepare('SELECT * FROM mesh_edge_state WHERE source_env_id = ? AND target_env_id = ?')
      .get(sourceEnvId, targetEnvId) as unknown as MeshEdgeStateRecord | undefined;
    return row ?? null;
  }

  public upsertMeshEdgeState(input: {
    sourceEnvId: string;
    targetEnvId: string;
    desiredAccess: PeerAccessLevel;
    observedAccess?: PeerAccessLevel | null;
    targetSessionId?: string | null;
    state: string;
    observedExpiresAt?: string | null;
    observedUrls?: string[] | null;
    lastLinkedUrl?: string | null;
    retryAfter?: string | null;
    attemptCount?: number;
    lastReconciledAt?: string | null;
    lastError?: string | null;
  }): MeshEdgeStateRecord {
    const now = new Date().toISOString();
    const updateLastLinkedUrl = input.lastLinkedUrl !== undefined ? 1 : 0;
    this.db
      .prepare(`
        INSERT INTO mesh_edge_state (
          source_env_id, target_env_id, desired_access, observed_access,
          target_session_id, state, observed_expires_at, observed_urls_json,
          last_linked_url, retry_after, attempt_count, last_reconciled_at, last_error
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(source_env_id, target_env_id) DO UPDATE SET
          desired_access = excluded.desired_access,
          observed_access = excluded.observed_access,
          target_session_id = excluded.target_session_id,
          state = excluded.state,
          observed_expires_at = excluded.observed_expires_at,
          observed_urls_json = excluded.observed_urls_json,
          last_linked_url = CASE WHEN ? = 1 THEN excluded.last_linked_url ELSE mesh_edge_state.last_linked_url END,
          retry_after = excluded.retry_after,
          attempt_count = excluded.attempt_count,
          last_reconciled_at = excluded.last_reconciled_at,
          last_error = excluded.last_error
      `)
      .run(
        input.sourceEnvId,
        input.targetEnvId,
        input.desiredAccess,
        input.observedAccess ?? null,
        input.targetSessionId ?? null,
        input.state,
        input.observedExpiresAt ?? null,
        input.observedUrls ? JSON.stringify(input.observedUrls) : null,
        input.lastLinkedUrl ?? null,
        input.retryAfter ?? null,
        input.attemptCount ?? 0,
        input.lastReconciledAt ?? now,
        input.lastError ?? null,
        updateLastLinkedUrl,
      );
    const row = this.getMeshEdgeState(input.sourceEnvId, input.targetEnvId);
    if (!row) throw new Error('Failed to load upserted mesh edge state');
    return row;
  }

  public listMeshEdgeStatesBySource(sourceEnvId: string): MeshEdgeStateRecord[] {
    return this.db
      .prepare('SELECT * FROM mesh_edge_state WHERE source_env_id = ?')
      .all(sourceEnvId) as unknown as MeshEdgeStateRecord[];
  }

  public listMeshEdgeStatesByTarget(targetEnvId: string): MeshEdgeStateRecord[] {
    return this.db
      .prepare('SELECT * FROM mesh_edge_state WHERE target_env_id = ?')
      .all(targetEnvId) as unknown as MeshEdgeStateRecord[];
  }

  // ---- Devices & Issued Sessions ----

  public listDevices(): DeviceRecord[] {
    return this.db
      .prepare('SELECT * FROM devices ORDER BY created_at DESC')
      .all() as unknown as DeviceRecord[];
  }

  public getDeviceById(id: string): DeviceRecord | null {
    const row = this.db
      .prepare('SELECT * FROM devices WHERE id = ?')
      .get(id) as unknown as DeviceRecord | undefined;
    return row ?? null;
  }

  public getDeviceByLabel(label: string): DeviceRecord | null {
    const row = this.db
      .prepare('SELECT * FROM devices WHERE label = ?')
      .get(label) as unknown as DeviceRecord | undefined;
    return row ?? null;
  }

  public upsertDevice(input: {
    id: string;
    label: string;
    surface: DeviceSurface;
    defaultProfile: ScopeProfile;
  }): DeviceRecord {
    const now = new Date().toISOString();
    this.db
      .prepare(`
        INSERT INTO devices (id, label, surface, default_profile, created_at)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
          label = excluded.label,
          surface = excluded.surface,
          default_profile = excluded.default_profile
      `)
      .run(input.id, input.label, input.surface, input.defaultProfile, now);
    const row = this.getDeviceById(input.id);
    if (!row) throw new Error('Failed to load upserted device');
    return row;
  }

  public deleteDevice(id: string): boolean {
    const res = this.db.prepare('DELETE FROM devices WHERE id = ?').run(id);
    return Number(res.changes) > 0;
  }

  public listIssuedSessions(
    opts: {
      envId?: string;
      deviceId?: string;
      sourceEnvId?: string;
      kind?: 'human' | 'peer-link';
      onlyActive?: boolean;
    } = {},
  ): IssuedSessionRecord[] {
    const clauses: string[] = [];
    const params: Array<string | number> = [];
    if (opts.envId) {
      clauses.push('env_id = ?');
      params.push(opts.envId);
    }
    if (opts.deviceId) {
      clauses.push('device_id = ?');
      params.push(opts.deviceId);
    }
    if (opts.sourceEnvId) {
      clauses.push('source_env_id = ?');
      params.push(opts.sourceEnvId);
    }
    if (opts.kind) {
      clauses.push('kind = ?');
      params.push(opts.kind);
    }
    if (opts.onlyActive) {
      clauses.push('revoked_at IS NULL');
    }
    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    return this.db
      .prepare(`SELECT * FROM issued_sessions ${where} ORDER BY created_at DESC`)
      .all(...params) as unknown as IssuedSessionRecord[];
  }

  public upsertIssuedSession(input: {
    envId: string;
    sessionId: string;
    kind: 'human' | 'peer-link';
    deviceId?: string | null;
    sourceEnvId?: string | null;
  }): void {
    const now = new Date().toISOString();
    this.db
      .prepare(`
        INSERT INTO issued_sessions (env_id, session_id, kind, device_id, source_env_id, created_at, revoked_at)
        VALUES (?, ?, ?, ?, ?, ?, NULL)
        ON CONFLICT(env_id, session_id) DO UPDATE SET
          kind = excluded.kind,
          device_id = COALESCE(excluded.device_id, issued_sessions.device_id),
          source_env_id = COALESCE(excluded.source_env_id, issued_sessions.source_env_id),
          revoked_at = NULL
      `)
      .run(
        input.envId,
        input.sessionId,
        input.kind,
        input.deviceId ?? null,
        input.sourceEnvId ?? null,
        now,
      );
  }

  public markIssuedSessionRevoked(envId: string, sessionId: string): void {
    const now = new Date().toISOString();
    this.db
      .prepare('UPDATE issued_sessions SET revoked_at = ? WHERE env_id = ? AND session_id = ?')
      .run(now, envId, sessionId);
  }

  // ---- Minted Onboarding Pairing Links (H-16) ----

  public recordMintedPairingLink(input: {
    envId: string;
    pairingLinkId: string;
    endpointId?: string | null;
    deviceId?: string | null;
    createdBy: string;
    createdAt?: string;
  }): void {
    const now = input.createdAt ?? new Date().toISOString();
    this.db
      .prepare(`
        INSERT INTO minted_pairing_links (
          env_id, pairing_link_id, endpoint_id, device_id, created_by, created_at, revoked_at
        ) VALUES (?, ?, ?, ?, ?, ?, NULL)
        ON CONFLICT(env_id, pairing_link_id) DO UPDATE SET
          endpoint_id = COALESCE(excluded.endpoint_id, minted_pairing_links.endpoint_id),
          device_id = COALESCE(excluded.device_id, minted_pairing_links.device_id),
          revoked_at = NULL
      `)
      .run(
        input.envId,
        input.pairingLinkId,
        input.endpointId ?? null,
        input.deviceId ?? null,
        input.createdBy,
        now,
      );
  }

  public getMintedPairingLink(envId: string, pairingLinkId: string): MintedPairingLinkRecord | null {
    const row = this.db
      .prepare('SELECT * FROM minted_pairing_links WHERE env_id = ? AND pairing_link_id = ?')
      .get(envId, pairingLinkId) as unknown as MintedPairingLinkRecord | undefined;
    return row ?? null;
  }

  public markMintedPairingLinkRevoked(envId: string, pairingLinkId: string): void {
    const now = new Date().toISOString();
    this.db
      .prepare(
        'UPDATE minted_pairing_links SET revoked_at = ? WHERE env_id = ? AND pairing_link_id = ?',
      )
      .run(now, envId, pairingLinkId);
  }

  // ---- Pending Revocations ----

  public enqueuePendingAction(input: {
    id?: string;
    envId: string;
    actionType: PendingActionType;
    payload: Record<string, unknown>;
    createdBy: string;
    notBefore?: string | null;
  }): PendingActionRecord {
    const id = input.id ?? crypto.randomUUID();
    const now = new Date().toISOString();
    const payloadJson = JSON.stringify(input.payload);
    const notBefore = input.notBefore ?? null;
    this.db
      .prepare(`
        INSERT INTO pending_revocations (id, env_id, action_type, payload_json, created_by, created_at, not_before, completed_at, last_error)
        VALUES (?, ?, ?, ?, ?, ?, ?, NULL, NULL)
      `)
      .run(id, input.envId, input.actionType, payloadJson, input.createdBy, now, notBefore);
    return {
      id,
      env_id: input.envId,
      action_type: input.actionType,
      payload_json: payloadJson,
      created_by: input.createdBy,
      created_at: now,
      not_before: notBefore,
      completed_at: null,
      last_error: null,
    };
  }

  public listPendingActions(onlyOpen = true, envId?: string): PendingActionRecord[] {
    const clauses: string[] = [];
    const params: string[] = [];
    if (onlyOpen) clauses.push('completed_at IS NULL');
    if (envId) {
      clauses.push('env_id = ?');
      params.push(envId);
    }
    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    return this.db
      .prepare(`SELECT * FROM pending_revocations ${where} ORDER BY created_at ASC`)
      .all(...params) as unknown as PendingActionRecord[];
  }

  public markPendingActionCompleted(id: string): void {
    const now = new Date().toISOString();
    this.db
      .prepare('UPDATE pending_revocations SET completed_at = ?, last_error = NULL WHERE id = ?')
      .run(now, id);
  }

  public completePendingPairingLinkRevoke(envId: string, pairingLinkId: string): number {
    const open = this.listPendingActions(true, envId);
    let completed = 0;
    for (const row of open) {
      if (row.action_type !== 'revoke_pairing_link') continue;
      try {
        const parsed = JSON.parse(row.payload_json) as Record<string, unknown>;
        if (parsed['pairingLinkId'] === pairingLinkId) {
          this.markPendingActionCompleted(row.id);
          completed += 1;
        }
      } catch {
        // ignore malformed payload
      }
    }
    return completed;
  }

  public expeditePendingPairingLinkRevokesForDevice(envId: string, deviceId: string): number {
    const open = this.listPendingActions(true, envId);
    let expedited = 0;
    const stmt = this.db.prepare('UPDATE pending_revocations SET not_before = NULL WHERE id = ?');
    for (const row of open) {
      if (row.action_type !== 'revoke_pairing_link' || row.not_before === null) continue;
      try {
        const parsed = JSON.parse(row.payload_json) as Record<string, unknown>;
        if (parsed['deviceId'] === deviceId) {
          stmt.run(row.id);
          expedited += 1;
        }
      } catch {
        // ignore malformed payload
      }
    }
    return expedited;
  }

  public markPendingActionError(id: string, lastError: string): void {
    this.db
      .prepare('UPDATE pending_revocations SET last_error = ? WHERE id = ?')
      .run(lastError, id);
  }

  public updatePendingActionPayload(id: string, payload: Record<string, unknown>): void {
    this.db
      .prepare('UPDATE pending_revocations SET payload_json = ? WHERE id = ?')
      .run(JSON.stringify(payload), id);
  }

  /**
   * H-37: Periodic retention sweep bounding SQLite table growth.
   * Prunes audit_log entries > 90d, completed pending_revocations > 30d, and expired WebAuthn sessions.
   */
  public runRetentionSweep(opts: {
    nowIso?: string;
    auditRetentionDays?: number;
    completedPendingRetentionDays?: number;
  } = {}): {
    prunedAuditLogs: number;
    prunedCompletedPendingActions: number;
    prunedWebAuthnSessions: number;
  } {
    const nowMs = opts.nowIso ? Date.parse(opts.nowIso) : Date.now();
    const effectiveNowMs = Number.isNaN(nowMs) ? Date.now() : nowMs;
    const nowIso = new Date(effectiveNowMs).toISOString();
    const auditDays = opts.auditRetentionDays ?? 90;
    const pendingDays = opts.completedPendingRetentionDays ?? 30;
    const auditCutoffIso = new Date(effectiveNowMs - auditDays * 86_400_000).toISOString();
    const pendingCutoffIso = new Date(effectiveNowMs - pendingDays * 86_400_000).toISOString();

    return this.transaction(() => {
      const auditRes = this.db
        .prepare('DELETE FROM audit_log WHERE ts < ?')
        .run(auditCutoffIso);
      const pendingRes = this.db
        .prepare(
          'DELETE FROM pending_revocations WHERE completed_at IS NOT NULL AND completed_at < ?',
        )
        .run(pendingCutoffIso);
      const prunedWebAuthnSessions = this.pruneExpiredWebAuthnSessions(nowIso);
      return {
        prunedAuditLogs: Number(auditRes.changes),
        prunedCompletedPendingActions: Number(pendingRes.changes),
        prunedWebAuthnSessions,
      };
    });
  }

  // ---- Protected Sessions ----

  public listProtectedSessions(envId?: string): ProtectedSessionRecord[] {
    if (envId) {
      return this.db
        .prepare('SELECT * FROM protected_sessions WHERE env_id = ? ORDER BY created_at ASC')
        .all(envId) as unknown as ProtectedSessionRecord[];
    }
    return this.db
      .prepare('SELECT * FROM protected_sessions ORDER BY created_at ASC')
      .all() as unknown as ProtectedSessionRecord[];
  }

  public addProtectedSession(input: {
    envId: string;
    sessionId: string;
    reason: string;
    createdBy: string;
  }): ProtectedSessionRecord {
    const now = new Date().toISOString();
    this.db
      .prepare(`
        INSERT INTO protected_sessions (env_id, session_id, reason, created_by, created_at)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(env_id, session_id) DO UPDATE SET
          reason = excluded.reason,
          created_by = excluded.created_by
      `)
      .run(input.envId, input.sessionId, input.reason, input.createdBy, now);
    return {
      env_id: input.envId,
      session_id: input.sessionId,
      reason: input.reason,
      created_by: input.createdBy,
      created_at: now,
    };
  }

  public removeProtectedSession(envId: string, sessionId: string): boolean {
    const res = this.db
      .prepare('DELETE FROM protected_sessions WHERE env_id = ? AND session_id = ?')
      .run(envId, sessionId);
    return Number(res.changes) > 0;
  }

  public isProtectedSession(envId: string, sessionId: string): boolean {
    const row = this.db
      .prepare('SELECT 1 AS ok FROM protected_sessions WHERE env_id = ? AND session_id = ?')
      .get(envId, sessionId) as unknown as { ok: number } | undefined;
    return row?.ok === 1;
  }

  // ---- Worker Join Tokens ----

  public insertWorkerJoinToken(input: {
    id: string;
    tokenHash: string;
    allowedTag: string;
    trustTier: WorkerTrustTier;
    lifecycle: EnvironmentLifecycle;
    outboundAccess: WorkerOutboundAccess;
    inboundFromCore: WorkerInboundCoreAccess;
    inboundFromWs: PeerAccessLevel;
    reapAfterMinutes: number;
    maxUses: number;
    createdBy: string;
    expiresAt: string;
  }): WorkerJoinTokenRecord {
    this.db
      .prepare(`
        INSERT INTO worker_join_tokens (
          id, token_hash, allowed_tag, trust_tier, lifecycle, outbound_access,
          inbound_from_core, inbound_from_ws, reap_after_minutes,
          max_uses, uses_count, created_by, expires_at, revoked_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, NULL)
      `)
      .run(
        input.id,
        input.tokenHash,
        input.allowedTag,
        input.trustTier,
        input.lifecycle,
        input.outboundAccess,
        input.inboundFromCore,
        input.inboundFromWs,
        input.reapAfterMinutes,
        input.maxUses,
        input.createdBy,
        input.expiresAt,
      );
    const row = this.getWorkerJoinTokenById(input.id);
    if (!row) throw new Error('Failed to load newly inserted worker join token');
    return row;
  }

  public listWorkerJoinTokens(): WorkerJoinTokenRecord[] {
    return this.db
      .prepare('SELECT * FROM worker_join_tokens ORDER BY expires_at DESC')
      .all() as unknown as WorkerJoinTokenRecord[];
  }

  public getWorkerJoinTokenById(id: string): WorkerJoinTokenRecord | null {
    const row = this.db
      .prepare('SELECT * FROM worker_join_tokens WHERE id = ?')
      .get(id) as unknown as WorkerJoinTokenRecord | undefined;
    return row ?? null;
  }

  public getWorkerJoinTokenByHash(tokenHash: string): WorkerJoinTokenRecord | null {
    const row = this.db
      .prepare('SELECT * FROM worker_join_tokens WHERE token_hash = ?')
      .get(tokenHash) as unknown as WorkerJoinTokenRecord | undefined;
    return row ?? null;
  }

  public incrementWorkerJoinTokenUse(id: string, nowIso = new Date().toISOString()): boolean {
    const res = this.db
      .prepare(`
        UPDATE worker_join_tokens
        SET uses_count = uses_count + 1
        WHERE id = ? AND revoked_at IS NULL AND uses_count < max_uses AND expires_at > ?
      `)
      .run(id, nowIso);
    return Number(res.changes) > 0;
  }

  public decrementWorkerJoinTokenUse(id: string): boolean {
    const res = this.db
      .prepare(`
        UPDATE worker_join_tokens
        SET uses_count = uses_count - 1
        WHERE id = ? AND uses_count > 0
      `)
      .run(id);
    return Number(res.changes) > 0;
  }

  public revokeWorkerJoinToken(id: string): boolean {
    const now = new Date().toISOString();
    const res = this.db
      .prepare('UPDATE worker_join_tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL')
      .run(now, id);
    return Number(res.changes) > 0;
  }

  public deleteWorkerJoinToken(id: string): boolean {
    const res = this.db.prepare('DELETE FROM worker_join_tokens WHERE id = ?').run(id);
    return Number(res.changes) > 0;
  }

  // ---- Agent API Tokens (Path 1) ----

  public insertAgentToken(input: {
    id: string;
    label: string;
    salt: string;
    secretHash: string;
    scopes: readonly string[];
    bindingType: AgentTokenBindingType;
    bindingValue: string;
    parentTokenId?: string | null;
    createdBy: string;
    createdAt?: string;
    expiresAt: string | null;
  }): AgentTokenRecord {
    const createdAt = input.createdAt ?? new Date().toISOString();
    this.db
      .prepare(`
        INSERT INTO agent_tokens (
          id, label, salt, secret_hash, scopes_json,
          binding_type, binding_value, parent_token_id, created_by, created_at,
          expires_at, revoked_at, revoked_by, last_used_at, last_used_ip
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, NULL)
      `)
      .run(
        input.id,
        input.label,
        input.salt,
        input.secretHash,
        JSON.stringify([...input.scopes]),
        input.bindingType,
        input.bindingValue,
        input.parentTokenId ?? null,
        input.createdBy,
        createdAt,
        input.expiresAt,
      );
    this.enforcePermissions();
    const row = this.getAgentTokenById(input.id);
    if (!row) throw new Error('Failed to load newly inserted agent token');
    return row;
  }

  public getAgentTokenById(id: string): AgentTokenRecord | null {
    const row = this.db
      .prepare('SELECT * FROM agent_tokens WHERE id = ?')
      .get(id) as unknown as AgentTokenRecord | undefined;
    return row ?? null;
  }

  public getAgentTokenByLabel(label: string): AgentTokenRecord | null {
    const row = this.db
      .prepare('SELECT * FROM agent_tokens WHERE label = ?')
      .get(label) as unknown as AgentTokenRecord | undefined;
    return row ?? null;
  }

  public listAgentTokens(includeRevoked = true): AgentTokenRecord[] {
    if (includeRevoked) {
      return this.db
        .prepare('SELECT * FROM agent_tokens ORDER BY created_at DESC')
        .all() as unknown as AgentTokenRecord[];
    }
    return this.db
      .prepare('SELECT * FROM agent_tokens WHERE revoked_at IS NULL ORDER BY created_at DESC')
      .all() as unknown as AgentTokenRecord[];
  }

  public touchAgentTokenUsage(id: string, nowIso: string, peerIp: string): void {
    this.db
      .prepare('UPDATE agent_tokens SET last_used_at = ?, last_used_ip = ? WHERE id = ?')
      .run(nowIso, peerIp, id);
  }

  public revokeAgentToken(
    id: string,
    revokedBy: string,
    nowIso = new Date().toISOString(),
  ): boolean {
    const res = this.db
      .prepare(
        'UPDATE agent_tokens SET revoked_at = ?, revoked_by = ? WHERE id = ? AND revoked_at IS NULL',
      )
      .run(nowIso, revokedBy, id);
    return Number(res.changes) > 0;
  }

  /**
   * H-34: Atomically revokes an agent token AND cascades revocation to all descendant tokens
   * minted by it (transitively via `parent_token_id`). Uses `UNION` (not `UNION ALL`) to
   * prevent infinite loops if corrupt cyclic `parent_token_id` data exists.
   */
  public revokeAgentTokenCascade(
    id: string,
    revokedBy: string,
    nowIso = new Date().toISOString(),
  ): { rootRevoked: boolean; cascadedRevokedIds: string[]; allRevokedIds: string[] } {
    return this.transaction(() => {
      const descendants = this.db
        .prepare(`
          WITH RECURSIVE tree(tid) AS (
            SELECT id FROM agent_tokens WHERE id = ?
            UNION
            SELECT t.id FROM agent_tokens t
            INNER JOIN tree ON t.parent_token_id = tree.tid
          )
          SELECT tid FROM tree
        `)
        .all(id) as unknown as Array<{ tid: string }>;

      const revokeStmt = this.db.prepare(
        'UPDATE agent_tokens SET revoked_at = ?, revoked_by = ? WHERE id = ? AND revoked_at IS NULL',
      );
      let rootRevoked = false;
      const cascadedRevokedIds: string[] = [];
      const allRevokedIds: string[] = [];
      const seen = new Set<string>();

      for (const row of descendants) {
        if (seen.has(row.tid)) continue;
        seen.add(row.tid);
        const res = revokeStmt.run(nowIso, revokedBy, row.tid);
        if (Number(res.changes) > 0) {
          allRevokedIds.push(row.tid);
          if (row.tid === id) {
            rootRevoked = true;
          } else {
            cascadedRevokedIds.push(row.tid);
          }
        }
      }

      return { rootRevoked, cascadedRevokedIds, allRevokedIds };
    });
  }

  /**
   * H-34: Checks whether any ancestor in `parent_token_id` chain is revoked,
   * using `UNION` so cycles terminate safely.
   */
  public hasRevokedAncestorAgentToken(tokenId: string): boolean {
    const row = this.db
      .prepare(`
        WITH RECURSIVE ancestors(tid, parent_id, revoked_at) AS (
          SELECT id, parent_token_id, revoked_at FROM agent_tokens WHERE id = ?
          UNION
          SELECT p.id, p.parent_token_id, p.revoked_at
          FROM agent_tokens p
          INNER JOIN ancestors a ON p.id = a.parent_id
        )
        SELECT 1 AS revoked FROM ancestors WHERE tid <> ? AND revoked_at IS NOT NULL LIMIT 1
      `)
      .get(tokenId, tokenId) as unknown as { revoked: number } | undefined;
    return row?.revoked === 1;
  }

  public toAgentTokenDto(row: AgentTokenRecord, nowMs = Date.now()): SanitizedAgentTokenDto {
    return toSanitizedAgentTokenDto(row, nowMs);
  }

  // ---- Workspace Recipes & Worker Pools (Stage 22, v0.3 Declarative Pools) ----

  public insertWorkspaceRecipe(input: {
    id?: string;
    name: string;
    description?: string | null;
    trustTier: WorkspaceRecipeTrustTier;
    ephemeral: boolean;
    providers: readonly string[];
    repos: readonly string[];
    ttlSeconds: number;
    createdBy: string;
    nowIso?: string;
  }): WorkspaceRecipeRecord {
    const id = input.id ?? crypto.randomUUID();
    const now = input.nowIso ?? new Date().toISOString();
    this.db
      .prepare(`
        INSERT INTO workspace_recipes (
          id, name, description, trust_tier, ephemeral,
          providers_json, repos_json, ttl_seconds,
          created_by, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `)
      .run(
        id,
        input.name,
        input.description ?? null,
        input.trustTier,
        input.ephemeral ? 1 : 0,
        JSON.stringify([...input.providers]),
        JSON.stringify([...input.repos]),
        input.ttlSeconds,
        input.createdBy,
        now,
        now,
      );
    this.enforcePermissions();
    const row = this.getWorkspaceRecipeById(id);
    if (!row) throw new Error('Failed to load newly inserted workspace recipe');
    return row;
  }

  public listWorkspaceRecipes(): WorkspaceRecipeRecord[] {
    return this.db
      .prepare('SELECT * FROM workspace_recipes ORDER BY name ASC, created_at ASC')
      .all() as unknown as WorkspaceRecipeRecord[];
  }

  public getWorkspaceRecipeById(id: string): WorkspaceRecipeRecord | null {
    const row = this.db
      .prepare('SELECT * FROM workspace_recipes WHERE id = ?')
      .get(id) as unknown as WorkspaceRecipeRecord | undefined;
    return row ?? null;
  }

  public getWorkspaceRecipeByName(name: string): WorkspaceRecipeRecord | null {
    const row = this.db
      .prepare('SELECT * FROM workspace_recipes WHERE name = ?')
      .get(name) as unknown as WorkspaceRecipeRecord | undefined;
    return row ?? null;
  }

  public countWorkerPoolsByRecipeId(recipeId: string): number {
    const row = this.db
      .prepare('SELECT COUNT(*) AS cnt FROM worker_pools WHERE recipe_id = ?')
      .get(recipeId) as unknown as { cnt?: number } | undefined;
    return Number(row?.cnt ?? 0);
  }

  public deleteWorkspaceRecipe(id: string): boolean {
    const res = this.db.prepare('DELETE FROM workspace_recipes WHERE id = ?').run(id);
    return Number(res.changes) > 0;
  }

  public insertWorkerPool(input: {
    id?: string;
    name: string;
    recipeId: string;
    minIdle: number;
    maxTotal: number;
    enabled: boolean;
    createdBy: string;
    nowIso?: string;
  }): WorkerPoolRecord {
    const id = input.id ?? crypto.randomUUID();
    const now = input.nowIso ?? new Date().toISOString();
    this.db
      .prepare(`
        INSERT INTO worker_pools (
          id, name, recipe_id, min_idle, max_total, enabled,
          observed_running, observed_idle, last_agent_heartbeat_at, last_agent_node,
          created_by, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, 0, 0, NULL, NULL, ?, ?, ?)
      `)
      .run(
        id,
        input.name,
        input.recipeId,
        input.minIdle,
        input.maxTotal,
        input.enabled ? 1 : 0,
        input.createdBy,
        now,
        now,
      );
    this.enforcePermissions();
    const row = this.getWorkerPoolById(id);
    if (!row) throw new Error('Failed to load newly inserted worker pool');
    return row;
  }

  public listWorkerPools(): WorkerPoolRecord[] {
    return this.db
      .prepare('SELECT * FROM worker_pools ORDER BY name ASC, created_at ASC')
      .all() as unknown as WorkerPoolRecord[];
  }

  public getWorkerPoolById(id: string): WorkerPoolRecord | null {
    const row = this.db
      .prepare('SELECT * FROM worker_pools WHERE id = ?')
      .get(id) as unknown as WorkerPoolRecord | undefined;
    return row ?? null;
  }

  public getWorkerPoolByName(name: string): WorkerPoolRecord | null {
    const row = this.db
      .prepare('SELECT * FROM worker_pools WHERE name = ?')
      .get(name) as unknown as WorkerPoolRecord | undefined;
    return row ?? null;
  }

  public updateWorkerPoolScale(
    id: string,
    patch: {
      minIdle: number;
      maxTotal: number;
      enabled: boolean;
      updatedAt?: string;
    },
  ): WorkerPoolRecord {
    const now = patch.updatedAt ?? new Date().toISOString();
    this.db
      .prepare(`
        UPDATE worker_pools
        SET min_idle = ?, max_total = ?, enabled = ?, updated_at = ?
        WHERE id = ?
      `)
      .run(patch.minIdle, patch.maxTotal, patch.enabled ? 1 : 0, now, id);
    this.enforcePermissions();
    const row = this.getWorkerPoolById(id);
    if (!row) throw new Error('Failed to load updated worker pool');
    return row;
  }

  public recordWorkerPoolHeartbeat(
    id: string,
    input: {
      observedRunning: number;
      observedIdle: number;
      agentNode: string | null;
      heartbeatAt?: string;
    },
  ): WorkerPoolRecord {
    const now = input.heartbeatAt ?? new Date().toISOString();
    this.db
      .prepare(`
        UPDATE worker_pools
        SET observed_running = ?,
            observed_idle = ?,
            last_agent_heartbeat_at = ?,
            last_agent_node = ?,
            updated_at = ?
        WHERE id = ?
      `)
      .run(input.observedRunning, input.observedIdle, now, input.agentNode, now, id);
    this.enforcePermissions();
    const row = this.getWorkerPoolById(id);
    if (!row) throw new Error('Failed to load updated worker pool');
    return row;
  }

  public deleteWorkerPool(id: string): boolean {
    const res = this.db.prepare('DELETE FROM worker_pools WHERE id = ?').run(id);
    return Number(res.changes) > 0;
  }
}
