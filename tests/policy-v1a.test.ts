import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { runCli } from '../src/cli.ts';
import { HubApiClient } from '../src/client.ts';
import {
  CURRENT_SCHEMA_VERSION,
  HubDatabase,
  ONBOARD_DEFAULT_POLICY_KEY,
  type EnvironmentRecord,
} from '../src/db.ts';
import { HubMcpStdioServer } from '../src/mcp.ts';
import { HuJsonSyntaxError, MAX_POLICY_BYTES, parseHuJson } from '../src/mesh/hujson.ts';
import {
  compileDeviceEnvAccess,
  compileEdgeAccess,
  MAX_POLICY_RULES,
  parseAndValidatePolicySource,
  PolicyValidationError,
  previewPolicyDocument,
  synthesizeInitialPolicyDocument,
  type MeshPolicyDocument,
  type PolicyDeviceView,
  type PolicyEnvView,
} from '../src/mesh/policy-compiler.ts';
import { cloneDefaultTierMatrix, TIER_MATRIX_SETTING_KEY } from '../src/mesh/policy.ts';
import { HubServer } from '../src/server.ts';
import type { T3Client } from '../src/t3/client.ts';
import { generateDpopKeyPair } from '../src/t3/dpop.ts';
import {
  VirtualPasskey,
  extractCookiePair,
  makeMockWhoIs,
  makeTempDir,
  makeTestConfig,
  unixRequest,
} from './helpers.ts';
import { PassThrough } from 'node:stream';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function makeEnvView(
  id: string,
  overrides: Partial<PolicyEnvView> = {},
): PolicyEnvView {
  return {
    id,
    label: overrides.label ?? id,
    trust_tier: overrides.trust_tier ?? 'workstation',
    lifecycle: overrides.lifecycle ?? 'persistent',
    transport_class: overrides.transport_class ?? 'tailnet',
    status: overrides.status ?? 'active',
    mesh_enabled: overrides.mesh_enabled ?? 1,
    online: overrides.online ?? 1,
    activated_by_kind: overrides.activated_by_kind ?? 'owner',
  };
}

function makeDeviceView(
  id: string,
  overrides: Partial<PolicyDeviceView> = {},
): PolicyDeviceView {
  return {
    id,
    label: overrides.label ?? `dev-${id}`,
    surface: overrides.surface ?? 'desktop',
    default_profile: overrides.default_profile ?? 'operate',
    policy_preset: overrides.policy_preset ?? 'all-enrolled',
    fanout_mode: overrides.fanout_mode ?? 'continuous',
    enrolled_by_kind: overrides.enrolled_by_kind ?? 'owner',
    revoked_at: overrides.revoked_at ?? null,
  };
}

const SHARED_TEST_KEYPAIR_PROMISE = generateDpopKeyPair();
let cachedTestJwk: Record<string, unknown> | null = null;
async function getTestDpopJwk(): Promise<Record<string, unknown>> {
  if (!cachedTestJwk) {
    const kp = await SHARED_TEST_KEYPAIR_PROMISE;
    cachedTestJwk = kp.privateJwk as unknown as Record<string, unknown>;
  }
  return cachedTestJwk;
}

function seedEnv(
  db: HubDatabase,
  opts: {
    id: string;
    label: string;
    trustTier?: 'core' | 'workstation' | 'worker' | 'sandbox';
    lifecycle?: 'persistent' | 'ephemeral';
    status?: 'active' | 'quarantined' | 'observe_only' | 'needs_reauth' | 'decommissioning';
    quarantineReason?: 'lane1_pending' | 'lost_host' | 'environment_id_mismatch' | null;
    meshEnabled?: boolean;
    online?: boolean;
    primaryUrl?: string;
    activatedByKind?: 'owner' | 'agent-token' | null;
    privateJwk?: Record<string, unknown>;
  },
): EnvironmentRecord {
  const now = Date.now();
  return db.insertEnvironment({
    id: opts.id,
    environmentId: `t3-${opts.id}`,
    label: opts.label,
    primaryUrl: opts.primaryUrl ?? `https://${opts.label}.example.ts.net`,
    transportClass: 'tailnet',
    tailscaleStableId: `node-${opts.id}`,
    serverVersion: '0.1.17',
    orchestrationProto: 2,
    alwaysOn: true,
    lifecycle: opts.lifecycle ?? 'persistent',
    trustTier: opts.trustTier ?? 'workstation',
    meshEnabled: opts.meshEnabled ?? true,
    status: opts.status ?? 'active',
    quarantineReason: opts.quarantineReason ?? null,
    activatedByKind: opts.activatedByKind !== undefined ? opts.activatedByKind : 'owner',
    dpopThumbprint: `jkt-${opts.id}`,
    dpopSessionId: `hub-sid-${opts.id}`,
    dpopPrivateJwk: opts.privateJwk ?? cachedTestJwk ?? { kty: 'EC', crv: 'P-256', x: 'a', y: 'b', d: 'c' },
    dpopAccessToken: `tok-${opts.id}`,
    dpopTokenExpiresAt: new Date(now + 3600_000).toISOString(),
    dpopWindowExpiresAt: new Date(now + 30 * 86_400_000).toISOString(),
    online: opts.online ?? true,
  });
}

function makePasskeyAuthedSession(
  server: HubServer,
  ownerIp: string,
  ownerLogin: string,
  origin: string,
  rpId: string,
  bootstrapToken: string,
) {
  return (async () => {
    const passkey = new VirtualPasskey();
    const csrfBase = {
      'x-forwarded-for': ownerIp,
      origin,
      'sec-fetch-site': 'same-origin',
      'x-t3-hub-csrf': '1',
    };
    const regOpt = await unixRequest(server.config.socketPath, {
      method: 'POST',
      path: '/hub/api/v1/auth/webauthn/register/options',
      headers: csrfBase,
      body: { bootstrapToken },
    });
    assert.equal(regOpt.status, 200);
    const regVerify = await unixRequest(server.config.socketPath, {
      method: 'POST',
      path: '/hub/api/v1/auth/webauthn/register/verify',
      headers: csrfBase,
      body: {
        challengeId: regOpt.json?.['challengeId'],
        response: passkey.createRegistrationResponse({
          challenge: (regOpt.json?.['options'] as { challenge: string }).challenge,
          origin,
          rpId,
        }),
      },
    });
    assert.equal(regVerify.status, 200);
    const cookie = extractCookiePair(regVerify.headers['set-cookie']);
    const csrfToken = String(regVerify.json?.['csrfToken'] ?? '');
    const sessionId = String((regVerify.json?.['session'] as Record<string, unknown>)?.['id'] ?? '');
    return {
      passkey,
      cookie,
      csrfToken,
      sessionId,
      ownerLogin,
      headers: {
        ...csrfBase,
        'x-t3-hub-csrf': csrfToken,
        cookie,
      },
    };
  })();
}

describe('Meshing Policy v1A: HuJSON Parser, Compiler Matrix, Security Invariants, Migration, CLI/MCP & UI', () => {
  it('1. HuJSON-lite parser handles comments, trailing commas, strings with // or /*, exact line:col errors, and 256 KB / 512 rule bounds', () => {
    const sample = `{
      // Single-line comment with https://example.ts.net
      "schemaVersion": 1,
      /* Block comment
         spanning multiple lines */
      "defaults": {
        "environment": { "preset": "tier-default", },
      },
      "grants": [
        {
          "from": ["tier:core",],
          "to": ["tier:worker"],
          "access": "full-access",
          "comment": "keep // and /* inside strings verbatim */",
        },
      ],
    }`;
    const parsed = parseHuJson(sample) as Record<string, unknown>;
    assert.equal(parsed['schemaVersion'], 1);
    const grants = parsed['grants'] as Array<Record<string, unknown>>;
    assert.equal(grants[0]?.['comment'], 'keep // and /* inside strings verbatim */');

    // Exact line:col on invalid syntax
    const badJson = '{\n  "schemaVersion": 1,\n  "nodes": {\n    "a": @invalid\n  }\n}';
    assert.throws(
      () => parseHuJson(badJson),
      (err: unknown) => {
        assert.ok(err instanceof HuJsonSyntaxError);
        assert.equal(err.line, 4);
        assert.ok(err.col >= 10 && err.col <= 12, `expected col ~10, got ${err.col}`);
        return true;
      },
    );

    // Unterminated block comment reports start line:col
    assert.throws(
      () => parseHuJson('{\n  /* unclosed\n  "a": 1\n}'),
      (err: unknown) => err instanceof HuJsonSyntaxError && err.line === 2 && err.col === 3,
    );

    // Unterminated string reports start line:col
    assert.throws(
      () => parseHuJson('{\n  "a": "oops\n}'),
      (err: unknown) => err instanceof HuJsonSyntaxError && err.line === 2 && err.col === 8,
    );

    // 256 KB raw size bound
    const huge = `{"schemaVersion":1,"padding":"${'x'.repeat(MAX_POLICY_BYTES + 10)}"}`;
    assert.throws(
      () => parseHuJson(huge),
      (err: unknown) => err instanceof HuJsonSyntaxError && err.code === 'policy_size_limit_exceeded',
    );

    // 512 rule bound
    const tooManyGrants = Array.from({ length: MAX_POLICY_RULES + 1 }, () => ({
      from: ['tier:core'],
      to: ['tier:worker'],
      access: 'read-only',
    }));
    assert.throws(
      () => parseAndValidatePolicySource(JSON.stringify({ schemaVersion: 1, grants: tooManyGrants })),
      (err: unknown) =>
        err instanceof PolicyValidationError && err.code === 'policy_rule_limit_exceeded',
    );
  });

  it('2. Compiler semantics matrix: all 7 env presets, all 6 device presets, extraOutbound vs outbound ambiguity, mutual consent, grants/bidirectional, denies, clientConsent & 11-pair worked trace', () => {
    // Reject ambiguous outbound + extraOutbound / inbound + extraInbound
    assert.throws(
      () =>
        parseAndValidatePolicySource(
          JSON.stringify({
            schemaVersion: 1,
            nodes: {
              'env-a': {
                outbound: [{ match: ['*'], access: 'read-only' }],
                extraOutbound: [{ match: ['tier:core'], access: 'auto' }],
              },
            },
          }),
        ),
      (err: unknown) => err instanceof PolicyValidationError && err.code === 'ambiguous_node_rules',
    );
    assert.throws(
      () =>
        parseAndValidatePolicySource(
          JSON.stringify({
            schemaVersion: 1,
            nodes: {
              'env-a': {
                inbound: [{ match: ['*'], access: 'read-only' }],
                extraInbound: [{ match: ['tier:core'], access: 'auto' }],
              },
            },
          }),
        ),
      (err: unknown) => err instanceof PolicyValidationError && err.code === 'ambiguous_node_rules',
    );

    // Reject forbidden security selectors: zone:, label:, os:, cap:
    for (const forbidden of ['zone:tailnet', 'label:prod', 'os:linux', 'cap:exec']) {
      assert.throws(
        () =>
          parseAndValidatePolicySource(
            JSON.stringify({
              schemaVersion: 1,
              grants: [{ from: [forbidden], to: ['*'], access: 'read-only' }],
            }),
          ),
        (err: unknown) =>
          err instanceof PolicyValidationError && err.code === 'selector_forbidden_atom',
        `Expected ${forbidden} to be rejected`,
      );
    }

    // Build rich fleet exercising all 7 env presets + tags + grants + bidirectional + denies + clientConsent
    const envCore = makeEnvView('env-core', { trust_tier: 'core' });
    const envWsA = makeEnvView('env-ws-a', { trust_tier: 'workstation' });
    const envWsB = makeEnvView('env-ws-b', { trust_tier: 'workstation' });
    const envSpoke = makeEnvView('env-spoke', { trust_tier: 'workstation' });
    const envTag1 = makeEnvView('env-tag-1', { trust_tier: 'workstation' });
    const envTag2 = makeEnvView('env-tag-2', { trust_tier: 'workstation' });
    const envTrusted = makeEnvView('env-trusted', { trust_tier: 'workstation' });
    const envWorker = makeEnvView('env-worker', { trust_tier: 'worker' });
    const envSandbox = makeEnvView('env-sandbox', { trust_tier: 'sandbox' });
    const envGrantsOnly = makeEnvView('env-grants-only', { trust_tier: 'workstation' });
    const envIsolated = makeEnvView('env-isolated', { trust_tier: 'workstation' });

    const tagsByEnvId = new Map<string, string[]>([
      ['env-core', ['tag:infra']],
      ['env-tag-1', ['tag:team-alpha']],
      ['env-tag-2', ['tag:team-alpha']],
      ['env-ws-a', ['tag:team-beta']],
      ['env-grants-only', ['tag:special']],
      ['env-isolated', ['tag:special']],
    ]);

    const { canonical: policy } = parseAndValidatePolicySource(`{
      "schemaVersion": 1,
      "defaults": {
        "environment": { "preset": "tier-default" },
        "clientDevice": {
          "fanoutMode": "continuous",
          "requireApproval": { "match": ["tag:infra"] },
          "requireApprovalForFull": { "match": ["tier:workstation"] },
          "surfaces": {
            "mobile": { "preset": "all-enrolled", "scopeProfile": "operate", "targets": { "match": ["tier:core", "tier:workstation"], "exclude": ["kind:ephemeral"] } },
            "desktop": { "preset": "all-enrolled", "scopeProfile": "operate", "targets": { "match": ["tier:core", "tier:workstation"], "exclude": ["kind:ephemeral"] } },
            "browser": { "preset": "all-enrolled", "scopeProfile": "read-only", "targets": { "match": ["tier:core", "tier:workstation"], "exclude": ["kind:ephemeral"] } }
          }
        }
      },
      "nodes": {
        "env-spoke": { "preset": "hub-and-spoke" },
        "env-tag-1": { "preset": "same-tag" },
        "env-tag-2": { "preset": "same-tag" },
        "env-trusted": {
          "preset": "trusted-only",
          "clientConsent": {
            "allowClients": true,
            "defaultMaxProfile": "none",
            "rules": [
              { "from": ["surface:desktop"], "maxProfile": "operate" },
              { "from": ["device:aa11"], "maxProfile": "full" }
            ]
          }
        },
        "env-worker": { "preset": "inbound-only" },
        "env-grants-only": { "preset": "grants-only" },
        "env-isolated": { "preset": "isolated" },
        "env-ws-b": {
          "preset": "tier-default",
          "extraInbound": [{ "match": ["id:env-ws-a"], "access": "full-access" }]
        }
      },
      "devices": {
        "aa11": { "preset": "all-enrolled", "scopeProfile": "full" },
        "bb22": { "preset": "trusted-only", "scopeProfile": "operate" },
        "cc33": { "preset": "core-only", "scopeProfile": "read-only" },
        "dd44": { "preset": "manual", "scopeProfile": "operate" },
        "ee55": { "preset": "isolated", "scopeProfile": "full" },
        "ff66": { "preset": "custom", "scopeProfile": "operate", "targets": { "match": ["tag:team-alpha"] } }
      },
      "grants": [
        { "id": "g-bidir", "from": ["id:env-grants-only"], "to": ["id:env-ws-a"], "access": "read-only", "bidirectional": true },
        { "id": "g-try-break-isolated", "from": ["*"], "to": ["id:env-isolated"], "access": "full-access" }
      ],
      "denies": [
        { "id": "d-core-sandbox", "from": ["tier:core"], "to": ["tier:sandbox"], "reason": "no core to sandbox" }
      ]
    }`);

    const edge = (src: PolicyEnvView, dst: PolicyEnvView) =>
      compileEdgeAccess({ policy, source: src, target: dst, tagsByEnvId });

    // Worked 11-pair Axis 1 trace assertions:
    // 1. core -> ws-a (tier-default): full-access
    assert.equal(edge(envCore, envWsA).desiredAccess, 'full-access');
    // 2. ws-a -> core (tier-default): approval-required
    assert.equal(edge(envWsA, envCore).desiredAccess, 'approval-required');
    // 3. core -> spoke (hub-and-spoke): full-access
    assert.equal(edge(envCore, envSpoke).desiredAccess, 'full-access');
    // 4. ws-a -> spoke (hub-and-spoke rejects non-core via mutual consent min(auto, none)=none!)
    assert.equal(edge(envWsA, envSpoke).desiredAccess, 'none');
    // 5. tag-1 -> tag-2 (same-tag, both have tag:team-alpha): auto
    assert.equal(edge(envTag1, envTag2).desiredAccess, 'auto');
    // 6. tag-1 -> ws-a (same-tag, disjoint tags): none
    assert.equal(edge(envTag1, envWsA).desiredAccess, 'none');
    // 7. trusted -> worker (trusted-only excludes worker): none
    assert.equal(edge(envTrusted, envWorker).desiredAccess, 'none');
    // 8. core -> worker (inbound-only accepts core full-access): full-access; worker -> core: none
    assert.equal(edge(envCore, envWorker).desiredAccess, 'full-access');
    assert.equal(edge(envWorker, envCore).desiredAccess, 'none');
    // 9. grants-only <-> ws-a (bidirectional global grant works because both have allowGlobalGrants=true)
    assert.equal(edge(envGrantsOnly, envWsA).desiredAccess, 'read-only');
    assert.equal(edge(envWsA, envGrantsOnly).desiredAccess, 'read-only');
    // 10. core -> isolated (allowGlobalGrants=false blocks g-try-break-isolated!)
    const isoTrace = edge(envCore, envIsolated);
    assert.equal(isoTrace.desiredAccess, 'none');
    assert.equal(isoTrace.steps.globalGrants.gatedOut, true);
    // 11. core -> sandbox (explicit deny beats tier-default full-access!)
    const denyTrace = edge(envCore, envSandbox);
    assert.equal(denyTrace.desiredAccess, 'none');
    assert.equal(denyTrace.steps.explicitDeny.matched, true);
    assert.equal(denyTrace.steps.explicitDeny.ruleId, 'd-core-sandbox');

    // Mutual consent min_rank: ws-a offers 'auto' (tier-default), ws-b extraInbound offers 'full-access' -> min(auto, full-access) = auto!
    assert.equal(edge(envWsA, envWsB).desiredAccess, 'auto');

    // Axis 2: All 6 device presets + clientConsent fail-closed + requireApproval on ALL non-none profiles!
    const frozen = { deviceFanout: false, peerLinks: false, frozenAt: null, frozenBy: null };
    const devAll = makeDeviceView('aa11', { surface: 'mobile', default_profile: 'full', policy_preset: 'all-enrolled' });
    const devTrusted = makeDeviceView('bb22', { surface: 'desktop', default_profile: 'operate', policy_preset: 'trusted-only' });
    const devCoreOnly = makeDeviceView('cc33', { surface: 'browser', default_profile: 'read-only', policy_preset: 'core-only' });
    const devManual = makeDeviceView('dd44', { surface: 'desktop', default_profile: 'operate', policy_preset: 'manual' });
    const devIso = makeDeviceView('ee55', { surface: 'desktop', default_profile: 'full', policy_preset: 'isolated' });
    const devCustom = makeDeviceView('ff66', { surface: 'desktop', default_profile: 'operate', policy_preset: 'custom' });

    // clientConsent rules on env-trusted:
    // - device:aa11 matches -> full (and requireApprovalForFull matches workstation + full -> approval required!)
    const tAaTrusted = compileDeviceEnvAccess({ policy, device: devAll, env: envTrusted, tagsByEnvId, frozen });
    assert.equal(tAaTrusted.desiredProfile, 'full');
    assert.equal(tAaTrusted.requiresApproval, true);
    assert.ok(tAaTrusted.approvalReasons.includes('policy_require_approval_for_full'));
    // - desktop bb22 matches surface:desktop -> operate (requireApprovalForFull does NOT gate operate!)
    const tBbTrusted = compileDeviceEnvAccess({ policy, device: devTrusted, env: envTrusted, tagsByEnvId, frozen });
    assert.equal(tBbTrusted.desiredProfile, 'operate');
    assert.equal(tBbTrusted.requiresApproval, false);
    // - browser mobile unmatched on env-trusted fails closed to defaultMaxProfile='none'!
    const devUnmatched = makeDeviceView('9999', { surface: 'mobile', default_profile: 'operate', policy_preset: 'trusted-only' });
    const tUnmatched = compileDeviceEnvAccess({ policy, device: devUnmatched, env: envTrusted, tagsByEnvId, frozen });
    assert.equal(tUnmatched.desiredProfile, 'none');

    // requireApproval on tag:infra gates ALL non-none profiles (even read-only on core-only cc33!)
    const tCcCore = compileDeviceEnvAccess({ policy, device: devCoreOnly, env: envCore, tagsByEnvId, frozen });
    assert.equal(tCcCore.desiredProfile, 'read-only');
    assert.equal(tCcCore.requiresApproval, true);
    assert.ok(tCcCore.approvalReasons.includes('policy_require_approval'));
    assert.equal(compileDeviceEnvAccess({ policy, device: devCoreOnly, env: envWsA, tagsByEnvId, frozen }).desiredProfile, 'none');

    // worker / isolated hosts block human clients via clientConsent.allowClients=false
    assert.equal(compileDeviceEnvAccess({ policy, device: devAll, env: envWorker, tagsByEnvId, frozen }).desiredProfile, 'none');
    assert.equal(compileDeviceEnvAccess({ policy, device: devAll, env: envIsolated, tagsByEnvId, frozen }).desiredProfile, 'none');

    // manual / isolated / custom presets
    assert.equal(compileDeviceEnvAccess({ policy, device: devManual, env: envCore, tagsByEnvId, frozen }).desiredProfile, 'none');
    assert.equal(
      compileDeviceEnvAccess({
        policy,
        device: devManual,
        env: envCore,
        tagsByEnvId,
        frozen,
        explicitEnvIds: new Set(['env-core']),
      }).desiredProfile,
      'operate',
    );
    assert.equal(compileDeviceEnvAccess({ policy, device: devIso, env: envCore, tagsByEnvId, frozen }).desiredProfile, 'none');
    assert.equal(compileDeviceEnvAccess({ policy, device: devCustom, env: envTag1, tagsByEnvId, frozen }).desiredProfile, 'operate');
    assert.equal(compileDeviceEnvAccess({ policy, device: devCustom, env: envCore, tagsByEnvId, frozen }).desiredProfile, 'none');
  });

  it('3. Migration v23 -> v24: backfills mesh_edges.override_source, seeds Policy Rev 1 with zero churn, preserves idempotency across restart', () => {
    const tmpDir = makeTempDir('t3-hub-mig-v24-');
    const dbPath = path.join(tmpDir, 'hub.db');
    const masterKey = Buffer.alloc(32, 0x42);

    try {
      // Create a v22 database using HubDatabase then simulate pre-v23 state by downgrading schema & dropping v23 artifacts
      const initDb = new HubDatabase(dbPath, masterKey);
      const envCore = seedEnv(initDb, { id: 'env-c', label: 'core-1', trustTier: 'core' });
      const envWs = seedEnv(initDb, { id: 'env-w', label: 'ws-1', trustTier: 'workstation' });
      const envWrk = seedEnv(initDb, { id: 'env-k', label: 'wrk-1', trustTier: 'worker' });

      const customMatrix = cloneDefaultTierMatrix();
      customMatrix.workstation.workstation = 'read-only';
      initDb.setSetting(TIER_MATRIX_SETTING_KEY, customMatrix);
      initDb.setSetting(ONBOARD_DEFAULT_POLICY_KEY, {
        schemaVersion: 1,
        fanoutMode: 'snapshot',
        requireApprovalForCore: true,
        surfaces: {
          mobile: { preset: 'core-only', tiers: ['core'], scopeProfile: 'read-only', includeObserveOnly: false },
          desktop: { preset: 'all-enrolled', tiers: ['core', 'workstation'], scopeProfile: 'operate', includeObserveOnly: false },
          browser: { preset: 'manual', tiers: ['workstation'], scopeProfile: 'read-only', includeObserveOnly: false },
        },
      });
      initDb.upsertMeshEdgePolicy({ sourceEnvId: envCore.id, targetEnvId: envWs.id, accessOverride: 'auto', approvedBy: 'local-admin' });
      initDb.upsertMeshEdgePolicy({ sourceEnvId: envWs.id, targetEnvId: envCore.id, accessOverride: 'read-only', approvedBy: null });
      initDb.upsertMeshEdgePolicy({ sourceEnvId: envCore.id, targetEnvId: envWrk.id, accessOverride: 'full-access', approvedBy: 'worker-token:tok123' });
      initDb.close();

      // Downgrade DB back to v23 shape (no mesh_policy_revisions rows, no override_source column)
      const raw = new DatabaseSync(dbPath);
      raw.exec(`
        DROP TABLE IF EXISTS mesh_policy_revisions;
        DROP TABLE IF EXISTS environment_tags;
        DELETE FROM settings_kv WHERE key = 'mesh_policy_active_revision';
        CREATE TABLE mesh_edges_v23 (
          source_env_id TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
          target_env_id TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
          access_override TEXT,
          override_expires_at TEXT,
          approved_by TEXT,
          updated_at TEXT NOT NULL,
          PRIMARY KEY (source_env_id, target_env_id)
        );
        INSERT INTO mesh_edges_v23 (source_env_id, target_env_id, access_override, override_expires_at, approved_by, updated_at)
        SELECT source_env_id, target_env_id, access_override, override_expires_at, approved_by, updated_at FROM mesh_edges;
        DROP TABLE mesh_edges;
        ALTER TABLE mesh_edges_v23 RENAME TO mesh_edges;
        PRAGMA user_version = 23;
      `);
      raw.close();

      // Open with HubDatabase -> upgrades v23 -> v24
      const upgraded = new HubDatabase(dbPath, masterKey);
      assert.equal(CURRENT_SCHEMA_VERSION, 24);
      assert.equal(upgraded.getSchemaVersion(), 24);

      // Verify override_source backfill
      assert.equal(upgraded.getMeshEdgePolicy(envCore.id, envWs.id)?.override_source, 'owner');
      assert.equal(upgraded.getMeshEdgePolicy(envWs.id, envCore.id)?.override_source, 'agent');
      assert.equal(upgraded.getMeshEdgePolicy(envCore.id, envWrk.id)?.override_source, 'worker_token');

      // Verify Policy Rev 1 auto-seeded preserving custom tier matrix & onboard policy
      const loaded = upgraded.loadActiveCompiledPolicy();
      assert.equal(loaded.ok, true);
      if (loaded.ok) {
        assert.equal(loaded.revision.revision, 1);
        assert.equal(loaded.policy.defaults.environment.preset, 'tier-default');
        assert.equal(loaded.policy.defaults.environment.tierMatrix.workstation.workstation, 'read-only');
        assert.equal(loaded.policy.defaults.clientDevice.fanoutMode, 'snapshot');
        assert.deepEqual(loaded.policy.defaults.clientDevice.requireApproval, { match: ['tier:core'] });
        assert.equal(loaded.policy.defaults.clientDevice.surfaces.mobile.preset, 'core-only');
      }
      upgraded.close();

      // Restart (priorVersion === 24) is 100% idempotent — still 1 revision, no re-backfill!
      const restarted = new HubDatabase(dbPath, masterKey);
      assert.equal(restarted.listPolicyRevisions().length, 1);
      assert.equal(restarted.getMeshEdgePolicy(envCore.id, envWrk.id)?.override_source, 'worker_token');
      restarted.close();
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('4. Security invariants: worker-token spoof closed (P0-2), agent-token escalation blocked, non-resurrection across panic-revoke/lockdown/lost-host/quarantine, step-up auth & fail-closed corruption', async () => {
    const tmpDir = makeTempDir('t3-hub-policy-sec-');
    const adminSock = path.join(tmpDir, 'admin.sock');
    const config = makeTestConfig(tmpDir, { serveUi: false, allowLoopbackForTests: true });
    const ownerIp = '100.64.91.10';
    const agentIp = '100.64.91.20';

    const whois = makeMockWhoIs({
      [ownerIp]: {
        peerIp: ownerIp,
        nodeStableId: 'owner-sec-1',
        nodeName: 'owner.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
      [agentIp]: {
        peerIp: agentIp,
        nodeStableId: 'agent-sec-1',
        nodeName: 'agent.example.ts.net',
        nodeTags: ['tag:t3-agent'],
        userLogin: '',
        capMap: {},
      },
    });

    const revokedSessionsOnHost: Array<{ url: string; sessionId: string }> = [];
    const mockT3 = {
      probeWellKnown: async (url: string) => ({
        environmentId: `t3-${url}`,
        label: 'mock',
        serverVersion: '0.1.18',
        orchestrationProtocolVersion: 2,
        capabilities: {},
      }),
      getAuthAccessSnapshot: async () => ({ clientSessions: [], pairingLinks: [], connectDevices: [] }),
      revokeClientSession: async (url: string, _auth: unknown, sid: string) => {
        revokedSessionsOnHost.push({ url, sessionId: sid });
        return { revoked: true };
      },
      revokePairingLink: async () => ({ revoked: true }),
      openRpcSession: async () => ({
        getSettings: async () => ({ linkedEnvironmentsEnabled: true }),
        updateSettings: async () => ({}),
        listPeerLinks: async () => ({ links: [] }),
        getAuthAccessSnapshot: async () => ({ clientSessions: [], pairingLinks: [], connectDevices: [] }),
        close: () => {},
      }),
    } as unknown as T3Client;

    const server = new HubServer({
      config,
      whois,
      t3Client: mockT3,
      dnsLookup: async () => [{ address: '100.64.93.99', family: 4 }],
    });
    try {
      await server.listenUnix(config.socketPath);
      await server.listenAdminUnix(adminSock);
      await getTestDpopJwk();

      const envCore = seedEnv(server.db, { id: 'env-c', label: 'core-a', trustTier: 'core' });
      const envWs = seedEnv(server.db, { id: 'env-w', label: 'ws-a', trustTier: 'workstation' });
      const envWrk = seedEnv(server.db, { id: 'env-k', label: 'wrk-a', trustTier: 'worker' });
      const envQuar = seedEnv(server.db, {
        id: 'env-q',
        label: 'quar-a',
        trustTier: 'workstation',
        status: 'quarantined',
        quarantineReason: 'lost_host',
        meshEnabled: false,
      });

      // Mint agent token with wide scopes (read, env:write, mesh:operate, worker:manage, onboard:create)
      const agentTok = server.core.agentTokens.mintToken(
        { kind: 'local-admin', id: 'local-admin' },
        {
          label: 'agent-wide',
          bindingType: 'stable_id',
          bindingValue: 'agent-sec-1',
          scopes: ['read', 'env:write', 'mesh:operate', 'worker:manage', 'onboard:create'],
        },
      );
      const agentHeaders = {
        'x-forwarded-for': agentIp,
        authorization: `Bearer ${agentTok.token}`,
      };

      // A. Agent token CANNOT mutate policy, rollback, assign tags, or set node/device policy (all ownerOnly -> 403)
      const activePol = await unixRequest(adminSock, { path: '/hub/api/v1/mesh/policy' });
      assert.equal(activePol.status, 200);
      const etag1 = String(activePol.json?.['etag']);

      for (const req of [
        { method: 'PUT' as const, path: '/hub/api/v1/mesh/policy', body: { rawSource: '{}', expectedEtag: etag1 } },
        { method: 'POST' as const, path: '/hub/api/v1/mesh/policy/rollback', body: { targetRevision: 1 } },
        { method: 'PUT' as const, path: `/hub/api/v1/environments/${envWs.id}/tags`, body: { tags: ['tag:spoof'] } },
        { method: 'PUT' as const, path: `/hub/api/v1/environments/${envWs.id}/policy`, body: { preset: 'isolated' } },
      ]) {
        const res = await unixRequest(config.socketPath, { ...req, headers: agentHeaders });
        assert.equal(res.status, 403, `Expected 403 for agent on ${req.method} ${req.path}, got ${res.status}`);
      }

      // Agent token CAN call read-only mesh.policy.get, mesh.policy.preview, mesh.policy.history, mesh.explain
      const agentGet = await unixRequest(config.socketPath, {
        path: '/hub/api/v1/mesh/policy',
        headers: agentHeaders,
      });
      assert.equal(agentGet.status, 200);
      const agentExplain = await unixRequest(config.socketPath, {
        path: `/hub/api/v1/mesh/explain?sourceEnvId=${envCore.id}&targetEnvId=${envWs.id}`,
        headers: agentHeaders,
      });
      assert.equal(agentExplain.status, 200);
      assert.equal(agentExplain.json?.['desiredAccess'], 'full-access');

      // B. P0-2 Worker-token override spoof closed!
      // Apply a policy isolating wrk-a AND denying core -> wrk-a
      const polDoc = activePol.json?.['canonical'] as MeshPolicyDocument;
      polDoc.nodes[envWrk.id] = { preset: 'isolated' };
      polDoc.denies.push({ from: { match: ['tier:core'] }, to: { match: [`id:${envWrk.id}`] }, reason: 'deny worker' });
      const applyIso = await unixRequest(adminSock, {
        method: 'PUT',
        path: '/hub/api/v1/mesh/policy',
        body: { rawSource: JSON.stringify(polDoc, null, 2), expectedEtag: etag1, summary: 'isolate worker' },
      });
      assert.equal(applyIso.status, 200);

      // Stamp a worker_token row trying to claim full-access core -> wrk-a
      server.db.upsertMeshEdgePolicy({
        sourceEnvId: envCore.id,
        targetEnvId: envWrk.id,
        accessOverride: 'full-access',
        approvedBy: 'worker-token:fake-tok',
        overrideSource: 'worker_token',
      });
      const explainWrk = await unixRequest(adminSock, {
        path: `/hub/api/v1/mesh/explain?sourceEnvId=${envCore.id}&targetEnvId=${envWrk.id}`,
      });
      assert.equal(explainWrk.status, 200);
      assert.equal(
        explainWrk.json?.['desiredAccess'],
        'none',
        'worker_token row MUST NEVER trigger owner break-glass or bypass denies/isolated',
      );

      // Also verify agent-token mesh.edge.set compares against COMPILED policy (not raw tierMatrix!):
      // ws -> wrk compiled is 'none' (because wrk is isolated), so agent CANNOT set 'read-only' even though tierMatrix.workstation.worker='auto'!
      const agentTryEdge = await unixRequest(config.socketPath, {
        method: 'PATCH',
        path: `/hub/api/v1/mesh/edges/${envWs.id}/${envWrk.id}`,
        headers: agentHeaders,
        body: { accessOverride: 'read-only' },
      });
      assert.equal(agentTryEdge.status, 403);
      assert.equal(agentTryEdge.json?.['error'], 'agent_upgrade_override_forbidden');

      // C. Non-resurrection invariants:
      // 1. Quarantined lost_host env ALWAYS compiles to 'none' even with explicit global grant!
      const explainQuar = await unixRequest(adminSock, {
        path: `/hub/api/v1/mesh/explain?sourceEnvId=${envCore.id}&targetEnvId=${envQuar.id}`,
      });
      assert.equal(explainQuar.json?.['desiredAccess'], 'none');

      // 2. Panic-revoked device NEVER resurrects on policy edit or device.policy.set!
      const dev = server.db.upsertDevice({
        id: 'ab12',
        label: 'Owner Phone',
        surface: 'mobile',
        defaultProfile: 'operate',
        policyPreset: 'all-enrolled',
        fanoutMode: 'continuous',
      });
      server.db.upsertDeviceEnvLink({
        deviceId: dev.id,
        envId: envWs.id,
        desiredProfile: 'operate',
        linkedProfile: 'operate',
        state: 'LINKED',
      });
      server.db.upsertIssuedSession({
        envId: envWs.id,
        sessionId: 'human-sess-1',
        kind: 'human',
        deviceId: dev.id,
      });

      // First test Axis 2 downgrade scope-drift on live LINKED device before panic-revoke!
      const downgradeRes = await unixRequest(adminSock, {
        method: 'PUT',
        path: `/hub/api/v1/devices/${dev.id}/policy`,
        body: { scopeProfile: 'read-only' },
      });
      assert.equal(downgradeRes.status, 200);
      assert.ok(
        revokedSessionsOnHost.some((r) => r.sessionId === 'human-sess-1'),
        'Downgrading LINKED device profile MUST immediately revoke active human session on online host',
      );
      const downgradedLink = server.db.getDeviceEnvLink(dev.id, envWs.id);
      assert.equal(downgradedLink?.state, 'PENDING_SYNC');
      assert.equal(downgradedLink?.linked_profile, null);
      assert.equal(downgradedLink?.desired_profile, 'read-only');

      // Now panic-revoke the device -> tombstone set, policy edit/rollback MUST NOT resurrect it!
      await server.core.execute('device.panic_revoke', { kind: 'local-admin', id: 'local-admin' }, { id: dev.id });
      assert.ok(server.db.getDeviceById(dev.id)?.revoked_at !== null);
      const rbRes = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/mesh/policy/rollback',
        body: { targetRevision: 1 },
      });
      assert.equal(rbRes.status, 200);
      assert.equal(server.db.getDeviceEnvLink(dev.id, envWs.id)?.state, 'REVOKED');
      const explainRevoked = await unixRequest(adminSock, {
        path: `/hub/api/v1/devices/${dev.id}/explain?envId=${envWs.id}`,
      });
      assert.equal(explainRevoked.json?.['desiredProfile'], 'none');

      // 3. Lockdown freeze (deviceFanout + peerLinks) is respected across policy edits!
      server.db.setReconcileFrozen({
        deviceFanout: true,
        peerLinks: true,
        frozenAt: new Date().toISOString(),
        frozenBy: 'local-admin',
      });
      const devLive = server.db.upsertDevice({
        id: 'cd34',
        label: 'Owner Laptop',
        surface: 'desktop',
        defaultProfile: 'operate',
        policyPreset: 'all-enrolled',
        fanoutMode: 'continuous',
      });
      const explainFrozenDev = await unixRequest(adminSock, {
        path: `/hub/api/v1/devices/${devLive.id}/explain?envId=${envWs.id}`,
      });
      assert.equal(explainFrozenDev.json?.['desiredProfile'], 'none');
      assert.equal(explainFrozenDev.json?.['skippedReason'], 'device_fanout_frozen');
      server.db.setReconcileFrozen({ deviceFanout: false, peerLinks: false, frozenAt: null, frozenBy: null });

      // D. Step-up WebAuthn enforcement on destructive policy mutations
      const passkeyCtx = await makePasskeyAuthedSession(
        server,
        ownerIp,
        config.ownerLogin,
        config.origin,
        config.rpId,
        config.bootstrapToken!,
      );
      // Expire elevation on the browser session so isElevated === false
      const expireChanges = server.db.db
        .prepare("UPDATE webauthn_sessions SET elevated_until = '2020-01-01T00:00:00.000Z' WHERE owner_login = ?")
        .run(config.ownerLogin);
      assert.ok(Number(expireChanges.changes) >= 1, 'Expected at least 1 webauthn session updated');

      const curPol = await unixRequest(adminSock, { path: '/hub/api/v1/mesh/policy' });
      const curEtag = String(curPol.json?.['etag']);

      const stepUpBlocked = await unixRequest(config.socketPath, {
        method: 'PUT',
        path: '/hub/api/v1/mesh/policy',
        headers: passkeyCtx.headers,
        body: { rawSource: String(curPol.json?.['rawSource']), expectedEtag: curEtag, summary: 'test' },
      });
      assert.equal(stepUpBlocked.status, 403);
      assert.equal(stepUpBlocked.json?.['error'], 'step_up_required');

      const tagStepUpBlocked = await unixRequest(config.socketPath, {
        method: 'PUT',
        path: `/hub/api/v1/environments/${envWs.id}/tags`,
        headers: passkeyCtx.headers,
        body: { tags: ['tag:prod'] },
      });
      assert.equal(tagStepUpBlocked.status, 403);
      assert.equal(tagStepUpBlocked.json?.['error'], 'step_up_required');

      // Elevate session -> policy mutation succeeds!
      server.db.db
        .prepare('UPDATE webauthn_sessions SET elevated_until = ? WHERE owner_login = ?')
        .run(new Date(Date.now() + 600_000).toISOString(), config.ownerLogin);
      const tagOk = await unixRequest(config.socketPath, {
        method: 'PUT',
        path: `/hub/api/v1/environments/${envWs.id}/tags`,
        headers: passkeyCtx.headers,
        body: { tags: ['tag:prod'] },
      });
      assert.equal(tagOk.status, 200);
      assert.deepEqual(tagOk.json?.['tags'], ['tag:prod']);

      // E. Fail-closed on corrupted policy JSON + Doctor FAIL + 1-click Rollback recovery
      const activeRevNum = server.db.getActivePolicyRevisionNumber()!;
      server.db.db
        .prepare("UPDATE mesh_policy_revisions SET canonical_json = '{corrupt' WHERE revision = ?")
        .run(activeRevNum);

      const getCorrupt = await unixRequest(adminSock, { path: '/hub/api/v1/mesh/policy' });
      assert.equal(getCorrupt.status, 200);
      assert.ok(typeof getCorrupt.json?.['compileError'] === 'string' && getCorrupt.json['compileError'].length > 0);
      assert.ok(getCorrupt.json?.['lastKnownGoodRevision'] !== null);

      const meshWhileCorrupt = await unixRequest(adminSock, { path: '/hub/api/v1/mesh' });
      const edgesWhileCorrupt = meshWhileCorrupt.json?.['edges'] as Array<{ desiredAccess: string }>;
      assert.ok(
        edgesWhileCorrupt.every((e) => e.desiredAccess === 'none'),
        'Corrupted policy MUST fail closed with desiredAccess=none on every edge',
      );

      const docReport = await unixRequest(adminSock, { path: '/hub/api/v1/doctor' });
      assert.equal(docReport.status, 200);
      const policyCheck = (docReport.json?.['checks'] as Array<{ id: string; status: string }>).find(
        (c) => c.id === 'mesh.policy',
      );
      assert.equal(policyCheck?.status, 'fail', 'Doctor MUST report FAIL when active policy is corrupted');

      const lkgRev = (getCorrupt.json?.['lastKnownGoodRevision'] as { revision: number }).revision;
      const recoverRes = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/mesh/policy/rollback',
        body: { targetRevision: lkgRev },
      });
      assert.equal(recoverRes.status, 200);
      const afterRecover = await unixRequest(adminSock, { path: '/hub/api/v1/mesh/policy' });
      assert.equal(afterRecover.json?.['compileError'], null);
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('5. ETag 409 concurrency, dry-run preview (zero mutation + graph DTO), legacy API Rev N+1 sync, sparse ?includeNone=false, CLI & MCP parity, and strict-CSP UI markers', async () => {
    const tmpDir = makeTempDir('t3-hub-policy-ops-');
    const adminSock = path.join(tmpDir, 'admin.sock');
    const config = makeTestConfig(tmpDir, { serveUi: true, allowLoopbackForTests: true });
    const agentIp = '100.64.92.20';

    const whois = makeMockWhoIs({
      [agentIp]: {
        peerIp: agentIp,
        nodeStableId: 'agent-ops-1',
        nodeName: 'agent-ops.example.ts.net',
        nodeTags: ['tag:t3-agent'],
        userLogin: '',
        capMap: {},
      },
    });

    const server = new HubServer({ config, whois });
    try {
      await server.listenUnix(config.socketPath);
      await server.listenAdminUnix(adminSock);

      const envA = seedEnv(server.db, { id: 'env-a', label: 'alpha', trustTier: 'core' });
      const envB = seedEnv(server.db, { id: 'env-b', label: 'beta', trustTier: 'worker' });

      // 1. Dry-run preview does not mutate DB and returns graph preview DTO
      const initPol = await unixRequest(adminSock, { path: '/hub/api/v1/mesh/policy' });
      const initRev = Number(initPol.json?.['revision']);
      const initEtag = String(initPol.json?.['etag']);
      const candDoc = initPol.json?.['canonical'] as MeshPolicyDocument;
      candDoc.nodes[envB.id] = { preset: 'isolated' };
      candDoc.nodes['env-stale-deleted'] = { preset: 'isolated' };

      const prevRes = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/mesh/policy/preview',
        body: { rawSource: JSON.stringify(candDoc, null, 2) },
      });
      assert.equal(prevRes.status, 200);
      assert.equal(prevRes.json?.['valid'], true);
      assert.ok((prevRes.json?.['warnings'] as string[]).some((w) => w.includes('env-stale-deleted')));
      assert.equal((prevRes.json?.['axis1'] as { summary: { removed: number } }).summary.removed, 1);
      const graphDto = prevRes.json?.['graph'] as { envNodes: unknown[]; envEdges: Array<{ changeKind: string }> };
      assert.equal(graphDto.envNodes.length, 2);
      assert.ok(graphDto.envEdges.some((e) => e.changeKind === 'removed'));
      assert.equal(server.db.getActivePolicyRevisionNumber(), initRev, 'Preview MUST NOT mutate active revision');

      // 2. ETag mismatch returns 409 policy_etag_mismatch
      const staleApply = await unixRequest(adminSock, {
        method: 'PUT',
        path: '/hub/api/v1/mesh/policy',
        body: { rawSource: JSON.stringify(candDoc, null, 2), expectedEtag: 'r999-wrong' },
      });
      assert.equal(staleApply.status, 409);
      assert.equal(staleApply.json?.['error'], 'policy_etag_mismatch');

      // 3. Apply with matching If-Match header succeeds -> Rev 2
      const okApply = await unixRequest(adminSock, {
        method: 'PUT',
        path: '/hub/api/v1/mesh/policy',
        headers: { 'if-match': `"${initEtag}"` },
        body: { rawSource: JSON.stringify(candDoc, null, 2), summary: 'isolate beta' },
      });
      assert.equal(okApply.status, 200);
      assert.equal(okApply.json?.['revision'], initRev + 1);

      // 4. Sparse GET /hub/api/v1/mesh?includeNone=false omits steady-state NONE edges
      const meshFull = await unixRequest(adminSock, { path: '/hub/api/v1/mesh' });
      const meshSparse = await unixRequest(adminSock, { path: '/hub/api/v1/mesh?includeNone=false' });
      assert.equal((meshFull.json?.['edges'] as unknown[]).length, 2);
      assert.equal((meshSparse.json?.['edges'] as unknown[]).length, 0);

      // 5. Legacy POST /hub/api/v1/mesh/policy & PUT /hub/api/v1/onboard/policy commit Rev N+1 (no split-brain)
      const legacyTier = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/mesh/policy',
        body: { tierMatrix: { workstation: { sandbox: 'read-only' } } },
      });
      assert.equal(legacyTier.status, 200);
      assert.equal(legacyTier.json?.['revision'], initRev + 2);

      const legacyOnboard = await unixRequest(adminSock, {
        method: 'PUT',
        path: '/hub/api/v1/onboard/policy',
        body: { fanoutMode: 'snapshot', requireApprovalForCore: true },
      });
      assert.equal(legacyOnboard.status, 200);
      assert.equal(legacyOnboard.json?.['revision'], initRev + 3);
      const afterLegacy = await unixRequest(adminSock, { path: '/hub/api/v1/mesh/policy' });
      assert.equal(afterLegacy.json?.['revision'], initRev + 3);
      const syncedCanonical = afterLegacy.json?.['canonical'] as MeshPolicyDocument;
      assert.equal(syncedCanonical.defaults.environment.tierMatrix.workstation.sandbox, 'read-only');
      assert.equal(syncedCanonical.defaults.clientDevice.fanoutMode, 'snapshot');

      // 6. MCP parity: read-only policy tools exposed, ownerOnly mutating policy tools strictly excluded!
      const mcpClient = HubApiClient.fromOptions({ socketPath: adminSock, allowAutoAdminSocket: true });
      const mcpOut: string[] = [];
      const outStream = new PassThrough();
      outStream.on('data', (chunk) => mcpOut.push(chunk.toString('utf8')));
      const mcp = new HubMcpStdioServer({ client: mcpClient, allowDestructive: true, stdout: outStream });
      await mcp.handleMessage(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }));
      const listResp = JSON.parse(mcpOut.join('').trim()) as { result: { tools: Array<{ name: string }> } };
      const toolNames = new Set(listResp.result.tools.map((t) => t.name));
      for (const expected of [
        'mesh_policy_get',
        'mesh_policy_preview',
        'mesh_policy_history',
        'mesh_explain',
        'device_explain',
      ]) {
        assert.ok(toolNames.has(expected), `Expected MCP tool "${expected}" to be exposed`);
      }
      for (const forbidden of [
        'mesh_policy_set',
        'mesh_policy_apply',
        'mesh_policy_rollback',
        'env_tags_set',
        'env_policy_set',
        'device_policy_set',
      ]) {
        assert.equal(toolNames.has(forbidden), false, `Owner-only tool "${forbidden}" MUST be excluded from MCP`);
      }

      // 7. CLI parity (in-process runCli against adminSock)
      const origWrite = process.stdout.write.bind(process.stdout);
      const runCliCapture = async (argv: string[]) => {
        let buf = '';
        process.stdout.write = ((chunk: string | Uint8Array) => {
          buf += typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf8');
          return true;
        }) as typeof process.stdout.write;
        try {
          const code = await runCli(['--socket', adminSock, '--json', ...argv]);
          return { code, json: buf.trim() ? (JSON.parse(buf) as Record<string, unknown>) : null };
        } finally {
          process.stdout.write = origWrite;
        }
      };

      const cliGet = await runCliCapture(['mesh', 'policy', 'get']);
      assert.equal(cliGet.code, 0);
      assert.equal(cliGet.json?.['revision'], initRev + 3);

      const cliHist = await runCliCapture(['mesh', 'policy', 'history']);
      assert.equal(cliHist.code, 0);
      assert.ok(Array.isArray(cliHist.json?.['revisions']));

      const cliTags = await runCliCapture(['env', 'tags', 'set', envA.id, 'tag:core-primary']);
      assert.equal(cliTags.code, 0);
      assert.deepEqual(cliTags.json?.['tags'], ['tag:core-primary']);

      const cliExplain = await runCliCapture(['mesh', 'explain', envA.id, envB.id]);
      assert.equal(cliExplain.code, 0);
      assert.equal(cliExplain.json?.['desiredAccess'], 'none');

      const cliRollback = await runCliCapture(['mesh', 'policy', 'rollback', '1']);
      assert.equal(cliRollback.code, 0);
      assert.equal(cliRollback.json?.['rolledBackFrom'], 1);

      // 8. UI markers & strict CSP / zero innerHTML verification
      const htmlSrc = fs.readFileSync(path.join(REPO_ROOT, 'src/ui/index.html'), 'utf8');
      const jsSrc = fs.readFileSync(path.join(REPO_ROOT, 'src/ui/app.js'), 'utf8');
      assert.ok(htmlSrc.includes('id="mesh-policy-cockpit-card"'));
      assert.ok(htmlSrc.includes('id="mesh-policy-editor"'));
      assert.ok(htmlSrc.includes('id="policy-selector-builder"'));
      assert.ok(htmlSrc.includes('id="mesh-policy-preview-wrap"'));
      assert.ok(htmlSrc.includes('id="mesh-policy-corrupt-banner"'));
      assert.equal(/\b(?:innerHTML|outerHTML|insertAdjacentHTML|document\.write)\b/.test(jsSrc), false);
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('6. Adversarial P0 regressions (P0-1 lockdown non-resurrection on downgrade, P0-2 /claim & /mint-host clientConsent cap, P0-3 fail-closed on corrupted policy, P0-4 agent-token overwrite block)', async () => {
    const tmpDir = makeTempDir('t3-hub-policy-p0-reg-');
    const adminSock = path.join(tmpDir, 'admin.sock');
    const config = makeTestConfig(tmpDir, { serveUi: false, allowLoopbackForTests: true });
    const ownerIp = '100.64.93.10';
    const agentIp = '100.64.93.20';

    const whois = makeMockWhoIs({
      [ownerIp]: {
        peerIp: ownerIp,
        nodeStableId: 'owner-p0-1',
        nodeName: 'owner-p0.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
      [agentIp]: {
        peerIp: agentIp,
        nodeStableId: 'agent-p0-1',
        nodeName: 'agent-p0.example.ts.net',
        nodeTags: ['tag:t3-agent'],
        userLogin: '',
        capMap: {},
      },
    });

    const mintedPairingCalls: Array<{ url: string; purpose?: string; access?: string; scopes?: string[] }> = [];
    const peerLinksByUrl = new Map<string, Array<{ environmentId: string; access: string; urls: string[] }>>();
    const clientSessionsByUrl = new Map<string, Array<Record<string, unknown>>>();
    const unlinkPeerCalls: Array<{ url: string; environmentId: string }> = [];

    const mockT3 = {
      probeWellKnown: async (url: string) => {
        const label = new URL(url).hostname.split('.')[0] ?? 'mock';
        const envIdMap: Record<string, string> = {
          'core-p0': 't3-env-core-p0',
          'ws-p0': 't3-env-ws-p0',
          'wrk-p0': 't3-env-wrk-p0',
        };
        return {
          environmentId: envIdMap[label] ?? `t3-${label}`,
          label,
          serverVersion: '0.1.17',
          orchestrationProtocolVersion: 2,
          capabilities: {},
        };
      },
      createPairingToken: async (
        url: string,
        _auth: unknown,
        opts: { purpose?: string; access?: string; scopes?: string[]; label?: string },
      ) => {
        mintedPairingCalls.push({
          url,
          purpose: opts.purpose,
          access: opts.access,
          scopes: opts.scopes,
        });
        return {
          id: `pl-${mintedPairingCalls.length}`,
          credential: `t3p_cred_${mintedPairingCalls.length}`,
          expiresAt: new Date(Date.now() + 120_000).toISOString(),
        };
      },
      getAuthAccessSnapshot: async (url: string) => ({
        clientSessions: clientSessionsByUrl.get(url) ?? [],
        pairingLinks: [],
        connectDevices: [],
      }),
      revokeClientSession: async (url: string, _auth: unknown, sid: string) => {
        const list = clientSessionsByUrl.get(url) ?? [];
        clientSessionsByUrl.set(
          url,
          list.filter((s) => s['sessionId'] !== sid),
        );
        return { revoked: true };
      },
      revokePairingLink: async () => ({ revoked: true }),
      openRpcSession: async (url: string) => ({
        getSettings: async () => ({ linkedEnvironmentsEnabled: true }),
        updateSettings: async () => ({}),
        listPeerLinks: async () => ({ links: peerLinksByUrl.get(url) ?? [] }),
        linkPeer: async () => ({ linked: true }),
        unlinkPeer: async (environmentId: string) => {
          unlinkPeerCalls.push({ url, environmentId });
          peerLinksByUrl.set(
            url,
            (peerLinksByUrl.get(url) ?? []).filter((l) => l.environmentId !== environmentId),
          );
          return { removed: true, endedThere: false };
        },
        getAuthAccessSnapshot: async () => ({
          clientSessions: clientSessionsByUrl.get(url) ?? [],
          pairingLinks: [],
          connectDevices: [],
        }),
        close: () => {},
      }),
    } as unknown as T3Client;

    const server = new HubServer({
      config,
      whois,
      t3Client: mockT3,
      dnsLookup: async () => [{ address: '100.64.93.99', family: 4 }],
    });
    try {
      await server.listenUnix(config.socketPath);
      await server.listenAdminUnix(adminSock);
      await getTestDpopJwk();

      const envCore = seedEnv(server.db, {
        id: 'env-core-p0',
        label: 'core-p0',
        trustTier: 'core',
        primaryUrl: 'https://core-p0.example.ts.net',
      });
      const envWs = seedEnv(server.db, {
        id: 'env-ws-p0',
        label: 'ws-p0',
        trustTier: 'workstation',
        primaryUrl: 'https://ws-p0.example.ts.net',
      });
      const envWrk = seedEnv(server.db, {
        id: 'env-wrk-p0',
        label: 'wrk-p0',
        trustTier: 'worker',
        primaryUrl: 'https://wrk-p0.example.ts.net',
      });

      // ---- P0-1: session.lockdown({ includePeerLinks: true }) MUST NOT be resurrected by policy downgrade while peerLinksFrozen === true ----
      peerLinksByUrl.set(envCore.primary_url, [
        { environmentId: envWs.environment_id, access: 'full-access', urls: [envWs.primary_url] },
      ]);
      clientSessionsByUrl.set(envWs.primary_url, [
        { sessionId: 'peer-sid-p01', subject: 'mcp-client', client: { label: 'Link · core-p0' } },
      ]);
      server.db.upsertIssuedSession({
        envId: envWs.id,
        sessionId: 'peer-sid-p01',
        kind: 'peer-link',
        sourceEnvId: envCore.id,
      });
      server.db.upsertMeshEdgeState({
        sourceEnvId: envCore.id,
        targetEnvId: envWs.id,
        desiredAccess: 'full-access',
        observedAccess: 'full-access',
        targetSessionId: 'peer-sid-p01',
        state: 'CONVERGED',
      });

      const lockRes = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/lockdown',
        body: { dryRun: false, includePeerLinks: true },
      });
      assert.equal(lockRes.status, 200);
      assert.equal(server.db.getReconcileFrozen().peerLinks, true);
      assert.equal((clientSessionsByUrl.get(envWs.primary_url) ?? []).length, 0);

      // Downgrade core -> workstation to read-only while peerLinksFrozen === true
      const pol1 = await unixRequest(adminSock, { path: '/hub/api/v1/mesh/policy' });
      const doc1 = pol1.json?.['canonical'] as MeshPolicyDocument;
      doc1.defaults.environment.tierMatrix.core.workstation = 'read-only';
      const applyDown = await unixRequest(adminSock, {
        method: 'PUT',
        path: '/hub/api/v1/mesh/policy',
        body: {
          rawSource: JSON.stringify(doc1, null, 2),
          expectedEtag: String(pol1.json?.['etag']),
          summary: 'downgrade core->ws during freeze',
        },
      });
      assert.equal(applyDown.status, 200);

      const peerCallsBefore = mintedPairingCalls.filter((c) => c.purpose === 'peer-link').length;
      await server.reconciler.reconcileNow({ actor: 'test-p01' });
      const peerCallsAfter = mintedPairingCalls.filter((c) => c.purpose === 'peer-link').length;
      assert.equal(
        peerCallsAfter,
        peerCallsBefore,
        'P0-1: Reconciler MUST NOT mint a new peer-link pairing token while peerLinksFrozen === true after lockdown',
      );
      assert.ok(
        unlinkPeerCalls.some((u) => u.url === envCore.primary_url && u.environmentId === envWs.environment_id),
        'P0-1: Reconciler MUST unlink stale peer link on Source A when Target B session was revoked',
      );

      // Unfreeze for subsequent probes
      server.db.setReconcileFrozen({ deviceFanout: false, peerLinks: false, frozenAt: null, frozenBy: null });

      // ---- P0-2: /claim & /mint-host MUST mint compiled clientConsent-capped profile, NOT raw session.scope_profile ----
      const pol2 = await unixRequest(adminSock, { path: '/hub/api/v1/mesh/policy' });
      const doc2 = pol2.json?.['canonical'] as MeshPolicyDocument;
      doc2.nodes[envWs.id] = {
        clientConsent: { allowClients: true, defaultMaxProfile: 'read-only' },
      };
      const applyCap = await unixRequest(adminSock, {
        method: 'PUT',
        path: '/hub/api/v1/mesh/policy',
        body: {
          rawSource: JSON.stringify(doc2, null, 2),
          expectedEtag: String(pol2.json?.['etag']),
          summary: 'cap ws-p0 clientConsent to read-only',
        },
      });
      assert.equal(applyCap.status, 200);

      const createSess = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/onboard/sessions',
        body: {
          label: 'Capped Laptop',
          surface: 'desktop',
          scopeProfile: 'full',
          policyPreset: 'manual',
          environmentIds: [envWs.id],
        },
      });
      assert.equal(createSess.status, 201);
      const sessId = String(createSess.json?.['sessionId']);
      const enrollUrl = String(createSess.json?.['enrollUrl']);
      const sessTicket = decodeURIComponent(enrollUrl.split('#t=')[1] ?? '');

      mintedPairingCalls.length = 0;
      const claimRes = await unixRequest(config.socketPath, {
        method: 'POST',
        path: `/hub/api/v1/onboard/sessions/${sessId}/claim`,
        headers: {
          'x-forwarded-for': ownerIp,
          'x-t3-hub-enroll-ticket': sessTicket,
          origin: config.origin,
          'sec-fetch-site': 'same-origin',
        },
        body: {},
      });
      assert.equal(claimRes.status, 200);
      assert.equal(mintedPairingCalls.length, 1);
      assert.equal(
        mintedPairingCalls[0]!.scopes?.includes('settings:write'),
        false,
        'P0-2: /claim MUST NOT mint full host-admin scopes when clientConsent caps host to read-only',
      );
      assert.equal(
        mintedPairingCalls[0]!.scopes?.includes('filesystem:write'),
        false,
        'P0-2: /claim MUST cap scopes to read-only',
      );

      // Direct onboard.mint MUST also enforce clientConsent cap (not raw requested scopeProfile)
      mintedPairingCalls.length = 0;
      const directMintCapped = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/onboard/mint',
        body: { deviceName: 'Direct Cap Test', surface: 'desktop', scopeProfile: 'full', environmentIds: [envWs.id] },
      });
      assert.equal(directMintCapped.status, 200);
      assert.equal(mintedPairingCalls.length, 1);
      assert.equal(
        mintedPairingCalls[0]!.scopes?.includes('settings:write'),
        false,
        'P0-2: onboard.mint MUST also cap scopes to compiled clientConsent',
      );

      // ---- P0-3: /claim, /mint-host, and onboard.mint MUST fail closed (409 policy_corrupted) when active DB policy is corrupted ----
      const activeRevNum = server.db.getActivePolicyRevisionNumber()!;
      const savedCanonical = server.db.getPolicyRevision(activeRevNum)!.canonical_json;
      server.db.db
        .prepare("UPDATE mesh_policy_revisions SET canonical_json = '{corrupt' WHERE revision = ?")
        .run(activeRevNum);

      mintedPairingCalls.length = 0;
      const mintHostCorrupt = await unixRequest(config.socketPath, {
        method: 'POST',
        path: `/hub/api/v1/onboard/sessions/${sessId}/mint-host`,
        headers: {
          'x-forwarded-for': ownerIp,
          'x-t3-hub-enroll-ticket': sessTicket,
          origin: config.origin,
          'sec-fetch-site': 'same-origin',
        },
        body: { envId: envWs.id },
      });
      assert.equal(mintHostCorrupt.status, 409);
      assert.equal(mintHostCorrupt.json?.['error'], 'policy_corrupted');

      const claimCorrupt = await unixRequest(config.socketPath, {
        method: 'POST',
        path: `/hub/api/v1/onboard/sessions/${sessId}/claim`,
        headers: {
          'x-forwarded-for': ownerIp,
          'x-t3-hub-enroll-ticket': sessTicket,
          origin: config.origin,
          'sec-fetch-site': 'same-origin',
        },
        body: {},
      });
      assert.equal(claimCorrupt.status, 409);
      assert.equal(claimCorrupt.json?.['error'], 'policy_corrupted');

      const directMintCorrupt = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/onboard/mint',
        body: { deviceName: 'Corrupt Test', surface: 'desktop', scopeProfile: 'operate', environmentIds: [envWs.id] },
      });
      assert.equal(directMintCorrupt.status, 409);
      assert.equal(directMintCorrupt.json?.['error'], 'policy_corrupted');
      assert.equal(mintedPairingCalls.length, 0, 'P0-3: ZERO pairing tokens may be minted while policy is corrupted');

      // Restore valid canonical JSON
      server.db.db
        .prepare('UPDATE mesh_policy_revisions SET canonical_json = ? WHERE revision = ?')
        .run(savedCanonical, activeRevNum);

      // ---- P0-4: planEdgeOverride MUST block agent-token set from overwriting restrictive worker_token / owner caps up to compiledBaseline ----
      const agentTok = server.core.agentTokens.mintToken(
        { kind: 'local-admin', id: 'local-admin' },
        {
          label: 'agent-p04',
          bindingType: 'stable_id',
          bindingValue: 'agent-p0-1',
          scopes: ['read', 'mesh:operate'],
        },
      );
      const agentHeaders = {
        'x-forwarded-for': agentIp,
        authorization: `Bearer ${agentTok.token}`,
      };

      // Compiled ws-p0 -> wrk-p0 is 'auto'; bake restrictive worker_token override = 'none'
      server.db.upsertMeshEdgePolicy({
        sourceEnvId: envWs.id,
        targetEnvId: envWrk.id,
        accessOverride: 'none',
        approvedBy: 'worker-token:wt-p04',
        overrideSource: 'worker_token',
      });
      const agentOverwriteWrk = await unixRequest(config.socketPath, {
        method: 'PATCH',
        path: `/hub/api/v1/mesh/edges/${envWs.id}/${envWrk.id}`,
        headers: agentHeaders,
        body: { accessOverride: 'auto' },
      });
      assert.equal(agentOverwriteWrk.status, 403);
      assert.equal(agentOverwriteWrk.json?.['error'], 'agent_upgrade_override_forbidden');

      // Owner restrictive override = 'read-only': agent CANNOT overwrite at 'auto' OR at same-rank 'read-only',
      // CAN only strictly downgrade to 'none'!
      server.db.upsertMeshEdgePolicy({
        sourceEnvId: envWs.id,
        targetEnvId: envWrk.id,
        accessOverride: 'read-only',
        approvedBy: 'local-admin',
        overrideSource: 'owner',
      });
      const agentSameRank = await unixRequest(config.socketPath, {
        method: 'PATCH',
        path: `/hub/api/v1/mesh/edges/${envWs.id}/${envWrk.id}`,
        headers: agentHeaders,
        body: { accessOverride: 'read-only' },
      });
      assert.equal(agentSameRank.status, 403);
      assert.equal(agentSameRank.json?.['error'], 'agent_upgrade_override_forbidden');

      const agentStrictDown = await unixRequest(config.socketPath, {
        method: 'PATCH',
        path: `/hub/api/v1/mesh/edges/${envWs.id}/${envWrk.id}`,
        headers: agentHeaders,
        body: { accessOverride: 'none' },
      });
      assert.equal(agentStrictDown.status, 200);
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('7. Adversarial P1 & P2 regressions (P1-1 activated_by_kind, P1-2 Case B upgrade gate, P1-3 If-Match, P1-4 policy.devices precedence, P1-5 legacy ownerOnly & corrupt fail-closed, P1-6 rollback REMOVED recovery, P2-1/P2-2 validation)', async () => {
    // ---- P2-1: policy.nodes key validation rejects selector prefixes & prototype pollution keys ----
    for (const badKey of ['label:fake', 'zone:lan', '__proto__', 'constructor', 'prototype', 'bad id']) {
      assert.throws(
        () =>
          parseAndValidatePolicySource(
            `{"schemaVersion":1,"nodes":{"${badKey}":{"preset":"isolated"}}}`,
          ),
        (err: unknown) => err instanceof PolicyValidationError && err.code === 'invalid_node_key',
        `P2-1: Expected policy.nodes key "${badKey}" to be rejected`,
      );
    }

    // ---- P2-2: HuJSON parser bounds nesting depth (no RangeError), rejects [,] / {,}, pinpoints invalid escape ----
    assert.throws(
      () => parseHuJson('['.repeat(25_000)),
      (err: unknown) => err instanceof HuJsonSyntaxError,
      'P2-2: Deeply nested [ must throw HuJsonSyntaxError (400), never RangeError (500)',
    );
    assert.throws(() => parseHuJson('[,]'), (err: unknown) => err instanceof HuJsonSyntaxError);
    assert.throws(() => parseHuJson('{,}'), (err: unknown) => err instanceof HuJsonSyntaxError);
    assert.throws(
      () => parseHuJson('{\n  "a": "bad\\q"\n}'),
      (err: unknown) => err instanceof HuJsonSyntaxError && err.line === 2,
    );

    const tmpDir = makeTempDir('t3-hub-policy-p1-reg-');
    const adminSock = path.join(tmpDir, 'admin.sock');
    const config = makeTestConfig(tmpDir, { serveUi: false, allowLoopbackForTests: true });
    const server = new HubServer({ config });
    try {
      await server.listenUnix(config.socketPath);
      await server.listenAdminUnix(adminSock);
      await getTestDpopJwk();

      const envRogue = seedEnv(server.db, {
        id: 'env-rogue-p1',
        label: 'rogue-p1',
        trustTier: 'workstation',
        status: 'quarantined',
        quarantineReason: 'lane1_pending',
        meshEnabled: false,
        activatedByKind: null,
      });

      // ---- P1-1: Unrelated owner env.update (label rename) MUST NOT clear activated_by_kind='agent-token' ----
      await server.core.execute(
        'env.update',
        { kind: 'agent-token', id: 'token:bot', scopes: ['env:write'] },
        { id: envRogue.id, status: 'active' },
      );
      assert.equal(server.db.getEnvironmentById(envRogue.id)?.activated_by_kind, 'agent-token');

      await server.core.execute(
        'env.update',
        { kind: 'local-admin', id: 'local-admin' },
        { id: envRogue.id, label: 'rogue-p1-investigating', alwaysOn: false },
      );
      assert.equal(
        server.db.getEnvironmentById(envRogue.id)?.activated_by_kind,
        'agent-token',
        'P1-1: Metadata-only owner env.update MUST preserve activated_by_kind=agent-token',
      );

      // Explicit approveActivation: true clears activated_by_kind to 'owner'
      await server.core.execute(
        'env.update',
        { kind: 'local-admin', id: 'local-admin' },
        { id: envRogue.id, approveActivation: true },
      );
      assert.equal(server.db.getEnvironmentById(envRogue.id)?.activated_by_kind, 'owner');

      // ---- P1-3: If-Match HTTP header enforced on env.policy.set and device.policy.set ----
      const devP1 = server.db.upsertDevice({
        id: 'ab77',
        label: 'P1 Laptop',
        surface: 'desktop',
        defaultProfile: 'full',
        policyPreset: 'all-enrolled',
        fanoutMode: 'continuous',
      });
      const envIfMatchBad = await unixRequest(adminSock, {
        method: 'PUT',
        path: `/hub/api/v1/environments/${envRogue.id}/policy`,
        headers: { 'if-match': '"wrong-etag"' },
        body: { preset: 'tier-default' },
      });
      assert.equal(envIfMatchBad.status, 409);
      assert.equal(envIfMatchBad.json?.['error'], 'policy_etag_mismatch');

      const devIfMatchBad = await unixRequest(adminSock, {
        method: 'PUT',
        path: `/hub/api/v1/devices/${devP1.id}/policy`,
        headers: { 'if-match': '"wrong-etag"' },
        body: { scopeProfile: 'read-only' },
      });
      assert.equal(devIfMatchBad.status, 409);
      assert.equal(devIfMatchBad.json?.['error'], 'policy_etag_mismatch');

      // ---- P1-4: onboard.session.create uses policy.devices[id].scopeProfile ahead of stale devices.default_profile ----
      const polA = await unixRequest(adminSock, { path: '/hub/api/v1/mesh/policy' });
      const docA = polA.json?.['canonical'] as MeshPolicyDocument;
      docA.devices[devP1.id] = { scopeProfile: 'read-only', preset: 'all-enrolled' };
      const applyDevScope = await unixRequest(adminSock, {
        method: 'PUT',
        path: '/hub/api/v1/mesh/policy',
        body: {
          rawSource: JSON.stringify(docA, null, 2),
          expectedEtag: String(polA.json?.['etag']),
          summary: 'cap ab77 to read-only via policy doc',
        },
      });
      assert.equal(applyDevScope.status, 200);
      // Confirm devices table still holds stale 'full'
      assert.equal(server.db.getDeviceById(devP1.id)?.default_profile, 'full');
      const sessP14 = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/onboard/sessions',
        body: { deviceId: devP1.id },
      });
      assert.equal(sessP14.status, 201);
      assert.equal(
        sessP14.json?.['scopeProfile'],
        'read-only',
        'P1-4: onboard.session.create MUST inherit policy.devices[id].scopeProfile over stale devices.default_profile',
      );
      assert.equal(server.db.getDeviceEnvLink(devP1.id, envRogue.id)?.desired_profile, 'read-only');

      // ---- P1-2: Case B queued PENDING_SYNC upgrade MUST gate behind PENDING_APPROVAL when approveUpgrades=false or requireApprovalForFull matches ----
      const polB = await unixRequest(adminSock, { path: '/hub/api/v1/mesh/policy' });
      const docB = polB.json?.['canonical'] as MeshPolicyDocument;
      docB.defaults.clientDevice.requireApprovalForFull = { match: ['tier:workstation'] };
      docB.devices[devP1.id] = { scopeProfile: 'full', preset: 'all-enrolled' };
      const applyUpgradeQueued = await unixRequest(adminSock, {
        method: 'PUT',
        path: '/hub/api/v1/mesh/policy',
        body: {
          rawSource: JSON.stringify(docB, null, 2),
          expectedEtag: String(polB.json?.['etag']),
          approveUpgrades: false,
          summary: 'upgrade queued link to full without approveUpgrades',
        },
      });
      assert.equal(applyUpgradeQueued.status, 200);
      const queuedAfterUpgrade = server.db.getDeviceEnvLink(devP1.id, envRogue.id);
      assert.equal(
        queuedAfterUpgrade?.state,
        'PENDING_APPROVAL',
        'P1-2: Upgrading queued PENDING_SYNC link MUST transition to PENDING_APPROVAL',
      );
      assert.equal(queuedAfterUpgrade?.approval_status, 'pending');

      // ---- P1-6: Rollback from isolated MUST re-queue continuous device_env_links out of REMOVED ----
      const revBeforeIso = server.db.getActivePolicyRevisionNumber()!;
      const setIso = await unixRequest(adminSock, {
        method: 'PUT',
        path: `/hub/api/v1/devices/${devP1.id}/policy`,
        body: { preset: 'isolated' },
      });
      assert.equal(setIso.status, 200);
      assert.equal(server.db.getDeviceEnvLink(devP1.id, envRogue.id)?.state, 'REMOVED');

      const rollbackFromIso = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/mesh/policy/rollback',
        body: { targetRevision: revBeforeIso, reconcileNow: false },
      });
      assert.equal(rollbackFromIso.status, 200);
      const linkAfterRollback = server.db.getDeviceEnvLink(devP1.id, envRogue.id);
      assert.notEqual(
        linkAfterRollback?.state,
        'REMOVED',
        'P1-6: Rollback from isolated MUST re-queue continuous device link instead of leaving it permanently REMOVED',
      );

      // ---- P1-5: Legacy mesh.policy.set & onboard.policy.set fail closed (409 policy_corrupted) on corrupted policy ----
      const curRev = server.db.getActivePolicyRevisionNumber()!;
      const backupCanonical = server.db.getPolicyRevision(curRev)!.canonical_json;
      server.db.db
        .prepare("UPDATE mesh_policy_revisions SET canonical_json = '{corrupt' WHERE revision = ?")
        .run(curRev);

      const legacyMeshCorrupt = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/mesh/policy',
        body: { tierMatrix: { workstation: { sandbox: 'read-only' } } },
      });
      assert.equal(legacyMeshCorrupt.status, 409);
      assert.equal(legacyMeshCorrupt.json?.['error'], 'policy_corrupted');

      const legacyOnboardCorrupt = await unixRequest(adminSock, {
        method: 'PUT',
        path: '/hub/api/v1/onboard/policy',
        body: { fanoutMode: 'snapshot' },
      });
      assert.equal(legacyOnboardCorrupt.status, 409);
      assert.equal(legacyOnboardCorrupt.json?.['error'], 'policy_corrupted');

      // Restore so clean teardown
      server.db.db
        .prepare('UPDATE mesh_policy_revisions SET canonical_json = ? WHERE revision = ?')
        .run(backupCanonical, curRev);
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
