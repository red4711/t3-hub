import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { PassThrough } from 'node:stream';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { HubApiClient } from '../src/client.ts';
import { sha256Hex } from '../src/crypto.ts';
import {
  CURRENT_SCHEMA_VERSION,
  HubDatabase,
  ONBOARD_DEFAULT_POLICY_KEY,
  RECONCILE_FROZEN_KEY,
  type TrustTier,
} from '../src/db.ts';
import { HubMcpStdioServer } from '../src/mcp.ts';
import { redactString, redactValue } from '../src/redact.ts';
import {
  buildBlastRadiusDisclosure,
  resolveDeviceFanoutTargets,
} from '../src/routes/onboard-scope.ts';
import { HubServer } from '../src/server.ts';
import type { AuthAccessSnapshot, T3Client } from '../src/t3/client.ts';
import { generateDpopKeyPair } from '../src/t3/dpop.ts';
import {
  VirtualPasskey,
  extractCookiePair,
  makeMockWhoIs,
  makeTempDir,
  makeTestConfig,
  unixRequest,
} from './helpers.ts';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const BIN_T3_HUB = path.join(REPO_ROOT, 'bin', 't3-hub');

function runBin(
  binPath: string,
  args: string[],
): Promise<{ code: number; stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [binPath, ...args], {
      env: { ...process.env, NO_COLOR: '1' },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', (c: string) => {
      stdout += c;
    });
    child.stderr.on('data', (c: string) => {
      stderr += c;
    });
    child.on('error', reject);
    child.on('close', (code) => resolve({ code: code ?? 1, stdout, stderr }));
  });
}

function parseEnrollUrl(enrollUrl: string): { sessionId: string; ticket: string } {
  const u = new URL(enrollUrl);
  const sessionId = u.searchParams.get('s') ?? '';
  const hash = u.hash.startsWith('#') ? u.hash.slice(1) : u.hash;
  const ticket = new URLSearchParams(hash).get('t') ?? '';
  return { sessionId, ticket };
}

async function seedEnv(
  db: HubDatabase,
  opts: {
    id: string;
    label: string;
    primaryUrl: string;
    trustTier: TrustTier;
    lifecycle?: 'persistent' | 'ephemeral';
    status?: 'active' | 'quarantined' | 'observe_only' | 'decommissioning';
    quarantineReason?: 'lane1_pending' | 'lost_host' | null;
    online?: boolean;
  },
) {
  const kp = await generateDpopKeyPair();
  const future = new Date(Date.now() + 86_400_000).toISOString();
  const windowFuture = new Date(Date.now() + 25 * 86_400_000).toISOString();
  return db.insertEnvironment({
    id: opts.id,
    environmentId: `t3-${opts.id}`,
    label: opts.label,
    primaryUrl: opts.primaryUrl,
    transportClass: 'tailnet',
    egressZones: ['tailnet', 'internet'],
    lifecycle: opts.lifecycle ?? 'persistent',
    trustTier: opts.trustTier,
    meshEnabled: (opts.status ?? 'active') === 'active',
    status: opts.status ?? 'active',
    quarantineReason: opts.quarantineReason ?? null,
    serverVersion: '0.1.16',
    orchestrationProto: 2,
    dpopThumbprint: kp.jkt,
    dpopSessionId: `hub-sid-${opts.id}`,
    dpopPrivateJwk: kp.privateJwk as unknown as Record<string, unknown>,
    dpopAccessToken: 'eyJzaWQiOiJodWItc2lkIn0.sig',
    dpopTokenExpiresAt: future,
    dpopWindowExpiresAt: windowFuture,
    online: opts.online ?? true,
    lastSeenAt: opts.online === false ? null : new Date().toISOString(),
  });
}

async function registerPasskeySession(
  sock: string,
  ownerIp: string,
  config: ReturnType<typeof makeTestConfig>,
): Promise<{ cookie: string; csrfToken: string; passkey: VirtualPasskey }> {
  const preAuthHeaders = {
    'x-forwarded-for': ownerIp,
    origin: config.origin,
    'sec-fetch-site': 'same-origin',
    'x-t3-hub-csrf': '1',
  };
  const passkey = new VirtualPasskey();
  const regOpt = await unixRequest(sock, {
    method: 'POST',
    path: '/hub/api/v1/auth/webauthn/register/options',
    headers: preAuthHeaders,
    body: { bootstrapToken: config.bootstrapToken },
  });
  assert.equal(regOpt.status, 200);
  const regVerify = await unixRequest(sock, {
    method: 'POST',
    path: '/hub/api/v1/auth/webauthn/register/verify',
    headers: preAuthHeaders,
    body: {
      challengeId: regOpt.json?.['challengeId'],
      response: passkey.createRegistrationResponse({
        challenge: (regOpt.json?.['options'] as { challenge: string }).challenge,
        origin: config.origin,
        rpId: config.rpId,
      }),
    },
  });
  assert.equal(regVerify.status, 200);
  return {
    cookie: extractCookiePair(regVerify.headers['set-cookie']),
    csrfToken: String(regVerify.json?.['csrfToken'] ?? '1'),
    passkey,
  };
}

describe('Enroll-Once Phase 1A: Unified Backbone, Security, Revocation & Track B Launchpad', () => {
  it('1. Migrates v20 -> v22 and v21 -> v22 with one-time manual backfill for legacy devices and preserves Phase 1A devices across restarts', () => {
    const tmpDir = makeTempDir('t3-hub-v22-mig-');
    const dbPath20 = path.join(tmpDir, 'hub-v20.db');
    const dbPath21 = path.join(tmpDir, 'hub-v21.db');
    const masterKey = crypto.randomBytes(32);

    try {
      // A. v20 -> v22 upgrade with legacy device row
      const rawDb20 = new DatabaseSync(dbPath20);
      rawDb20.exec(`
        CREATE TABLE devices (
          id TEXT PRIMARY KEY,
          label TEXT UNIQUE NOT NULL,
          surface TEXT NOT NULL CHECK (surface IN ('desktop','mobile','browser')),
          default_profile TEXT NOT NULL CHECK (default_profile IN ('full','operate','read-only')),
          created_at TEXT NOT NULL
        );
        INSERT INTO devices (id, label, surface, default_profile, created_at)
        VALUES ('aa11', 'Legacy Laptop-aa11', 'desktop', 'operate', '2026-01-01T00:00:00.000Z');
        PRAGMA user_version = 20;
      `);
      rawDb20.close();

      const db1 = new HubDatabase(dbPath20, masterKey);
      assert.ok(CURRENT_SCHEMA_VERSION >= 22);
      assert.equal(db1.getSchemaVersion(), CURRENT_SCHEMA_VERSION);

      const legacyDev = db1.getDeviceById('aa11');
      assert.ok(legacyDev);
      assert.equal(legacyDev.policy_preset, 'manual');
      assert.equal(legacyDev.fanout_mode, 'manual');
      assert.equal(legacyDev.enrolled_by_kind, 'owner');
      assert.equal(legacyDev.revoked_at, null);

      // Default settings_kv keys seeded
      assert.ok(db1.getSetting(ONBOARD_DEFAULT_POLICY_KEY) !== null);
      assert.ok(db1.getSetting(RECONCILE_FROZEN_KEY) !== null);
      assert.equal(db1.getOnboardDefaultPolicy().fanoutMode, 'continuous');
      assert.equal(db1.getReconcileFrozen().deviceFanout, false);

      // Insert a new Phase 1A device with continuous all-enrolled policy
      db1.upsertDevice({
        id: 'bb22',
        label: 'Phase1A Phone-bb22',
        surface: 'mobile',
        defaultProfile: 'operate',
        policyPreset: 'all-enrolled',
        fanoutMode: 'continuous',
        enrolledByKind: 'owner',
      });
      db1.close();

      // Reopen (simulating daemon restart) -> MUST NOT clobber Phase 1A device to manual!
      const db2 = new HubDatabase(dbPath20, masterKey);
      assert.equal(db2.getSchemaVersion(), CURRENT_SCHEMA_VERSION);
      const afterRestartLegacy = db2.getDeviceById('aa11');
      const afterRestartNew = db2.getDeviceById('bb22');
      assert.equal(afterRestartLegacy?.policy_preset, 'manual');
      assert.equal(afterRestartLegacy?.fanout_mode, 'manual');
      assert.equal(afterRestartNew?.policy_preset, 'all-enrolled');
      assert.equal(afterRestartNew?.fanout_mode, 'continuous');
      db2.close();

      // B. v21 -> v22 upgrade (PR #5 DB upgraded to Phase 1A)
      const rawDb21 = new DatabaseSync(dbPath21);
      rawDb21.exec(`
        CREATE TABLE devices (
          id TEXT PRIMARY KEY,
          label TEXT UNIQUE NOT NULL,
          surface TEXT NOT NULL CHECK (surface IN ('desktop','mobile','browser')),
          default_profile TEXT NOT NULL CHECK (default_profile IN ('full','operate','read-only')),
          created_at TEXT NOT NULL
        );
        INSERT INTO devices (id, label, surface, default_profile, created_at)
        VALUES ('cc21', 'V21 Desktop-cc21', 'desktop', 'operate', '2026-02-01T00:00:00.000Z');
        PRAGMA user_version = 21;
      `);
      rawDb21.close();

      const dbFrom21 = new HubDatabase(dbPath21, masterKey);
      assert.equal(dbFrom21.getSchemaVersion(), CURRENT_SCHEMA_VERSION);
      const v21Dev = dbFrom21.getDeviceById('cc21');
      assert.equal(v21Dev?.policy_preset, 'manual');
      assert.equal(v21Dev?.fanout_mode, 'manual');
      dbFrom21.close();
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('2. Policy resolver enforces presets, tier filtering, safety gates, H-16 agent cap, and lane1_pending approval gating', async () => {
    const tmpDir = makeTempDir('t3-hub-scope-');
    const adminSock = path.join(tmpDir, 'admin.sock');
    const config = makeTestConfig(tmpDir, { adminSocketPath: adminSock });
    const server = new HubServer({ config });

    try {
      await server.listenAdminUnix(adminSock);
      const coreEnv = await seedEnv(server.db, {
        id: 'env-core',
        label: 'core-alpha',
        primaryUrl: 'https://core-alpha.example.ts.net',
        trustTier: 'core',
      });
      const wsEnv = await seedEnv(server.db, {
        id: 'env-ws',
        label: 'ws-beta',
        primaryUrl: 'https://ws-beta.example.ts.net',
        trustTier: 'workstation',
      });
      const workerEnv = await seedEnv(server.db, {
        id: 'env-wk',
        label: 'worker-gamma',
        primaryUrl: 'https://worker-gamma.example.ts.net',
        trustTier: 'worker',
        lifecycle: 'ephemeral',
      });
      const obsEnv = await seedEnv(server.db, {
        id: 'env-obs',
        label: 'obs-delta',
        primaryUrl: 'https://obs-delta.example.ts.net',
        trustTier: 'workstation',
        status: 'observe_only',
      });

      const ownerDev = server.db.upsertDevice({
        id: 'cc33',
        label: 'Owner Phone-cc33',
        surface: 'mobile',
        defaultProfile: 'operate',
        policyPreset: 'all-enrolled',
        fanoutMode: 'continuous',
        enrolledByKind: 'owner',
      });

      // all-enrolled includes core + workstation, excludes worker + observe_only
      const allDecisions = resolveDeviceFanoutTargets(server.db, { device: ownerDev });
      const matchedIds = allDecisions
        .filter((d) => d.desiredProfile !== 'none')
        .map((d) => d.envId);
      assert.deepEqual(matchedIds.sort(), [coreEnv.id, wsEnv.id].sort());
      assert.equal(
        allDecisions.find((d) => d.envId === workerEnv.id)?.desiredProfile,
        'none',
      );
      assert.equal(
        allDecisions.find((d) => d.envId === obsEnv.id)?.desiredProfile,
        'none',
      );

      // Blast radius disclosure explicitly warns operate is shell-equivalent
      const disclosure = buildBlastRadiusDisclosure(
        allDecisions,
        server.db.listEnvironments(),
        'operate',
        'continuous',
        'all-enrolled',
      );
      assert.equal(disclosure.shellEquivalent, true);
      assert.equal(disclosure.highestTrustTier, 'core');
      assert.match(disclosure.warning, /shell-equivalent/i);

      // core-only preset selects only core
      const coreOnlyDecisions = resolveDeviceFanoutTargets(server.db, {
        device: { ...ownerDev, policy_preset: 'core-only' },
      });
      assert.deepEqual(
        coreOnlyDecisions.filter((d) => d.desiredProfile !== 'none').map((d) => d.envId),
        [coreEnv.id],
      );

      // H-16: agent-enrolled device caps at read-only, forbids core, forbids continuous fan-out
      const agentDev = server.db.upsertDevice({
        id: 'dd44',
        label: 'Agent Bot-dd44',
        surface: 'desktop',
        defaultProfile: 'full',
        policyPreset: 'manual',
        fanoutMode: 'manual',
        enrolledByKind: 'agent-token',
      });
      const agentDecisions = resolveDeviceFanoutTargets(server.db, {
        device: agentDev,
        explicitEnvIds: [coreEnv.id, wsEnv.id],
      });
      assert.equal(
        agentDecisions.find((d) => d.envId === coreEnv.id)?.skippedReason,
        'agent_enrolled_core_forbidden',
      );
      assert.equal(
        agentDecisions.find((d) => d.envId === wsEnv.id)?.desiredProfile,
        'read-only',
      );

      const agentContDecisions = resolveDeviceFanoutTargets(server.db, {
        device: { ...agentDev, policy_preset: 'all-enrolled', fanout_mode: 'continuous' },
      });
      assert.equal(
        agentContDecisions.every((d) => d.desiredProfile === 'none'),
        true,
      );

      // lane1_pending host activation by agent-token -> creates PENDING_APPROVAL link!
      const pendingEnv = await seedEnv(server.db, {
        id: 'env-lane1',
        label: 'ws-lane1',
        primaryUrl: 'https://ws-lane1.example.ts.net',
        trustTier: 'workstation',
        status: 'quarantined',
        quarantineReason: 'lane1_pending',
      });

      await server.core.execute(
        'env.update',
        { kind: 'agent-token', id: 'token:bot', scopes: ['env:write'] },
        { id: pendingEnv.id, status: 'active' },
      );

      const linkAfterAgentActivate = server.db.getDeviceEnvLink(ownerDev.id, pendingEnv.id);
      assert.ok(linkAfterAgentActivate);
      assert.equal(linkAfterAgentActivate.state, 'PENDING_APPROVAL');
      assert.equal(linkAfterAgentActivate.approval_status, 'pending');

      // Owner approves -> transitions to PENDING_SYNC
      const approveRes = await unixRequest(adminSock, {
        method: 'POST',
        path: `/hub/api/v1/devices/${ownerDev.id}/links/${pendingEnv.id}/approve`,
        body: {},
      });
      assert.equal(approveRes.status, 200);
      assert.equal(server.db.getDeviceEnvLink(ownerDev.id, pendingEnv.id)?.state, 'PENDING_SYNC');

      // P1-2: Denying an already-approved PENDING_SYNC link MUST fail with 409 invalid_link_state
      const denyApprovedRes = await unixRequest(adminSock, {
        method: 'POST',
        path: `/hub/api/v1/devices/${ownerDev.id}/links/${pendingEnv.id}/deny`,
        body: {},
      });
      assert.equal(denyApprovedRes.status, 409);
      assert.equal(denyApprovedRes.json?.['error'], 'invalid_link_state');

      // Owner denies a separate PENDING_APPROVAL link -> transitions to DENIED
      const pendingDenyEnv = await seedEnv(server.db, {
        id: 'env-lane1-deny',
        label: 'ws-lane1-deny',
        primaryUrl: 'https://ws-lane1-deny.example.ts.net',
        trustTier: 'workstation',
        status: 'quarantined',
        quarantineReason: 'lane1_pending',
      });
      await server.core.execute(
        'env.update',
        { kind: 'agent-token', id: 'token:bot', scopes: ['env:write'] },
        { id: pendingDenyEnv.id, status: 'active' },
      );
      assert.equal(
        server.db.getDeviceEnvLink(ownerDev.id, pendingDenyEnv.id)?.state,
        'PENDING_APPROVAL',
      );
      const denyRes = await unixRequest(adminSock, {
        method: 'POST',
        path: `/hub/api/v1/devices/${ownerDev.id}/links/${pendingDenyEnv.id}/deny`,
        body: {},
      });
      assert.equal(denyRes.status, 200);
      assert.equal(server.db.getDeviceEnvLink(ownerDev.id, pendingDenyEnv.id)?.state, 'DENIED');

      // lane1_pending host activation by owner -> auto-creates PENDING_SYNC link directly!
      const ownerLane1 = await seedEnv(server.db, {
        id: 'env-lane1-owner',
        label: 'ws-lane1-owner',
        primaryUrl: 'https://ws-lane1-owner.example.ts.net',
        trustTier: 'workstation',
        status: 'quarantined',
        quarantineReason: 'lane1_pending',
      });
      await server.core.execute(
        'env.update',
        { kind: 'local-admin', id: 'local-admin' },
        { id: ownerLane1.id, status: 'active' },
      );
      assert.equal(server.db.getDeviceEnvLink(ownerDev.id, ownerLane1.id)?.state, 'PENDING_SYNC');
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('3. /claim mints 1 token per host (not N*R routes), orders routes, survives partial offline failure, enforces 3-attempt cap, and syncs LINKED state', async () => {
    const tmpDir = makeTempDir('t3-hub-claim-');
    const adminSock = path.join(tmpDir, 'admin.sock');
    const config = makeTestConfig(tmpDir, { adminSocketPath: adminSock });
    const ownerIp = '100.64.80.10';
    const whois = makeMockWhoIs({
      [ownerIp]: {
        peerIp: ownerIp,
        nodeStableId: 'node-phone-1',
        nodeName: 'phone.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
    });

    const createdTokens: Array<{ baseUrl: string; id: string }> = [];
    const revokedTokens: Array<{ baseUrl: string; id: string }> = [];
    const liveSessionsByUrl = new Map<string, Array<Record<string, unknown>>>();
    let seq = 0;

    const mockT3 = {
      async createPairingToken(baseUrl: string) {
        seq += 1;
        const id = `pl-${seq}`;
        createdTokens.push({ baseUrl, id });
        return {
          id,
          credential: `pair-secret-${seq}`,
          expiresAt: new Date(Date.now() + 120_000).toISOString(),
        };
      },
      async revokePairingLink(baseUrl: string, _auth: unknown, pairingLinkId: string) {
        revokedTokens.push({ baseUrl, id: pairingLinkId });
        return { revoked: true };
      },
      async getAuthAccessSnapshot(baseUrl: string): Promise<AuthAccessSnapshot> {
        return {
          clientSessions: liveSessionsByUrl.get(baseUrl) ?? [],
          pairingLinks: [],
          connectDevices: [],
        };
      },
    } as unknown as T3Client;

    const server = new HubServer({ config, whois, t3Client: mockT3 });
    try {
      const sock = await server.listenUnix(config.socketPath);
      await server.listenAdminUnix(adminSock);

      const env1 = await seedEnv(server.db, {
        id: 'env-1',
        label: 'core-1',
        primaryUrl: 'https://core-1.example.ts.net',
        trustTier: 'core',
        online: true,
      });
      // Add extra approved routes in non-sorted order to verify tailnet > lan-https > public-https > t3-relay
      server.db.insertEnvironmentEndpoint({
        envId: env1.id,
        url: 'https://core-1.t3coderelay.com',
        transportClass: 't3-relay',
        purpose: 'human',
        priority: 40,
        approvalStatus: 'approved',
      });
      server.db.insertEnvironmentEndpoint({
        envId: env1.id,
        url: 'https://192.168.10.20:7443',
        transportClass: 'lan-https',
        purpose: 'human',
        priority: 20,
        approvalStatus: 'approved',
      });
      server.db.insertEnvironmentEndpoint({
        envId: env1.id,
        url: 'https://core-1.public.example',
        transportClass: 'public-https',
        purpose: 'human',
        priority: 30,
        approvalStatus: 'approved',
      });

      const env2 = await seedEnv(server.db, {
        id: 'env-2',
        label: 'ws-2',
        primaryUrl: 'https://ws-2.example.ts.net',
        trustTier: 'workstation',
        online: true,
      });
      const envOff = await seedEnv(server.db, {
        id: 'env-off',
        label: 'ws-offline',
        primaryUrl: 'https://ws-offline.example.ts.net',
        trustTier: 'workstation',
        online: false,
      });

      // Create Enroll-Once session via admin.sock
      const createRes = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/onboard/sessions',
        body: {
          label: 'Work Phone',
          surface: 'mobile',
          scopeProfile: 'operate',
          policyPreset: 'all-enrolled',
          fanoutMode: 'continuous',
        },
      });
      assert.equal(createRes.status, 201);
      const { sessionId, ticket } = parseEnrollUrl(String(createRes.json?.['enrollUrl']));
      const device = createRes.json?.['device'] as { id: string; label: string };
      assert.ok(sessionId && ticket.length >= 43);

      // Call /claim -> HTTP 200 even though env-off is offline!
      const claim1 = await unixRequest(sock, {
        method: 'POST',
        path: `/hub/api/v1/onboard/sessions/${sessionId}/claim`,
        headers: {
          'x-forwarded-for': ownerIp,
          'x-t3-hub-enroll-ticket': ticket,
        },
        body: {},
      });
      assert.equal(claim1.status, 200);
      const minted1 = claim1.json?.['minted'] as Array<Record<string, unknown>>;
      const failed1 = claim1.json?.['failed'] as Array<Record<string, unknown>>;
      assert.equal(minted1.length, 2, 'Should mint exactly 2 online hosts');
      assert.equal(failed1.length, 1, 'Offline host must be reported in failed[] without 500');
      assert.equal(failed1[0]?.['envId'], envOff.id);
      assert.equal(createdTokens.length, 2, 'Must mint 1 host-level token per host, NOT per route!');

      // Verify route ordering on env-1: tailnet > lan-https > public-https > t3-relay
      const env1Minted = minted1.find((m) => m['envId'] === env1.id)!;
      const routeTransports = (env1Minted['routes'] as Array<{ transportClass: string }>).map(
        (r) => r.transportClass,
      );
      assert.deepEqual(routeTransports, ['tailnet', 'lan-https', 'public-https', 't3-relay']);

      // Simulate env-1 paired live on host -> GET transitions device_env_links to LINKED
      liveSessionsByUrl.set(env1.primary_url, [
        {
          sessionId: 'sess-live-env1',
          subject: 'client',
          client: { label: device.label },
        },
      ]);
      const pollRes = await unixRequest(sock, {
        method: 'GET',
        path: `/hub/api/v1/onboard/sessions/${sessionId}`,
        headers: {
          'x-forwarded-for': ownerIp,
          'x-t3-hub-enroll-ticket': ticket,
        },
      });
      assert.equal(pollRes.status, 200);
      const pollHosts = pollRes.json?.['hosts'] as Array<Record<string, unknown>>;
      assert.equal(pollHosts.find((h) => h['envId'] === env1.id)?.['linkState'], 'LINKED');
      assert.equal(server.db.getDeviceEnvLink(device.id, env1.id)?.state, 'LINKED');

      // Calling /mint-host on already-paired env-1 returns alreadyLinked: true without minting
      const alreadyRes = await unixRequest(sock, {
        method: 'POST',
        path: `/hub/api/v1/onboard/sessions/${sessionId}/mint-host`,
        headers: {
          'x-forwarded-for': ownerIp,
          'x-t3-hub-enroll-ticket': ticket,
        },
        body: { envId: env1.id },
      });
      assert.equal(alreadyRes.status, 200);
      assert.equal(alreadyRes.json?.['alreadyLinked'], true);

      // Bounded 3-attempt same-device retry on env-2 (attempt 1 was in /claim)
      const mint2 = await unixRequest(sock, {
        method: 'POST',
        path: `/hub/api/v1/onboard/sessions/${sessionId}/mint-host`,
        headers: {
          'x-forwarded-for': ownerIp,
          'x-t3-hub-enroll-ticket': ticket,
        },
        body: { envId: env2.id },
      });
      assert.equal(mint2.status, 200);
      assert.equal(mint2.json?.['attempts'], 2);
      const mint2Routes = mint2.json?.['routes'] as Array<Record<string, unknown>> | undefined;
      assert.ok(Array.isArray(mint2Routes) && mint2Routes.length >= 1);
      const mint2Primary = mint2Routes[0]!;
      const mint2Code = String(mint2.json?.['pairingCode'] ?? '');
      const expectedPairUrl = `${env2.primary_url}/pair#token=${encodeURIComponent(mint2Code)}`;
      assert.equal(mint2Primary['pairUrl'], expectedPairUrl);
      assert.equal(
        mint2Primary['deepLink'],
        `t3code://pair?pairingUrl=${encodeURIComponent(expectedPairUrl)}`,
      );
      const expectedMobileDeepLink = `t3code://connections/new?pairingUrl=${encodeURIComponent(expectedPairUrl)}&mode=direct`;
      assert.equal(mint2Primary['mobileDeepLink'], expectedMobileDeepLink);
      assert.equal(mint2Primary['mobileNitroDeepLink'], expectedMobileDeepLink);
      assert.ok(
        revokedTokens.some((r) => r.baseUrl === env2.primary_url),
        'Retry must revoke prior last_pairing_link_id before issuing fresh token',
      );

      const mint3 = await unixRequest(sock, {
        method: 'POST',
        path: `/hub/api/v1/onboard/sessions/${sessionId}/mint-host`,
        headers: {
          'x-forwarded-for': ownerIp,
          'x-t3-hub-enroll-ticket': ticket,
        },
        body: { envId: env2.id },
      });
      assert.equal(mint3.status, 200);
      assert.equal(mint3.json?.['attempts'], 3);

      // 4th attempt MUST be blocked with 429 host_retry_limit_exceeded!
      const mint4 = await unixRequest(sock, {
        method: 'POST',
        path: `/hub/api/v1/onboard/sessions/${sessionId}/mint-host`,
        headers: {
          'x-forwarded-for': ownerIp,
          'x-t3-hub-enroll-ticket': ticket,
        },
        body: { envId: env2.id },
      });
      assert.equal(mint4.status, 429);
      assert.equal(mint4.json?.['error'], 'host_retry_limit_exceeded');
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('4. Enforces atomic first-call bound_stable_id lock across GET, /claim, and /mint-host without locking on owner status poll', async () => {
    const tmpDir = makeTempDir('t3-hub-bind-');
    const adminSock = path.join(tmpDir, 'admin.sock');
    const config = makeTestConfig(tmpDir, { adminSocketPath: adminSock });
    const ipA = '100.64.81.10';
    const ipB = '100.64.81.11';
    const whois = makeMockWhoIs({
      [ipA]: {
        peerIp: ipA,
        nodeStableId: 'stable-node-A',
        nodeName: 'node-a.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
      [ipB]: {
        peerIp: ipB,
        nodeStableId: 'stable-node-B',
        nodeName: 'node-b.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
    });

    let seq = 0;
    const mockT3 = {
      async createPairingToken() {
        seq += 1;
        return { id: `pl-b-${seq}`, credential: `cred-${seq}`, expiresAt: new Date(Date.now() + 120_000).toISOString() };
      },
      async revokePairingLink() {
        return { revoked: true };
      },
      async getAuthAccessSnapshot(): Promise<AuthAccessSnapshot> {
        return { clientSessions: [], pairingLinks: [], connectDevices: [] };
      },
    } as unknown as T3Client;

    const server = new HubServer({ config, whois, t3Client: mockT3 });
    try {
      const sock = await server.listenUnix(config.socketPath);
      await server.listenAdminUnix(adminSock);
      const env1 = await seedEnv(server.db, {
        id: 'env-bind-1',
        label: 'core-bind',
        primaryUrl: 'https://core-bind.example.ts.net',
        trustTier: 'core',
      });

      const createSession = async (label: string) => {
        const res = await unixRequest(adminSock, {
          method: 'POST',
          path: '/hub/api/v1/onboard/sessions',
          body: { label, surface: 'mobile', scopeProfile: 'operate', policyPreset: 'all-enrolled' },
        });
        assert.equal(res.status, 201);
        return parseEnrollUrl(String(res.json?.['enrollUrl']));
      };

      // Case 1: Unauthenticated owner GET (no ticket, no passkey cookie) hits PR #5 door gate -> 401 session_required.
      // Authenticated owner passkey poll does NOT lock bound_stable_id; then Node A binds on GET -> Node B gets 403!
      const s1 = await createSession('BindGet');
      const unauthPoll = await unixRequest(sock, {
        method: 'GET',
        path: `/hub/api/v1/onboard/sessions/${s1.sessionId}`,
        headers: { 'x-forwarded-for': ipB },
      });
      assert.equal(unauthPoll.status, 401);
      assert.equal(unauthPoll.json?.['error'], 'session_required');

      const ownerB = await registerPasskeySession(sock, ipB, config);
      const ownerPoll = await unixRequest(sock, {
        method: 'GET',
        path: `/hub/api/v1/onboard/sessions/${s1.sessionId}`,
        headers: { 'x-forwarded-for': ipB, cookie: ownerB.cookie },
      });
      assert.equal(ownerPoll.status, 200);
      assert.equal(ownerPoll.json?.['bound'], false);

      const getA = await unixRequest(sock, {
        method: 'GET',
        path: `/hub/api/v1/onboard/sessions/${s1.sessionId}`,
        headers: { 'x-forwarded-for': ipA, 'x-t3-hub-enroll-ticket': s1.ticket },
      });
      assert.equal(getA.status, 200);
      assert.equal(getA.json?.['bound'], true);

      const getB = await unixRequest(sock, {
        method: 'GET',
        path: `/hub/api/v1/onboard/sessions/${s1.sessionId}`,
        headers: { 'x-forwarded-for': ipB, 'x-t3-hub-enroll-ticket': s1.ticket },
      });
      assert.equal(getB.status, 403);
      assert.equal(getB.json?.['error'], 'session_bound_to_other_node');

      // Case 2: First call is /claim by Node A -> Node B rejected with 403
      const s2 = await createSession('BindClaim');
      const claimA = await unixRequest(sock, {
        method: 'POST',
        path: `/hub/api/v1/onboard/sessions/${s2.sessionId}/claim`,
        headers: { 'x-forwarded-for': ipA, 'x-t3-hub-enroll-ticket': s2.ticket },
        body: {},
      });
      assert.equal(claimA.status, 200);
      const claimB = await unixRequest(sock, {
        method: 'POST',
        path: `/hub/api/v1/onboard/sessions/${s2.sessionId}/claim`,
        headers: { 'x-forwarded-for': ipB, 'x-t3-hub-enroll-ticket': s2.ticket },
        body: {},
      });
      assert.equal(claimB.status, 403);
      assert.equal(claimB.json?.['error'], 'session_bound_to_other_node');

      // Case 3: First call is /mint-host by Node A -> Node B rejected with 403
      const s3 = await createSession('BindMintHost');
      const mintA = await unixRequest(sock, {
        method: 'POST',
        path: `/hub/api/v1/onboard/sessions/${s3.sessionId}/mint-host`,
        headers: { 'x-forwarded-for': ipA, 'x-t3-hub-enroll-ticket': s3.ticket },
        body: { envId: env1.id },
      });
      assert.equal(mintA.status, 200);
      const mintB = await unixRequest(sock, {
        method: 'POST',
        path: `/hub/api/v1/onboard/sessions/${s3.sessionId}/mint-host`,
        headers: { 'x-forwarded-for': ipB, 'x-t3-hub-enroll-ticket': s3.ticket },
        body: { envId: env1.id },
      });
      assert.equal(mintB.status, 403);
      assert.equal(mintB.json?.['error'], 'session_bound_to_other_node');
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('5. withDeviceLock race: concurrent device.panic_revoke during slow createPairingToken revokes newly minted link and fails closed (409)', async () => {
    const tmpDir = makeTempDir('t3-hub-race-');
    const adminSock = path.join(tmpDir, 'admin.sock');
    const config = makeTestConfig(tmpDir, { adminSocketPath: adminSock });
    const ownerIp = '100.64.82.10';
    const whois = makeMockWhoIs({
      [ownerIp]: {
        peerIp: ownerIp,
        nodeStableId: 'node-race-1',
        nodeName: 'race.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
    });

    let enteredMint!: () => void;
    const enteredMintPromise = new Promise<void>((resolve) => {
      enteredMint = resolve;
    });
    let releaseMint!: () => void;
    const releaseMintPromise = new Promise<void>((resolve) => {
      releaseMint = resolve;
    });
    const revokedIds: string[] = [];

    const mockT3 = {
      async createPairingToken() {
        enteredMint();
        await releaseMintPromise;
        return {
          id: 'pl-raced-999',
          credential: 'secret-raced-999',
          expiresAt: new Date(Date.now() + 120_000).toISOString(),
        };
      },
      async revokePairingLink(_url: string, _auth: unknown, pairingLinkId: string) {
        revokedIds.push(pairingLinkId);
        return { revoked: true };
      },
      async getAuthAccessSnapshot(): Promise<AuthAccessSnapshot> {
        return { clientSessions: [], pairingLinks: [], connectDevices: [] };
      },
    } as unknown as T3Client;

    const server = new HubServer({ config, whois, t3Client: mockT3 });
    try {
      const sock = await server.listenUnix(config.socketPath);
      await server.listenAdminUnix(adminSock);
      const env1 = await seedEnv(server.db, {
        id: 'env-race-1',
        label: 'core-race',
        primaryUrl: 'https://core-race.example.ts.net',
        trustTier: 'core',
      });

      const createRes = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/onboard/sessions',
        body: { label: 'Race Phone', surface: 'mobile', scopeProfile: 'operate' },
      });
      assert.equal(createRes.status, 201);
      const { sessionId, ticket } = parseEnrollUrl(String(createRes.json?.['enrollUrl']));
      const deviceId = (createRes.json?.['device'] as { id: string }).id;

      // Start slow /mint-host
      const mintPromise = unixRequest(sock, {
        method: 'POST',
        path: `/hub/api/v1/onboard/sessions/${sessionId}/mint-host`,
        headers: { 'x-forwarded-for': ownerIp, 'x-t3-hub-enroll-ticket': ticket },
        body: { envId: env1.id },
      });

      // Wait until createPairingToken is in flight, then fire concurrent device.panic_revoke!
      await enteredMintPromise;
      const panicPromise = unixRequest(adminSock, {
        method: 'POST',
        path: `/hub/api/v1/devices/${deviceId}/revoke`,
        body: {},
      });

      // Give panic_revoke a tick to commit tombstone, then let slow createPairingToken return
      await new Promise((r) => setTimeout(r, 25));
      releaseMint();

      const [mintRes, panicRes] = await Promise.all([mintPromise, panicPromise]);
      assert.equal(panicRes.status, 200);
      assert.equal(mintRes.status, 409, 'In-flight mint MUST fail closed with 409');
      assert.equal(mintRes.json?.['error'], 'session_or_device_revoked');
      assert.ok(
        revokedIds.includes('pl-raced-999'),
        'Newly minted pairing link MUST be revoked immediately on post-mint race detection',
      );
      assert.equal(mintRes.text.includes('secret-raced-999'), false);
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('6. Revocation completeness: panic_revoke tombstone + offline label-suffix drain (empty trackedIds), device.delete, and lockdown dryRun/freeze/unfreeze', async () => {
    const tmpDir = makeTempDir('t3-hub-rev-');
    const adminSock = path.join(tmpDir, 'admin.sock');
    const config = makeTestConfig(tmpDir, { adminSocketPath: adminSock });

    const revokedClientSessions: Array<{ url: string; sid: string }> = [];
    const liveSessionsByUrl = new Map<string, Array<Record<string, unknown>>>();
    const mockT3 = {
      async createPairingToken() {
        return { id: 'pl-rev-1', credential: 'cred-rev-1', expiresAt: new Date(Date.now() + 120_000).toISOString() };
      },
      async revokePairingLink() {
        return { revoked: true };
      },
      async getAuthAccessSnapshot(url: string): Promise<AuthAccessSnapshot> {
        return { clientSessions: liveSessionsByUrl.get(url) ?? [], pairingLinks: [], connectDevices: [] };
      },
      async revokeClientSession(url: string, _auth: unknown, sid: string) {
        revokedClientSessions.push({ url, sid });
        return { revoked: true };
      },
      async probeWellKnown(url: string) {
        return {
          environmentId: url.includes('offline') ? 't3-env-off-drain' : 't3-env-online-rev',
          label: 'host',
          serverVersion: '0.1.16',
          orchestrationProtocolVersion: 2,
          capabilities: {},
        };
      },
      async openRpcSession() {
        return {
          async getSettings() {
            return { linkedEnvironmentsEnabled: true };
          },
          async listPeerLinks() {
            return { links: [] };
          },
          async getAuthAccessSnapshot() {
            return { clientSessions: [], pairingLinks: [] };
          },
          close() {},
        };
      },
    } as unknown as T3Client;

    const server = new HubServer({ config, t3Client: mockT3 });
    try {
      await server.listenAdminUnix(adminSock);
      await seedEnv(server.db, {
        id: 'env-online-rev',
        label: 'core-rev',
        primaryUrl: 'https://core-rev.example.ts.net',
        trustTier: 'core',
        online: true,
      });
      const offlineEnv = await seedEnv(server.db, {
        id: 'env-off-drain',
        label: 'ws-offline-drain',
        primaryUrl: 'https://ws-offline-drain.example.ts.net',
        trustTier: 'workstation',
        online: false,
      });

      // Create device + open onboard session
      const create1 = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/onboard/sessions',
        body: { label: 'Lost Phone', surface: 'mobile', scopeProfile: 'operate' },
      });
      assert.equal(create1.status, 201);
      const dev1 = create1.json?.['device'] as { id: string; label: string };
      const sess1Id = String(create1.json?.['sessionId']);

      // Panic revoke -> tombstones device, kills open session, marks links REVOKED, queues offline drain with empty trackedIds
      const panicRes = await unixRequest(adminSock, {
        method: 'POST',
        path: `/hub/api/v1/devices/${dev1.id}/revoke`,
        body: {},
      });
      assert.equal(panicRes.status, 200);
      assert.ok(server.db.getDeviceById(dev1.id)?.revoked_at !== null);
      assert.ok(server.db.getOnboardSessionById(sess1Id)?.revoked_at !== null);
      assert.equal(
        server.db.listDeviceEnvLinks({ deviceId: dev1.id }).every((l) => l.state === 'REVOKED'),
        true,
      );

      // Re-minting or creating new session on revoked device MUST return 409 device_revoked
      const reMint = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/onboard/mint',
        body: { deviceId: dev1.id, scopeProfile: 'operate' },
      });
      assert.equal(reMint.status, 409);
      assert.equal(reMint.json?.['error'], 'device_revoked');

      const reSess = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/onboard/sessions',
        body: { deviceId: dev1.id },
      });
      assert.equal(reSess.status, 409);
      assert.equal(reSess.json?.['error'], 'device_revoked');

      // Offline host comes back online holding an UNSCRAPED live session matching label suffix!
      server.db.db.prepare('UPDATE environments SET online = 1 WHERE id = ?').run(offlineEnv.id);
      liveSessionsByUrl.set(offlineEnv.primary_url, [
        {
          sessionId: 'sess-unscraped-99',
          subject: 'client',
          client: { label: dev1.label },
        },
      ]);
      await server.reconciler.reconcileNow({ actor: 'test-drain', envId: offlineEnv.id });
      assert.ok(
        revokedClientSessions.some(
          (r) => r.url === offlineEnv.primary_url && r.sid === 'sess-unscraped-99',
        ),
        'Offline revoke_session drain MUST revoke unscraped live session matching deviceId label suffix',
      );

      // device.delete kills open onboard_sessions cleanly
      const create2 = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/onboard/sessions',
        body: { label: 'Temp Tablet', surface: 'mobile', scopeProfile: 'operate' },
      });
      assert.equal(create2.status, 201);
      const dev2 = create2.json?.['device'] as { id: string };
      const sess2Id = String(create2.json?.['sessionId']);
      assert.ok(server.db.getOnboardSessionById(sess2Id)?.revoked_at === null);

      const del2 = await unixRequest(adminSock, {
        method: 'DELETE',
        path: `/hub/api/v1/devices/${dev2.id}`,
        body: {},
      });
      assert.equal(del2.status, 200);
      assert.equal(server.db.getOnboardSessionById(sess2Id), null);

      // session.lockdown dryRun: zero mutations, reports open onboard session count
      const create3 = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/onboard/sessions',
        body: { label: 'Lockdown Laptop', surface: 'desktop', scopeProfile: 'operate' },
      });
      assert.equal(create3.status, 201);
      const sess3Id = String(create3.json?.['sessionId']);

      const dryLock = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/lockdown',
        body: { dryRun: true, includePeerLinks: true },
      });
      assert.equal(dryLock.status, 200);
      assert.equal(dryLock.json?.['revokedOnboardSessionCount'], 1);
      assert.equal(server.db.getReconcileFrozen().deviceFanout, false);
      assert.equal(server.db.getOnboardSessionById(sess3Id)?.revoked_at, null);

      // Real lockdown -> freezes deviceFanout + peerLinks, kills all open sessions
      const realLock = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/lockdown',
        body: { dryRun: false, includePeerLinks: true },
      });
      assert.equal(realLock.status, 200);
      assert.equal(realLock.json?.['revokedOnboardSessionCount'], 1);
      assert.equal(server.db.getReconcileFrozen().deviceFanout, true);
      assert.equal(server.db.getReconcileFrozen().peerLinks, true);
      assert.ok(server.db.getOnboardSessionById(sess3Id)?.revoked_at !== null);

      // Creating new session while frozen -> 403 device_fanout_frozen
      const blockedCreate = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/onboard/sessions',
        body: { label: 'Blocked Phone', surface: 'mobile' },
      });
      assert.equal(blockedCreate.status, 403);
      assert.equal(blockedCreate.json?.['error'], 'device_fanout_frozen');

      // mesh.unfreeze clears freeze -> creation works again!
      const unfreeze = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/mesh/unfreeze',
        body: {},
      });
      assert.equal(unfreeze.status, 200);
      assert.equal(server.db.getReconcileFrozen().deviceFanout, false);
      assert.equal(server.db.getReconcileFrozen().peerLinks, false);

      const postUnfreeze = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/onboard/sessions',
        body: { label: 'Restored Phone', surface: 'mobile' },
      });
      assert.equal(postUnfreeze.status, 201);
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('7. Ticket security & public-exposure battle-test: SHA-256 storage, redaction, expiry, 5-guess lockout, uniform 401, XFF-proof rate limit, t3h_ 403, MCP exclusion, and headers', async () => {
    const tmpDir = makeTempDir('t3-hub-sec-');
    const adminSock = path.join(tmpDir, 'admin.sock');
    let nowMs = Date.now();
    const config = makeTestConfig(tmpDir, { adminSocketPath: adminSock });
    const ownerIp = '100.64.83.10';
    const agentIp = '100.64.83.20';
    const attackerIp = '100.64.83.30';
    const whois = makeMockWhoIs({
      [ownerIp]: {
        peerIp: ownerIp,
        nodeStableId: 'node-sec-owner',
        nodeName: 'owner.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
      [agentIp]: {
        peerIp: agentIp,
        nodeStableId: 'node-sec-agent',
        nodeName: 'agent.example.ts.net',
        nodeTags: ['tag:t3-agent'],
        userLogin: null,
        capMap: {},
      },
      [attackerIp]: {
        peerIp: attackerIp,
        nodeStableId: 'node-sec-attacker',
        nodeName: 'attacker.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
    });

    const server = new HubServer({ config, whois, nowFn: () => nowMs });
    try {
      const sock = await server.listenUnix(config.socketPath);
      await server.listenAdminUnix(adminSock);
      await seedEnv(server.db, {
        id: 'env-sec-1',
        label: 'core-sec',
        primaryUrl: 'https://core-sec.example.ts.net',
        trustTier: 'core',
      });

      // Mint an agent token with all scopes to verify ownerOnly & route-level 403 + MCP exclusion
      const tokRes = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/tokens',
        body: {
          label: 'sec-agent',
          bindingType: 'stable_id',
          bindingValue: 'node-sec-agent',
          scopes: ['read', 'onboard:create', 'security:lockdown', 'security:revoke'],
        },
      });
      assert.equal(tokRes.status, 201);
      const rawAgentToken = String(tokRes.json?.['token']);

      // Create session
      const createRes = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/onboard/sessions',
        body: { label: 'Sec Phone', surface: 'mobile', scopeProfile: 'operate', ttlSeconds: 300 },
      });
      assert.equal(createRes.status, 201);
      const enrollUrl = String(createRes.json?.['enrollUrl']);
      const { sessionId, ticket } = parseEnrollUrl(enrollUrl);

      // 256-bit base64url ticket (43 chars) stored ONLY as SHA-256 hex in DB, NEVER plaintext in DB or audit!
      assert.equal(ticket.length, 43);
      const dbSess = server.db.getOnboardSessionById(sessionId)!;
      assert.equal(dbSess.ticket_hash, sha256Hex(ticket));
      assert.notEqual(dbSess.ticket_hash, ticket);
      const audits = server.audit.list({ limit: 50 });
      assert.equal(
        JSON.stringify(audits).includes(ticket),
        false,
        'Plaintext ticket must NEVER appear in audit_log',
      );

      // redact.ts redacts X-T3-Hub-Enroll-Ticket, #t= fragment, and ticket object keys
      assert.equal(redactString(`X-T3-Hub-Enroll-Ticket: ${ticket}`).includes(ticket), false);
      assert.equal(redactString(enrollUrl).includes(ticket), false);
      assert.equal(
        JSON.stringify(redactValue({ ticket, enrollTicket: ticket, 'x-t3-hub-enroll-ticket': ticket })).includes(ticket),
        false,
      );

      // Agent Bearer token gets 403 on ALL /hub/api/v1/onboard/sessions* routes!
      for (const reqSpec of [
        { method: 'POST', path: '/hub/api/v1/onboard/sessions', body: { label: 'Bad' } },
        { method: 'GET', path: `/hub/api/v1/onboard/sessions/${sessionId}` },
        { method: 'POST', path: `/hub/api/v1/onboard/sessions/${sessionId}/claim`, body: {} },
        { method: 'POST', path: `/hub/api/v1/onboard/sessions/${sessionId}/mint-host`, body: { envId: 'env-sec-1' } },
        { method: 'POST', path: `/hub/api/v1/onboard/sessions/${sessionId}/revoke`, body: {} },
      ]) {
        const agentRes = await unixRequest(sock, {
          ...reqSpec,
          headers: {
            'x-forwarded-for': agentIp,
            authorization: `Bearer ${rawAgentToken}`,
          },
        });
        assert.equal(agentRes.status, 403, `t3h_ Bearer must get 403 on ${reqSpec.method} ${reqSpec.path}`);
      }

      // MCP tools/list excludes ownerOnly ops (onboard.session.*, onboard.policy.set, device.link.approve/deny, mesh.unfreeze)
      const mcpClient = new HubApiClient({ kind: 'unix', socketPath: adminSock });
      const stdin = new PassThrough();
      const stdout = new PassThrough();
      const outChunks: string[] = [];
      stdout.setEncoding('utf8');
      stdout.on('data', (c: string) => outChunks.push(c));
      const mcp = new HubMcpStdioServer({ client: mcpClient, allowDestructive: true, stdin, stdout });
      await mcp.handleMessage(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }));
      const toolsMsg = JSON.parse(outChunks.join('').trim()) as {
        result: { tools: Array<{ name: string }> };
      };
      const toolNames = new Set(toolsMsg.result.tools.map((t) => t.name));
      for (const forbidden of [
        'onboard_session_create',
        'onboard_session_get',
        'onboard_session_revoke',
        'onboard_policy_set',
        'device_link_approve',
        'device_link_deny',
        'mesh_unfreeze',
      ]) {
        assert.equal(toolNames.has(forbidden), false, `MCP must exclude ${forbidden}`);
      }

      // Cross-origin Origin header on ticket-authed POST rejected with 403
      const badOriginRes = await unixRequest(sock, {
        method: 'POST',
        path: `/hub/api/v1/onboard/sessions/${sessionId}/claim`,
        headers: {
          'x-forwarded-for': ownerIp,
          origin: 'https://evil.example',
          'x-t3-hub-enroll-ticket': ticket,
        },
        body: {},
      });
      assert.equal(badOriginRes.status, 403);
      assert.equal(badOriginRes.headers['referrer-policy'], 'no-referrer');
      assert.equal(badOriginRes.headers['cache-control'], 'no-store');

      // Uniform 401 on nonexistent session vs wrong ticket (no existence oracle)
      const missingSessRes = await unixRequest(sock, {
        method: 'GET',
        path: '/hub/api/v1/onboard/sessions/nonexistent-id-123',
        headers: {
          'x-forwarded-for': ownerIp,
          'x-t3-hub-enroll-ticket': 'wrong-ticket',
        },
      });
      const wrongTickRes = await unixRequest(sock, {
        method: 'GET',
        path: `/hub/api/v1/onboard/sessions/${sessionId}`,
        headers: {
          'x-forwarded-for': ownerIp,
          'x-t3-hub-enroll-ticket': 'wrong-ticket',
        },
      });
      assert.equal(missingSessRes.status, 401);
      assert.equal(wrongTickRes.status, 401);
      assert.equal(missingSessRes.json?.['error'], 'invalid_enroll_ticket');
      assert.equal(wrongTickRes.json?.['error'], 'invalid_enroll_ticket');
      assert.equal(wrongTickRes.headers['referrer-policy'], 'no-referrer');
      assert.equal(wrongTickRes.headers['cache-control'], 'no-store');

      // 4 more wrong guesses (total 5) -> auto-revokes session and audits onboard.session.lockout!
      for (let i = 0; i < 4; i++) {
        const r = await unixRequest(sock, {
          method: 'GET',
          path: `/hub/api/v1/onboard/sessions/${sessionId}`,
          headers: {
            'x-forwarded-for': ownerIp,
            'x-t3-hub-enroll-ticket': `bad-guess-${i}`,
          },
        });
        assert.equal(r.status, 401);
      }
      assert.ok(server.db.getOnboardSessionById(sessionId)?.revoked_at !== null);
      assert.ok(
        server.audit.list({ limit: 50 }).some((a) => a.action === 'onboard.session.lockout'),
      );
      // Even valid ticket is now rejected!
      const afterLockout = await unixRequest(sock, {
        method: 'GET',
        path: `/hub/api/v1/onboard/sessions/${sessionId}`,
        headers: { 'x-forwarded-for': ownerIp, 'x-t3-hub-enroll-ticket': ticket },
      });
      assert.equal(afterLockout.status, 401);
      assert.equal(afterLockout.json?.['error'], 'enroll_session_revoked');

      // Expiry check
      const expCreate = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/onboard/sessions',
        body: { label: 'Expiring Phone', surface: 'mobile', ttlSeconds: 60 },
      });
      const expParsed = parseEnrollUrl(String(expCreate.json?.['enrollUrl']));
      nowMs += 61_000;
      const expRes = await unixRequest(sock, {
        method: 'GET',
        path: `/hub/api/v1/onboard/sessions/${expParsed.sessionId}`,
        headers: { 'x-forwarded-for': ownerIp, 'x-t3-hub-enroll-ticket': expParsed.ticket },
      });
      assert.equal(expRes.status, 401);
      assert.equal(expRes.json?.['error'], 'enroll_session_expired');

      // Per-IP rate limit (20 failures -> 429 + Retry-After) IGNORING spoofed left X-Forwarded-For!
      for (let i = 0; i < 20; i++) {
        const spoofedLeft = `203.0.113.${(i % 200) + 1}, ${attackerIp}`;
        const r = await unixRequest(sock, {
          method: 'GET',
          path: `/hub/api/v1/onboard/sessions/unknown-${i}`,
          headers: {
            'x-forwarded-for': spoofedLeft,
            'x-t3-hub-enroll-ticket': 'nope',
          },
        });
        assert.equal(r.status, 401);
      }
      const rateLimited = await unixRequest(sock, {
        method: 'GET',
        path: '/hub/api/v1/onboard/sessions/unknown-21',
        headers: {
          'x-forwarded-for': `198.51.100.77, ${attackerIp}`,
          'x-t3-hub-enroll-ticket': 'nope',
        },
      });
      assert.equal(rateLimited.status, 429);
      assert.ok(Number(rateLimited.headers['retry-after']) >= 1);
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('8. Track B /hub/enroll static UI contract, pre-create blast-radius disclosure, and CLI device coverage + onboard/mesh subcommands', async () => {
    const tmpDir = makeTempDir('t3-hub-ui-cli-');
    const adminSock = path.join(tmpDir, 'admin.sock');
    const config = makeTestConfig(tmpDir, { adminSocketPath: adminSock });
    const ownerIp = '100.64.84.10';
    const whois = makeMockWhoIs({
      [ownerIp]: {
        peerIp: ownerIp,
        nodeStableId: 'node-ui-1',
        nodeName: 'ui.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
    });

    const server = new HubServer({ config, whois });
    try {
      const sock = await server.listenUnix(config.socketPath);
      await server.listenAdminUnix(adminSock);
      await seedEnv(server.db, {
        id: 'env-ui-core',
        label: 'core-ui-host',
        primaryUrl: 'https://core-ui-host.example.ts.net',
        trustTier: 'core',
      });

      // Verify /hub/enroll static assets: strict CSP, zero fleet data, zero innerHTML, zero inline script/style, replaceState scrub
      const [htmlRes, jsRes, cssRes] = await Promise.all([
        unixRequest(sock, { path: '/hub/enroll', headers: { 'x-forwarded-for': ownerIp } }),
        unixRequest(sock, { path: '/hub/assets/enroll.js', headers: { 'x-forwarded-for': ownerIp } }),
        unixRequest(sock, { path: '/hub/assets/enroll.css', headers: { 'x-forwarded-for': ownerIp } }),
      ]);
      assert.equal(htmlRes.status, 200);
      assert.equal(jsRes.status, 200);
      assert.equal(cssRes.status, 200);
      assert.equal(htmlRes.headers['referrer-policy'], 'no-referrer');
      assert.equal(htmlRes.headers['cache-control'], 'no-store');
      assert.ok(String(htmlRes.headers['content-security-policy']).includes("script-src 'self'"));
      assert.equal(htmlRes.text.includes('core-ui-host'), false, '/hub/enroll shell MUST contain zero fleet data');
      assert.equal(/<script(?:\s[^>]*)?>[\s\S]*?\S[\s\S]*?<\/script>/i.test(htmlRes.text), false);
      assert.equal(/<style\b/i.test(htmlRes.text), false);
      assert.equal(/\bstyle\s*=/i.test(htmlRes.text), false);
      assert.equal(jsRes.text.includes('innerHTML'), false);
      assert.ok(jsRes.text.includes('history.replaceState'));
      assert.ok(jsRes.text.indexOf('history.replaceState') < jsRes.text.indexOf('fetch('));

      // Also verify /hub index.html + app.js preserve strict CSP & zero innerHTML
      const [hubHtml, hubJs] = await Promise.all([
        unixRequest(sock, { path: '/hub', headers: { 'x-forwarded-for': ownerIp } }),
        unixRequest(sock, { path: '/hub/assets/app.js', headers: { 'x-forwarded-for': ownerIp } }),
      ]);
      assert.equal(hubHtml.status, 200);
      assert.equal(hubJs.status, 200);
      assert.equal(hubJs.text.includes('innerHTML'), false);
      assert.ok(hubHtml.text.includes('id="onboard-blast-radius-banner"'));
      assert.ok(hubHtml.text.includes('id="btn-onboard-enroll-session"'));

      // Pre-create dryRun via CLI discloses shell-equivalent operate warning without creating device
      const dryCli = await runBin(BIN_T3_HUB, [
        '--socket',
        adminSock,
        'onboard',
        'session',
        'create',
        '--label',
        'CLI Phone',
        '--surface',
        'mobile',
        '--profile',
        'operate',
        '--dry-run',
        '--json',
      ]);
      assert.equal(dryCli.code, 0, dryCli.stderr);
      const dryJson = JSON.parse(dryCli.stdout) as Record<string, unknown>;
      assert.equal(dryJson['dryRun'], true);
      assert.match(
        String((dryJson['blastRadiusSummary'] as Record<string, unknown>)['warning']),
        /shell-equivalent/i,
      );
      assert.equal(server.db.listDevices().length, 0, 'dryRun must not write devices');

      // Real CLI onboard session create -> get -> revoke + policy get/set + mesh unfreeze
      const createCli = await runBin(BIN_T3_HUB, [
        '--socket',
        adminSock,
        'onboard',
        'session',
        'create',
        '--label',
        'CLI Phone',
        '--surface',
        'mobile',
        '--profile',
        'operate',
        '--json',
      ]);
      assert.equal(createCli.code, 0, createCli.stderr);
      const created = JSON.parse(createCli.stdout) as { sessionId: string; device: { id: string } };
      assert.ok(created.sessionId);

      const getCli = await runBin(BIN_T3_HUB, [
        '--socket',
        adminSock,
        'onboard',
        'session',
        'get',
        created.sessionId,
        '--json',
      ]);
      assert.equal(getCli.code, 0, getCli.stderr);
      assert.equal(JSON.parse(getCli.stdout)['sessionId'], created.sessionId);

      // Verify `t3-hub device coverage --json` bug fix returns populated coverageMatrix!
      const covCli = await runBin(BIN_T3_HUB, [
        '--socket',
        adminSock,
        'device',
        'coverage',
        '--json',
      ]);
      assert.equal(covCli.code, 0, covCli.stderr);
      const covJson = JSON.parse(covCli.stdout) as { devices: unknown[]; coverage: Array<Record<string, unknown>> };
      assert.equal(covJson.devices.length, 1);
      assert.equal(covJson.coverage.length, 1, 'device coverage --json must populate coverage from coverageMatrix');
      assert.equal(covJson.coverage[0]?.['deviceId'], created.device.id);

      // P2-4: `onboard session revoke` requires --yes unless --dry-run
      const revokeNoYes = await runBin(BIN_T3_HUB, [
        '--socket',
        adminSock,
        'onboard',
        'session',
        'revoke',
        created.sessionId,
        '--json',
      ]);
      assert.equal(revokeNoYes.code, 2);
      assert.match(revokeNoYes.stderr + revokeNoYes.stdout, /confirmation_required/i);

      const revokeCli = await runBin(BIN_T3_HUB, [
        '--socket',
        adminSock,
        'onboard',
        'session',
        'revoke',
        created.sessionId,
        '--yes',
        '--json',
      ]);
      assert.equal(revokeCli.code, 0, revokeCli.stderr);
      assert.equal(JSON.parse(revokeCli.stdout)['revoked'], true);

      const polGet = await runBin(BIN_T3_HUB, [
        '--socket',
        adminSock,
        'onboard',
        'policy',
        'get',
        '--json',
      ]);
      assert.equal(polGet.code, 0, polGet.stderr);
      assert.equal((JSON.parse(polGet.stdout)['policy'] as Record<string, unknown>)['fanoutMode'], 'continuous');

      const polSet = await runBin(BIN_T3_HUB, [
        '--socket',
        adminSock,
        'onboard',
        'policy',
        'set',
        '--fanout',
        'snapshot',
        '--require-approval-for-core',
        '--json',
      ]);
      assert.equal(polSet.code, 0, polSet.stderr);
      const polAfter = JSON.parse(polSet.stdout)['policy'] as Record<string, unknown>;
      assert.equal(polAfter['fanoutMode'], 'snapshot');
      assert.equal(polAfter['requireApprovalForCore'], true);

      const unfreezeCli = await runBin(BIN_T3_HUB, [
        '--socket',
        adminSock,
        'mesh',
        'unfreeze',
        '--json',
      ]);
      assert.equal(unfreezeCli.code, 0, unfreezeCli.stderr);
      assert.equal((JSON.parse(unfreezeCli.stdout)['frozen'] as Record<string, unknown>)['deviceFanout'], false);
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('9. PR #5 auth-hardening integration: door gate 401 session_required, stepUpRequired 403 (with dryRun allowed), t3s_ CLI sessions, and sole ticket exception', async () => {
    const tmpDir = makeTempDir('t3-hub-pr5-auth-');
    const adminSock = path.join(tmpDir, 'admin.sock');
    let nowMs = Date.now();
    const config = makeTestConfig(tmpDir, {
      adminSocketPath: adminSock,
      stepUpTtlSeconds: 120,
      sessionIdleTtlSeconds: 3600,
      sessionAbsoluteTtlSeconds: 7200,
    });
    const ownerIp = '100.64.85.10';
    const whois = makeMockWhoIs({
      [ownerIp]: {
        peerIp: ownerIp,
        nodeStableId: 'node-pr5-owner',
        nodeName: 'owner-pr5.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
    });

    const mockT3 = {
      async createPairingToken() {
        return {
          id: 'pl-pr5-1',
          credential: 'cred-pr5-1',
          expiresAt: new Date(nowMs + 120_000).toISOString(),
        };
      },
      async revokePairingLink() {
        return { revoked: true };
      },
      async getAuthAccessSnapshot(): Promise<AuthAccessSnapshot> {
        return { clientSessions: [], pairingLinks: [], connectDevices: [] };
      },
    } as unknown as T3Client;

    const server = new HubServer({ config, whois, t3Client: mockT3, nowFn: () => nowMs });
    try {
      const sock = await server.listenUnix(config.socketPath);
      await server.listenAdminUnix(adminSock);
      const coreEnv = await seedEnv(server.db, {
        id: 'env-pr5-core',
        label: 'core-pr5',
        primaryUrl: 'https://core-pr5.example.ts.net',
        trustTier: 'core',
      });

      // Seed a device + pending link via DB for route checks
      const dev = server.db.upsertDevice({
        id: 'ee55',
        label: 'PR5 Device-ee55',
        surface: 'mobile',
        defaultProfile: 'operate',
        policyPreset: 'all-enrolled',
        fanoutMode: 'continuous',
      });
      server.db.upsertDeviceEnvLink({
        deviceId: dev.id,
        envId: coreEnv.id,
        desiredProfile: 'operate',
        state: 'PENDING_APPROVAL',
        approvalStatus: 'pending',
      });

      const preAuthCsrf = {
        'x-forwarded-for': ownerIp,
        origin: config.origin,
        'sec-fetch-site': 'same-origin',
        'x-t3-hub-csrf': '1',
      };

      // 1. Pre-auth door gate: ALL non-ticket Enroll-Once routes return 401 session_required!
      for (const reqSpec of [
        { method: 'GET', path: '/hub/api/v1/onboard/policy' },
        { method: 'GET', path: `/hub/api/v1/devices/${dev.id}/links` },
        { method: 'POST', path: '/hub/api/v1/onboard/sessions', body: { label: 'Unauth' } },
        { method: 'PUT', path: '/hub/api/v1/onboard/policy', body: { fanoutMode: 'snapshot' } },
        { method: 'POST', path: `/hub/api/v1/devices/${dev.id}/links/${coreEnv.id}/approve`, body: {} },
        { method: 'POST', path: `/hub/api/v1/devices/${dev.id}/links/${coreEnv.id}/deny`, body: {} },
        { method: 'POST', path: '/hub/api/v1/mesh/unfreeze', body: {} },
      ]) {
        const res = await unixRequest(sock, {
          ...reqSpec,
          headers: reqSpec.method === 'GET' ? { 'x-forwarded-for': ownerIp } : preAuthCsrf,
        });
        assert.equal(res.status, 401, `Expected 401 on pre-auth ${reqSpec.method} ${reqSpec.path}`);
        assert.equal(res.json?.['error'], 'session_required');
      }

      // 2. Register passkey session (initially elevated), then advance clock past stepUpTtlSeconds (120s) -> non-elevated!
      const owner = await registerPasskeySession(sock, ownerIp, config);
      const authHeaders = {
        'x-forwarded-for': ownerIp,
        origin: config.origin,
        'sec-fetch-site': 'same-origin',
        cookie: owner.cookie,
        'x-t3-hub-csrf': owner.csrfToken,
      };

      // Elevated passkey can create session (201)
      const elevatedCreate = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/onboard/sessions',
        headers: authHeaders,
        body: { label: 'Elevated Phone', surface: 'mobile', scopeProfile: 'operate' },
      });
      assert.equal(elevatedCreate.status, 201);
      const { sessionId, ticket } = parseEnrollUrl(String(elevatedCreate.json?.['enrollUrl']));

      // Advance clock 130s (> 120s stepUpTtlSeconds, < 3600s idle TTL) -> active session, NOT elevated!
      nowMs += 130_000;

      // Read-only routes still succeed on non-elevated session
      const polRead = await unixRequest(sock, {
        method: 'GET',
        path: '/hub/api/v1/onboard/policy',
        headers: { 'x-forwarded-for': ownerIp, cookie: owner.cookie },
      });
      assert.equal(polRead.status, 200);

      // Step-up required mutations return 403 step_up_required, while dryRun: true returns 200!
      for (const opSpec of [
        { method: 'POST', path: '/hub/api/v1/onboard/sessions', body: { label: 'Stale Phone' } },
        { method: 'PUT', path: '/hub/api/v1/onboard/policy', body: { fanoutMode: 'snapshot' } },
        { method: 'POST', path: `/hub/api/v1/devices/${dev.id}/links/${coreEnv.id}/approve`, body: {} },
        { method: 'POST', path: `/hub/api/v1/devices/${dev.id}/links/${coreEnv.id}/deny`, body: {} },
        { method: 'POST', path: '/hub/api/v1/mesh/unfreeze', body: {} },
      ]) {
        const denied = await unixRequest(sock, {
          ...opSpec,
          headers: authHeaders,
        });
        assert.equal(denied.status, 403, `Expected 403 step_up_required on ${opSpec.method} ${opSpec.path}`);
        assert.equal(denied.json?.['error'], 'step_up_required');

        const dryOk = await unixRequest(sock, {
          ...opSpec,
          headers: authHeaders,
          body: { ...(opSpec.body as Record<string, unknown>), dryRun: true },
        });
        assert.equal(dryOk.status, 200, `Expected dryRun: true to succeed without step-up on ${opSpec.path}`);
        assert.equal(dryOk.json?.['dryRun'], true);
      }

      // 3. Ticket-authed GET /claim /mint-host succeed WITHOUT passkey cookie!
      const tickGet = await unixRequest(sock, {
        method: 'GET',
        path: `/hub/api/v1/onboard/sessions/${sessionId}`,
        headers: { 'x-forwarded-for': ownerIp, 'x-t3-hub-enroll-ticket': ticket },
      });
      assert.equal(tickGet.status, 200);
      const tickMint = await unixRequest(sock, {
        method: 'POST',
        path: `/hub/api/v1/onboard/sessions/${sessionId}/mint-host`,
        headers: { 'x-forwarded-for': ownerIp, 'x-t3-hub-enroll-ticket': ticket },
        body: { envId: coreEnv.id },
      });
      assert.equal(tickMint.status, 200);

      // 4. t3s_ CLI session token works for owner APIs (enforcing step-up) and is strictly rejected on /claim and /mint-host!
      const verifier = crypto.randomBytes(32).toString('base64url');
      const verifierHash = sha256Hex(verifier);
      const startedCli = server.webauthn.startCliLogin({
        ownerLogin: config.ownerLogin,
        verifierHash,
        nodeStableId: 'node-pr5-owner',
        nodeName: 'owner-pr5.example.ts.net',
        peerIp: ownerIp,
        clientLabel: 'cli-test',
      });
      const cliSessionIssued = server.webauthn.createCliSession({
        ownerLogin: config.ownerLogin,
        credentialId: owner.passkey.credentialId,
        nodeStableId: 'node-pr5-owner',
        nodeName: 'owner-pr5.example.ts.net',
        clientLabel: 'cli-test',
        peerIp: ownerIp,
      });
      const t3sToken = cliSessionIssued.rawToken;
      assert.ok(t3sToken.startsWith('t3s_'));
      assert.ok(startedCli.requestId);

      // Elevated t3s_ can read policy and create session
      const cliPol = await unixRequest(sock, {
        method: 'GET',
        path: '/hub/api/v1/onboard/policy',
        headers: { 'x-forwarded-for': ownerIp, authorization: `Bearer ${t3sToken}` },
      });
      assert.equal(cliPol.status, 200);

      const cliCreate = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/onboard/sessions',
        headers: { 'x-forwarded-for': ownerIp, authorization: `Bearer ${t3sToken}` },
        body: { label: 'CLI t3s Phone', surface: 'mobile' },
      });
      assert.equal(cliCreate.status, 201);

      // t3s_ CANNOT call ticket-only /claim or /mint-host (403 bearer_not_allowed_on_route)
      const cliClaim = await unixRequest(sock, {
        method: 'POST',
        path: `/hub/api/v1/onboard/sessions/${sessionId}/claim`,
        headers: { 'x-forwarded-for': ownerIp, authorization: `Bearer ${t3sToken}` },
        body: {},
      });
      assert.equal(cliClaim.status, 403);
      assert.equal(cliClaim.json?.['error'], 'bearer_not_allowed_on_route');

      const cliMintHost = await unixRequest(sock, {
        method: 'POST',
        path: `/hub/api/v1/onboard/sessions/${sessionId}/mint-host`,
        headers: { 'x-forwarded-for': ownerIp, authorization: `Bearer ${t3sToken}` },
        body: { envId: coreEnv.id },
      });
      assert.equal(cliMintHost.status, 403);
      assert.equal(cliMintHost.json?.['error'], 'bearer_not_allowed_on_route');

      // Non-elevated t3s_ gets 403 step_up_required on onboard.session.create
      nowMs += 130_000;
      const staleCliCreate = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/onboard/sessions',
        headers: { 'x-forwarded-for': ownerIp, authorization: `Bearer ${t3sToken}` },
        body: { label: 'Stale CLI Phone', surface: 'mobile' },
      });
      assert.equal(staleCliCreate.status, 403);
      assert.equal(staleCliCreate.json?.['error'], 'step_up_required');
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  // =========================================================================
  // Phase 1A Hardening Revision Regression Suite (Probes 1-5, 7-8, 10-11, P0/P1/P2)
  // =========================================================================

  it('Probe 1 (P0-1): onboard.mint enforces deviceFanout freeze (owner + t3h_ agent), pre/post-mint revocation race re-checks, and resolveControlUrl', async () => {
    const tmpDir = makeTempDir('t3-hub-probe1-');
    const adminSock = path.join(tmpDir, 'admin.sock');
    const config = makeTestConfig(tmpDir, { adminSocketPath: adminSock });
    const ownerIp = '100.64.91.10';
    const agentIp = '100.64.91.20';
    const whois = makeMockWhoIs({
      [ownerIp]: {
        peerIp: ownerIp,
        nodeStableId: 'node-owner-p1',
        nodeName: 'owner-p1.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
      [agentIp]: {
        peerIp: agentIp,
        nodeStableId: 'node-agent-p1',
        nodeName: 'agent-p1.example.ts.net',
        nodeTags: ['tag:t3-agent'],
        userLogin: null,
        capMap: {},
      },
    });

    let slowMintStarted!: () => void;
    let releaseSlowMint!: () => void;
    const slowMintStartedPromise = new Promise<void>((r) => {
      slowMintStarted = r;
    });
    const releaseSlowMintPromise = new Promise<void>((r) => {
      releaseSlowMint = r;
    });
    let enableSlowMint = false;
    const mintedUrls: string[] = [];
    const revokedLinkIds: string[] = [];
    let tokenSeq = 0;

    const mockT3 = {
      async createPairingToken(url: string) {
        mintedUrls.push(url);
        tokenSeq += 1;
        const id = `pl-p1-${tokenSeq}`;
        if (enableSlowMint) {
          slowMintStarted();
          await releaseSlowMintPromise;
        }
        return {
          id,
          credential: `cred-${id}`,
          expiresAt: new Date(Date.now() + 120_000).toISOString(),
        };
      },
      async revokePairingLink(_url: string, _auth: unknown, linkId: string) {
        revokedLinkIds.push(linkId);
        return { revoked: true };
      },
      async revokeClientSession() {
        return { revoked: true };
      },
      async getAuthAccessSnapshot(): Promise<AuthAccessSnapshot> {
        return { clientSessions: [], pairingLinks: [], connectDevices: [] };
      },
    } as unknown as T3Client;

    const server = new HubServer({ config, whois, t3Client: mockT3 });
    try {
      const sock = await server.listenUnix(config.socketPath);
      await server.listenAdminUnix(adminSock);
      const wsEnv = await seedEnv(server.db, {
        id: 'env-p1-ws',
        label: 'ws-p1',
        primaryUrl: 'https://ws-p1.example.ts.net',
        trustTier: 'workstation',
      });

      // Create t3h_ agent token with onboard:create scope
      const createdTok = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/tokens',
        body: {
          label: 'probe1-agent',
          bindingType: 'stable_id',
          bindingValue: 'node-agent-p1',
          scopes: ['onboard:create'],
        },
      });
      assert.equal(createdTok.status, 201);
      const agentBearer = String(createdTok.json?.['token']);

      // Freeze deviceFanout via lockdown
      const lockRes = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/lockdown',
        body: { dryRun: false },
      });
      assert.equal(lockRes.status, 200);
      assert.equal(server.db.getReconcileFrozen().deviceFanout, true);

      // Owner onboard.mint (real + dryRun) MUST fail 403 device_fanout_frozen
      const ownerBlocked = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/onboard/mint',
        body: { deviceName: 'Frozen Owner', scopeProfile: 'operate', environmentIds: [wsEnv.id] },
      });
      assert.equal(ownerBlocked.status, 403);
      assert.equal(ownerBlocked.json?.['error'], 'device_fanout_frozen');

      const ownerDryBlocked = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/onboard/mint',
        body: {
          deviceName: 'Frozen Owner Dry',
          scopeProfile: 'operate',
          environmentIds: [wsEnv.id],
          dryRun: true,
        },
      });
      assert.equal(ownerDryBlocked.status, 403);
      assert.equal(ownerDryBlocked.json?.['error'], 'device_fanout_frozen');

      // t3h_ agent onboard.mint MUST ALSO fail 403 device_fanout_frozen
      const agentBlocked = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/onboard/mint',
        headers: {
          'x-forwarded-for': agentIp,
          authorization: `Bearer ${agentBearer}`,
        },
        body: { deviceName: 'Frozen Agent', scopeProfile: 'read-only', environmentIds: [wsEnv.id] },
      });
      assert.equal(agentBlocked.status, 403);
      assert.equal(agentBlocked.json?.['error'], 'device_fanout_frozen');

      // Unfreeze, seed a device, and race slow onboard.mint against device.panic_revoke!
      await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/mesh/unfreeze',
        body: {},
      });
      const dev = server.db.upsertDevice({
        id: 'aa91',
        label: 'Race Mint-aa91',
        surface: 'desktop',
        defaultProfile: 'operate',
        policyPreset: 'manual',
        fanoutMode: 'manual',
      });

      enableSlowMint = true;
      const mintPromise = unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/onboard/mint',
        body: { deviceId: dev.id, scopeProfile: 'operate', environmentIds: [wsEnv.id] },
      });
      await slowMintStartedPromise;

      const panicPromise = unixRequest(adminSock, {
        method: 'POST',
        path: `/hub/api/v1/devices/${dev.id}/revoke`,
        body: {},
      });
      await new Promise((r) => setTimeout(r, 25));
      releaseSlowMint();

      const [mintRes, panicRes] = await Promise.all([mintPromise, panicPromise]);
      assert.equal(panicRes.status, 200);
      assert.equal(mintRes.status, 409, 'Racing onboard.mint MUST fail closed with 409');
      assert.equal(mintRes.json?.['error'], 'device_revoked_or_frozen');
      assert.ok(
        revokedLinkIds.includes('pl-p1-1'),
        'Post-mint race MUST immediately revoke newly minted pairing link',
      );
      assert.ok(
        mintedUrls.includes(wsEnv.primary_url),
        'onboard.mint must call resolveControlUrl for pairing token mint',
      );
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('Probe 2 (P0-2): /mint-host rejects quarantined/decommissioning/needs_reauth/observe_only with 409 env_not_eligible; /claim skips needs_reauth; lost_host cleans device_env_links & onboard_session_hosts', async () => {
    const tmpDir = makeTempDir('t3-hub-probe2-');
    const adminSock = path.join(tmpDir, 'admin.sock');
    const config = makeTestConfig(tmpDir, { adminSocketPath: adminSock });
    const phoneIp = '100.64.92.10';
    const whois = makeMockWhoIs({
      [phoneIp]: {
        peerIp: phoneIp,
        nodeStableId: 'node-phone-p2',
        nodeName: 'phone-p2.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
    });

    const revokedLinkIds: string[] = [];
    let seq = 0;
    const mockT3 = {
      async createPairingToken() {
        seq += 1;
        return {
          id: `pl-p2-${seq}`,
          credential: `cred-p2-${seq}`,
          expiresAt: new Date(Date.now() + 120_000).toISOString(),
        };
      },
      async revokePairingLink(_url: string, _auth: unknown, linkId: string) {
        revokedLinkIds.push(linkId);
        return { revoked: true };
      },
      async revokeClientSession() {
        return { revoked: true };
      },
      async getAuthAccessSnapshot(): Promise<AuthAccessSnapshot> {
        return { clientSessions: [], pairingLinks: [], connectDevices: [] };
      },
    } as unknown as T3Client;

    const server = new HubServer({ config, whois, t3Client: mockT3 });
    try {
      const sock = await server.listenUnix(config.socketPath);
      await server.listenAdminUnix(adminSock);

      const envLost = await seedEnv(server.db, {
        id: 'env-p2-lost',
        label: 'ws-p2-lost',
        primaryUrl: 'https://ws-p2-lost.example.ts.net',
        trustTier: 'workstation',
      });
      const envDecomm = await seedEnv(server.db, {
        id: 'env-p2-decomm',
        label: 'ws-p2-decomm',
        primaryUrl: 'https://ws-p2-decomm.example.ts.net',
        trustTier: 'workstation',
      });
      const envReauth = await seedEnv(server.db, {
        id: 'env-p2-reauth',
        label: 'ws-p2-reauth',
        primaryUrl: 'https://ws-p2-reauth.example.ts.net',
        trustTier: 'workstation',
      });
      const envObs = await seedEnv(server.db, {
        id: 'env-p2-obs',
        label: 'ws-p2-obs',
        primaryUrl: 'https://ws-p2-obs.example.ts.net',
        trustTier: 'workstation',
      });
      const envKeep = await seedEnv(server.db, {
        id: 'env-p2-keep',
        label: 'ws-p2-keep',
        primaryUrl: 'https://ws-p2-keep.example.ts.net',
        trustTier: 'workstation',
      });

      const created = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/onboard/sessions',
        body: {
          label: 'Probe2 Phone',
          surface: 'mobile',
          scopeProfile: 'operate',
          policyPreset: 'all-enrolled',
        },
      });
      assert.equal(created.status, 201);
      const { sessionId, ticket } = parseEnrollUrl(String(created.json?.['enrollUrl']));
      const deviceId = String((created.json?.['device'] as Record<string, unknown>)['id']);

      // Mint 1 link on envLost BEFORE triggering lost_host so onboard_session_hosts holds last_pairing_link_id
      const preLostMint = await unixRequest(sock, {
        method: 'POST',
        path: `/hub/api/v1/onboard/sessions/${sessionId}/mint-host`,
        headers: { 'x-forwarded-for': phoneIp, 'x-t3-hub-enroll-ticket': ticket },
        body: { envId: envLost.id },
      });
      assert.equal(preLostMint.status, 200);
      const lostLinkId = String(preLostMint.json?.['pairingLinkId']);

      // Trigger lost_host on envLost -> MUST revoke device_env_links, revoke pairing link, and delete onboard_session_hosts!
      const lostRes = await unixRequest(adminSock, {
        method: 'POST',
        path: `/hub/api/v1/environments/${envLost.id}/lost-host`,
        body: {},
      });
      assert.equal(lostRes.status, 200);
      assert.equal(server.db.getDeviceEnvLink(deviceId, envLost.id)?.state, 'REVOKED');
      assert.equal(server.db.getOnboardSessionHost(sessionId, envLost.id), null);
      assert.ok(
        revokedLinkIds.includes(lostLinkId),
        'lost_host must best-effort revoke unredeemed session pairing link on lost host',
      );

      // Re-insert an onboard_session_hosts row for a quarantined host to prove /mint-host itself rejects quarantined 409!
      server.db.upsertDeviceEnvLink({
        deviceId,
        envId: envLost.id,
        desiredProfile: 'operate',
        state: 'PENDING_SYNC',
        approvalStatus: 'approved',
      });
      server.db.insertOnboardSessionHost(sessionId, envLost.id);

      // Transition other hosts to decommissioning, needs_reauth, and observe_only
      server.db.updateEnvironmentPolicy(envDecomm.id, { status: 'decommissioning' });
      server.db.updateEnvironmentPolicy(envReauth.id, { status: 'needs_reauth' });
      server.db.updateEnvironmentPolicy(envObs.id, { status: 'observe_only' });

      for (const badEnv of [envLost, envDecomm, envReauth, envObs]) {
        const res = await unixRequest(sock, {
          method: 'POST',
          path: `/hub/api/v1/onboard/sessions/${sessionId}/mint-host`,
          headers: { 'x-forwarded-for': phoneIp, 'x-t3-hub-enroll-ticket': ticket },
          body: { envId: badEnv.id },
        });
        assert.equal(
          res.status,
          409,
          `Expected 409 env_not_eligible on /mint-host for status=${badEnv.id}`,
        );
        assert.equal(res.json?.['error'], 'env_not_eligible');
      }

      // /claim MUST skip quarantined, decommissioning, needs_reauth, and observe_only, minting ONLY envKeep!
      const claimRes = await unixRequest(sock, {
        method: 'POST',
        path: `/hub/api/v1/onboard/sessions/${sessionId}/claim`,
        headers: { 'x-forwarded-for': phoneIp, 'x-t3-hub-enroll-ticket': ticket },
        body: {},
      });
      assert.equal(claimRes.status, 200);
      const minted = claimRes.json?.['minted'] as Array<Record<string, unknown>>;
      const failed = claimRes.json?.['failed'] as Array<Record<string, unknown>>;
      assert.deepEqual(
        minted.map((m) => m['envId']),
        [envKeep.id],
      );
      const failByEnv = new Map(failed.map((f) => [String(f['envId']), String(f['reason'])]));
      assert.equal(failByEnv.get(envLost.id), 'status_quarantined');
      assert.equal(failByEnv.get(envDecomm.id), 'status_decommissioning');
      assert.equal(failByEnv.get(envReauth.id), 'status_needs_reauth');
      assert.equal(failByEnv.get(envObs.id), 'status_observe_only');
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('Probe 3 (P0-3): canonical IPv4-mapped/IPv6 aliases share SQLite-backed bounded rate limit, survive restart, and NEVER lock out distinct valid owner IP', async () => {
    const tmpDir = makeTempDir('t3-hub-probe3-');
    const adminSock = path.join(tmpDir, 'admin.sock');
    const dbPath = path.join(tmpDir, 'hub.db');
    const config = makeTestConfig(tmpDir, { dbPath, adminSocketPath: adminSock });
    const attackerIp = '100.64.95.10';
    const ownerIp = '100.64.95.99';
    const ipv6Canonical = 'fd7a:115c:a1e0::1';
    const whois = makeMockWhoIs({
      [attackerIp]: {
        peerIp: attackerIp,
        nodeStableId: 'node-attacker-p3',
        nodeName: 'attacker-p3.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
      [ownerIp]: {
        peerIp: ownerIp,
        nodeStableId: 'node-owner-p3',
        nodeName: 'owner-p3.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
      [ipv6Canonical]: {
        peerIp: ipv6Canonical,
        nodeStableId: 'node-v6-p3',
        nodeName: 'v6-p3.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
    });

    const mockT3 = {
      async createPairingToken() {
        return {
          id: 'pl-p3',
          credential: 'cred-p3',
          expiresAt: new Date(Date.now() + 120_000).toISOString(),
        };
      },
      async revokePairingLink() {
        return { revoked: true };
      },
      async getAuthAccessSnapshot(): Promise<AuthAccessSnapshot> {
        return { clientSessions: [], pairingLinks: [], connectDevices: [] };
      },
    } as unknown as T3Client;

    let nowMs = Date.now();
    let server = new HubServer({ config, whois, t3Client: mockT3, nowFn: () => nowMs });
    try {
      let sock = await server.listenUnix(config.socketPath);
      await server.listenAdminUnix(adminSock);
      await seedEnv(server.db, {
        id: 'env-p3-1',
        label: 'ws-p3',
        primaryUrl: 'https://ws-p3.example.ts.net',
        trustTier: 'workstation',
      });

      const created = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/onboard/sessions',
        body: { label: 'Owner Phone', surface: 'mobile', scopeProfile: 'operate' },
      });
      assert.equal(created.status, 201);
      const { sessionId, ticket } = parseEnrollUrl(String(created.json?.['enrollUrl']));

      // Rotate across 5 IPv4-mapped/canonical aliases (4 failures each = 20 total in ONE shared SQLite bucket!)
      const aliases = [
        '100.64.95.10',
        '::ffff:100.64.95.10',
        '::FFFF:100.64.95.10',
        '0:0:0:0:0:ffff:100.64.95.10',
        '::ffff:6440:5f0a',
      ];
      for (let i = 0; i < 20; i++) {
        const res = await unixRequest(sock, {
          method: 'GET',
          path: `/hub/api/v1/onboard/sessions/nonexistent-${i}`,
          headers: {
            'x-forwarded-for': aliases[i % aliases.length]!,
            'x-t3-hub-enroll-ticket': 'bad-ticket',
          },
        });
        assert.equal(res.status, 401);
      }

      // 21st attempt from ANY alias hits 429 + Retry-After!
      const throttled = await unixRequest(sock, {
        method: 'GET',
        path: '/hub/api/v1/onboard/sessions/nonexistent-21',
        headers: {
          'x-forwarded-for': '::FFFF:100.64.95.10',
          'x-t3-hub-enroll-ticket': 'bad-ticket',
        },
      });
      assert.equal(throttled.status, 429);
      assert.ok(Number(throttled.headers['retry-after']) >= 1);

      // CRITICAL (no owner lockout DoS): distinct valid owner IP with valid ticket STILL gets 200!
      const ownerOk = await unixRequest(sock, {
        method: 'GET',
        path: `/hub/api/v1/onboard/sessions/${sessionId}`,
        headers: {
          'x-forwarded-for': ownerIp,
          'x-t3-hub-enroll-ticket': ticket,
        },
      });
      assert.equal(ownerOk.status, 200, 'Distinct valid owner IP MUST NOT be locked out by attacker IP flood');

      // IPv6 compressed + expanded share the same bucket too
      const v6Aliases = ['fd7a:115c:a1e0::1', 'fd7a:115c:a1e0:0:0:0:0:1'];
      for (let i = 0; i < 20; i++) {
        const r = await unixRequest(sock, {
          method: 'GET',
          path: `/hub/api/v1/onboard/sessions/v6-miss-${i}`,
          headers: {
            'x-forwarded-for': v6Aliases[i % 2]!,
            'x-t3-hub-enroll-ticket': 'bad',
          },
        });
        assert.equal(r.status, 401);
      }
      const v6Throttled = await unixRequest(sock, {
        method: 'GET',
        path: '/hub/api/v1/onboard/sessions/v6-miss-21',
        headers: {
          'x-forwarded-for': 'fd7a:115c:a1e0:0:0:0:0:1',
          'x-t3-hub-enroll-ticket': 'bad',
        },
      });
      assert.equal(v6Throttled.status, 429);

      // Verify SQLite persistence across HubServer restart!
      await server.close();
      server = new HubServer({ config, whois, t3Client: mockT3, nowFn: () => nowMs });
      sock = await server.listenUnix(config.socketPath);
      const afterRestart = await unixRequest(sock, {
        method: 'GET',
        path: '/hub/api/v1/onboard/sessions/after-restart',
        headers: {
          'x-forwarded-for': attackerIp,
          'x-t3-hub-enroll-ticket': 'bad',
        },
      });
      assert.equal(afterRestart.status, 429, 'SQLite rate limit MUST survive HubServer restart');

      // Verify bounded key cap eviction in auth_rate_limits
      for (let i = 0; i < 10; i++) {
        server.db.consumeAuthRateLimit(`test:flood:ip:${i}`, nowMs + i * 10, 60_000, 5, 5);
      }
      assert.ok(
        server.db.countAuthRateLimits() <= 5,
        `auth_rate_limits must stay bounded at cap (got ${server.db.countAuthRateLimits()})`,
      );
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('Probe 4 & Probe 5 (P1-1, P1-2): session.create preserves PENDING_APPROVAL & skips DENIED unless audited override; missingEnvIds respects policy_preset; device.link.approve|deny lock, state/freeze/env guards & validating dryRun', async () => {
    const tmpDir = makeTempDir('t3-hub-probe45-');
    const adminSock = path.join(tmpDir, 'admin.sock');
    const config = makeTestConfig(tmpDir, { adminSocketPath: adminSock });
    const whois = makeMockWhoIs({});
    const mockT3 = {
      async createPairingToken() {
        return {
          id: 'pl-p45',
          credential: 'cred-p45',
          expiresAt: new Date(Date.now() + 120_000).toISOString(),
        };
      },
      async revokePairingLink() {
        return { revoked: true };
      },
      async getAuthAccessSnapshot(): Promise<AuthAccessSnapshot> {
        return { clientSessions: [], pairingLinks: [], connectDevices: [] };
      },
    } as unknown as T3Client;

    const server = new HubServer({ config, whois, t3Client: mockT3 });
    try {
      await server.listenAdminUnix(adminSock);
      const coreEnv = await seedEnv(server.db, {
        id: 'env-p45-core',
        label: 'core-p45',
        primaryUrl: 'https://core-p45.example.ts.net',
        trustTier: 'core',
      });
      const wsEnv = await seedEnv(server.db, {
        id: 'env-p45-ws',
        label: 'ws-p45',
        primaryUrl: 'https://ws-p45.example.ts.net',
        trustTier: 'workstation',
      });
      const wsDeniedEnv = await seedEnv(server.db, {
        id: 'env-p45-denied',
        label: 'ws-p45-denied',
        primaryUrl: 'https://ws-p45-denied.example.ts.net',
        trustTier: 'workstation',
      });
      const wsPendingEnv = await seedEnv(server.db, {
        id: 'env-p45-pending',
        label: 'ws-p45-pending',
        primaryUrl: 'https://ws-p45-pending.example.ts.net',
        trustTier: 'workstation',
      });
      const wsRevokedEnv = await seedEnv(server.db, {
        id: 'env-p45-revoked',
        label: 'ws-p45-revoked',
        primaryUrl: 'https://ws-p45-revoked.example.ts.net',
        trustTier: 'workstation',
      });

      const coreOnlyDev = server.db.upsertDevice({
        id: 'cc11',
        label: 'CoreOnly-cc11',
        surface: 'desktop',
        defaultProfile: 'operate',
        policyPreset: 'core-only',
        fanoutMode: 'continuous',
      });
      const allDev = server.db.upsertDevice({
        id: 'dd22',
        label: 'AllEnrolled-dd22',
        surface: 'mobile',
        defaultProfile: 'operate',
        policyPreset: 'all-enrolled',
        fanoutMode: 'continuous',
      });
      server.db.upsertDeviceEnvLink({
        deviceId: allDev.id,
        envId: wsDeniedEnv.id,
        desiredProfile: 'none',
        state: 'DENIED',
        approvalStatus: 'denied',
      });
      server.db.upsertDeviceEnvLink({
        deviceId: allDev.id,
        envId: wsPendingEnv.id,
        desiredProfile: 'operate',
        state: 'PENDING_APPROVAL',
        approvalStatus: 'pending',
      });
      server.db.upsertDeviceEnvLink({
        deviceId: allDev.id,
        envId: wsRevokedEnv.id,
        desiredProfile: 'operate',
        state: 'REVOKED',
        approvalStatus: 'approved',
      });

      // P1-1: handleListDevices missingEnvIds respects policy_preset & excludes PENDING_APPROVAL/DENIED/REVOKED
      const listRes = await unixRequest(adminSock, {
        method: 'GET',
        path: '/hub/api/v1/devices',
      });
      assert.equal(listRes.status, 200);
      const cov = listRes.json?.['coverageMatrix'] as Array<Record<string, unknown>>;
      const coreCov = cov.find((c) => c['deviceId'] === coreOnlyDev.id);
      assert.deepEqual(
        coreCov?.['missingEnvIds'],
        [coreEnv.id],
        'core-only device missingEnvIds must only include core hosts',
      );
      const allCov = cov.find((c) => c['deviceId'] === allDev.id);
      assert.deepEqual(
        (allCov?.['missingEnvIds'] as string[]).sort(),
        [coreEnv.id, wsEnv.id].sort(),
        'missingEnvIds must exclude PENDING_APPROVAL, DENIED, and REVOKED links',
      );

      // P1-1: onboard.session.create(deviceId) preserves PENDING_APPROVAL & skips DENIED by default!
      const syncRes = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/onboard/sessions',
        body: {
          deviceId: allDev.id,
          policyPreset: 'manual',
          environmentIds: [wsEnv.id, wsPendingEnv.id, wsDeniedEnv.id],
        },
      });
      assert.equal(syncRes.status, 201);
      const syncHosts = (syncRes.json?.['hosts'] as Array<Record<string, unknown>>).map((h) => h['envId']);
      assert.ok(syncHosts.includes(wsEnv.id));
      assert.ok(syncHosts.includes(wsPendingEnv.id));
      assert.ok(!syncHosts.includes(wsDeniedEnv.id), 'DENIED link must NOT be resurrected without overrideDenied');
      assert.equal(
        server.db.getDeviceEnvLink(allDev.id, wsPendingEnv.id)?.state,
        'PENDING_APPROVAL',
        'PENDING_APPROVAL link must NEVER be auto-approved by session.create',
      );
      assert.equal(server.db.getDeviceEnvLink(allDev.id, wsDeniedEnv.id)?.state, 'DENIED');

      // Explicit audited overrideDenied: true resurrects DENIED link and writes audit entry
      const overrideRes = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/onboard/sessions',
        body: {
          deviceId: allDev.id,
          policyPreset: 'manual',
          environmentIds: [wsDeniedEnv.id],
          overrideDenied: true,
        },
      });
      assert.equal(overrideRes.status, 201);
      assert.equal(server.db.getDeviceEnvLink(allDev.id, wsDeniedEnv.id)?.state, 'PENDING_SYNC');
      const overrideAudit = server.db.listAuditLog({ limit: 20 }).find((a) => a.action === 'device.link.denied_override');
      assert.ok(overrideAudit, 'overrideDenied must record audited device.link.denied_override entry');

      // P1-2: device.link.approve cannot resurrect REVOKED, deny cannot overwrite LINKED; dryRun validates!
      server.db.upsertDeviceEnvLink({
        deviceId: allDev.id,
        envId: wsEnv.id,
        desiredProfile: 'operate',
        linkedProfile: 'operate',
        state: 'LINKED',
        approvalStatus: 'approved',
      });

      const approveRevoked = await unixRequest(adminSock, {
        method: 'POST',
        path: `/hub/api/v1/devices/${allDev.id}/links/${wsRevokedEnv.id}/approve`,
        body: {},
      });
      assert.equal(approveRevoked.status, 409);
      assert.equal(approveRevoked.json?.['error'], 'invalid_link_state');

      const approveRevokedDry = await unixRequest(adminSock, {
        method: 'POST',
        path: `/hub/api/v1/devices/${allDev.id}/links/${wsRevokedEnv.id}/approve`,
        body: { dryRun: true },
      });
      assert.equal(approveRevokedDry.status, 409);
      assert.equal(approveRevokedDry.json?.['error'], 'invalid_link_state');

      const denyLinked = await unixRequest(adminSock, {
        method: 'POST',
        path: `/hub/api/v1/devices/${allDev.id}/links/${wsEnv.id}/deny`,
        body: {},
      });
      assert.equal(denyLinked.status, 409);
      assert.equal(denyLinked.json?.['error'], 'invalid_link_state');

      const denyLinkedDry = await unixRequest(adminSock, {
        method: 'POST',
        path: `/hub/api/v1/devices/${allDev.id}/links/${wsEnv.id}/deny`,
        body: { dryRun: true },
      });
      assert.equal(denyLinkedDry.status, 409);
      assert.equal(denyLinkedDry.json?.['error'], 'invalid_link_state');

      // Approve rejected when deviceFanout frozen (both real and dryRun)
      server.db.setReconcileFrozen({
        deviceFanout: true,
        peerLinks: false,
        frozenAt: new Date().toISOString(),
        frozenBy: 'test',
      });
      const approveFrozen = await unixRequest(adminSock, {
        method: 'POST',
        path: `/hub/api/v1/devices/${allDev.id}/links/${wsPendingEnv.id}/approve`,
        body: { dryRun: true },
      });
      assert.equal(approveFrozen.status, 403);
      assert.equal(approveFrozen.json?.['error'], 'device_fanout_frozen');

      // Unfreeze, quarantine wsPendingEnv -> approve rejected with 409 env_not_eligible
      server.db.setReconcileFrozen({
        deviceFanout: false,
        peerLinks: false,
        frozenAt: null,
        frozenBy: null,
      });
      server.db.updateEnvironmentPolicy(wsPendingEnv.id, { status: 'quarantined' });
      const approveQuarantined = await unixRequest(adminSock, {
        method: 'POST',
        path: `/hub/api/v1/devices/${allDev.id}/links/${wsPendingEnv.id}/approve`,
        body: {},
      });
      assert.equal(approveQuarantined.status, 409);
      assert.equal(approveQuarantined.json?.['error'], 'env_not_eligible');
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('Probe 7 (P1-3): MeshReconciler re-checks peerLinks freeze mid-cycle and post-mint, revoking newly minted orphan link and aborting peerLinks.link', async () => {
    const tmpDir = makeTempDir('t3-hub-probe7-');
    const config = makeTestConfig(tmpDir);
    const whois = makeMockWhoIs({});

    let linkPeerCalls = 0;
    const revokedPairingLinks: string[] = [];
    let freezeOnFirstMint = true;

    let server!: HubServer;
    const mockT3 = {
      async probeWellKnown(url: string) {
        const label = url.includes('core-a') ? 'core-a' : url.includes('core-b') ? 'core-b' : 'core-c';
        return {
          environmentId: `t3-env-m-${label.slice(-1)}`,
          label,
          serverVersion: '0.1.16',
          orchestrationProtocolVersion: 2,
          platform: { os: 'linux' },
          capabilities: {},
        };
      },
      async getAuthSession(url: string) {
        const suffix = url.includes('core-a') ? 'a' : url.includes('core-b') ? 'b' : 'c';
        return {
          authenticated: true,
          sessionId: `hub-sid-env-m-${suffix}`,
          permissions: ['access:read', 'access:write'],
        };
      },
      async openRpcSession() {
        return {
          async getSettings() {
            return { linkedEnvironmentsEnabled: true };
          },
          async updateSettings() {
            return { ok: true };
          },
          async listPeerLinks() {
            return { links: [] };
          },
          async getAuthAccessSnapshot(): Promise<AuthAccessSnapshot> {
            return { clientSessions: [], pairingLinks: [], connectDevices: [] };
          },
          async linkPeer() {
            linkPeerCalls += 1;
            return { ok: true };
          },
          async unlinkPeer() {
            return { removed: true };
          },
          close() {},
        };
      },
      async getAuthAccessSnapshot(): Promise<AuthAccessSnapshot> {
        return { clientSessions: [], pairingLinks: [], connectDevices: [] };
      },
      async createPairingToken() {
        if (freezeOnFirstMint) {
          freezeOnFirstMint = false;
          // Simulate concurrent lockdown setting peerLinks freeze while createPairingToken is in flight!
          server.db.setReconcileFrozen({
            deviceFanout: true,
            peerLinks: true,
            frozenAt: new Date().toISOString(),
            frozenBy: 'concurrent-lockdown',
          });
        }
        return {
          id: 'pl-mesh-race-1',
          credential: 'cred-mesh-race-1',
          expiresAt: new Date(Date.now() + 120_000).toISOString(),
        };
      },
      async revokePairingLink(_url: string, _auth: unknown, linkId: string) {
        revokedPairingLinks.push(linkId);
        return { revoked: true };
      },
    } as unknown as T3Client;

    server = new HubServer({
      config,
      whois,
      t3Client: mockT3,
      dnsLookup: async () => [{ address: '100.64.97.10', family: 4 }],
      pingFetchFn: async () => ({ ok: true, status: 200, latencyMs: 1 }),
    });
    try {
      await seedEnv(server.db, {
        id: 'env-m-a',
        label: 'core-a',
        primaryUrl: 'https://core-a.example.ts.net',
        trustTier: 'core',
      });
      await seedEnv(server.db, {
        id: 'env-m-b',
        label: 'core-b',
        primaryUrl: 'https://core-b.example.ts.net',
        trustTier: 'core',
      });
      await seedEnv(server.db, {
        id: 'env-m-c',
        label: 'core-c',
        primaryUrl: 'https://core-c.example.ts.net',
        trustTier: 'core',
      });

      await server.reconciler.reconcileNow({ actor: 'test-probe7' });
      assert.equal(linkPeerCalls, 0, 'peerLinks.link MUST NOT be called after mid-mint peerLinks freeze');
      assert.deepEqual(
        revokedPairingLinks,
        ['pl-mesh-race-1'],
        'Orphan pairing link minted before post-mint freeze check MUST be revoked immediately',
      );
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('Probe 8 (P1-4): continuous fan-out triggers on 2-step Lane-1 promotion, observe_only -> active, active trust_tier upgrade (with agent PENDING_APPROVAL), and persistent worker join', async () => {
    const tmpDir = makeTempDir('t3-hub-probe8-');
    const adminSock = path.join(tmpDir, 'admin.sock');
    const config = makeTestConfig(tmpDir, { adminSocketPath: adminSock });
    const workerIp = '100.64.98.50';
    const whois = makeMockWhoIs({
      [workerIp]: {
        peerIp: workerIp,
        nodeStableId: 'node-worker-p8',
        nodeName: 'worker-p8.example.ts.net',
        nodeTags: ['tag:t3-worker'],
        userLogin: null,
        capMap: {},
      },
    });

    const mockT3 = {
      async probeWellKnown() {
        return {
          environmentId: 't3-env-worker-p8',
          label: 'worker-p8',
          serverVersion: '0.1.16',
          orchestrationProtocolVersion: 2,
          platform: { os: 'linux' },
          capabilities: {},
        };
      },
      async exchangeBootstrap() {
        return {
          accessToken: 'tok-worker-p8',
          sessionId: 'hub-sid-worker-p8',
          tokenExpiresAt: new Date(Date.now() + 86_400_000).toISOString(),
          renewalWindowExpiresAt: new Date(Date.now() + 25 * 86_400_000).toISOString(),
        };
      },
      async getAuthSession() {
        return { authenticated: true, sessionId: 'hub-sid-worker-p8', scopes: ['orchestration:read'] };
      },
      async getAuthAccessSnapshot(): Promise<AuthAccessSnapshot> {
        return { clientSessions: [], pairingLinks: [], connectDevices: [] };
      },
    } as unknown as T3Client;

    const server = new HubServer({
      config,
      whois,
      t3Client: mockT3,
      dnsLookup: async () => [{ address: workerIp, family: 4 }],
      workerUrlResolver: () => 'https://worker-p8.example.ts.net',
    });
    try {
      const sock = await server.listenUnix(config.socketPath);
      await server.listenAdminUnix(adminSock);

      // Update policy so desktop matches core + workstation + worker AND workers consent to clients
      // for testing persistent worker join continuous fan-out hook!
      const initPolRes = await unixRequest(adminSock, { path: '/hub/api/v1/mesh/policy' });
      const initPolDoc = initPolRes.json?.['canonical'] as Record<string, unknown>;
      const defs = initPolDoc['defaults'] as Record<string, Record<string, unknown>>;
      defs['environment']!['clientConsent'] = { allowClients: true, defaultMaxProfile: 'operate' };
      const surfs = defs['clientDevice']!['surfaces'] as Record<string, Record<string, unknown>>;
      surfs['desktop']!['targets'] = {
        match: ['tier:core', 'tier:workstation', 'tier:worker'],
        exclude: ['kind:ephemeral'],
      };
      const applyP8 = await unixRequest(adminSock, {
        method: 'PUT',
        path: '/hub/api/v1/mesh/policy',
        body: {
          rawSource: JSON.stringify(initPolDoc, null, 2),
          expectedEtag: String(initPolRes.json?.['etag']),
          summary: 'allow worker client consent for probe 8',
        },
      });
      assert.equal(applyP8.status, 200);

      const dev = server.db.upsertDevice({
        id: 'f888',
        label: 'Continuous Mac-f888',
        surface: 'desktop',
        defaultProfile: 'operate',
        policyPreset: 'all-enrolled',
        fanoutMode: 'continuous',
      });
      const coreOnlyDev = server.db.upsertDevice({
        id: 'f999',
        label: 'CoreOnly Mac-f999',
        surface: 'desktop',
        defaultProfile: 'operate',
        policyPreset: 'core-only',
        fanoutMode: 'continuous',
      });

      // 1. 2-step Lane-1 promotion: quarantined -> observe_only -> active
      const twoStep = await seedEnv(server.db, {
        id: 'env-p8-2step',
        label: 'ws-2step',
        primaryUrl: 'https://ws-2step.example.ts.net',
        trustTier: 'workstation',
        status: 'quarantined',
        quarantineReason: 'lane1_pending',
      });
      await server.core.execute(
        'env.update',
        { kind: 'local-admin', id: 'local-admin' },
        { id: twoStep.id, status: 'observe_only' },
      );
      assert.equal(server.db.getDeviceEnvLink(dev.id, twoStep.id), null);
      await server.core.execute(
        'env.update',
        { kind: 'local-admin', id: 'local-admin' },
        { id: twoStep.id, status: 'active' },
      );
      assert.equal(server.db.getDeviceEnvLink(dev.id, twoStep.id)?.state, 'PENDING_SYNC');

      // 2. Policy v1A P0-1: Agent-token upward trust_tier promotion (sandbox -> workstation) is strictly BLOCKED (403);
      //    owner upgrade (sandbox -> workstation -> core) triggers PENDING_SYNC for matching continuous devices!
      const tierUpgrade = await seedEnv(server.db, {
        id: 'env-p8-tier',
        label: 'sb-upgrade',
        primaryUrl: 'https://sb-upgrade.example.ts.net',
        trustTier: 'sandbox',
        status: 'active',
      });
      assert.equal(server.db.getDeviceEnvLink(dev.id, tierUpgrade.id), null);
      assert.equal(server.db.getDeviceEnvLink(coreOnlyDev.id, tierUpgrade.id), null);
      await assert.rejects(
        () =>
          server.core.execute(
            'env.update',
            { kind: 'agent-token', id: 'token:bot', scopes: ['env:write'] },
            { id: tierUpgrade.id, trustTier: 'workstation' },
          ),
        (err: unknown) =>
          Boolean(
            err &&
              typeof err === 'object' &&
              (err as { code?: string }).code === 'trust_tier_promotion_requires_owner_auth',
          ),
      );
      assert.equal(server.db.getDeviceEnvLink(dev.id, tierUpgrade.id), null);
      await server.core.execute(
        'env.update',
        { kind: 'local-admin', id: 'local-admin' },
        { id: tierUpgrade.id, trustTier: 'workstation' },
      );
      assert.equal(server.db.getDeviceEnvLink(dev.id, tierUpgrade.id)?.state, 'PENDING_SYNC');
      await server.core.execute(
        'env.update',
        { kind: 'local-admin', id: 'local-admin' },
        { id: tierUpgrade.id, trustTier: 'core' },
      );
      assert.equal(
        server.db.getDeviceEnvLink(coreOnlyDev.id, tierUpgrade.id)?.state,
        'PENDING_SYNC',
        'Owner-initiated trust_tier upgrade to core must queue PENDING_SYNC for core-only continuous device',
      );

      // 3. Persistent worker join as active triggers continuous fan-out for eligible devices!
      const mintTok = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/workers/tokens',
        body: {
          allowedTag: 'tag:t3-worker',
          trustTier: 'worker',
          lifecycle: 'persistent',
        },
      });
      assert.equal(mintTok.status, 201);
      const joinToken = String(mintTok.json?.['token']);

      const joinRes = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/workers/join',
        headers: {
          'x-forwarded-for': workerIp,
        },
        body: {
          joinToken,
          pairingCode: 'worker-bootstrap-code',
          label: 'worker-p8',
        },
      });
      assert.equal(joinRes.status, 201);
      const joinedEnvId = String((joinRes.json?.['environment'] as Record<string, unknown>)['id']);
      assert.equal(
        server.db.getDeviceEnvLink(dev.id, joinedEnvId)?.state,
        'PENDING_SYNC',
        'Persistent worker joining as active must queue PENDING_SYNC for continuous devices matching worker tier',
      );
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('Probe 10 (P1-5): rejects cross-site Sec-Fetch-Site without Origin, rejects duplicate X-T3-Hub-Enroll-Ticket raw headers, rate-limits /claim, and reuses 3s snapshot cache', async () => {
    const tmpDir = makeTempDir('t3-hub-probe10-');
    const adminSock = path.join(tmpDir, 'admin.sock');
    const config = makeTestConfig(tmpDir, { adminSocketPath: adminSock });
    const ownerIp = '100.64.99.10';
    const whois = makeMockWhoIs({
      [ownerIp]: {
        peerIp: ownerIp,
        nodeStableId: 'node-p10',
        nodeName: 'p10.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
    });

    let snapshotCalls = 0;
    const mockT3 = {
      async createPairingToken() {
        return {
          id: 'pl-p10',
          credential: 'cred-p10',
          expiresAt: new Date(Date.now() + 120_000).toISOString(),
        };
      },
      async revokePairingLink() {
        return { revoked: true };
      },
      async getAuthAccessSnapshot(): Promise<AuthAccessSnapshot> {
        snapshotCalls += 1;
        return { clientSessions: [], pairingLinks: [], connectDevices: [] };
      },
    } as unknown as T3Client;

    let nowMs = Date.now();
    const server = new HubServer({ config, whois, t3Client: mockT3, nowFn: () => nowMs });
    try {
      const sock = await server.listenUnix(config.socketPath);
      await server.listenAdminUnix(adminSock);
      const env1 = await seedEnv(server.db, {
        id: 'env-p10-1',
        label: 'ws-p10',
        primaryUrl: 'https://ws-p10.example.ts.net',
        trustTier: 'workstation',
      });

      const created = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/onboard/sessions',
        body: { label: 'Probe10 Mac', surface: 'desktop', scopeProfile: 'operate' },
      });
      assert.equal(created.status, 201);
      const { sessionId, ticket } = parseEnrollUrl(String(created.json?.['enrollUrl']));
      const deviceId = String((created.json?.['device'] as Record<string, unknown>)['id']);

      // 1. Sec-Fetch-Site: cross-site WITHOUT Origin on /claim and /mint-host -> 403 csrf_check_failed!
      for (const reqSpec of [
        { path: `/hub/api/v1/onboard/sessions/${sessionId}/claim`, body: {} },
        { path: `/hub/api/v1/onboard/sessions/${sessionId}/mint-host`, body: { envId: env1.id } },
      ]) {
        const res = await unixRequest(sock, {
          method: 'POST',
          path: reqSpec.path,
          headers: {
            'x-forwarded-for': ownerIp,
            'x-t3-hub-enroll-ticket': ticket,
            'sec-fetch-site': 'cross-site',
          },
          body: reqSpec.body,
        });
        assert.equal(res.status, 403);
        assert.equal(res.json?.['error'], 'csrf_check_failed');
        assert.equal(res.json?.['reason'], 'invalid_sec_fetch_site');
      }

      // 2. Duplicate X-T3-Hub-Enroll-Ticket raw headers -> 400 duplicate_enroll_ticket_header!
      const rawDupStatus = await new Promise<{ status: number; body: string }>((resolve, reject) => {
        const client = net.createConnection(sock, () => {
          client.write(
            `GET /hub/api/v1/onboard/sessions/${sessionId} HTTP/1.1\r\n` +
              `Host: localhost\r\n` +
              `X-Forwarded-For: ${ownerIp}\r\n` +
              `X-T3-Hub-Enroll-Ticket: ${ticket}\r\n` +
              `x-t3-hub-enroll-ticket: ${ticket}\r\n` +
              `Connection: close\r\n\r\n`,
          );
        });
        let raw = '';
        client.setEncoding('utf8');
        client.on('data', (chunk) => {
          raw += chunk;
        });
        client.on('end', () => {
          const [head, body = ''] = raw.split('\r\n\r\n');
          const status = Number.parseInt(head?.split(' ')[1] ?? '0', 10);
          resolve({ status, body });
        });
        client.on('error', reject);
      });
      assert.equal(rawDupStatus.status, 400);
      assert.match(rawDupStatus.body, /duplicate_enroll_ticket_header/);

      // 3. Mark link LINKED so /claim is a no-op -> verify 3s snapshot cache prevents upstream amplification AND 11th /claim hits 429!
      server.db.upsertDeviceEnvLink({
        deviceId,
        envId: env1.id,
        desiredProfile: 'operate',
        linkedProfile: 'operate',
        state: 'LINKED',
        approvalStatus: 'approved',
      });
      snapshotCalls = 0;
      for (let i = 0; i < 10; i++) {
        const cRes = await unixRequest(sock, {
          method: 'POST',
          path: `/hub/api/v1/onboard/sessions/${sessionId}/claim`,
          headers: {
            'x-forwarded-for': ownerIp,
            'x-t3-hub-enroll-ticket': ticket,
            'sec-fetch-site': 'same-origin',
          },
          body: {},
        });
        assert.equal(cRes.status, 200);
      }
      assert.equal(
        snapshotCalls,
        1,
        'Repeated /claim calls within 3s must reuse poll snapshot cache instead of amplifying upstream calls',
      );
      const claimRateLimited = await unixRequest(sock, {
        method: 'POST',
        path: `/hub/api/v1/onboard/sessions/${sessionId}/claim`,
        headers: {
          'x-forwarded-for': ownerIp,
          'x-t3-hub-enroll-ticket': ticket,
          'sec-fetch-site': 'same-origin',
        },
        body: {},
      });
      assert.equal(claimRateLimited.status, 429);
      assert.ok(Number(claimRateLimited.headers['retry-after']) >= 1);
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('Probe 11 & P1-6/P1-7/P2-5: static UI & CSP hardening assertions for enroll.js, app.js, index.html, CSS, and form-action headers', async () => {
    const enrollJs = fs.readFileSync(path.join(REPO_ROOT, 'src', 'ui', 'enroll.js'), 'utf8');
    const enrollCss = fs.readFileSync(path.join(REPO_ROOT, 'src', 'ui', 'enroll.css'), 'utf8');
    const appJs = fs.readFileSync(path.join(REPO_ROOT, 'src', 'ui', 'app.js'), 'utf8');
    const appCss = fs.readFileSync(path.join(REPO_ROOT, 'src', 'ui', 'app.css'), 'utf8');
    const indexHtml = fs.readFileSync(path.join(REPO_ROOT, 'src', 'ui', 'index.html'), 'utf8');

    // P1-6 enroll.js assertions
    assert.match(enrollJs, /mobileNitroDeepLink/, 'enroll.js must use mobileNitroDeepLink for mobile surface');
    assert.match(enrollJs, /pollInFlight/, 'enroll.js must serialize polls with pollInFlight guard');
    assert.match(enrollJs, /scheduleNextPoll/, 'enroll.js must use setTimeout-based polling');
    assert.match(enrollJs, /computeRenderSignature/, 'enroll.js must skip DOM replacement when rendered state unchanged');
    assert.match(enrollJs, /Math\.max\(hostAttempts, mintedAttempts\)/, 'enroll.js must compute effective attempts from both host and minted');
    assert.match(enrollJs, /parseRetryAfterSeconds/, 'enroll.js must parse Retry-After header');
    assert.match(enrollJs, /err\.status === 429/, 'enroll.js must back off on 429 instead of fatally wiping UI');
    assert.match(enrollJs, /device_fanout_frozen/, 'enroll.js must treat device_fanout_frozen as fatal');
    assert.match(enrollJs, /session_or_device_revoked/, 'enroll.js must treat session_or_device_revoked as fatal');
    assert.match(enrollJs, /isSafeExternalHref/, 'enroll.js must enforce https:/t3code: URL scheme allowlist');
    assert.match(enrollJs, /aria-pressed/, 'enroll.js must set aria-pressed on route pills');
    assert.match(enrollJs, /copyTextWithFallback/, 'enroll.js must provide clipboard fallback + Copied feedback');

    // P1-7 app.js assertions
    assert.match(appJs, /function clearActiveEnrollSessionUi\(/, 'app.js must define clearActiveEnrollSessionUi');
    assert.match(appJs, /clearSensitiveState[\s\S]*clearActiveEnrollSessionUi/, 'clearSensitiveState must clear enroll session UI');
    assert.match(appJs, /state\.activeTab === 'devices' && tabName !== 'devices'[\s\S]*clearActiveEnrollSessionUi/, 'switchTab leaving Devices must clear enroll session UI');
    assert.match(appJs, /btn-enroll-close-session/, 'app.js QR card must include Close/Dismiss button');
    assert.match(appJs, /sessionRes\.surface === 'desktop'/, 'Desktop Launch-All must render strictly for desktop surface');
    assert.match(appJs, /enroll-mobile-bind-warning/, 'mobile sessions must warn about desktop node binding');
    assert.match(appJs, /activeEnrollLaunchToken/, 'app.js sequential launcher must be cancellable via token');
    assert.match(appJs, /isSafePairingHref/, 'app.js must enforce https:/t3code: allowlist');
    assert.match(appJs, /onboardDefaultPolicy/, 'computePreviewMatchedHosts must read onboardDefaultPolicy');
    assert.match(appJs, /syncOnboardPickerLockState/, 'app.js must lock host picker when preset !== manual');

    // P2-5 a11y + responsive + touch target assertions
    assert.match(indexHtml, /id="devices-freeze-banner"[^>]*role="alert"/);
    assert.match(indexHtml, /id="devices-pending-approvals-banner"[^>]*role="region"/);
    assert.match(appCss, /@media \(max-width: 720px\)[\s\S]*\.enroll-session-grid/);
    assert.match(enrollCss, /\.route-pill\s*\{[\s\S]*min-height:\s*44px/);
    assert.match(enrollCss, /\.btn-sm\s*\{[\s\S]*min-height:\s*44px/);

    // Verify CSP form-action headers on live HTTP responses (/hub and /hub/enroll)
    const tmpDir = makeTempDir('t3-hub-csp-');
    const config = makeTestConfig(tmpDir);
    const ownerIp = '100.64.97.10';
    const whois = makeMockWhoIs({
      [ownerIp]: {
        peerIp: ownerIp,
        nodeStableId: 'node-csp',
        nodeName: 'csp.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
    });
    const server = new HubServer({ config, whois });
    try {
      const sock = await server.listenUnix(config.socketPath);
      const hubRes = await unixRequest(sock, {
        method: 'GET',
        path: '/hub',
        headers: { 'x-forwarded-for': ownerIp },
      });
      assert.equal(hubRes.status, 200);
      assert.match(String(hubRes.headers['content-security-policy'] ?? ''), /form-action 'self'/);

      const enrollRes = await unixRequest(sock, {
        method: 'GET',
        path: '/hub/enroll',
        headers: { 'x-forwarded-for': ownerIp },
      });
      assert.equal(enrollRes.status, 200);
      assert.match(String(enrollRes.headers['content-security-policy'] ?? ''), /form-action 'none'/);
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('P2-1, P2-2, P2-3, P2-4: mesh.unfreeze --dry-run booleans, schema v22 index & retention sweep, 0-host rejection, and CLI flags (--out-file 0600, --no-require-approval-for-core, selective unfreeze)', async () => {
    const tmpDir = makeTempDir('t3-hub-p2-');
    const adminSock = path.join(tmpDir, 'admin.sock');
    const config = makeTestConfig(tmpDir, { adminSocketPath: adminSock });
    const whois = makeMockWhoIs({});
    const mockT3 = {
      async getAuthAccessSnapshot(): Promise<AuthAccessSnapshot> {
        return { clientSessions: [], pairingLinks: [], connectDevices: [] };
      },
    } as unknown as T3Client;

    const server = new HubServer({ config, whois, t3Client: mockT3 });
    try {
      await server.listenAdminUnix(adminSock);

      // P2-2: Schema >= v22 AND idx_onboard_sessions_expiry exists!
      assert.ok(CURRENT_SCHEMA_VERSION >= 22);
      const inspectDb = new DatabaseSync(config.dbPath);
      try {
        const idxRow = inspectDb
          .prepare("SELECT name FROM sqlite_master WHERE type = 'index' AND name = 'idx_onboard_sessions_expiry'")
          .get() as { name?: string } | undefined;
        assert.equal(idxRow?.name, 'idx_onboard_sessions_expiry');
      } finally {
        inspectDb.close();
      }

      // P2-3: 0-host onboard.session.create MUST be rejected with 400 no_target_environments
      const zeroHost = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/onboard/sessions',
        body: { label: 'Zero Host Phone', surface: 'mobile' },
      });
      assert.equal(zeroHost.status, 400);
      assert.equal(zeroHost.json?.['error'], 'no_target_environments');

      // P2-1: mesh.unfreeze --dry-run reports accurate non-inverted booleans!
      server.db.setReconcileFrozen({
        deviceFanout: true,
        peerLinks: true,
        frozenAt: new Date().toISOString(),
        frozenBy: 'test',
      });
      const dryPartial = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/mesh/unfreeze',
        body: { deviceFanout: true, peerLinks: false, dryRun: true },
      });
      assert.equal(dryPartial.status, 200);
      const changes = (dryPartial.json?.['plan'] as Record<string, unknown>)['changes'] as Record<string, unknown>;
      assert.equal(changes['deviceFanout'], false, 'deviceFanout: true means unfreeze -> resulting frozen state false');
      assert.equal(changes['peerLinks'], true, 'peerLinks: false means keep current frozen state (true)');

      // P2-4 CLI: selective mesh unfreeze --device-fanout --no-peer-links
      const cliPartialUnfreeze = await runBin(BIN_T3_HUB, [
        '--socket',
        adminSock,
        'mesh',
        'unfreeze',
        '--device-fanout',
        '--no-peer-links',
        '--json',
      ]);
      assert.equal(cliPartialUnfreeze.code, 0, cliPartialUnfreeze.stderr);
      const unfreezeJson = JSON.parse(cliPartialUnfreeze.stdout) as { frozen: { deviceFanout: boolean; peerLinks: boolean } };
      assert.equal(unfreezeJson.frozen.deviceFanout, false);
      assert.equal(unfreezeJson.frozen.peerLinks, true);

      // P2-4 CLI: onboard policy set --no-require-approval-for-core + invalid JSON error
      const polSetTrue = await runBin(BIN_T3_HUB, [
        '--socket',
        adminSock,
        'onboard',
        'policy',
        'set',
        '--require-approval-for-core',
        '--json',
      ]);
      assert.equal(polSetTrue.code, 0, polSetTrue.stderr);
      assert.equal(server.db.getOnboardDefaultPolicy().requireApprovalForCore, true);

      const polSetFalse = await runBin(BIN_T3_HUB, [
        '--socket',
        adminSock,
        'onboard',
        'policy',
        'set',
        '--no-require-approval-for-core',
        '--json',
      ]);
      assert.equal(polSetFalse.code, 0, polSetFalse.stderr);
      assert.equal(server.db.getOnboardDefaultPolicy().requireApprovalForCore, false);

      const badPolicyFile = path.join(tmpDir, 'bad-policy.json');
      fs.writeFileSync(badPolicyFile, '{not-valid-json');
      const polBadJson = await runBin(BIN_T3_HUB, [
        '--socket',
        adminSock,
        'onboard',
        'policy',
        'set',
        '--policy-file',
        badPolicyFile,
        '--json',
      ]);
      assert.equal(polBadJson.code, 2);
      assert.match(polBadJson.stderr + polBadJson.stdout, /invalid_json/i);

      // P2-4 CLI: onboard session create --out-file writes 0600 file and strips enrollUrl from stdout
      await seedEnv(server.db, {
        id: 'env-p2-cli',
        label: 'ws-p2-cli',
        primaryUrl: 'https://ws-p2-cli.example.ts.net',
        trustTier: 'workstation',
      });
      const outPath = path.join(tmpDir, 'enroll-url.txt');
      const cliOutFile = await runBin(BIN_T3_HUB, [
        '--socket',
        adminSock,
        'onboard',
        'session',
        'create',
        '--label',
        'OutFile Phone',
        '--out-file',
        outPath,
        '--json',
      ]);
      assert.equal(cliOutFile.code, 0, cliOutFile.stderr);
      const outJson = JSON.parse(cliOutFile.stdout) as Record<string, unknown>;
      assert.equal(outJson['enrollUrl'], undefined, 'stdout must strip enrollUrl when --out-file used');
      assert.equal(outJson['enrollUrlWrittenTo'], outPath);
      const stat = fs.statSync(outPath);
      assert.equal(stat.mode & 0o777, 0o600, '--out-file must be mode 0600');
      assert.match(fs.readFileSync(outPath, 'utf8'), /\/hub\/enroll\?s=.*#t=/);

      // P2-4 CLI: device coverage --table displays PAIRED and MISSING columns
      const covTable = await runBin(BIN_T3_HUB, [
        '--socket',
        adminSock,
        'device',
        'coverage',
        '--table',
      ]);
      assert.equal(covTable.code, 0, covTable.stderr);
      assert.match(covTable.stdout, /PAIRED/);
      assert.match(covTable.stdout, /MISSING/);

      // P2-2: runRetentionSweep prunes expired & revoked onboard_sessions
      const activeSid = String(outJson['sessionId']);
      const expiredDev = server.db.upsertDevice({
        id: 'e123',
        label: 'Sweep Dev-e123',
        surface: 'mobile',
        defaultProfile: 'operate',
      });
      const pastIso = new Date(Date.now() - 60_000).toISOString();
      const futureIso = new Date(Date.now() + 300_000).toISOString();
      server.db.insertOnboardSession({
        id: 'sess-expired-sweep',
        deviceId: expiredDev.id,
        ticketHash: sha256Hex('exp'),
        scopeProfile: 'operate',
        surface: 'mobile',
        mode: 'jit',
        createdBy: 'owner',
        expiresAt: pastIso,
      });
      server.db.insertOnboardSession({
        id: 'sess-revoked-sweep',
        deviceId: expiredDev.id,
        ticketHash: sha256Hex('rev'),
        scopeProfile: 'operate',
        surface: 'mobile',
        mode: 'jit',
        createdBy: 'owner',
        expiresAt: futureIso,
      });
      server.db.revokeOnboardSession('sess-revoked-sweep');

      const sweep = server.db.runRetentionSweep();
      assert.equal(sweep.prunedOnboardSessions, 2);
      assert.equal(server.db.getOnboardSessionById('sess-expired-sweep'), null);
      assert.equal(server.db.getOnboardSessionById('sess-revoked-sweep'), null);
      assert.ok(server.db.getOnboardSessionById(activeSid), 'Active unrevoked session must remain');
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
