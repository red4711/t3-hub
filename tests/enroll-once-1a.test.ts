import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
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
      assert.equal(CURRENT_SCHEMA_VERSION, 22);
      assert.equal(db1.getSchemaVersion(), 22);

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
      assert.equal(db2.getSchemaVersion(), 22);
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
      assert.equal(dbFrom21.getSchemaVersion(), 22);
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

      // Owner denies -> transitions to DENIED
      const denyRes = await unixRequest(adminSock, {
        method: 'POST',
        path: `/hub/api/v1/devices/${ownerDev.id}/links/${pendingEnv.id}/deny`,
        body: {},
      });
      assert.equal(denyRes.status, 200);
      assert.equal(server.db.getDeviceEnvLink(ownerDev.id, pendingEnv.id)?.state, 'DENIED');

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

      const revokeCli = await runBin(BIN_T3_HUB, [
        '--socket',
        adminSock,
        'onboard',
        'session',
        'revoke',
        created.sessionId,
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
});
