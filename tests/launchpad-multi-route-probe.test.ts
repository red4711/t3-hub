import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';
import { CURRENT_SCHEMA_VERSION, HubDatabase, type TrustTier } from '../src/db.ts';
import { PROBE_STALE_THRESHOLD_MS } from '../src/routes/onboard.ts';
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
    status?: 'active' | 'quarantined' | 'observe_only' | 'decommissioning';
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
    lifecycle: 'persistent',
    trustTier: opts.trustTier,
    meshEnabled: (opts.status ?? 'active') === 'active',
    status: opts.status ?? 'active',
    serverVersion: '0.1.17',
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

describe('Launchpad Multi-Route + Already-Paired Probe & Guidance', () => {
  it('1. Migrates schema v22 -> v23 idempotently with device_route_links, onboard_session_routes, and issued_sessions.endpoint_id', () => {
    const tmpDir = makeTempDir('t3-hub-v23-mig-');
    const dbPath = path.join(tmpDir, 'hub-v22.db');
    const masterKey = crypto.randomBytes(32);

    try {
      // Simulate pre-v23 database without endpoint_id on issued_sessions
      const raw = new DatabaseSync(dbPath);
      raw.exec(`
        CREATE TABLE devices (
          id TEXT PRIMARY KEY,
          label TEXT UNIQUE NOT NULL,
          surface TEXT NOT NULL,
          default_profile TEXT NOT NULL,
          policy_preset TEXT NOT NULL DEFAULT 'all-enrolled',
          fanout_mode TEXT NOT NULL DEFAULT 'continuous',
          enrolled_by_kind TEXT NOT NULL DEFAULT 'owner',
          revoked_at TEXT,
          created_at TEXT NOT NULL
        );
        CREATE TABLE environments (
          id TEXT PRIMARY KEY,
          environment_id TEXT UNIQUE NOT NULL,
          label TEXT UNIQUE NOT NULL,
          primary_url TEXT NOT NULL,
          alternate_urls_json TEXT NOT NULL DEFAULT '[]',
          transport_class TEXT NOT NULL DEFAULT 'tailnet',
          egress_zones_json TEXT NOT NULL DEFAULT '["tailnet"]',
          tailscale_stable_id TEXT,
          os TEXT,
          server_version TEXT,
          orchestration_proto INTEGER,
          always_on INTEGER,
          lifecycle TEXT NOT NULL DEFAULT 'persistent',
          reap_after_minutes INTEGER,
          trust_tier TEXT NOT NULL DEFAULT 'core',
          mesh_enabled INTEGER NOT NULL DEFAULT 1,
          status TEXT NOT NULL DEFAULT 'active',
          quarantine_reason TEXT,
          pre_reauth_status TEXT,
          pre_reauth_quarantine_reason TEXT,
          linked_env_enabled INTEGER,
          capabilities_json TEXT NOT NULL DEFAULT '{}',
          hub_scopes_json TEXT NOT NULL DEFAULT '[]',
          dpop_thumbprint TEXT NOT NULL,
          dpop_session_id TEXT,
          dpop_private_jwk_enc BLOB NOT NULL,
          dpop_access_token_enc BLOB NOT NULL,
          dpop_token_expires_at TEXT NOT NULL,
          dpop_window_expires_at TEXT NOT NULL,
          online INTEGER NOT NULL DEFAULT 1,
          offline_since_at TEXT,
          last_seen_at TEXT,
          last_error TEXT,
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL
        );
        CREATE TABLE issued_sessions (
          env_id TEXT NOT NULL,
          session_id TEXT NOT NULL,
          kind TEXT NOT NULL,
          device_id TEXT,
          source_env_id TEXT,
          created_at TEXT NOT NULL,
          revoked_at TEXT,
          PRIMARY KEY (env_id, session_id)
        );
        INSERT INTO devices (id, label, surface, default_profile, policy_preset, fanout_mode, enrolled_by_kind, created_at)
        VALUES ('aa22', 'Phone-aa22', 'mobile', 'operate', 'all-enrolled', 'continuous', 'owner', '2026-12-01T00:00:00.000Z');
        PRAGMA user_version = 22;
      `);
      raw.close();

      const db = new HubDatabase(dbPath, masterKey);
      assert.ok(CURRENT_SCHEMA_VERSION >= 23);
      assert.equal(db.getSchemaVersion(), CURRENT_SCHEMA_VERSION);
      assert.equal(db.getDeviceById('aa22')?.policy_preset, 'all-enrolled');

      // Verify new tables & column exist
      const cols = db.db
        .prepare('PRAGMA table_info(issued_sessions)')
        .all() as unknown as Array<{ name: string }>;
      assert.ok(cols.some((c) => c.name === 'endpoint_id'));

      const tables = db.db
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
        .all() as unknown as Array<{ name: string }>;
      const tableNames = new Set(tables.map((t) => t.name));
      assert.ok(tableNames.has('device_route_links'));
      assert.ok(tableNames.has('onboard_session_routes'));
      db.close();

      // Reopen idempotently
      const db2 = new HubDatabase(dbPath, masterKey);
      assert.equal(db2.getSchemaVersion(), CURRENT_SCHEMA_VERSION);
      db2.close();
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('2. Linh dead-end regression: pairing route 1 keeps route 2 available for add-route, tracks per-route state & attempts, and blocks unapproved pending routes', async () => {
    const tmpDir = makeTempDir('t3-hub-multiroute-lp-');
    const adminSock = path.join(tmpDir, 'admin.sock');
    const config = makeTestConfig(tmpDir, { adminSocketPath: adminSock });
    const phoneIp = '100.64.91.10';
    const whois = makeMockWhoIs({
      [phoneIp]: {
        peerIp: phoneIp,
        nodeStableId: 'node-linh-phone',
        nodeName: 'linh-iphone.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
    });

    let nowMs = Date.parse('2026-12-29T20:00:00.000Z');
    const liveSessionsByUrl = new Map<string, Array<Record<string, unknown>>>();
    const activePairingLinksByUrl = new Map<string, Array<Record<string, unknown>>>();
    const createdTokens: Array<{ baseUrl: string; id: string; label?: string }> = [];
    const revokedTokens: Array<{ baseUrl: string; id: string }> = [];
    let seq = 0;

    const mockT3 = {
      async createPairingToken(baseUrl: string, _auth: unknown, body: { label?: string }) {
        seq += 1;
        const id = `pl-mr-${seq}`;
        createdTokens.push({ baseUrl, id, label: body.label });
        const list = activePairingLinksByUrl.get(baseUrl) ?? [];
        list.push({ id, label: body.label });
        activePairingLinksByUrl.set(baseUrl, list);
        return {
          id,
          credential: `cred-mr-${seq}`,
          label: body.label,
          expiresAt: new Date(nowMs + 120_000).toISOString(),
        };
      },
      async revokePairingLink(baseUrl: string, _auth: unknown, pairingLinkId: string) {
        revokedTokens.push({ baseUrl, id: pairingLinkId });
        const list = (activePairingLinksByUrl.get(baseUrl) ?? []).filter(
          (p) => p['id'] !== pairingLinkId,
        );
        activePairingLinksByUrl.set(baseUrl, list);
        return { revoked: true };
      },
      async getAuthAccessSnapshot(baseUrl: string): Promise<AuthAccessSnapshot> {
        return {
          clientSessions: liveSessionsByUrl.get(baseUrl) ?? [],
          pairingLinks: activePairingLinksByUrl.get(baseUrl) ?? [],
          connectDevices: [],
        };
      },
    } as unknown as T3Client;

    const server = new HubServer({ config, whois, t3Client: mockT3 });
    // Inject deterministic clock into onboardRoutes
    (server.onboardRoutes as unknown as { nowFn: () => number }).nowFn = () => nowMs;

    try {
      const sock = await server.listenUnix(config.socketPath);
      await server.listenAdminUnix(adminSock);

      const homelab = await seedEnv(server.db, {
        id: 'env-homelab',
        label: 'homelab',
        primaryUrl: 'https://homelab.example.ts.net',
        trustTier: 'core',
        online: true,
      });
      const publicEp = server.db.insertEnvironmentEndpoint({
        envId: homelab.id,
        url: 'https://homelab.public.example',
        label: 'Public HTTPS',
        transportClass: 'public-https',
        purpose: 'human',
        priority: 30,
        approvalStatus: 'approved',
      });
      const pendingEp = server.db.insertEnvironmentEndpoint({
        envId: homelab.id,
        url: 'https://unapproved.public.example',
        label: 'Unapproved Pending',
        transportClass: 'public-https',
        purpose: 'human',
        priority: 35,
        approvalStatus: 'pending',
      });
      const controlEp = server.db
        .listEnvironmentEndpoints(homelab.id)
        .find((ep) => ep.purpose === 'control')!;

      const createRes = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/onboard/sessions',
        body: {
          label: 'Linh Phone',
          surface: 'mobile',
          scopeProfile: 'operate',
          policyPreset: 'all-enrolled',
        },
      });
      assert.equal(createRes.status, 201);
      const { sessionId, ticket } = parseEnrollUrl(String(createRes.json?.['enrollUrl']));

      // Initial poll: not paired, both approved routes visible, pending route hidden
      const poll0 = await unixRequest(sock, {
        method: 'GET',
        path: `/hub/api/v1/onboard/sessions/${sessionId}`,
        headers: { 'x-forwarded-for': phoneIp, 'x-t3-hub-enroll-ticket': ticket },
      });
      assert.equal(poll0.status, 200);
      const host0 = (poll0.json?.['hosts'] as Array<Record<string, unknown>>)[0]!;
      const routes0 = host0['routes'] as Array<Record<string, unknown>>;
      assert.equal(routes0.length, 2, 'Only approved routes must be exposed');
      assert.equal(routes0.some((r) => r['endpointId'] === pendingEp.id), false);
      assert.equal((host0['probe'] as Record<string, unknown>)['status'], 'not_paired');
      assert.equal(
        (host0['probe'] as Record<string, unknown>)['recommendedExperience'],
        'new_environment',
      );
      assert.equal((host0['probe'] as Record<string, unknown>)['appStateVerifiable'], false);

      // Unapproved pending route MUST be rejected 403 route_not_approved
      const badPending = await unixRequest(sock, {
        method: 'POST',
        path: `/hub/api/v1/onboard/sessions/${sessionId}/mint-host`,
        headers: { 'x-forwarded-for': phoneIp, 'x-t3-hub-enroll-ticket': ticket },
        body: { envId: homelab.id, endpointId: pendingEp.id, intent: 'pair' },
      });
      assert.equal(badPending.status, 403);
      assert.equal(badPending.json?.['error'], 'route_not_approved');

      // Step 1: Pair Route 1 (tailnet)
      const mintRoute1 = await unixRequest(sock, {
        method: 'POST',
        path: `/hub/api/v1/onboard/sessions/${sessionId}/mint-host`,
        headers: { 'x-forwarded-for': phoneIp, 'x-t3-hub-enroll-ticket': ticket },
        body: { envId: homelab.id, endpointId: controlEp.id, intent: 'pair' },
      });
      assert.equal(mintRoute1.status, 200);
      assert.equal(mintRoute1.json?.['alreadyLinked'], false);
      assert.equal(mintRoute1.json?.['endpointId'], controlEp.id);
      assert.equal(mintRoute1.json?.['attempts'], 1);
      const mintedLabel1 = createdTokens[createdTokens.length - 1]?.label;
      assert.ok(mintedLabel1 && mintedLabel1.includes('[tailnet]'));

      // Simulate phone redeeming Route 1 on homelab (token removed from pairingLinks, session created)
      const pl1Id = String(mintRoute1.json?.['pairingLinkId']);
      activePairingLinksByUrl.set(
        homelab.primary_url,
        (activePairingLinksByUrl.get(homelab.primary_url) ?? []).filter((p) => p['id'] !== pl1Id),
      );
      liveSessionsByUrl.set(homelab.primary_url, [
        {
          sessionId: 'sess-homelab-tailnet',
          subject: 'client',
          connected: true,
          issuedAt: new Date(nowMs + 1000).toISOString(),
          lastConnectedAt: new Date(nowMs + 2000).toISOString(),
          client: { label: mintedLabel1, deviceType: 'mobile' },
        },
      ]);

      // Advance past 3s poll cache and poll -> Route 1 LINKED, Route 2 STILL AVAILABLE!
      nowMs += 4000;
      const poll1 = await unixRequest(sock, {
        method: 'GET',
        path: `/hub/api/v1/onboard/sessions/${sessionId}`,
        headers: { 'x-forwarded-for': phoneIp, 'x-t3-hub-enroll-ticket': ticket },
      });
      assert.equal(poll1.status, 200);
      assert.equal(poll1.json?.['allPaired'], true, 'Host has >=1 active route');
      assert.equal(
        poll1.json?.['allRoutesPaired'],
        false,
        'Second route is still unpaired so allRoutesPaired must be false',
      );
      const host1 = (poll1.json?.['hosts'] as Array<Record<string, unknown>>)[0]!;
      assert.equal(host1['linkState'], 'LINKED');
      assert.equal(host1['pairedRouteCount'], 1);
      assert.equal(host1['unpairedRouteCount'], 1);
      const probe1 = host1['probe'] as Record<string, unknown>;
      assert.equal(probe1['status'], 'paired_live');
      assert.equal(probe1['recommendedExperience'], 'add_route');
      assert.equal(probe1['stale'], false);

      const routes1 = host1['routes'] as Array<Record<string, unknown>>;
      const r1State = routes1.find((r) => r['endpointId'] === controlEp.id)!;
      const r2State = routes1.find((r) => r['endpointId'] === publicEp.id)!;
      assert.equal(r1State['routeState'], 'LINKED');
      assert.equal(r1State['paired'], true);
      assert.equal(r2State['routeState'], 'UNPAIRED');
      assert.equal(r2State['paired'], false);

      // Step 2 (Linh's exact dead-end): Mint Route 2 (public-https) on the ALREADY-PAIRED host!
      const mintRoute2 = await unixRequest(sock, {
        method: 'POST',
        path: `/hub/api/v1/onboard/sessions/${sessionId}/mint-host`,
        headers: { 'x-forwarded-for': phoneIp, 'x-t3-hub-enroll-ticket': ticket },
        body: { envId: homelab.id, endpointId: publicEp.id, intent: 'add-route' },
      });
      assert.equal(mintRoute2.status, 200, 'Adding a second route on a LINKED host MUST succeed');
      assert.equal(mintRoute2.json?.['alreadyLinked'], false);
      assert.equal(mintRoute2.json?.['endpointId'], publicEp.id);
      assert.equal(mintRoute2.json?.['intent'], 'add-route');
      assert.equal(
        (mintRoute2.json?.['route'] as Record<string, unknown>)['url'],
        'https://homelab.public.example',
      );

      // Verify audit event recorded onboard.session.mint_route with zero credential leak
      const auditLogs = server.db.listAuditLog({ limit: 20 });
      const mintRouteAudit = auditLogs.find((a) => a.action === 'onboard.session.mint_route');
      assert.ok(mintRouteAudit, 'Audit log must record onboard.session.mint_route');
      assert.match(mintRouteAudit.detail_json, /"intent":"add-route"/);
      assert.equal(
        mintRouteAudit.detail_json.includes(String(mintRoute2.json?.['pairingCode'])),
        false,
        'Audit log must never leak pairing code',
      );

      // Simulate phone redeeming Route 2 (even with a generic client label without route tag — tests redemption correlation!)
      const pl2Id = String(mintRoute2.json?.['pairingLinkId']);
      const device = createRes.json?.['device'] as { id: string; label: string };
      activePairingLinksByUrl.set(
        homelab.primary_url,
        (activePairingLinksByUrl.get(homelab.primary_url) ?? []).filter((p) => p['id'] !== pl2Id),
      );
      liveSessionsByUrl.set(homelab.primary_url, [
        ...(liveSessionsByUrl.get(homelab.primary_url) ?? []),
        {
          sessionId: 'sess-homelab-public',
          subject: 'client',
          connected: true,
          issuedAt: new Date(nowMs + 5000).toISOString(),
          lastConnectedAt: new Date(nowMs + 5500).toISOString(),
          client: { label: device.label, deviceType: 'mobile' },
        },
      ]);

      nowMs += 6000;
      const poll2 = await unixRequest(sock, {
        method: 'GET',
        path: `/hub/api/v1/onboard/sessions/${sessionId}`,
        headers: { 'x-forwarded-for': phoneIp, 'x-t3-hub-enroll-ticket': ticket },
      });
      assert.equal(poll2.status, 200);
      assert.equal(poll2.json?.['allPaired'], true);
      assert.equal(poll2.json?.['allRoutesPaired'], true);
      const host2 = (poll2.json?.['hosts'] as Array<Record<string, unknown>>)[0]!;
      assert.equal(host2['pairedRouteCount'], 2);
      assert.equal(host2['unpairedRouteCount'], 0);
      assert.equal(
        (host2['probe'] as Record<string, unknown>)['recommendedExperience'],
        'paired_all_routes',
      );

      // Step 3: Per-route Re-pair & independent 3-attempt bound on Route 2 (attempt 1 was above)
      const repair2 = await unixRequest(sock, {
        method: 'POST',
        path: `/hub/api/v1/onboard/sessions/${sessionId}/mint-host`,
        headers: { 'x-forwarded-for': phoneIp, 'x-t3-hub-enroll-ticket': ticket },
        body: { envId: homelab.id, endpointId: publicEp.id, intent: 're-pair' },
      });
      assert.equal(repair2.status, 200);
      assert.equal(repair2.json?.['attempts'], 2);

      const repair3 = await unixRequest(sock, {
        method: 'POST',
        path: `/hub/api/v1/onboard/sessions/${sessionId}/mint-host`,
        headers: { 'x-forwarded-for': phoneIp, 'x-t3-hub-enroll-ticket': ticket },
        body: { envId: homelab.id, endpointId: publicEp.id, intent: 're-pair' },
      });
      assert.equal(repair3.status, 200);
      assert.equal(repair3.json?.['attempts'], 3);
      assert.ok(revokedTokens.some((r) => r.id === String(repair2.json?.['pairingLinkId'])));

      // 4th attempt on Route 2 hits 429 route_retry_limit_exceeded, while Route 1 still has attempts left!
      const repair4 = await unixRequest(sock, {
        method: 'POST',
        path: `/hub/api/v1/onboard/sessions/${sessionId}/mint-host`,
        headers: { 'x-forwarded-for': phoneIp, 'x-t3-hub-enroll-ticket': ticket },
        body: { envId: homelab.id, endpointId: publicEp.id, intent: 're-pair' },
      });
      assert.equal(repair4.status, 429);
      assert.equal(repair4.json?.['error'], 'route_retry_limit_exceeded');

      const repairRoute1 = await unixRequest(sock, {
        method: 'POST',
        path: `/hub/api/v1/onboard/sessions/${sessionId}/mint-host`,
        headers: { 'x-forwarded-for': phoneIp, 'x-t3-hub-enroll-ticket': ticket },
        body: { envId: homelab.id, endpointId: controlEp.id, intent: 're-pair' },
      });
      assert.equal(repairRoute1.status, 200, 'Route 1 attempt budget is independent of Route 2');
      assert.equal(repairRoute1.json?.['attempts'], 2);
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('3. Independent per-route revocation, protected-session guard, no resurrection, audited owner override, and Sync Missing per-route awareness', async () => {
    const tmpDir = makeTempDir('t3-hub-route-revoke-');
    const adminSock = path.join(tmpDir, 'admin.sock');
    const config = makeTestConfig(tmpDir, { adminSocketPath: adminSock });
    const ownerIp = '100.64.92.10';
    const whois = makeMockWhoIs({
      [ownerIp]: {
        peerIp: ownerIp,
        nodeStableId: 'node-owner-rev',
        nodeName: 'owner-rev.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
    });

    const liveSessionsByUrl = new Map<string, Array<Record<string, unknown>>>();
    const revokedSessions: string[] = [];
    const revokedPairingIds: string[] = [];
    let seq = 0;

    const mockT3 = {
      async createPairingToken(_url: string, _auth: unknown, body: { label?: string }) {
        seq += 1;
        return {
          id: `pl-rv-${seq}`,
          credential: `cred-rv-${seq}`,
          label: body.label,
          expiresAt: new Date(Date.now() + 120_000).toISOString(),
        };
      },
      async revokePairingLink(_url: string, _auth: unknown, id: string) {
        revokedPairingIds.push(id);
        return { revoked: true };
      },
      async revokeClientSession(url: string, _auth: unknown, sid: string) {
        revokedSessions.push(sid);
        liveSessionsByUrl.set(
          url,
          (liveSessionsByUrl.get(url) ?? []).filter((s) => s['sessionId'] !== sid),
        );
        return { revoked: true };
      },
      async getAuthAccessSnapshot(url: string): Promise<AuthAccessSnapshot> {
        return {
          clientSessions: liveSessionsByUrl.get(url) ?? [],
          pairingLinks: [],
          connectDevices: [],
        };
      },
    } as unknown as T3Client;

    const server = new HubServer({ config, whois, t3Client: mockT3 });
    try {
      const sock = await server.listenUnix(config.socketPath);
      await server.listenAdminUnix(adminSock);

      const homelab = await seedEnv(server.db, {
        id: 'env-homelab-rv',
        label: 'homelab',
        primaryUrl: 'https://homelab.example.ts.net',
        trustTier: 'core',
      });
      const publicEp = server.db.insertEnvironmentEndpoint({
        envId: homelab.id,
        url: 'https://homelab.public.example',
        label: 'Public',
        transportClass: 'public-https',
        purpose: 'human',
        priority: 30,
        approvalStatus: 'approved',
      });
      const controlEp = server.db
        .listEnvironmentEndpoints(homelab.id)
        .find((ep) => ep.purpose === 'control')!;
      const ws = await seedEnv(server.db, {
        id: 'env-ws-rv',
        label: 'ws-single',
        primaryUrl: 'https://ws-single.example.ts.net',
        trustTier: 'workstation',
      });

      const createRes = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/onboard/sessions',
        body: { label: 'Pixel', surface: 'mobile', scopeProfile: 'operate' },
      });
      assert.equal(createRes.status, 201);
      const device = createRes.json?.['device'] as { id: string; label: string };
      const { sessionId, ticket } = parseEnrollUrl(String(createRes.json?.['enrollUrl']));

      // Pair ONLY tailnet on homelab and sole route on ws-single -> Sync Missing MUST include homelab (partial 1/2) but NOT ws-single (1/1)!
      liveSessionsByUrl.set(homelab.primary_url, [
        {
          sessionId: 'sess-hl-tailnet',
          subject: 'client',
          connected: true,
          issuedAt: new Date().toISOString(),
          lastConnectedAt: new Date().toISOString(),
          client: { label: `Pixel [tailnet]-${device.id}`, deviceType: 'mobile' },
        },
      ]);
      liveSessionsByUrl.set(ws.primary_url, [
        {
          sessionId: 'sess-ws-1',
          subject: 'client',
          connected: true,
          issuedAt: new Date().toISOString(),
          lastConnectedAt: new Date().toISOString(),
          client: { label: device.label, deviceType: 'mobile' },
        },
      ]);

      // Sync via GET session so device_route_links records tailnet as LINKED
      const syncGet = await unixRequest(sock, {
        method: 'GET',
        path: `/hub/api/v1/onboard/sessions/${sessionId}`,
        headers: { 'x-forwarded-for': ownerIp, 'x-t3-hub-enroll-ticket': ticket },
      });
      assert.equal(syncGet.status, 200);

      // Verify Sync Missing in GET /hub/api/v1/devices respects per-route state!
      const devListPartial = await unixRequest(adminSock, {
        method: 'GET',
        path: '/hub/api/v1/devices',
      });
      assert.equal(devListPartial.status, 200);
      const covRow1 = (devListPartial.json?.['coverageMatrix'] as Array<Record<string, unknown>>).find(
        (r) => r['deviceId'] === device.id,
      )!;
      const cells1 = covRow1['cells'] as Record<string, Record<string, unknown>>;
      assert.equal(cells1[ws.id]?.['status'], 'paired');
      assert.deepEqual(cells1[ws.id]?.['missingRouteIds'], []);
      assert.equal(cells1[homelab.id]?.['status'], 'partial');
      assert.equal(cells1[homelab.id]?.['pairedRouteCount'], 1);
      assert.equal(cells1[homelab.id]?.['totalRouteCount'], 2);
      assert.deepEqual(cells1[homelab.id]?.['missingRouteIds'], [publicEp.id]);
      assert.deepEqual(covRow1['missingEnvIds'], [homelab.id]);
      assert.equal(covRow1['missingRouteCount'], 1);

      // Now pair public-https as well
      liveSessionsByUrl.set(homelab.primary_url, [
        ...(liveSessionsByUrl.get(homelab.primary_url) ?? []),
        {
          sessionId: 'sess-hl-public',
          subject: 'client',
          connected: true,
          issuedAt: new Date().toISOString(),
          lastConnectedAt: new Date().toISOString(),
          client: { label: `Pixel [public-https]-${device.id}`, deviceType: 'mobile' },
        },
      ]);
      // Clear poll cache by issuing a route mint or direct poll after deleting cache
      (server.onboardRoutes as unknown as { sessionPollCache: Map<string, unknown> }).sessionPollCache.clear();
      await unixRequest(sock, {
        method: 'GET',
        path: `/hub/api/v1/onboard/sessions/${sessionId}`,
        headers: { 'x-forwarded-for': ownerIp, 'x-t3-hub-enroll-ticket': ticket },
      });

      const devListFull = await unixRequest(adminSock, {
        method: 'GET',
        path: '/hub/api/v1/devices',
      });
      const covRowFull = (devListFull.json?.['coverageMatrix'] as Array<Record<string, unknown>>).find(
        (r) => r['deviceId'] === device.id,
      )!;
      assert.deepEqual(covRowFull['missingEnvIds'], []);
      assert.equal(covRowFull['missingRouteCount'], 0);

      // Protected session guard: protect sess-hl-public -> route revoke MUST fail 409 session_protected
      server.db.addProtectedSession({
        envId: homelab.id,
        sessionId: 'sess-hl-public',
        reason: 'keep public',
        createdBy: 'owner',
      });
      const protDeny = await unixRequest(adminSock, {
        method: 'POST',
        path: `/hub/api/v1/devices/${device.id}/links/${homelab.id}/routes/${publicEp.id}/revoke`,
        body: {},
      });
      assert.equal(protDeny.status, 409);
      assert.equal(protDeny.json?.['error'], 'session_protected');
      server.db.removeProtectedSession(homelab.id, 'sess-hl-public');

      // Step-up check via browser passkey session without recent elevation (register gives elevation, so verify dryRun + actual revoke)
      const ownerSess = await registerPasskeySession(sock, ownerIp, config);
      const dryRevoke = await unixRequest(sock, {
        method: 'POST',
        path: `/hub/api/v1/devices/${device.id}/links/${homelab.id}/routes/${publicEp.id}/revoke`,
        headers: {
          'x-forwarded-for': ownerIp,
          origin: config.origin,
          'sec-fetch-site': 'same-origin',
          'x-t3-hub-csrf': ownerSess.csrfToken,
          cookie: ownerSess.cookie,
        },
        body: { dryRun: true },
      });
      assert.equal(dryRevoke.status, 200);
      assert.equal(dryRevoke.json?.['dryRun'], true);

      // Revoke ONLY public-https route -> sess-hl-public revoked, sess-hl-tailnet stays LIVE!
      const revokeRes = await unixRequest(adminSock, {
        method: 'POST',
        path: `/hub/api/v1/devices/${device.id}/links/${homelab.id}/routes/${publicEp.id}/revoke`,
        body: {},
      });
      assert.equal(revokeRes.status, 200);
      assert.deepEqual(revokeRes.json?.['revokedSessionIds'], ['sess-hl-public']);
      assert.equal(revokeRes.json?.['remainingPairedRouteCount'], 1);
      assert.ok(revokedSessions.includes('sess-hl-public'));
      assert.equal(revokedSessions.includes('sess-hl-tailnet'), false);
      assert.equal(server.db.getDeviceRouteLink(device.id, homelab.id, publicEp.id)?.state, 'REVOKED');
      assert.equal(server.db.getDeviceRouteLink(device.id, homelab.id, controlEp.id)?.state, 'LINKED');
      assert.equal(server.db.getDeviceEnvLink(device.id, homelab.id)?.state, 'LINKED');

      // Security: Launchpad ticket MUST NOT resurrect revoked route!
      const resurrectTry = await unixRequest(sock, {
        method: 'POST',
        path: `/hub/api/v1/onboard/sessions/${sessionId}/mint-host`,
        headers: { 'x-forwarded-for': ownerIp, 'x-t3-hub-enroll-ticket': ticket },
        body: { envId: homelab.id, endpointId: publicEp.id, intent: 'add-route' },
      });
      assert.equal(resurrectTry.status, 409);
      assert.equal(resurrectTry.json?.['error'], 'route_link_revoked');

      // Sync Missing MUST NOT include revoked route!
      const devListAfterRev = await unixRequest(adminSock, {
        method: 'GET',
        path: '/hub/api/v1/devices',
      });
      const covAfterRev = (devListAfterRev.json?.['coverageMatrix'] as Array<Record<string, unknown>>).find(
        (r) => r['deviceId'] === device.id,
      )!;
      const hlCellAfterRev = (covAfterRev['cells'] as Record<string, Record<string, unknown>>)[homelab.id]!;
      assert.deepEqual(hlCellAfterRev['revokedRouteIds'], [publicEp.id]);
      assert.deepEqual(hlCellAfterRev['missingRouteIds'], []);
      assert.deepEqual(covAfterRev['missingEnvIds'], []);

      // Audited owner override re-enables revoked route cleanly
      const overrideSessRes = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/onboard/sessions',
        body: {
          deviceId: device.id,
          environmentIds: [homelab.id],
          policyPreset: 'manual',
          overrideRevokedRoutes: true,
        },
      });
      assert.equal(overrideSessRes.status, 201);
      assert.equal(
        server.db.getDeviceRouteLink(device.id, homelab.id, publicEp.id)?.state,
        'PENDING_SYNC',
      );
      const overrideAudit = server.db
        .listAuditLog({ limit: 20 })
        .find((a) => a.action === 'device.route.revoked_override');
      assert.ok(overrideAudit, 'Owner override of revoked route must be audited');

      const { sessionId: sid2, ticket: t2 } = parseEnrollUrl(
        String(overrideSessRes.json?.['enrollUrl']),
      );
      const mintAfterOverride = await unixRequest(sock, {
        method: 'POST',
        path: `/hub/api/v1/onboard/sessions/${sid2}/mint-host`,
        headers: { 'x-forwarded-for': ownerIp, 'x-t3-hub-enroll-ticket': t2 },
        body: { envId: homelab.id, endpointId: publicEp.id, intent: 'add-route' },
      });
      assert.equal(mintAfterOverride.status, 200);
      assert.equal(mintAfterOverride.json?.['alreadyLinked'], false);

      // Session revoke cleans up onboard_session_routes pairing link too!
      const revokedPl = String(mintAfterOverride.json?.['pairingLinkId']);
      const revSess = await unixRequest(adminSock, {
        method: 'POST',
        path: `/hub/api/v1/onboard/sessions/${sid2}/revoke`,
        body: {},
      });
      assert.equal(revSess.status, 200);
      assert.ok(
        revokedPairingIds.includes(revokedPl),
        'Revoking session must revoke unredeemed route pairing tokens',
      );
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('4. Security guards on route addition: freeze, quarantine, DENIED link, bound_stable_id mismatch, and concurrent route-revoke race', async () => {
    const tmpDir = makeTempDir('t3-hub-route-sec-');
    const adminSock = path.join(tmpDir, 'admin.sock');
    const config = makeTestConfig(tmpDir, { adminSocketPath: adminSock });
    const ipA = '100.64.93.10';
    const ipB = '100.64.93.11';
    const whois = makeMockWhoIs({
      [ipA]: {
        peerIp: ipA,
        nodeStableId: 'node-sec-A',
        nodeName: 'a.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
      [ipB]: {
        peerIp: ipB,
        nodeStableId: 'node-sec-B',
        nodeName: 'b.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
    });

    let slowMint = false;
    let enteredMint!: () => void;
    let releaseMint!: () => void;
    const enteredPromise = new Promise<void>((r) => {
      enteredMint = r;
    });
    const releasePromise = new Promise<void>((r) => {
      releaseMint = r;
    });
    const revokedIds: string[] = [];

    const mockT3 = {
      async createPairingToken() {
        if (slowMint) {
          enteredMint();
          await releasePromise;
          return {
            id: 'pl-raced-route',
            credential: 'secret-raced-route',
            expiresAt: new Date(Date.now() + 120_000).toISOString(),
          };
        }
        return {
          id: `pl-sec-${crypto.randomUUID().slice(0, 6)}`,
          credential: 'cred-sec',
          expiresAt: new Date(Date.now() + 120_000).toISOString(),
        };
      },
      async revokePairingLink(_u: string, _a: unknown, id: string) {
        revokedIds.push(id);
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
        id: 'env-sec-1',
        label: 'core-sec',
        primaryUrl: 'https://core-sec.example.ts.net',
        trustTier: 'core',
      });
      const ep2 = server.db.insertEnvironmentEndpoint({
        envId: env1.id,
        url: 'https://core-sec.public.example',
        label: 'Public',
        transportClass: 'public-https',
        purpose: 'human',
        priority: 30,
        approvalStatus: 'approved',
      });

      const createRes = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/onboard/sessions',
        body: { label: 'Sec Phone', surface: 'mobile', scopeProfile: 'operate' },
      });
      assert.equal(createRes.status, 201);
      const deviceId = (createRes.json?.['device'] as { id: string }).id;
      const { sessionId, ticket } = parseEnrollUrl(String(createRes.json?.['enrollUrl']));

      // Bind to Node A
      const getA = await unixRequest(sock, {
        method: 'GET',
        path: `/hub/api/v1/onboard/sessions/${sessionId}`,
        headers: { 'x-forwarded-for': ipA, 'x-t3-hub-enroll-ticket': ticket },
      });
      assert.equal(getA.status, 200);

      // Node B cannot add route -> 403 session_bound_to_other_node
      const nodeB = await unixRequest(sock, {
        method: 'POST',
        path: `/hub/api/v1/onboard/sessions/${sessionId}/mint-host`,
        headers: { 'x-forwarded-for': ipB, 'x-t3-hub-enroll-ticket': ticket },
        body: { envId: env1.id, endpointId: ep2.id, intent: 'add-route' },
      });
      assert.equal(nodeB.status, 403);
      assert.equal(nodeB.json?.['error'], 'session_bound_to_other_node');

      // Freeze blocks route addition -> 403 device_fanout_frozen
      server.db.setReconcileFrozen({
        deviceFanout: true,
        peerLinks: false,
        frozenAt: new Date().toISOString(),
        frozenBy: 'test',
      });
      const frozenRes = await unixRequest(sock, {
        method: 'POST',
        path: `/hub/api/v1/onboard/sessions/${sessionId}/mint-host`,
        headers: { 'x-forwarded-for': ipA, 'x-t3-hub-enroll-ticket': ticket },
        body: { envId: env1.id, endpointId: ep2.id, intent: 'add-route' },
      });
      assert.equal(frozenRes.status, 403);
      assert.equal(frozenRes.json?.['error'], 'device_fanout_frozen');
      server.db.setReconcileFrozen({
        deviceFanout: false,
        peerLinks: false,
        frozenAt: null,
        frozenBy: null,
      });

      // Quarantined host blocks route addition -> 409 env_not_eligible
      server.db.updateEnvironmentPolicy(env1.id, { status: 'quarantined' });
      const quarRes = await unixRequest(sock, {
        method: 'POST',
        path: `/hub/api/v1/onboard/sessions/${sessionId}/mint-host`,
        headers: { 'x-forwarded-for': ipA, 'x-t3-hub-enroll-ticket': ticket },
        body: { envId: env1.id, endpointId: ep2.id, intent: 'add-route' },
      });
      assert.equal(quarRes.status, 409);
      assert.equal(quarRes.json?.['error'], 'env_not_eligible');
      server.db.updateEnvironmentPolicy(env1.id, { status: 'active' });

      // Concurrent route revoke during slow route mint -> immediately revokes token & fails closed 409
      slowMint = true;
      const mintPromise = unixRequest(sock, {
        method: 'POST',
        path: `/hub/api/v1/onboard/sessions/${sessionId}/mint-host`,
        headers: { 'x-forwarded-for': ipA, 'x-t3-hub-enroll-ticket': ticket },
        body: { envId: env1.id, endpointId: ep2.id, intent: 'add-route' },
      });
      await enteredPromise;
      const revokePromise = unixRequest(adminSock, {
        method: 'POST',
        path: `/hub/api/v1/devices/${deviceId}/links/${env1.id}/routes/${ep2.id}/revoke`,
        body: {},
      });
      await new Promise((r) => setTimeout(r, 25));
      releaseMint();

      const [mintRaced, revRaced] = await Promise.all([mintPromise, revokePromise]);
      assert.equal(revRaced.status, 200);
      assert.equal(mintRaced.status, 409);
      assert.equal(mintRaced.json?.['error'], 'route_link_revoked');
      assert.ok(revokedIds.includes('pl-raced-route'));
      assert.equal(mintRaced.text.includes('secret-raced-route'), false);
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('5. Probe evidence classification & staleness: live vs stale (>24h) vs offline cached vs same-node prior device vs unattributed host session', async () => {
    const tmpDir = makeTempDir('t3-hub-probe-stale-');
    const adminSock = path.join(tmpDir, 'admin.sock');
    const config = makeTestConfig(tmpDir, { adminSocketPath: adminSock });
    const phoneIp = '100.64.94.10';
    const whois = makeMockWhoIs({
      [phoneIp]: {
        peerIp: phoneIp,
        nodeStableId: 'node-probe-phone',
        nodeName: 'probe-phone.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
    });

    const nowMs = Date.parse('2026-12-29T20:00:00.000Z');
    const freshIso = new Date(nowMs - 5 * 60_000).toISOString(); // 5m ago
    const staleIso = new Date(nowMs - PROBE_STALE_THRESHOLD_MS - 3600_000).toISOString(); // 25h ago
    const liveSessionsByUrl = new Map<string, Array<Record<string, unknown>>>();

    const mockT3 = {
      async getAuthAccessSnapshot(url: string): Promise<AuthAccessSnapshot> {
        return {
          clientSessions: liveSessionsByUrl.get(url) ?? [],
          pairingLinks: [],
          connectDevices: [],
        };
      },
    } as unknown as T3Client;

    const server = new HubServer({ config, whois, t3Client: mockT3 });
    (server.onboardRoutes as unknown as { nowFn: () => number }).nowFn = () => nowMs;

    try {
      const sock = await server.listenUnix(config.socketPath);
      await server.listenAdminUnix(adminSock);

      const envFresh = await seedEnv(server.db, {
        id: 'env-fresh',
        label: 'host-fresh',
        primaryUrl: 'https://host-fresh.example.ts.net',
        trustTier: 'core',
      });
      server.db.insertEnvironmentEndpoint({
        envId: envFresh.id,
        url: 'https://host-fresh.public.example',
        transportClass: 'public-https',
        purpose: 'human',
        priority: 30,
        approvalStatus: 'approved',
      });
      const envStale = await seedEnv(server.db, {
        id: 'env-stale',
        label: 'host-stale',
        primaryUrl: 'https://host-stale.example.ts.net',
        trustTier: 'workstation',
      });
      const envOffline = await seedEnv(server.db, {
        id: 'env-offline',
        label: 'host-offline',
        primaryUrl: 'https://host-offline.example.ts.net',
        trustTier: 'workstation',
        online: false,
      });
      const envSameNode = await seedEnv(server.db, {
        id: 'env-samenode',
        label: 'htch-runtime',
        primaryUrl: 'https://htch-runtime.example.ts.net',
        trustTier: 'core',
      });
      const envUnattr = await seedEnv(server.db, {
        id: 'env-unattr',
        label: 'host-manual',
        primaryUrl: 'https://host-manual.example.ts.net',
        trustTier: 'workstation',
      });
      const envClean = await seedEnv(server.db, {
        id: 'env-clean',
        label: 'host-clean',
        primaryUrl: 'https://host-clean.example.ts.net',
        trustTier: 'workstation',
      });

      // Prior device previously bound to the SAME Tailscale node (`node-probe-phone`)!
      const priorCreate = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/onboard/sessions',
        body: {
          label: 'Old iPhone',
          surface: 'mobile',
          policyPreset: 'manual',
          environmentIds: [envSameNode.id],
        },
      });
      const priorDev = priorCreate.json?.['device'] as { id: string; label: string };
      const priorParsed = parseEnrollUrl(String(priorCreate.json?.['enrollUrl']));
      // Bind prior session to node-probe-phone
      await unixRequest(sock, {
        method: 'GET',
        path: `/hub/api/v1/onboard/sessions/${priorParsed.sessionId}`,
        headers: { 'x-forwarded-for': phoneIp, 'x-t3-hub-enroll-ticket': priorParsed.ticket },
      });

      // Create new session across all 6 hosts
      const curCreate = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/onboard/sessions',
        body: {
          label: 'Current iPhone',
          surface: 'mobile',
          policyPreset: 'manual',
          environmentIds: [
            envFresh.id,
            envStale.id,
            envOffline.id,
            envSameNode.id,
            envUnattr.id,
            envClean.id,
          ],
        },
      });
      assert.equal(curCreate.status, 201);
      const curDev = curCreate.json?.['device'] as { id: string; label: string };
      const curParsed = parseEnrollUrl(String(curCreate.json?.['enrollUrl']));

      // Seed evidence for each host:
      // 1. envFresh: live connected session on tailnet route (backup public route still unpaired)
      liveSessionsByUrl.set(envFresh.primary_url, [
        {
          sessionId: 'sess-fresh',
          subject: 'client',
          connected: true,
          issuedAt: freshIso,
          lastConnectedAt: freshIso,
          client: { label: `Current iPhone [tailnet]-${curDev.id}`, deviceType: 'mobile' },
        },
      ]);
      // 2. envStale: live session exists, but disconnected & lastConnectedAt is 25h old (>24h)
      liveSessionsByUrl.set(envStale.primary_url, [
        {
          sessionId: 'sess-stale',
          subject: 'client',
          connected: false,
          issuedAt: staleIso,
          lastConnectedAt: staleIso,
          client: { label: curDev.label, deviceType: 'mobile' },
        },
      ]);
      // 3. envOffline: host is offline, cached DB link exists
      server.db.upsertDeviceEnvLink({
        deviceId: curDev.id,
        envId: envOffline.id,
        desiredProfile: 'operate',
        linkedProfile: 'operate',
        state: 'LINKED',
        approvalStatus: 'approved',
        lastSyncedAt: staleIso,
      });
      // 4. envSameNode (htch-runtime): active session for priorDev on the SAME Tailscale node!
      liveSessionsByUrl.set(envSameNode.primary_url, [
        {
          sessionId: 'sess-prior-node',
          subject: 'client',
          connected: true,
          issuedAt: freshIso,
          lastConnectedAt: freshIso,
          client: { label: priorDev.label, deviceType: 'mobile' },
        },
      ]);
      // 5. envUnattr: manually paired unattributed mobile session outside t3-hub
      liveSessionsByUrl.set(envUnattr.primary_url, [
        {
          sessionId: 'sess-manual-ios',
          subject: 'client',
          connected: false,
          issuedAt: freshIso,
          lastConnectedAt: freshIso,
          client: { label: 'Linh iPhone', deviceType: 'ios' },
        },
      ]);
      // 6. envClean: zero human sessions
      liveSessionsByUrl.set(envClean.primary_url, []);

      const pollRes = await unixRequest(sock, {
        method: 'GET',
        path: `/hub/api/v1/onboard/sessions/${curParsed.sessionId}`,
        headers: { 'x-forwarded-for': phoneIp, 'x-t3-hub-enroll-ticket': curParsed.ticket },
      });
      assert.equal(pollRes.status, 200);
      const hosts = pollRes.json?.['hosts'] as Array<Record<string, unknown>>;
      const byId = new Map(hosts.map((h) => [String(h['envId']), h]));

      // Verify Fresh
      const pFresh = byId.get(envFresh.id)?.['probe'] as Record<string, unknown>;
      assert.equal(pFresh['status'], 'paired_live');
      assert.equal(pFresh['stale'], false);
      assert.equal(pFresh['recommendedExperience'], 'add_route');
      assert.equal(pFresh['lastSeenAt'], freshIso);

      // Verify Stale — MUST NOT claim paired_live!
      const pStale = byId.get(envStale.id)?.['probe'] as Record<string, unknown>;
      assert.equal(pStale['status'], 'paired_stale');
      assert.equal(pStale['stale'], true);
      assert.equal(pStale['recommendedExperience'], 'verify_then_choose');
      assert.equal(pStale['lastSeenAt'], staleIso);

      // Verify Offline cached — marked stale & inferred
      const pOff = byId.get(envOffline.id)?.['probe'] as Record<string, unknown>;
      assert.equal(pOff['status'], 'paired_stale');
      assert.equal(pOff['snapshotFresh'], false);
      assert.equal(pOff['stale'], true);
      assert.equal(
        ((pOff['evidence'] as Array<Record<string, unknown>>)[0] ?? {})['source'],
        'cached_db',
      );

      // Verify Same Tailscale Node (htch-runtime)
      const pSame = byId.get(envSameNode.id)?.['probe'] as Record<string, unknown>;
      assert.equal(pSame['status'], 'possible_same_node');
      assert.equal(pSame['recommendedExperience'], 'verify_then_choose');
      assert.equal(
        ((pSame['evidence'] as Array<Record<string, unknown>>)[0] ?? {})['source'],
        'same_tailscale_node',
      );
      assert.equal(
        ((pSame['evidence'] as Array<Record<string, unknown>>)[0] ?? {})['confidence'],
        'inferred',
      );

      // Verify Unattributed host session
      const pUnattr = byId.get(envUnattr.id)?.['probe'] as Record<string, unknown>;
      assert.equal(pUnattr['status'], 'possible_unattributed');
      assert.equal(pUnattr['recommendedExperience'], 'verify_then_choose');
      assert.equal(
        ((pUnattr['evidence'] as Array<Record<string, unknown>>)[0] ?? {})['confidence'],
        'unverified',
      );

      // Verify Clean net-new
      const pClean = byId.get(envClean.id)?.['probe'] as Record<string, unknown>;
      assert.equal(pClean['status'], 'not_paired');
      assert.equal(pClean['recommendedExperience'], 'new_environment');
      assert.equal(pClean['stale'], false);
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('6. Launchpad DOM/JS interactive regression (enroll.js in VM): paired card keeps second route available, switches to Add Route inline, handles Skip/Show Routes, and never writes secrets to localStorage', async () => {
    const enrollJs = fs.readFileSync(path.join(REPO_ROOT, 'src', 'ui', 'enroll.js'), 'utf8');
    assert.equal(/\binnerHTML\b/.test(enrollJs), false, 'enroll.js must never use innerHTML');

    // Minimal DOM implementation sufficient to execute enroll.js end-to-end
    class MiniNode {
      public tagName: string;
      public children: Array<MiniNode | { textContent: string }> = [];
      public attrs = new Map<string, string>();
      public listeners = new Map<string, Array<(ev: unknown) => unknown>>();
      public className = '';
      public id = '';
      public disabled = false;
      public max = 100;
      public value = 0;
      public style: Record<string, string> = {};
      public _text = '';

      constructor(tag: string, id = '') {
        this.tagName = tag.toUpperCase();
        this.id = id;
      }

      get textContent(): string {
        if (this.children.length === 0) return this._text;
        return this.children
          .map((c) => ('textContent' in c ? c.textContent : ''))
          .join('');
      }
      set textContent(v: string) {
        this.children = [];
        this._text = String(v);
      }

      get classList() {
        const self = this;
        const set = () => new Set(self.className.split(/\s+/).filter(Boolean));
        return {
          add(c: string) {
            const s = set();
            s.add(c);
            self.className = [...s].join(' ');
          },
          remove(c: string) {
            const s = set();
            s.delete(c);
            self.className = [...s].join(' ');
          },
          toggle(c: string, force?: boolean) {
            const s = set();
            const on = force === undefined ? !s.has(c) : Boolean(force);
            if (on) s.add(c);
            else s.delete(c);
            self.className = [...s].join(' ');
          },
          contains(c: string) {
            return set().has(c);
          },
        };
      }

      setAttribute(k: string, v: string) {
        if (k === 'id') this.id = v;
        if (k === 'class') this.className = v;
        this.attrs.set(k, v);
      }
      getAttribute(k: string) {
        return this.attrs.get(k) ?? null;
      }
      removeAttribute(k: string) {
        this.attrs.delete(k);
      }
      appendChild(child: MiniNode | { textContent: string }) {
        this.children.push(child);
        return child;
      }
      replaceChildren(...nodes: Array<MiniNode | { textContent: string }>) {
        this.children = nodes.filter(Boolean);
      }
      addEventListener(type: string, fn: (ev: unknown) => unknown) {
        const list = this.listeners.get(type) ?? [];
        list.push(fn);
        this.listeners.set(type, list);
      }
      async click() {
        for (const fn of this.listeners.get('click') ?? []) {
          await fn({ preventDefault() {} });
        }
      }
      remove() {}
      select() {}
      findAll(pred: (n: MiniNode) => boolean): MiniNode[] {
        const out: MiniNode[] = [];
        const walk = (node: MiniNode) => {
          if (pred(node)) out.push(node);
          for (const ch of node.children) {
            if (ch instanceof MiniNode) walk(ch);
          }
        };
        walk(this);
        return out;
      }
    }

    const elementsById = new Map<string, MiniNode>();
    for (const id of [
      'enroll-loading',
      'enroll-error',
      'enroll-error-title',
      'enroll-error-message',
      'enroll-workspace',
      'device-label',
      'surface-badge',
      'profile-badge',
      'blast-disclosure',
      'progress-label',
      'progress-pct',
      'progress-bar',
      'enroll-complete-banner',
      'complete-banner-title',
      'complete-banner-hint',
      'poll-indicator',
      'host-queue-list',
      'session-countdown',
      'enroll-live-region',
    ]) {
      elementsById.set(id, new MiniNode('div', id));
    }

    const storageMap = new Map<string, string>();
    const mintCalls: Array<Record<string, unknown>> = [];
    const nowIso = new Date().toISOString();
    const staleIso = new Date(Date.now() - 48 * 3600_000).toISOString();

    let pollCount = 0;
    const sessionPayload = () => {
      const route1Paired = pollCount >= 1;
      return {
        sessionId: 'sess-dom-1',
        device: { id: 'a1b2', label: 'Linh iPhone-a1b2' },
        surface: 'mobile',
        scopeProfile: 'operate',
        mode: 'jit',
        expiresAt: new Date(Date.now() + 600_000).toISOString(),
        remainingSeconds: 600,
        revokedAt: null,
        bound: true,
        blastRadiusSummary: { warning: 'OPERATE profile', shellEquivalent: true },
        allPaired: route1Paired,
        allRoutesPaired: false,
        hosts: [
          {
            envId: 'env-homelab',
            label: 'homelab',
            trustTier: 'core',
            status: 'active',
            linkState: route1Paired ? 'LINKED' : 'PENDING_SYNC',
            desiredProfile: 'operate',
            linkedProfile: route1Paired ? 'operate' : null,
            attempts: 0,
            maxAttempts: 3,
            online: true,
            pairedRouteCount: route1Paired ? 1 : 0,
            unpairedRouteCount: route1Paired ? 1 : 2,
            totalRouteCount: 2,
            probe: route1Paired
              ? {
                  status: 'paired_live',
                  recommendedExperience: 'add_route',
                  appStateVerifiable: false,
                  snapshotFresh: true,
                  snapshotCheckedAt: nowIso,
                  freshnessWindowSeconds: 86400,
                  lastSeenAt: nowIso,
                  stale: false,
                  activeSessionCount: 1,
                  pairedRouteCount: 1,
                  unpairedRouteCount: 1,
                  totalRouteCount: 2,
                  evidence: [
                    {
                      source: 'live_session',
                      confidence: 'verified',
                      stale: false,
                      observedAt: nowIso,
                      summary: 'Live connected session on host (Tailnet)',
                    },
                  ],
                }
              : {
                  status: 'not_paired',
                  recommendedExperience: 'new_environment',
                  appStateVerifiable: false,
                  snapshotFresh: true,
                  snapshotCheckedAt: nowIso,
                  freshnessWindowSeconds: 86400,
                  lastSeenAt: null,
                  stale: false,
                  activeSessionCount: 0,
                  pairedRouteCount: 0,
                  unpairedRouteCount: 2,
                  totalRouteCount: 2,
                  evidence: [],
                },
            routes: [
              {
                endpointId: 'ep-tailnet',
                label: 'Tailnet',
                url: 'https://homelab.example.ts.net',
                transportClass: 'tailnet',
                purpose: 'control',
                priority: 10,
                routeState: route1Paired ? 'LINKED' : 'UNPAIRED',
                paired: route1Paired,
                sessionId: route1Paired ? 's-1' : null,
                linkedAt: route1Paired ? nowIso : null,
                lastSeenAt: route1Paired ? nowIso : null,
                stale: false,
                revokedAt: null,
                attempts: route1Paired ? 1 : 0,
                maxAttempts: 3,
              },
              {
                endpointId: 'ep-public',
                label: 'Public HTTPS',
                url: 'https://homelab.public.example',
                transportClass: 'public-https',
                purpose: 'human',
                priority: 30,
                routeState: 'UNPAIRED',
                paired: false,
                sessionId: null,
                linkedAt: null,
                lastSeenAt: null,
                stale: false,
                revokedAt: null,
                attempts: 0,
                maxAttempts: 3,
              },
            ],
          },
          {
            envId: 'env-stale-ui',
            label: 'htch-runtime',
            trustTier: 'core',
            status: 'active',
            linkState: 'LINKED',
            desiredProfile: 'operate',
            linkedProfile: 'operate',
            attempts: 0,
            maxAttempts: 3,
            online: true,
            pairedRouteCount: 1,
            unpairedRouteCount: 0,
            totalRouteCount: 1,
            probe: {
              status: 'paired_stale',
              recommendedExperience: 'verify_then_choose',
              appStateVerifiable: false,
              snapshotFresh: true,
              snapshotCheckedAt: nowIso,
              freshnessWindowSeconds: 86400,
              lastSeenAt: staleIso,
              stale: true,
              activeSessionCount: 1,
              pairedRouteCount: 1,
              unpairedRouteCount: 0,
              totalRouteCount: 1,
              evidence: [
                {
                  source: 'live_session',
                  confidence: 'verified',
                  stale: true,
                  observedAt: staleIso,
                  summary: 'Live session on host (Tailnet) has stale last-seen timestamp',
                },
              ],
            },
            routes: [
              {
                endpointId: 'ep-htch-ts',
                label: 'Tailnet',
                url: 'https://htch.example.ts.net',
                transportClass: 'tailnet',
                purpose: 'control',
                priority: 10,
                routeState: 'LINKED',
                paired: true,
                sessionId: 's-stale',
                linkedAt: staleIso,
                lastSeenAt: staleIso,
                stale: true,
                revokedAt: null,
                attempts: 0,
                maxAttempts: 3,
              },
            ],
          },
        ],
      };
    };

    const domListeners: Array<() => void> = [];
    const timers: Array<ReturnType<typeof setTimeout>> = [];
    const copiedTexts: string[] = [];

    const sandbox: Record<string, unknown> = {
      URL,
      URLSearchParams,
      Date,
      Map,
      Set,
      Math,
      Number,
      String,
      Array,
      Object,
      JSON,
      Boolean,
      Error,
      setTimeout: (fn: () => void, ms: number) => {
        // Do not auto-fire long polling loops in unit test; track handles cleanly
        if (ms >= 2000) return 999;
        const h = setTimeout(fn, 0);
        timers.push(h);
        return h;
      },
      clearTimeout: () => {},
      setInterval: () => 888,
      clearInterval: () => {},
      navigator: {
        clipboard: {
          async writeText(text: string) {
            copiedTexts.push(text);
          },
        },
      },
      document: {
        body: new MiniNode('body'),
        getElementById: (id: string) => elementsById.get(id) ?? null,
        createElement: (tag: string) => new MiniNode(tag),
        createTextNode: (t: string) => ({ textContent: String(t) }),
        querySelector: () => null,
        execCommand: () => true,
      },
      fetch: async (reqPath: string, opts?: { method?: string; body?: string }) => {
        if (reqPath.endsWith('/mint-host')) {
          const parsedBody = JSON.parse(opts?.body ?? '{}') as Record<string, unknown>;
          mintCalls.push(parsedBody);
          const epId = String(parsedBody['endpointId'] ?? 'ep-public');
          const url =
            epId === 'ep-public'
              ? 'https://homelab.public.example'
              : 'https://homelab.example.ts.net';
          const pairUrl = `${url}/pair#token=t3p_secret_code_123`;
          const routeObj = {
            endpointId: epId,
            label: epId === 'ep-public' ? 'Public HTTPS' : 'Tailnet',
            url,
            transportClass: epId === 'ep-public' ? 'public-https' : 'tailnet',
            purpose: epId === 'ep-public' ? 'human' : 'control',
            priority: 30,
            pairUrl,
            deepLink: `t3code://pair?pairingUrl=${encodeURIComponent(pairUrl)}`,
            mobileDeepLink: `t3code://connections/new?pairingUrl=${encodeURIComponent(pairUrl)}&mode=direct`,
            mobileNitroDeepLink: `t3code://connections/new?pairingUrl=${encodeURIComponent(pairUrl)}&mode=direct`,
          };
          return {
            ok: true,
            status: 200,
            headers: new Headers(),
            text: async () =>
              JSON.stringify({
                sessionId: 'sess-dom-1',
                alreadyLinked: false,
                envId: parsedBody['envId'],
                endpointId: epId,
                intent: parsedBody['intent'],
                label: 'homelab',
                pairingCode: 't3p_secret_code_123',
                pairingLinkId: 'pl-dom-1',
                expiresAt: new Date(Date.now() + 120_000).toISOString(),
                autoRevokeAt: new Date(Date.now() + 120_000).toISOString(),
                attempts: 1,
                maxAttempts: 3,
                route: routeObj,
                routes: [routeObj],
              }),
          };
        }
        const payload = sessionPayload();
        pollCount += 1;
        return {
          ok: true,
          status: 200,
          headers: new Headers(),
          text: async () => JSON.stringify(payload),
        };
      },
    };

    const windowObj = {
      location: {
        search: '?s=sess-dom-1',
        hash: '#t=secret_ticket_xyz',
        pathname: '/hub/enroll',
      },
      history: {
        replaceState: () => {
          windowObj.location.hash = '';
        },
      },
      localStorage: {
        getItem: (k: string) => storageMap.get(k) ?? null,
        setItem: (k: string, v: string) => {
          storageMap.set(k, v);
        },
      },
      addEventListener: (ev: string, fn: () => void) => {
        if (ev === 'DOMContentLoaded') domListeners.push(fn);
      },
    };
    sandbox['window'] = windowObj;

    vm.runInNewContext(enrollJs, sandbox);
    // Ticket fragment scrubbed immediately
    assert.equal(windowObj.location.hash, '');
    assert.equal(domListeners.length, 1);

    // Boot 1 (pollCount=1 -> homelab already has route 1 paired & route 2 unpaired, htch-runtime is stale)
    pollCount = 1;
    domListeners[0]!();
    await new Promise((r) => setTimeout(r, 20));

    const queue = elementsById.get('host-queue-list')!;
    const homelabCard = queue.findAll((n) => n.getAttribute('data-env-id') === 'env-homelab')[0]!;
    assert.ok(homelabCard, 'homelab card must render');

    // Verify Linh's exact regression: BOTH routes are still rendered on the paired homelab card!
    const routeItems = homelabCard.findAll((n) => n.getAttribute('data-route-id') !== null);
    assert.equal(routeItems.length, 2, 'Paired host card MUST still display both routes');

    const addRouteBtn = homelabCard.findAll(
      (n) => n.getAttribute('data-pair-endpoint-id') === 'ep-public',
    )[0]!;
    assert.ok(addRouteBtn, 'Second route (ep-public) must remain actionable on paired host card');
    assert.equal(addRouteBtn.textContent, 'Add Route');

    // Verify Re-pair button on already-paired Tailnet route
    const repairBtn = homelabCard.findAll(
      (n) => n.getAttribute('data-pair-endpoint-id') === 'ep-tailnet',
    )[0]!;
    assert.ok(repairBtn);
    assert.equal(repairBtn.textContent, 'Re-pair');

    // Click "Add Route" on ep-public -> mints route-scoped token & renders inline Add Route panel!
    await addRouteBtn.click();
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(mintCalls.length, 1);
    assert.deepEqual(mintCalls[0], {
      envId: 'env-homelab',
      endpointId: 'ep-public',
      intent: 'add-route',
    });

    const homelabCardAfterMint = queue.findAll(
      (n) => n.getAttribute('data-env-id') === 'env-homelab',
    )[0]!;
    const mintedPanel = homelabCardAfterMint.findAll(
      (n) => n.getAttribute('data-minted-route') === 'env-homelab:ep-public',
    )[0]!;
    assert.ok(mintedPanel, 'Inline Add Route panel must render inside the same host card');
    assert.equal(mintedPanel.getAttribute('data-panel-mode'), 'add-route');
    assert.match(mintedPanel.textContent, /Add Route to homelab/i);
    assert.match(
      mintedPanel.textContent,
      /Settings → Environments → homelab → Routes → Add route/,
      'Add Route panel must show exact T3 Settings navigation path',
    );
    assert.match(mintedPanel.textContent, /Copy Pairing Link \(Paste in Add Route\)/);

    // Add Route mode MUST NOT emit any t3code:// deep link (prevents "already saved" error in T3)
    const addRouteDeepLinks = mintedPanel.findAll(
      (n) => n.tagName === 'A' && (n.getAttribute('href') ?? '').startsWith('t3code:'),
    );
    assert.equal(
      addRouteDeepLinks.length,
      0,
      'Mobile Add Route panel must never emit a t3code:// new-environment deep link',
    );
    assert.equal(
      mintedPanel.textContent.includes('Copy Link & Open T3'),
      false,
      'Mobile Add Route panel must not show Copy Link & Open T3 deep-link button',
    );

    // Click Copy Pairing Link (Paste in Add Route) -> copies full pairUrl (auto-splits Address + Code)
    // and stores ONLY non-secret hint in localStorage (ZERO token/ticket/code!)
    const copyPairHeroBtn = mintedPanel.findAll(
      (n) => n.tagName === 'BUTTON' && n.getAttribute('data-add-route-action') === 'copy-pairing-link',
    )[0]!;
    assert.ok(copyPairHeroBtn, 'Add Route panel must offer one-tap Copy Pairing Link hero button');
    await copyPairHeroBtn.click();
    assert.ok(
      copiedTexts.includes('https://homelab.public.example/pair#token=t3p_secret_code_123'),
      'Hero copy button must copy the full HTTPS pairing link accepted by T3 Settings Add route',
    );

    // Separate Copy Address and Copy Code buttons must also remain available
    const copyAddrBtn = mintedPanel.findAll(
      (n) => n.tagName === 'BUTTON' && n.textContent.includes('Copy Address'),
    )[0]!;
    assert.ok(copyAddrBtn);
    await copyAddrBtn.click();
    assert.ok(copiedTexts.includes('https://homelab.public.example'));

    const copyCodeBtn = mintedPanel.findAll(
      (n) => n.tagName === 'BUTTON' && n.textContent.includes('Copy Code'),
    )[0]!;
    assert.ok(copyCodeBtn);
    await copyCodeBtn.click();
    assert.ok(copiedTexts.includes('t3p_secret_code_123'));

    const allStored = [...storageMap.values()].join('\n');
    assert.equal(allStored.includes('secret_ticket_xyz'), false, 'Never store ticket in localStorage');
    assert.equal(allStored.includes('t3p_secret_code_123'), false, 'Never store pairing code in localStorage');
    assert.equal(allStored.includes('#token='), false, 'Never store token URL in localStorage');

    // Verify stale host (htch-runtime) renders "Stale Evidence" and NEVER false-positive "Paired ✓" badge!
    const staleCard = queue.findAll((n) => n.getAttribute('data-env-id') === 'env-stale-ui')[0]!;
    assert.ok(staleCard);
    assert.match(staleCard.textContent, /Stale Evidence/);
    assert.match(staleCard.textContent, /stale evidence/i);

    // Verify Skip -> Show Routes restores card cleanly (no irreversible disappearance!)
    const skipBtn = homelabCardAfterMint.findAll(
      (n) => n.getAttribute('data-skip-env-id') === 'env-homelab',
    )[0]!;
    assert.ok(skipBtn);
    await skipBtn.click();
    const skippedCard = queue.findAll((n) => n.getAttribute('data-env-id') === 'env-homelab')[0]!;
    const showRoutesBtn = skippedCard.findAll(
      (n) => n.getAttribute('data-unskip-env-id') === 'env-homelab',
    )[0]!;
    assert.ok(showRoutesBtn, 'Skipped card must offer Show Routes way back');
    await showRoutesBtn.click();
    const restoredCard = queue.findAll((n) => n.getAttribute('data-env-id') === 'env-homelab')[0]!;
    assert.equal(
      restoredCard.findAll((n) => n.getAttribute('data-route-id') !== null).length,
      2,
      'Restored card must show all routes again',
    );

    for (const h of timers) clearTimeout(h);
  });
});
