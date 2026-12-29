import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';
import { sanitizeMeshRouteUrl } from '../src/routes/mesh.ts';
import { HubServer } from '../src/server.ts';
import {
  VirtualPasskey,
  extractCookiePair,
  makeMockWhoIs,
  makeTempDir,
  makeTestConfig,
  unixRequest,
} from './helpers.ts';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const UI_DIR = path.join(REPO_ROOT, 'src', 'ui');

interface MeshGraphApi {
  STATE_SEVERITY: Record<string, number>;
  TIER_RANK: Record<string, number>;
  EDGE_CATEGORIES: readonly string[];
  classifyEdgeState(state: unknown): string;
  classifyDirectedEdge(edge: Record<string, unknown>): string;
  resolvePairCategory(catA: string, catB: string): string;
  isDirectedEdgeActive(edge: Record<string, unknown>, opts?: Record<string, unknown>): boolean;
  pairDirectedEdges(
    environments: Array<Record<string, unknown>>,
    edges: Array<Record<string, unknown>>,
    opts?: Record<string, unknown>,
  ): {
    edges: Array<{
      id: string;
      direction: 'bidirectional' | 'one-way';
      sourceId: string;
      targetId: string;
      forward: Record<string, unknown>;
      reverse: Record<string, unknown> | null;
      forwardCategory: string;
      reverseCategory: string | null;
      category: string;
      asymmetricAccess: boolean;
      asymmetricState: boolean;
      hasOverride: boolean;
    }>;
    inactivePairCount: number;
  };
  computeEdgeGeometry(
    srcNode: { id: string; x: number; y: number; width: number; height: number },
    dstNode: { id: string; x: number; y: number; width: number; height: number },
    allNodes: Array<{ id: string; x: number; y: number; width: number; height: number }>,
    clearance?: number,
  ): {
    pathD: string;
    labelX: number;
    labelY: number;
    curved: boolean;
    startX: number;
    startY: number;
    endX: number;
    endY: number;
  };
  computeMeshLayout(
    nodes: Array<Record<string, unknown>>,
    edges: Array<Record<string, unknown>>,
  ): {
    viewBox: { x: number; y: number; width: number; height: number };
    nodeWidth: number;
    nodeHeight: number;
    nodes: Array<{
      id: string;
      node: Record<string, unknown>;
      x: number;
      y: number;
      width: number;
      height: number;
      ringIndex: number;
    }>;
    edges: Array<{
      id: string;
      geometry: {
        pathD: string;
        labelX: number;
        labelY: number;
        curved: boolean;
        startX: number;
        startY: number;
        endX: number;
        endY: number;
      };
    }>;
  };
  buildMeshGraphModel(
    meshData: Record<string, unknown>,
    opts?: Record<string, unknown>,
  ): {
    environments: Array<Record<string, unknown>>;
    pairedEdges: Array<Record<string, unknown>>;
    filteredEdges: Array<Record<string, unknown>>;
    inactivePairCount: number;
    layout: {
      viewBox: { x: number; y: number; width: number; height: number };
      nodeWidth: number;
      nodeHeight: number;
      nodes: Array<Record<string, unknown>>;
      edges: Array<Record<string, unknown>>;
    };
  };
  edgePillPart(edge: Record<string, unknown>, category: string): string;
  formatCompactEdgeLabel(
    edgeItem: Record<string, unknown>,
    opts?: { srcPos?: { x: number; y: number }; dstPos?: { x: number; y: number } },
  ): string;
  describeEdgeAriaLabel(
    edgeItem: Record<string, unknown>,
    nodeById: Map<string, Record<string, unknown>> | Record<string, Record<string, unknown>>,
  ): string;
  describeNodeAriaLabel(node: Record<string, unknown>, counts?: Record<string, number>): string;
}

function loadProductionMeshGraph(): MeshGraphApi {
  const src = fs.readFileSync(path.join(UI_DIR, 'app.js'), 'utf8');
  const sandbox: Record<string, unknown> = {
    console,
    Math,
    Date,
    Set,
    Map,
    Array,
    Object,
    String,
    Number,
    Boolean,
    RegExp,
    Error,
    JSON,
    URL,
    URLSearchParams,
    encodeURIComponent,
    decodeURIComponent,
    setTimeout,
    clearTimeout,
  };
  sandbox['globalThis'] = sandbox;
  vm.runInNewContext(src, sandbox, { filename: 'src/ui/app.js' });
  const api = sandbox['__T3HubMeshGraph'] as MeshGraphApi | undefined;
  assert.ok(api, 'Expected production src/ui/app.js to expose globalThis.__T3HubMeshGraph');
  return api;
}

function makeEnv(id: string, label: string, trustTier: string, extra: Record<string, unknown> = {}) {
  return {
    id,
    label,
    trustTier,
    status: 'active',
    online: true,
    meshEnabled: true,
    lifecycle: 'persistent',
    transportClass: 'tailnet',
    ...extra,
  };
}

function makeEdge(
  sourceEnvId: string,
  targetEnvId: string,
  desiredAccess: string,
  state: string,
  extra: Record<string, unknown> = {},
) {
  return {
    sourceEnvId,
    sourceLabel: sourceEnvId,
    sourceTier: 'core',
    targetEnvId,
    targetLabel: targetEnvId,
    targetTier: 'workstation',
    desiredAccess,
    observedAccess: state === 'CONVERGED' ? desiredAccess : null,
    accessOverride: null,
    overrideExpiresAt: null,
    approvedBy: null,
    state,
    targetSessionId: null,
    observedExpiresAt: null,
    lastLinkedUrl: null,
    observedUrls: [],
    retryAfter: null,
    attemptCount: 0,
    lastReconciledAt: null,
    lastError: null,
    ...extra,
  };
}

function assertZeroNodeOverlaps(
  nodes: Array<{ id: string; x: number; y: number; width: number; height: number }>,
  label: string,
) {
  for (let i = 0; i < nodes.length; i += 1) {
    for (let j = i + 1; j < nodes.length; j += 1) {
      const a = nodes[i]!;
      const b = nodes[j]!;
      const overlapX = Math.abs(a.x - b.x) < (a.width + b.width) / 2;
      const overlapY = Math.abs(a.y - b.y) < (a.height + b.height) / 2;
      assert.equal(
        overlapX && overlapY,
        false,
        `${label}: nodes ${a.id} (${a.x},${a.y}) and ${b.id} (${b.x},${b.y}) overlap`,
      );
    }
  }
}

describe('mesh-graph: pure pairing model, deterministic layout, ARIA, DTO routes, and CSP', () => {
  const MG = loadProductionMeshGraph();

  it('classifies all backend edge states into the 6 Signal Instrument categories plus none (fail-visible unknown)', () => {
    assert.equal(MG.classifyEdgeState('BACKOFF_ERROR'), 'failed');
    assert.equal(MG.classifyEdgeState('INCOMPATIBLE'), 'failed');
    assert.equal(MG.classifyEdgeState('NEEDS_REAUTH'), 'failed');
    assert.equal(MG.classifyEdgeState('QUARANTINED'), 'quarantined');
    assert.equal(MG.classifyEdgeState('DRIFT_UPGRADE_WAIT'), 'drift');
    assert.equal(MG.classifyEdgeState('OBSERVE_ONLY'), 'drift');
    for (const s of ['PENDING', 'LINKING', 'RENEWING', 'UNLINKING', 'WAITING_HOST', 'CO_PRESENCE']) {
      assert.equal(MG.classifyEdgeState(s), 'pending', `Expected ${s} -> pending`);
    }
    assert.equal(MG.classifyEdgeState('UNREACHABLE_ZONE'), 'unreachable');
    assert.equal(MG.classifyEdgeState('CONVERGED'), 'converged');
    assert.equal(MG.classifyEdgeState('NONE'), 'none');
    assert.equal(MG.classifyEdgeState('REMOVED'), 'none');
    assert.equal(MG.classifyEdgeState(''), 'none');
    assert.equal(MG.classifyEdgeState(null), 'none');
    assert.equal(MG.classifyEdgeState('FUTURE_UNKNOWN_STATE'), 'pending');
  });

  it('enforces exact pair state precedence ladder failed > quarantined > drift > pending > unreachable > converged > none', () => {
    const ladder = ['none', 'converged', 'unreachable', 'pending', 'drift', 'quarantined', 'failed'];
    for (let i = 0; i < ladder.length; i += 1) {
      for (let j = 0; j < ladder.length; j += 1) {
        const expected = ladder[Math.max(i, j)]!;
        assert.equal(MG.resolvePairCategory(ladder[i]!, ladder[j]!), expected);
      }
    }
  });

  it('collapses bidirectional pairs, normalizes one-way and sparse reverse-only pairs, omits inactive pairs, and respects UNREACHABLE_ZONE toggle', () => {
    const envs = [
      makeEnv('env-a', 'core-hub', 'core'),
      makeEnv('env-b', 'dev-ws', 'workstation'),
      makeEnv('env-c', 'worker-01', 'worker'),
      makeEnv('env-d', 'sandbox-01', 'sandbox'),
    ];

    const edges = [
      // Bidirectional asymmetric access + disagreeing states (converged vs backoff_error)
      makeEdge('env-a', 'env-b', 'full-access', 'CONVERGED', {
        sourceLabel: 'core-hub',
        targetLabel: 'dev-ws',
      }),
      makeEdge('env-b', 'env-a', 'approval-required', 'BACKOFF_ERROR', {
        sourceLabel: 'dev-ws',
        targetLabel: 'core-hub',
        accessOverride: 'approval-required',
      }),
      // One-way A -> C (C -> A is NONE)
      makeEdge('env-a', 'env-c', 'full-access', 'CONVERGED', {
        sourceLabel: 'core-hub',
        targetLabel: 'worker-01',
      }),
      makeEdge('env-c', 'env-a', 'none', 'NONE', {
        sourceLabel: 'worker-01',
        targetLabel: 'core-hub',
      }),
      // Sparse reverse-only active: D -> B active, B -> D missing entirely!
      makeEdge('env-d', 'env-b', 'read-only', 'DRIFT_UPGRADE_WAIT', {
        sourceLabel: 'sandbox-01',
        targetLabel: 'dev-ws',
        policySource: 'custom-rule',
        ruleId: 'rule-42',
      }),
      // Inactive pair C <-> D (NONE both ways)
      makeEdge('env-c', 'env-d', 'none', 'NONE'),
      makeEdge('env-d', 'env-c', 'none', 'NONE'),
      // Unreachable zone B -> C only
      makeEdge('env-b', 'env-c', 'none', 'UNREACHABLE_ZONE'),
    ];

    const withUnreachable = MG.pairDirectedEdges(envs, edges, { includeUnreachable: true });
    assert.equal(withUnreachable.edges.length, 4);
    assert.equal(withUnreachable.inactivePairCount, 2); // {C,D} and unseen {A,D}

    // Paint order: converged (1) -> unreachable (2) -> drift (4) -> failed (6) (highest severity painted ON TOP)
    assert.deepEqual(
      Array.from(withUnreachable.edges, (e) => e.category),
      ['converged', 'unreachable', 'drift', 'failed'],
    );

    const bidir = withUnreachable.edges.find((e) => e.direction === 'bidirectional')!;
    assert.equal(bidir.sourceId, 'env-a');
    assert.equal(bidir.targetId, 'env-b');
    assert.equal(bidir.forwardCategory, 'converged');
    assert.equal(bidir.reverseCategory, 'failed');
    assert.equal(bidir.category, 'failed');
    assert.equal(bidir.asymmetricAccess, true);
    assert.equal(bidir.asymmetricState, true);
    assert.equal(bidir.hasOverride, true);

    // One-way A -> C
    const oneWayAC = withUnreachable.edges.find(
      (e) => e.sourceId === 'env-a' && e.targetId === 'env-c',
    )!;
    assert.equal(oneWayAC.direction, 'one-way');
    assert.equal(oneWayAC.forwardCategory, 'converged');
    assert.equal(oneWayAC.reverseCategory, null);
    assert.ok(oneWayAC.reverse !== null);

    // Sparse reverse-only D -> B normalized with sourceId=env-d, targetId=env-b, preserving future policy metadata
    const sparseDB = withUnreachable.edges.find(
      (e) => e.sourceId === 'env-d' && e.targetId === 'env-b',
    )!;
    assert.equal(sparseDB.direction, 'one-way');
    assert.equal(sparseDB.reverse, null);
    assert.equal(sparseDB.forward['policySource'], 'custom-rule');
    assert.equal(sparseDB.forward['ruleId'], 'rule-42');

    // Excluding UNREACHABLE_ZONE omits B -> C
    const withoutUnreachable = MG.pairDirectedEdges(envs, edges, { includeUnreachable: false });
    assert.equal(withoutUnreachable.edges.length, 3);
    assert.equal(withoutUnreachable.inactivePairCount, 3);
  });

  it('produces deterministic layouts regardless of input order and guarantees zero bounding-box overlaps at N = 2, 8, 16, 32', () => {
    const tiers = ['core', 'workstation', 'worker', 'sandbox'];
    for (const count of [2, 8, 16, 32]) {
      const nodes = [];
      for (let i = 0; i < count; i += 1) {
        const tier = i === 0 ? 'core' : i <= Math.floor(count / 4) ? 'workstation' : tiers[2 + (i % 2)]!;
        nodes.push(makeEnv(`env-${String(i).padStart(2, '0')}`, `${tier}-${String(i).padStart(2, '0')}`, tier));
      }
      const reversed = [...nodes].reverse();
      const layoutA = MG.computeMeshLayout(nodes, []);
      const layoutB = MG.computeMeshLayout(reversed, []);

      assert.equal(layoutA.nodes.length, count);
      assertZeroNodeOverlaps(layoutA.nodes, `N=${count}`);
      assert.deepEqual(
        layoutA.nodes.map((n) => ({ id: n.id, x: n.x, y: n.y, w: n.width, h: n.height })),
        layoutB.nodes.map((n) => ({ id: n.id, x: n.x, y: n.y, w: n.width, h: n.height })),
        `Layout must be deterministic for N=${count}`,
      );
    }

    // Also test homogeneous single-tier 16-node fleet
    const singleTier = Array.from({ length: 16 }, (_, i) =>
      makeEnv(`ws-${i}`, `ws-${String(i).padStart(2, '0')}`, 'workstation'),
    );
    const singleLayout = MG.computeMeshLayout(singleTier, []);
    assertZeroNodeOverlaps(singleLayout.nodes, 'N=16 single-tier');
  });

  it('clips edge endpoints cleanly outside node boundaries and bends collinear edges around intervening nodes', () => {
    const nA = { id: 'a', x: 100, y: 200, width: 140, height: 44 };
    const nB = { id: 'b', x: 350, y: 200, width: 140, height: 44 };
    const nC = { id: 'c', x: 600, y: 200, width: 140, height: 44 };

    // Direct non-collinear edge A -> B
    const straight = MG.computeEdgeGeometry(nA, nB, [nA, nB], 7);
    assert.equal(straight.curved, false);
    assert.ok(straight.pathD.startsWith('M '));
    assert.ok(straight.pathD.includes(' L '));
    // Endpoint sits strictly outside node A right border (100 + 70 + 7 = 177) and node B left border (350 - 70 - 7 = 273)
    assert.equal(straight.startX, 177);
    assert.equal(straight.endX, 273);

    // Collinear edge A -> C with B sitting directly in between must curve via Q
    const curved = MG.computeEdgeGeometry(nA, nC, [nA, nB, nC], 7);
    assert.equal(curved.curved, true);
    assert.ok(curved.pathD.includes(' Q '), `Expected quadratic Bezier curve, got: ${curved.pathD}`);
    assert.ok(Math.abs(curved.labelY - 200) > 20, 'Curved midpoint must clear intervening node B');
  });

  it('generates plain-English ARIA labels for edges and nodes', () => {
    const core = makeEnv('env-core', 'core-hub', 'core');
    const devWs = makeEnv('env-ws', 'dev-ws', 'workstation');
    const worker = makeEnv('env-wrk', 'worker-01', 'worker', { online: false, meshEnabled: false });
    const nodeById = new Map([
      [core.id, core],
      [devWs.id, devWs],
      [worker.id, worker],
    ]);

    const bidirOk = MG.pairDirectedEdges(
      [core, devWs],
      [
        makeEdge(core.id, devWs.id, 'full-access', 'CONVERGED', { sourceLabel: 'core-hub', targetLabel: 'dev-ws' }),
        makeEdge(devWs.id, core.id, 'full-access', 'CONVERGED', { sourceLabel: 'dev-ws', targetLabel: 'core-hub' }),
      ],
    ).edges[0]!;
    assert.equal(
      MG.describeEdgeAriaLabel(bidirOk, nodeById),
      'core-hub connects to dev-ws, bidirectional, full-access, converged',
    );

    const bidirAsym = MG.pairDirectedEdges(
      [core, devWs],
      [
        makeEdge(core.id, devWs.id, 'full-access', 'CONVERGED', { sourceLabel: 'core-hub', targetLabel: 'dev-ws' }),
        makeEdge(devWs.id, core.id, 'approval-required', 'BACKOFF_ERROR', { sourceLabel: 'dev-ws', targetLabel: 'core-hub' }),
      ],
    ).edges[0]!;
    assert.equal(
      MG.describeEdgeAriaLabel(bidirAsym, nodeById),
      'core-hub connects to dev-ws, bidirectional, core-hub to dev-ws full-access converged, dev-ws to core-hub approval-required backoff error',
    );

    const oneWay = MG.pairDirectedEdges(
      [core, worker],
      [
        makeEdge(core.id, worker.id, 'full-access', 'CONVERGED', { sourceLabel: 'core-hub', targetLabel: 'worker-01' }),
      ],
    ).edges[0]!;
    assert.equal(
      MG.describeEdgeAriaLabel(oneWay, nodeById),
      'core-hub connects to worker-01, one-way from core-hub to worker-01, full-access, converged',
    );

    assert.equal(
      MG.describeNodeAriaLabel(core, { outgoing: 2, incoming: 1, issues: 0 }),
      'core-hub, core tier, online, 2 outgoing, 1 incoming',
    );
    assert.equal(
      MG.describeNodeAriaLabel(worker, { outgoing: 0, incoming: 1, issues: 2 }),
      'worker-01, worker tier, offline, mesh disabled, 0 outgoing, 1 incoming, 2 issues',
    );
  });

  it('exposes lastLinkedUrl and observedUrls on GET /hub/api/v1/mesh from mesh_edge_state', async () => {
    const tmpDir = makeTempDir('t3-hub-mesh-dto-');
    const config = makeTestConfig(tmpDir, { allowLoopbackForTests: false });
    const ownerIp = '100.64.88.10';
    const whois = makeMockWhoIs({
      [ownerIp]: {
        peerIp: ownerIp,
        nodeStableId: 'owner-mesh-dto-1',
        nodeName: 'owner.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
    });

    const server = new HubServer({ config, whois });
    try {
      const sock = await server.listenUnix(config.socketPath);
      const envA = server.db.insertEnvironment({
        id: 'env-core-hub-uuid',
        environmentId: 'env-core-hub-id',
        label: 'core-hub',
        primaryUrl: 'https://core-hub.example.ts.net:7443',
        lifecycle: 'persistent',
        trustTier: 'core',
        status: 'active',
        meshEnabled: true,
        dpopThumbprint: 'thumb-a',
        dpopPrivateJwk: { kty: 'EC', crv: 'P-256' },
        dpopAccessToken: 'tok-a',
        dpopTokenExpiresAt: '2027-01-01T00:00:00.000Z',
        dpopWindowExpiresAt: '2027-02-01T00:00:00.000Z',
        online: true,
      });
      const envB = server.db.insertEnvironment({
        id: 'env-dev-ws-uuid',
        environmentId: 'env-dev-ws-id',
        label: 'dev-ws',
        primaryUrl: 'https://dev-ws.example.ts.net:7443',
        lifecycle: 'persistent',
        trustTier: 'workstation',
        status: 'active',
        meshEnabled: true,
        dpopThumbprint: 'thumb-b',
        dpopPrivateJwk: { kty: 'EC', crv: 'P-256' },
        dpopAccessToken: 'tok-b',
        dpopTokenExpiresAt: '2027-01-01T00:00:00.000Z',
        dpopWindowExpiresAt: '2027-02-01T00:00:00.000Z',
        online: true,
      });

      server.db.upsertMeshEdgeState({
        sourceEnvId: envA.id,
        targetEnvId: envB.id,
        desiredAccess: 'full-access',
        observedAccess: 'full-access',
        targetSessionId: 'sid-ab',
        state: 'CONVERGED',
        observedUrls: [
          'https://dev-ws.example.ts.net:7443',
          'https://dev-ws-alt.example.ts.net:7443',
        ],
        lastLinkedUrl: 'https://dev-ws.example.ts.net:7443',
      });

      server.db.upsertMeshEdgeState({
        sourceEnvId: envB.id,
        targetEnvId: envA.id,
        desiredAccess: 'approval-required',
        observedAccess: null,
        state: 'PENDING',
        observedUrls: null,
        lastLinkedUrl: null,
      });

      const preAuthRes = await unixRequest(sock, {
        path: '/hub/api/v1/mesh',
        headers: { 'x-forwarded-for': ownerIp },
      });
      assert.equal(preAuthRes.status, 401);

      const csrfHeaders = {
        'x-forwarded-for': ownerIp,
        origin: config.origin,
        'sec-fetch-site': 'same-origin',
        'x-t3-hub-csrf': '1',
      };
      const passkey = new VirtualPasskey();
      const regOpt = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/auth/webauthn/register/options',
        headers: csrfHeaders,
        body: { bootstrapToken: config.bootstrapToken },
      });
      assert.equal(regOpt.status, 200);
      const regVerify = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/auth/webauthn/register/verify',
        headers: csrfHeaders,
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
      const cookie = extractCookiePair(regVerify.headers['set-cookie']);

      const res = await unixRequest(sock, {
        path: '/hub/api/v1/mesh',
        headers: { 'x-forwarded-for': ownerIp, cookie },
      });
      assert.equal(res.status, 200);
      const edges = res.json?.['edges'] as Array<Record<string, unknown>>;
      const ab = edges.find((e) => e['sourceEnvId'] === envA.id && e['targetEnvId'] === envB.id);
      const ba = edges.find((e) => e['sourceEnvId'] === envB.id && e['targetEnvId'] === envA.id);
      assert.ok(ab);
      assert.ok(ba);
      assert.equal(ab['lastLinkedUrl'], 'https://dev-ws.example.ts.net:7443');
      assert.deepEqual(ab['observedUrls'], [
        'https://dev-ws.example.ts.net:7443',
        'https://dev-ws-alt.example.ts.net:7443',
      ]);
      assert.equal(ba['lastLinkedUrl'], null);
      assert.deepEqual(ba['observedUrls'], []);
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('enforces strict CSP invariants, zero inline styles, reduced-motion CSS, and required mesh graph DOM hooks', () => {
    const html = fs.readFileSync(path.join(UI_DIR, 'index.html'), 'utf8');
    const css = fs.readFileSync(path.join(UI_DIR, 'app.css'), 'utf8');
    const js = fs.readFileSync(path.join(UI_DIR, 'app.js'), 'utf8');

    const scripts = html.match(/<script\b[^>]*>[\s\S]*?<\/script>/gi) ?? [];
    assert.equal(scripts.length, 1, 'Expected exactly one external <script> tag');
    assert.ok(scripts[0]!.includes('src="/hub/assets/app.js"'));
    assert.equal(/<style\b/i.test(html), false, 'Zero <style> tags');
    assert.equal(/\bstyle\s*=/i.test(html), false, 'Zero style= attributes in HTML');
    assert.equal(js.includes('innerHTML'), false, 'Zero innerHTML in app.js');
    assert.equal(/\.style\./.test(js), false, 'Zero .style.* mutations in app.js');
    assert.equal(/setAttribute\s*\(\s*['"]style['"]/.test(js), false, 'Zero setAttribute("style", ...) in app.js');
    assert.equal(/style\s*=\s*['"]/.test(js), false, 'Zero style="..." attributes in app.js');
    assert.ok(css.includes('prefers-reduced-motion: reduce'), 'app.css must include reduced-motion rule');

    for (const id of [
      'id="mesh-telemetry-strip"',
      'id="mesh-graph-wrap"',
      'id="mesh-graph-hud"',
      'aria-atomic="true"',
      'id="mesh-graph-kbd-hint"',
      'id="mesh-graph-canvas-wrap"',
      'id="mesh-graph-legend"',
      'id="mesh-matrix-wrap"',
      'id="mesh-tier-matrix-wrap"',
      'id="btn-edit-tier-matrix"',
      'id="btn-mesh-view-graph"',
      'id="btn-mesh-view-matrix"',
      'id="mesh-graph-search"',
      'id="mesh-graph-status-filter"',
      'id="mesh-graph-show-unreachable"',
      'id="btn-mesh-focus-nodes"',
      'id="btn-mesh-focus-edges"',
      'id="btn-mesh-zoom-out"',
      'id="btn-mesh-zoom-in"',
      'id="btn-mesh-zoom-fit"',
      'id="mesh-graph-zoom-label"',
    ]) {
      assert.ok(html.includes(id), `Expected index.html to include ${id}`);
    }

    // P1-4, P2-3, P2-4 CSS invariants (WCAG border contrast, distinct dash patterns, focus halo, mobile touch-action, distinct WRK/SBX tiers)
    for (const cssMarker of [
      '--mg-node-border: #5a6678;',
      '--mg-node-border: #827c70;',
      '--mg-tier-sandbox: #a78bfa;',
      '--mg-tier-sandbox: #6d28d9;',
      '.mg-edge-focus-halo',
      '.mg-edge:focus-visible .mg-edge-pill-bg',
      'stroke-dasharray: 12 4;',
      'stroke-dasharray: 4 5;',
      'stroke-dasharray: 10 3 2 3;',
      'stroke-dasharray: 1.5 6;',
      'stroke-dasharray: 1 3.5;',
      '.mg-tier-worker .mg-node-accent { fill: var(--zone); }',
      '.mg-tier-sandbox .mg-node-accent { fill: var(--mg-tier-sandbox); }',
      'touch-action: pan-y;',
      '.mesh-graph-svg.mg-is-zoomed',
      '.sr-only',
    ]) {
      assert.ok(css.includes(cssMarker), `Expected app.css to include ${cssMarker}`);
    }

    // P1-5, P1-6, P2-1, P2-2, P2-3, P2-4 JS structural invariants
    for (const jsMarker of [
      'mg-node-text-clip',
      'aria-describedby',
      'applyMeshGraphSearchHighlight',
      'stashMeshFocusBeforeDrawerClose',
      'Blocked / Overridden Peers',
      'Inspect / Override Other Peer',
      'filteredEdges.length > 10',
      'mg-is-zoomed',
      'ArrowLeft',
      'setRovingFocus',
    ]) {
      assert.ok(js.includes(jsMarker), `Expected app.js to include ${jsMarker}`);
    }
  });

  it('P1-1: sanitizes credentials/query/fragment/non-HTTP(S) schemes and redacts human/unapproved URLs for agent-token callers', async () => {
    assert.equal(
      sanitizeMeshRouteUrl('https://alice:secret@host.example.ts.net:7443/?token=abc#frag'),
      'https://host.example.ts.net:7443',
    );
    assert.equal(
      sanitizeMeshRouteUrl('https://alice:secret@host.example.ts.net:7443/api/v1?x=1#y'),
      'https://host.example.ts.net:7443/api/v1',
    );
    assert.equal(sanitizeMeshRouteUrl('javascript:alert(1)'), null);
    assert.equal(sanitizeMeshRouteUrl('ftp://host.example.ts.net/file'), null);
    assert.equal(sanitizeMeshRouteUrl('not-a-url'), null);
    assert.equal(sanitizeMeshRouteUrl(null), null);

    const tmpDir = makeTempDir('t3-hub-mesh-redact-');
    const adminSockPath = path.join(tmpDir, 'admin.sock');
    const config = makeTestConfig(tmpDir, { allowLoopbackForTests: false, adminSocketPath: adminSockPath });
    const ownerIp = '100.64.88.20';
    const agentIp = '100.64.88.21';
    const whois = makeMockWhoIs({
      [ownerIp]: {
        peerIp: ownerIp,
        nodeStableId: 'owner-redact-1',
        nodeName: 'owner.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
      [agentIp]: {
        peerIp: agentIp,
        nodeStableId: 'n-agent-mesh-ro',
        nodeName: 'agent.example.ts.net',
        nodeTags: ['tag:t3-agent'],
        userLogin: 'tagged-devices',
        capMap: {},
      },
    });

    const server = new HubServer({ config, whois });
    try {
      const sock = await server.listenUnix(config.socketPath);
      await server.listenAdminUnix(adminSockPath);

      const envA = server.db.insertEnvironment({
        id: 'env-redact-a',
        environmentId: 'env-redact-a-id',
        label: 'core-hub',
        primaryUrl: 'https://core-hub.example.ts.net:7443',
        lifecycle: 'persistent',
        trustTier: 'core',
        status: 'active',
        meshEnabled: true,
        dpopThumbprint: 'thumb-ra',
        dpopPrivateJwk: { kty: 'EC', crv: 'P-256' },
        dpopAccessToken: 'tok-ra',
        dpopTokenExpiresAt: '2027-01-01T00:00:00.000Z',
        dpopWindowExpiresAt: '2027-02-01T00:00:00.000Z',
        online: true,
      });
      const envB = server.db.insertEnvironment({
        id: 'env-redact-b',
        environmentId: 'env-redact-b-id',
        label: 'dev-ws',
        primaryUrl: 'https://dev-ws.example.ts.net:7443',
        lifecycle: 'persistent',
        trustTier: 'workstation',
        status: 'active',
        meshEnabled: true,
        dpopThumbprint: 'thumb-rb',
        dpopPrivateJwk: { kty: 'EC', crv: 'P-256' },
        dpopAccessToken: 'tok-rb',
        dpopTokenExpiresAt: '2027-01-01T00:00:00.000Z',
        dpopWindowExpiresAt: '2027-02-01T00:00:00.000Z',
        online: true,
      });

      // Approved mesh route (visible to agent-token), human route (hidden), pending route (hidden)
      server.db.insertEnvironmentEndpoint({
        envId: envB.id,
        url: 'https://dev-ws-mesh.example.ts.net:7443',
        transportClass: 'tailnet',
        purpose: 'mesh',
        approvalStatus: 'approved',
      });
      server.db.insertEnvironmentEndpoint({
        envId: envB.id,
        url: 'https://dev-ws-human.example.ts.net:7443',
        transportClass: 'tailnet',
        purpose: 'human',
        approvalStatus: 'approved',
      });
      server.db.insertEnvironmentEndpoint({
        envId: envB.id,
        url: 'https://dev-ws-pending.example.ts.net:7443',
        transportClass: 'public-https',
        purpose: 'mesh',
        approvalStatus: 'pending',
      });

      server.db.upsertMeshEdgeState({
        sourceEnvId: envA.id,
        targetEnvId: envB.id,
        desiredAccess: 'full-access',
        observedAccess: 'full-access',
        targetSessionId: 'sid-ab-redact',
        state: 'CONVERGED',
        lastLinkedUrl: 'https://user:secret@dev-ws-human.example.ts.net:7443/?token=leak#frag',
        observedUrls: [
          'https://user:pass@dev-ws.example.ts.net:7443/?token=secret#frag',
          'https://dev-ws.example.ts.net:7443',
          'https://alice:pw@dev-ws-mesh.example.ts.net:7443/?q=1#h',
          'https://dev-ws-human.example.ts.net:7443/?secret=human',
          'https://dev-ws-pending.example.ts.net:7443/?secret=pending',
          'javascript:alert(1)',
        ],
      });

      // Edge B -> A carries a credentialed non-root URL and non-http scheme in lastLinkedUrl
      server.db.upsertMeshEdgeState({
        sourceEnvId: envB.id,
        targetEnvId: envA.id,
        desiredAccess: 'approval-required',
        observedAccess: 'approval-required',
        targetSessionId: 'sid-ba-redact',
        state: 'CONVERGED',
        lastLinkedUrl: 'javascript:alert(2)',
        observedUrls: [
          'https://admin:pw@core-hub.example.ts.net:7443/?auth=topsecret#s',
        ],
      });

      // Mint readonly agent-token via admin.sock
      const mintRes = await unixRequest(adminSockPath, {
        method: 'POST',
        path: '/hub/api/v1/tokens',
        body: {
          label: 'mesh-reader-bot',
          bindingType: 'stable_id',
          bindingValue: 'n-agent-mesh-ro',
          preset: 'readonly',
          ttl: '1h',
        },
      });
      assert.equal(mintRes.status, 201, `Mint failed: ${mintRes.text}`);
      const rawToken = String(mintRes.json?.['token']);

      // 1. Owner (with passkey session cookie) gets credentials/query/fragment/javascript stripped,
      //    while retaining approved+human+pending sanitized URLs
      const csrfHeaders = {
        'x-forwarded-for': ownerIp,
        origin: config.origin,
        'sec-fetch-site': 'same-origin',
        'x-t3-hub-csrf': '1',
      };
      const passkey = new VirtualPasskey();
      const regOpt = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/auth/webauthn/register/options',
        headers: csrfHeaders,
        body: { bootstrapToken: config.bootstrapToken },
      });
      assert.equal(regOpt.status, 200);
      const regVerify = await unixRequest(sock, {
        method: 'POST',
        path: '/hub/api/v1/auth/webauthn/register/verify',
        headers: csrfHeaders,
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
      const ownerCookie = extractCookiePair(regVerify.headers['set-cookie']);

      const ownerRes = await unixRequest(sock, {
        path: '/hub/api/v1/mesh',
        headers: { 'x-forwarded-for': ownerIp, cookie: ownerCookie },
      });
      assert.equal(ownerRes.status, 200);
      assert.equal(ownerRes.text.includes('user:pass'), false);
      assert.equal(ownerRes.text.includes('token=secret'), false);
      assert.equal(ownerRes.text.includes('token=leak'), false);
      assert.equal(ownerRes.text.includes('javascript:'), false);
      assert.equal(ownerRes.text.includes('#frag'), false);

      const ownerEdges = ownerRes.json?.['edges'] as Array<Record<string, unknown>>;
      const ownerAB = ownerEdges.find((e) => e['sourceEnvId'] === envA.id && e['targetEnvId'] === envB.id)!;
      const ownerBA = ownerEdges.find((e) => e['sourceEnvId'] === envB.id && e['targetEnvId'] === envA.id)!;
      assert.equal(ownerAB['lastLinkedUrl'], 'https://dev-ws-human.example.ts.net:7443');
      assert.deepEqual(ownerAB['observedUrls'], [
        'https://dev-ws.example.ts.net:7443',
        'https://dev-ws-mesh.example.ts.net:7443',
        'https://dev-ws-human.example.ts.net:7443',
        'https://dev-ws-pending.example.ts.net:7443',
      ]);
      assert.equal(ownerBA['lastLinkedUrl'], null);
      assert.deepEqual(ownerBA['observedUrls'], ['https://core-hub.example.ts.net:7443']);

      // 2. Agent-token MUST NOT see human or pending URLs in lastLinkedUrl or observedUrls
      const agentRes = await unixRequest(sock, {
        path: '/hub/api/v1/mesh',
        headers: {
          'x-forwarded-for': agentIp,
          authorization: `Bearer ${rawToken}`,
        },
      });
      assert.equal(agentRes.status, 200, `Agent request failed: ${agentRes.text}`);
      assert.equal(agentRes.text.includes('dev-ws-human'), false, 'agent-token must not see human URL');
      assert.equal(agentRes.text.includes('dev-ws-pending'), false, 'agent-token must not see pending URL');
      assert.equal(agentRes.text.includes('javascript:'), false);
      assert.equal(agentRes.text.includes('token=secret'), false);

      const agentEdges = agentRes.json?.['edges'] as Array<Record<string, unknown>>;
      const agentAB = agentEdges.find((e) => e['sourceEnvId'] === envA.id && e['targetEnvId'] === envB.id)!;
      assert.equal(agentAB['lastLinkedUrl'], null);
      assert.deepEqual(agentAB['observedUrls'], [
        'https://dev-ws.example.ts.net:7443',
        'https://dev-ws-mesh.example.ts.net:7443',
      ]);
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('P1-2: escalates unauthorized live links to drift and desired-with-none-state edges to pending', () => {
    for (const rawState of ['NONE', 'REMOVED', 'CONVERGED']) {
      assert.equal(
        MG.classifyDirectedEdge(makeEdge('a', 'b', 'none', rawState, { observedAccess: 'full-access' })),
        'drift',
        `Expected desired=none + observed=full-access + state=${rawState} -> drift`,
      );
    }
    for (const rawState of ['NONE', 'REMOVED', null]) {
      assert.equal(
        MG.classifyDirectedEdge({
          sourceEnvId: 'a',
          targetEnvId: 'b',
          desiredAccess: 'full-access',
          observedAccess: null,
          state: rawState,
        }),
        'pending',
        `Expected desired=full-access + state=${String(rawState)} -> pending`,
      );
    }

    const envs = [makeEnv('env-a', 'core-a', 'core'), makeEnv('env-b', 'ws-b', 'workstation')];

    // Standalone one-way unauthorized live link
    const standalone = MG.pairDirectedEdges(envs, [
      makeEdge('env-a', 'env-b', 'none', 'CONVERGED', { observedAccess: 'full-access' }),
    ]);
    assert.equal(standalone.edges.length, 1);
    assert.equal(standalone.edges[0]!.category, 'drift');
    assert.equal(standalone.edges[0]!.forwardCategory, 'drift');

    // Paired with CONVERGED forward edge -> combined category MUST be 'drift', NOT 'converged'
    const pairedDrift = MG.pairDirectedEdges(envs, [
      makeEdge('env-a', 'env-b', 'full-access', 'CONVERGED'),
      makeEdge('env-b', 'env-a', 'none', 'CONVERGED', { observedAccess: 'full-access' }),
    ]);
    assert.equal(pairedDrift.edges.length, 1);
    assert.equal(pairedDrift.edges[0]!.direction, 'bidirectional');
    assert.equal(pairedDrift.edges[0]!.forwardCategory, 'converged');
    assert.equal(pairedDrift.edges[0]!.reverseCategory, 'drift');
    assert.equal(pairedDrift.edges[0]!.category, 'drift');
    assert.equal(pairedDrift.edges[0]!.asymmetricState, true);
  });

  it('P1-3: formats compact edge labels without "none" pills and aligns bidirectional labels spatially', () => {
    const envs = [
      makeEnv('ffff-core', 'core-left', 'core'),
      makeEnv('0000-ws', 'ws-right', 'workstation'),
    ];

    // Bidirectional QUARANTINED (desired=none both ways) -> 'quarantined'
    const bidirQuar = MG.pairDirectedEdges(envs, [
      makeEdge('ffff-core', '0000-ws', 'none', 'QUARANTINED'),
      makeEdge('0000-ws', 'ffff-core', 'none', 'QUARANTINED'),
    ]).edges[0]!;
    assert.equal(MG.formatCompactEdgeLabel(bidirQuar), 'quarantined');

    // Bidirectional UNREACHABLE_ZONE -> 'unreachable'
    const bidirUnreach = MG.pairDirectedEdges(envs, [
      makeEdge('ffff-core', '0000-ws', 'none', 'UNREACHABLE_ZONE'),
      makeEdge('0000-ws', 'ffff-core', 'none', 'UNREACHABLE_ZONE'),
    ]).edges[0]!;
    assert.equal(MG.formatCompactEdgeLabel(bidirUnreach), 'unreachable');

    // One-way UNLINKING & BACKOFF_ERROR with desired=none
    const oneWayUnlink = MG.pairDirectedEdges(envs, [
      makeEdge('ffff-core', '0000-ws', 'none', 'UNLINKING'),
    ]).edges[0]!;
    assert.equal(MG.formatCompactEdgeLabel(oneWayUnlink), 'unlinking');

    const oneWayFailed = MG.pairDirectedEdges(envs, [
      makeEdge('ffff-core', '0000-ws', 'none', 'BACKOFF_ERROR'),
    ]).edges[0]!;
    assert.equal(MG.formatCompactEdgeLabel(oneWayFailed), 'failed');

    // Equal-access asymmetric-state -> includes severity category
    const equalAccessAsym = MG.pairDirectedEdges(envs, [
      makeEdge('ffff-core', '0000-ws', 'full-access', 'CONVERGED'),
      makeEdge('0000-ws', 'ffff-core', 'full-access', 'BACKOFF_ERROR'),
    ]).edges[0]!;
    assert.equal(MG.formatCompactEdgeLabel(equalAccessAsym), 'full · failed');

    // Spatially-inverted UUID ordering: ffff-core at left (x=170) -> 0000-ws at right (x=590)
    const spatialPair = MG.pairDirectedEdges(envs, [
      makeEdge('ffff-core', '0000-ws', 'full-access', 'CONVERGED'),
      makeEdge('0000-ws', 'ffff-core', 'approval-required', 'CONVERGED'),
    ]).edges[0]!;
    // Because '0000-ws' < 'ffff-core', sourceId='0000-ws' (at x=590) and targetId='ffff-core' (at x=170)
    assert.equal(spatialPair.sourceId, '0000-ws');
    assert.equal(spatialPair.targetId, 'ffff-core');
    assert.equal(
      MG.formatCompactEdgeLabel(spatialPair, {
        srcPos: { x: 590, y: 140 },
        dstPos: { x: 170, y: 140 },
      }),
      'full ↔ approval',
    );
  });

  it('P2-5: handles empty/1-node fleets, self/dangling edges, duplicate edge severity retention, and buildMeshGraphModel', () => {
    const envA = makeEnv('env-a', 'core-a', 'core');
    const envB = makeEnv('env-b', 'ws-b', 'workstation');

    // Empty environments array MUST yield 0 edges (no phantom edges)
    const emptyEnvsRes = MG.pairDirectedEdges([], [makeEdge('env-a', 'env-b', 'full-access', 'CONVERGED')]);
    assert.equal(emptyEnvsRes.edges.length, 0);
    assert.equal(emptyEnvsRes.inactivePairCount, 0);

    // Self-edges and dangling edges are filtered out
    const cleaned = MG.pairDirectedEdges(
      [envA, envB],
      [
        makeEdge('env-a', 'env-a', 'full-access', 'CONVERGED'),
        makeEdge('env-a', 'env-missing', 'full-access', 'CONVERGED'),
        makeEdge('env-a', 'env-b', 'full-access', 'CONVERGED'),
      ],
    );
    assert.equal(cleaned.edges.length, 1);

    // Duplicate (src, dst) retains higher-severity / active entry regardless of order
    const dupOrder1 = MG.pairDirectedEdges(
      [envA, envB],
      [
        makeEdge('env-a', 'env-b', 'full-access', 'BACKOFF_ERROR'),
        makeEdge('env-a', 'env-b', 'full-access', 'CONVERGED'),
        makeEdge('env-a', 'env-b', 'none', 'NONE'),
      ],
    );
    assert.equal(dupOrder1.edges.length, 1);
    assert.equal(dupOrder1.edges[0]!.category, 'failed');

    const dupOrder2 = MG.pairDirectedEdges(
      [envA, envB],
      [
        makeEdge('env-a', 'env-b', 'none', 'NONE'),
        makeEdge('env-a', 'env-b', 'full-access', 'CONVERGED'),
        makeEdge('env-a', 'env-b', 'full-access', 'BACKOFF_ERROR'),
      ],
    );
    assert.equal(dupOrder2.edges.length, 1);
    assert.equal(dupOrder2.edges[0]!.category, 'failed');

    // Empty and 1-node fleets via buildMeshGraphModel
    const zeroModel = MG.buildMeshGraphModel({ environments: [], edges: [] });
    assert.equal(zeroModel.layout.nodes.length, 0);
    assert.equal(zeroModel.layout.edges.length, 0);

    const oneModel = MG.buildMeshGraphModel({ environments: [envA], edges: [] });
    assert.equal(oneModel.layout.nodes.length, 1);
    assert.equal(oneModel.layout.edges.length, 0);

    // buildMeshGraphModel filtering
    const twoModelIssues = MG.buildMeshGraphModel(
      {
        environments: [envA, envB],
        edges: [makeEdge('env-a', 'env-b', 'full-access', 'CONVERGED')],
      },
      { statusFilter: 'issues' },
    );
    assert.equal(twoModelIssues.pairedEdges.length, 1);
    assert.equal(twoModelIssues.filteredEdges.length, 0);
    assert.equal(twoModelIssues.layout.edges.length, 0);
  });
});
