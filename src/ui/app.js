'use strict';

(() => {
  const THEME_STORAGE_KEY = 't3hub_theme';
  const MESH_VIEW_STORAGE_KEY = 't3hub_mesh_view';
  const SVG_NS = 'http://www.w3.org/2000/svg';

  const SECTION_META = {
    overview: {
      title: 'Fleet Overview',
      subtitle: 'Real-time fleet posture, mesh convergence, and operational readiness',
    },
    environments: {
      title: 'Environments',
      subtitle: 'Enrolled T3 hosts, transport profiles, DPoP windows, and multi-route health',
    },
    mesh: {
      title: 'Directed Mesh',
      subtitle: 'Interactive directed peer-link graph, N × N matrix, reconciler telemetry, and trust-tier defaults',
    },
    devices: {
      title: 'Devices & Sessions',
      subtitle: 'Registered device inventory, host coverage, blast radius, and containment',
    },
    workers: {
      title: 'Workers & Pools',
      subtitle: 'Lane 2 WhoIs-verified workers, declarative pools, recipes, and join tokens',
    },
    tokens: {
      title: 'Agent Tokens',
      subtitle: 'Scoped, WhoIs-bound t3h_ credentials for CLI and MCP automation',
    },
    doctor: {
      title: 'Doctor & DR',
      subtitle: 'Read-only diagnostics, upgrade canaries, backup passkeys, and encrypted snapshots',
    },
    audit: {
      title: 'Audit Log',
      subtitle: 'Scrubbed local control-plane event trail with live SSE streaming',
    },
  };

  const state = {
    activeTab: 'overview',
    theme: 'auto',
    auth: {
      authenticated: false,
      ownerLogin: '',
      hasPasskeys: false,
      bootstrapRequired: false,
      sessionId: null,
      sessionExpiresAt: null,
      sessionAbsoluteExpiresAt: null,
      elevatedUntil: null,
      isElevated: false,
      stepUpTtlSeconds: 600,
      csrfToken: null,
    },
    sessions: [],
    passkeys: [],
    overview: null,
    environments: [],
    envFilter: '',
    mesh: null,
    policy: null,
    policyPreview: null,
    policyBuilderFrom: new Set(['tier:workstation']),
    policyBuilderTo: new Set(['tier:worker']),
    policyBuilderExclude: new Set(),
    meshView: 'graph',
    meshGraphSearch: '',
    meshGraphStatusFilter: 'all',
    meshGraphShowUnreachable: true,
    meshGraphViewport: null,
    pendingMeshGraphFocusKey: null,
    meshGraphActiveNodeId: null,
    meshGraphActiveEdgeId: null,
    meshGraphFocusControls: null,
    devices: null,
    blastRadius: null,
    activeEnrollSession: null,
    activeEnrollSessionPollTimer: null,
    activeEnrollSessionTickTimer: null,
    activeEnrollLaunchTimer: null,
    activeEnrollLaunchToken: 0,
    workers: null,
    recipes: [],
    pools: [],
    onboardSelectedIds: new Set(),
    onboardFilter: '',
    onboardShowIneligible: false,
    onboardInitialized: false,
    tokens: [],
    tokensLoaded: false,
    doctor: null,
    audit: [],
    auditHasMore: false,
    auditFilter: '',
    auditOutcomeFilter: 'all',
    auditLive: false,
    auditEventSource: null,
    lastMintedLinks: [],
    wizardCollapsed: false,
    doctorWizardOpen: false,
    backupSavedInSession: false,
    canaryResultsByEnv: {},
    confirmHandler: null,
    confirmBusy: false,
    pendingStepUpResolve: null,
    pendingCliLoginId: null,
    pendingCliLoginInfo: null,
    lastFocusedBeforeModal: null,
    lastFocusedBeforeDrawer: null,
    lastFocusedBeforeBootstrapModal: null,
    lastFocusedBeforeAddPasskeyModal: null,
    lastFocusedBeforeStepUpModal: null,
    lastFocusedBeforeCliModal: null,
  };

  const AGENT_SCOPES = [
    'read',
    'env:write',
    'mesh:operate',
    'worker:manage',
    'onboard:create',
    'security:revoke',
    'security:lockdown',
    'token:admin',
  ];

  const PRIVILEGED_AGENT_SCOPES = new Set([
    'onboard:create',
    'security:revoke',
    'security:lockdown',
    'token:admin',
  ]);

  const AGENT_SCOPE_PRESETS = {
    orchestrator: ['read', 'env:write', 'mesh:operate', 'worker:manage'],
    readonly: ['read'],
    'incident-responder': ['read', 'security:revoke', 'security:lockdown'],
  };

  const RECIPE_PROVIDERS = ['antigravity', 'muse', 'claudeAgent', 'codex', 'opencode'];
  const TRUST_TIERS = ['core', 'workstation', 'worker', 'sandbox'];
  const PEER_ACCESS_LEVELS = [
    'none',
    'read-only',
    'approval-required',
    'auto-accept-edits',
    'auto',
    'full-access',
  ];

  // ---- DOM helpers (strictly DOM-API only) ----
  const $ = (id) => document.getElementById(id);

  function el(tag, attrs = {}, children = []) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (v === undefined || v === null) continue;
      if (k === 'class') node.className = String(v);
      else if (k === 'text') node.textContent = String(v);
      else if (k.startsWith('on') && typeof v === 'function') {
        node.addEventListener(k.slice(2).toLowerCase(), v);
      } else {
        node.setAttribute(k, String(v));
      }
    }
    for (const child of Array.isArray(children) ? children : [children]) {
      if (child === undefined || child === null) continue;
      if (typeof child === 'string') node.appendChild(document.createTextNode(child));
      else node.appendChild(child);
    }
    return node;
  }

  function svgEl(tag, attrs = {}, children = []) {
    const node = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (v === undefined || v === null) continue;
      if (k === 'text') node.textContent = String(v);
      else if (k.startsWith('on') && typeof v === 'function') {
        node.addEventListener(k.slice(2).toLowerCase(), v);
      } else {
        node.setAttribute(k, String(v));
      }
    }
    for (const child of Array.isArray(children) ? children : [children]) {
      if (child === undefined || child === null) continue;
      if (typeof child === 'string') node.appendChild(document.createTextNode(child));
      else node.appendChild(child);
    }
    return node;
  }

  // ---- Pure, Policy-Agnostic Directed Mesh Graph Model & Deterministic Layout ----
  const MESH_STATE_SEVERITY = Object.freeze({
    none: 0,
    converged: 1,
    unreachable: 2,
    pending: 3,
    drift: 4,
    quarantined: 5,
    failed: 6,
  });

  const MESH_TIER_RANK = Object.freeze({
    core: 0,
    workstation: 1,
    worker: 2,
    sandbox: 3,
  });

  const MESH_EDGE_CATEGORIES = Object.freeze([
    'converged',
    'pending',
    'drift',
    'quarantined',
    'failed',
    'unreachable',
  ]);

  function cmpLex(a, b) {
    const sa = String(a ?? '');
    const sb = String(b ?? '');
    return sa < sb ? -1 : sa > sb ? 1 : 0;
  }

  function round1(n) {
    return Math.round(n * 10) / 10;
  }

  function classifyEdgeState(edgeState) {
    if (typeof edgeState !== 'string') return 'none';
    const s = edgeState.trim().toUpperCase();
    if (!s || s === 'NONE' || s === 'REMOVED') return 'none';
    if (s === 'BACKOFF_ERROR' || s === 'INCOMPATIBLE' || s === 'NEEDS_REAUTH') return 'failed';
    if (s === 'QUARANTINED') return 'quarantined';
    if (s === 'DRIFT_UPGRADE_WAIT' || s === 'OBSERVE_ONLY') return 'drift';
    if (
      s === 'PENDING' ||
      s === 'LINKING' ||
      s === 'RENEWING' ||
      s === 'UNLINKING' ||
      s === 'WAITING_HOST' ||
      s === 'CO_PRESENCE'
    ) {
      return 'pending';
    }
    if (s === 'UNREACHABLE_ZONE') return 'unreachable';
    if (s === 'CONVERGED') return 'converged';
    return 'pending';
  }

  function classifyDirectedEdge(edge) {
    const base = classifyEdgeState(edge && edge.state);
    const desired =
      edge && typeof edge.desiredAccess === 'string' && edge.desiredAccess
        ? edge.desiredAccess
        : 'none';
    const observed =
      edge && typeof edge.observedAccess === 'string' && edge.observedAccess
        ? edge.observedAccess
        : null;
    const hasObserved = Boolean(observed && observed !== 'none');
    if (desired === 'none' && hasObserved && (base === 'none' || base === 'converged')) {
      return 'drift';
    }
    if (desired !== 'none' && base === 'none') {
      return 'pending';
    }
    return base;
  }

  function resolvePairCategory(catA, catB) {
    const normA = Object.prototype.hasOwnProperty.call(MESH_STATE_SEVERITY, catA) ? catA : 'none';
    const normB = Object.prototype.hasOwnProperty.call(MESH_STATE_SEVERITY, catB) ? catB : 'none';
    return MESH_STATE_SEVERITY[normA] >= MESH_STATE_SEVERITY[normB] ? normA : normB;
  }

  function isDirectedEdgeActive(edge, opts) {
    if (!edge || typeof edge !== 'object') return false;
    const options = opts && typeof opts === 'object' ? opts : {};
    if (options.includeInactive === true) return true;
    const desired = typeof edge.desiredAccess === 'string' ? edge.desiredAccess : 'none';
    if (desired !== 'none') return true;
    const observed = typeof edge.observedAccess === 'string' ? edge.observedAccess : null;
    if (observed && observed !== 'none') return true;
    const cat = classifyDirectedEdge(edge);
    if (cat === 'failed' || cat === 'quarantined' || cat === 'drift' || cat === 'pending') {
      return true;
    }
    if (cat === 'unreachable' && options.includeUnreachable !== false) {
      return true;
    }
    return false;
  }

  function pairDirectedEdges(environments, edges, opts) {
    const options = opts && typeof opts === 'object' ? opts : {};
    const filterByEnv = Array.isArray(environments);
    const envList = filterByEnv ? environments : [];
    const edgeList = Array.isArray(edges) ? edges : [];
    const envIds = new Set(envList.map((e) => e && e.id).filter(Boolean));

    const directedByKey = new Map();
    const pairKeys = new Map();

    for (const edge of edgeList) {
      if (!edge || typeof edge !== 'object') continue;
      const src = edge.sourceEnvId;
      const dst = edge.targetEnvId;
      if (!src || !dst || src === dst) continue;
      if (filterByEnv && (!envIds.has(src) || !envIds.has(dst))) continue;
      const dKey = `${src}\u0000${dst}`;
      const existing = directedByKey.get(dKey);
      if (!existing) {
        directedByKey.set(dKey, edge);
      } else {
        const existingActive = isDirectedEdgeActive(existing, options);
        const nextActive = isDirectedEdgeActive(edge, options);
        const existingSev = MESH_STATE_SEVERITY[classifyDirectedEdge(existing)] || 0;
        const nextSev = MESH_STATE_SEVERITY[classifyDirectedEdge(edge)] || 0;
        if (
          (nextActive && !existingActive) ||
          (nextActive === existingActive && nextSev > existingSev)
        ) {
          directedByKey.set(dKey, edge);
        }
      }
      const a = cmpLex(src, dst) < 0 ? src : dst;
      const b = a === src ? dst : src;
      const pk = `${a}\u0000${b}`;
      if (!pairKeys.has(pk)) pairKeys.set(pk, [a, b]);
    }

    const items = [];
    let inactivePairCount = 0;

    for (const [a, b] of pairKeys.values()) {
      const edgeAB = directedByKey.get(`${a}\u0000${b}`) || null;
      const edgeBA = directedByKey.get(`${b}\u0000${a}`) || null;
      const activeAB = Boolean(edgeAB && isDirectedEdgeActive(edgeAB, options));
      const activeBA = Boolean(edgeBA && isDirectedEdgeActive(edgeBA, options));

      if (activeAB && activeBA) {
        const forwardCategory = classifyDirectedEdge(edgeAB);
        const reverseCategory = classifyDirectedEdge(edgeBA);
        items.push({
          id: `${a}<->${b}`,
          direction: 'bidirectional',
          sourceId: a,
          targetId: b,
          forward: edgeAB,
          reverse: edgeBA,
          forwardCategory,
          reverseCategory,
          category: resolvePairCategory(forwardCategory, reverseCategory),
          asymmetricAccess: edgeAB.desiredAccess !== edgeBA.desiredAccess,
          asymmetricState: edgeAB.state !== edgeBA.state || forwardCategory !== reverseCategory,
          hasOverride: Boolean(edgeAB.accessOverride || edgeBA.accessOverride),
        });
      } else if (activeAB) {
        const forwardCategory = classifyDirectedEdge(edgeAB);
        items.push({
          id: `${a}->${b}`,
          direction: 'one-way',
          sourceId: a,
          targetId: b,
          forward: edgeAB,
          reverse: edgeBA,
          forwardCategory,
          reverseCategory: null,
          category: forwardCategory,
          asymmetricAccess: false,
          asymmetricState: false,
          hasOverride: Boolean(edgeAB.accessOverride),
        });
      } else if (activeBA) {
        const forwardCategory = classifyDirectedEdge(edgeBA);
        items.push({
          id: `${b}->${a}`,
          direction: 'one-way',
          sourceId: b,
          targetId: a,
          forward: edgeBA,
          reverse: edgeAB,
          forwardCategory,
          reverseCategory: null,
          category: forwardCategory,
          asymmetricAccess: false,
          asymmetricState: false,
          hasOverride: Boolean(edgeBA.accessOverride),
        });
      } else {
        inactivePairCount += 1;
      }
    }

    if (envIds.size >= 2) {
      const totalUnorderedPairs = (envIds.size * (envIds.size - 1)) / 2;
      const unseenPairs = Math.max(0, totalUnorderedPairs - pairKeys.size);
      inactivePairCount += unseenPairs;
    }

    items.sort((x, y) => {
      const sevDiff =
        (MESH_STATE_SEVERITY[x.category] || 0) - (MESH_STATE_SEVERITY[y.category] || 0);
      if (sevDiff !== 0) return sevDiff;
      const srcDiff = cmpLex(x.sourceId, y.sourceId);
      if (srcDiff !== 0) return srcDiff;
      return cmpLex(x.targetId, y.targetId);
    });

    return { edges: items, inactivePairCount };
  }

  function clipRayToBox(node, ux, uy, clearance) {
    const hw = node.width / 2 + clearance;
    const hh = node.height / 2 + clearance;
    const tx = Math.abs(ux) > 1e-6 ? hw / Math.abs(ux) : Infinity;
    const ty = Math.abs(uy) > 1e-6 ? hh / Math.abs(uy) : Infinity;
    const s = Math.min(tx, ty);
    return { x: node.x + ux * s, y: node.y + uy * s };
  }

  function computeEdgeGeometry(srcNode, dstNode, allNodes, clearance = 7) {
    const dx = dstNode.x - srcNode.x;
    const dy = dstNode.y - srcNode.y;
    const dist = Math.hypot(dx, dy);
    if (dist < 1e-3) {
      return {
        pathD: `M ${round1(srcNode.x)} ${round1(srcNode.y)} L ${round1(dstNode.x)} ${round1(dstNode.y)}`,
        labelX: round1(srcNode.x),
        labelY: round1(srcNode.y),
        curved: false,
        startX: round1(srcNode.x),
        startY: round1(srcNode.y),
        endX: round1(dstNode.x),
        endY: round1(dstNode.y),
      };
    }

    const ux = dx / dist;
    const uy = dy / dist;
    const nx = -uy;
    const ny = ux;

    let hitCount = 0;
    let sumPerp = 0;
    let maxClearDist = 0;
    const nodes = Array.isArray(allNodes) ? allNodes : [];

    for (const c of nodes) {
      if (!c || c.id === srcNode.id || c.id === dstNode.id) continue;
      const vx = c.x - srcNode.x;
      const vy = c.y - srcNode.y;
      const proj = (vx * ux + vy * uy) / dist;
      if (proj <= 0.06 || proj >= 0.94) continue;
      const perp = vx * nx + vy * ny;
      const halfProjNormal = (c.width / 2) * Math.abs(nx) + (c.height / 2) * Math.abs(ny) + 22;
      if (Math.abs(perp) < halfProjNormal) {
        hitCount += 1;
        sumPerp += perp;
        const neededMidOffset = halfProjNormal + Math.abs(perp) + 18;
        if (neededMidOffset > maxClearDist) maxClearDist = neededMidOffset;
      }
    }

    if (hitCount > 0) {
      const sign = sumPerp > 1e-3 ? -1 : 1;
      const bend = Math.min(300, Math.max(115, maxClearDist * 2.05));
      const midX = (srcNode.x + dstNode.x) / 2;
      const midY = (srcNode.y + dstNode.y) / 2;
      const ctrlX = midX + nx * sign * bend;
      const ctrlY = midY + ny * sign * bend;

      const sdx = ctrlX - srcNode.x;
      const sdy = ctrlY - srcNode.y;
      const sLen = Math.hypot(sdx, sdy) || 1;
      const startPt = clipRayToBox(srcNode, sdx / sLen, sdy / sLen, clearance);

      const edx = ctrlX - dstNode.x;
      const edy = ctrlY - dstNode.y;
      const eLen = Math.hypot(edx, edy) || 1;
      const endPt = clipRayToBox(dstNode, edx / eLen, edy / eLen, clearance);

      const sx = round1(startPt.x);
      const sy = round1(startPt.y);
      const ex = round1(endPt.x);
      const ey = round1(endPt.y);
      const cx = round1(ctrlX);
      const cy = round1(ctrlY);
      return {
        pathD: `M ${sx} ${sy} Q ${cx} ${cy} ${ex} ${ey}`,
        labelX: round1(0.25 * sx + 0.5 * cx + 0.25 * ex),
        labelY: round1(0.25 * sy + 0.5 * cy + 0.25 * ey),
        curved: true,
        startX: sx,
        startY: sy,
        endX: ex,
        endY: ey,
      };
    }

    const startPt = clipRayToBox(srcNode, ux, uy, clearance);
    const endPt = clipRayToBox(dstNode, -ux, -uy, clearance);
    const sx = round1(startPt.x);
    const sy = round1(startPt.y);
    const ex = round1(endPt.x);
    const ey = round1(endPt.y);
    return {
      pathD: `M ${sx} ${sy} L ${ex} ${ey}`,
      labelX: round1((sx + ex) / 2),
      labelY: round1((sy + ey) / 2),
      curved: false,
      startX: sx,
      startY: sy,
      endX: ex,
      endY: ey,
    };
  }

  function splitIntoBalancedRings(list, maxPerRing) {
    if (!list.length) return [];
    if (list.length <= maxPerRing) return [list];
    const ringCount = Math.ceil(list.length / maxPerRing);
    const rings = [];
    // Distribute fewer nodes on inner rings, more on outer rings
    let remaining = list.length;
    let offset = 0;
    for (let r = 0; r < ringCount; r += 1) {
      const ringsLeft = ringCount - r;
      const base = Math.floor(remaining / ringsLeft);
      const take = r === ringCount - 1 ? remaining : Math.min(maxPerRing, Math.max(1, base));
      rings.push(list.slice(offset, offset + take));
      offset += take;
      remaining -= take;
    }
    return rings;
  }

  function computeMeshLayout(rawNodes, rawEdges) {
    const inputNodes = Array.isArray(rawNodes) ? rawNodes : [];
    const inputEdges = Array.isArray(rawEdges) ? rawEdges : [];
    const sorted = [...inputNodes].sort((a, b) => {
      const ra = Object.prototype.hasOwnProperty.call(MESH_TIER_RANK, a.trustTier)
        ? MESH_TIER_RANK[a.trustTier]
        : 4;
      const rb = Object.prototype.hasOwnProperty.call(MESH_TIER_RANK, b.trustTier)
        ? MESH_TIER_RANK[b.trustTier]
        : 4;
      if (ra !== rb) return ra - rb;
      const la = cmpLex(String(a.label || '').toLowerCase(), String(b.label || '').toLowerCase());
      if (la !== 0) return la;
      return cmpLex(a.id, b.id);
    });

    const n = sorted.length;
    const nodeWidth = n <= 8 ? 156 : n <= 20 ? 140 : 126;
    const nodeHeight = n <= 8 ? 50 : n <= 20 ? 44 : 38;
    const nodeDiag = Math.hypot(nodeWidth, nodeHeight);

    if (n === 0) {
      return {
        viewBox: { x: 0, y: 0, width: 760, height: 280 },
        nodeWidth,
        nodeHeight,
        nodes: [],
        edges: [],
      };
    }

    const positioned = [];
    let viewBox = { x: 0, y: 0, width: 760, height: 280 };

    if (n === 1) {
      positioned.push({
        id: sorted[0].id,
        node: sorted[0],
        x: 380,
        y: 140,
        width: nodeWidth,
        height: nodeHeight,
        ringIndex: 0,
      });
    } else if (n === 2) {
      positioned.push(
        {
          id: sorted[0].id,
          node: sorted[0],
          x: 170,
          y: 140,
          width: nodeWidth,
          height: nodeHeight,
          ringIndex: 0,
        },
        {
          id: sorted[1].id,
          node: sorted[1],
          x: 590,
          y: 140,
          width: nodeWidth,
          height: nodeHeight,
          ringIndex: 0,
        },
      );
    } else if (n <= 6) {
      const minChord = Math.hypot(nodeWidth + 24, nodeHeight + 24);
      const r = Math.max(152, minChord / (2 * Math.sin(Math.PI / n)));
      const rx = r * 1.1;
      const ry = r;
      const padX = nodeWidth / 2 + 56;
      const padY = nodeHeight / 2 + 46;
      const width = Math.max(760, Math.ceil(2 * (rx + padX)));
      const height = Math.max(400, Math.ceil(2 * (ry + padY)));
      const cx = width / 2;
      const cy = height / 2;
      viewBox = { x: 0, y: 0, width, height };
      for (let i = 0; i < n; i += 1) {
        const angle = -Math.PI / 2 + (2 * Math.PI * i) / n;
        positioned.push({
          id: sorted[i].id,
          node: sorted[i],
          x: round1(cx + rx * Math.cos(angle)),
          y: round1(cy + ry * Math.sin(angle)),
          width: nodeWidth,
          height: nodeHeight,
          ringIndex: 0,
        });
      }
    } else {
      const coreGroup = [];
      const wsGroup = [];
      const outerGroup = [];
      for (const item of sorted) {
        if (item.trustTier === 'core') coreGroup.push(item);
        else if (item.trustTier === 'workstation') wsGroup.push(item);
        else outerGroup.push(item);
      }

      const nonEmptyGroups = [coreGroup, wsGroup, outerGroup].filter((g) => g.length > 0);
      const rings = [];
      if (nonEmptyGroups.length === 1) {
        const only = nonEmptyGroups[0];
        if (only.length <= 10) {
          rings.push(only);
        } else {
          const innerCount = Math.min(8, Math.max(4, Math.floor(only.length / 3)));
          rings.push(only.slice(0, innerCount));
          rings.push(...splitIntoBalancedRings(only.slice(innerCount), 14));
        }
      } else {
        if (coreGroup.length) rings.push(...splitIntoBalancedRings(coreGroup, 8));
        if (wsGroup.length) rings.push(...splitIntoBalancedRings(wsGroup, 12));
        if (outerGroup.length) rings.push(...splitIntoBalancedRings(outerGroup, 14));
      }

      const minRadialGap = nodeDiag + 26;
      const radii = [];
      for (let rIdx = 0; rIdx < rings.length; rIdx += 1) {
        const count = rings[rIdx].length;
        const minIntraR =
          count <= 1 ? 0 : (nodeDiag + 20) / (2 * Math.sin(Math.PI / count));
        if (rIdx === 0) {
          radii.push(count === 1 ? 0 : Math.max(nodeDiag * 0.72, minIntraR));
        } else {
          radii.push(Math.max(radii[rIdx - 1] + minRadialGap, minIntraR));
        }
      }

      const maxR = radii[radii.length - 1] || 0;
      const padX = nodeWidth / 2 + 54;
      const padY = nodeHeight / 2 + 46;
      const width = Math.max(760, Math.ceil(2 * (maxR + padX)));
      const height = Math.max(440, Math.ceil(2 * (maxR + padY)));
      const cx = width / 2;
      const cy = height / 2;
      viewBox = { x: 0, y: 0, width, height };

      for (let rIdx = 0; rIdx < rings.length; rIdx += 1) {
        const ring = rings[rIdx];
        const radius = radii[rIdx];
        if (ring.length === 1 && radius === 0) {
          positioned.push({
            id: ring[0].id,
            node: ring[0],
            x: round1(cx),
            y: round1(cy),
            width: nodeWidth,
            height: nodeHeight,
            ringIndex: rIdx,
          });
          continue;
        }
        const phase = rIdx % 2 === 1 ? Math.PI / ring.length : 0;
        for (let i = 0; i < ring.length; i += 1) {
          const angle = -Math.PI / 2 + phase + (2 * Math.PI * i) / ring.length;
          positioned.push({
            id: ring[i].id,
            node: ring[i],
            x: round1(cx + radius * Math.cos(angle)),
            y: round1(cy + radius * Math.sin(angle)),
            width: nodeWidth,
            height: nodeHeight,
            ringIndex: rIdx,
          });
        }
      }
    }

    const posById = new Map(positioned.map((p) => [p.id, p]));
    const positionedEdges = [];
    for (const edgeItem of inputEdges) {
      if (!edgeItem) continue;
      const src = posById.get(edgeItem.sourceId);
      const dst = posById.get(edgeItem.targetId);
      if (!src || !dst) continue;
      positionedEdges.push({
        ...edgeItem,
        geometry: computeEdgeGeometry(src, dst, positioned, 7),
      });
    }

    return {
      viewBox,
      nodeWidth,
      nodeHeight,
      nodes: positioned,
      edges: positionedEdges,
    };
  }

  function humanizeEdgeState(edgeState) {
    return String(edgeState || 'none')
      .trim()
      .toLowerCase()
      .replace(/_/g, ' ');
  }

  function shortAccessLabel(access) {
    if (access === 'full-access') return 'full';
    if (access === 'approval-required') return 'approval';
    if (access === 'auto-accept-edits') return 'auto-edits';
    if (access === 'read-only') return 'ro';
    return String(access || 'none');
  }

  function buildMeshGraphModel(meshData, opts) {
    const options = opts && typeof opts === 'object' ? opts : {};
    const environments = Array.isArray(meshData && meshData.environments)
      ? meshData.environments
      : [];
    const rawEdges = Array.isArray(meshData && meshData.edges) ? meshData.edges : [];
    const paired = pairDirectedEdges(environments, rawEdges, options);
    const statusFilter = options.statusFilter || 'all';
    const filteredEdges = paired.edges.filter((item) => {
      if (statusFilter === 'converged') return item.category === 'converged';
      if (statusFilter === 'issues') {
        return (
          item.category === 'failed' ||
          item.category === 'quarantined' ||
          item.category === 'drift' ||
          item.category === 'pending'
        );
      }
      return true;
    });
    const layout = computeMeshLayout(environments, filteredEdges);
    return {
      environments,
      pairedEdges: paired.edges,
      filteredEdges,
      inactivePairCount: paired.inactivePairCount,
      layout,
    };
  }

  function edgePillPart(edge, category) {
    if (
      edge &&
      typeof edge.desiredAccess === 'string' &&
      edge.desiredAccess &&
      edge.desiredAccess !== 'none'
    ) {
      return shortAccessLabel(edge.desiredAccess);
    }
    const rawState =
      edge && typeof edge.state === 'string' ? edge.state.trim().toUpperCase() : '';
    if (rawState === 'UNLINKING') return 'unlinking';
    if (category === 'quarantined') return 'quarantined';
    if (category === 'unreachable') return 'unreachable';
    if (category === 'failed') return 'failed';
    if (category === 'drift') {
      return edge && edge.observedAccess && edge.observedAccess !== 'none'
        ? `obs:${shortAccessLabel(edge.observedAccess)}`
        : 'drift';
    }
    if (category === 'pending') return 'pending';
    return 'none';
  }

  function formatCompactEdgeLabel(edgeItem, opts) {
    if (!edgeItem || !edgeItem.forward) return '';
    const options = opts && typeof opts === 'object' ? opts : {};
    const forward = edgeItem.forward;
    const forwardCategory = edgeItem.forwardCategory || classifyDirectedEdge(forward);

    if (edgeItem.direction === 'bidirectional' && edgeItem.reverse) {
      const reverse = edgeItem.reverse;
      const reverseCategory = edgeItem.reverseCategory || classifyDirectedEdge(reverse);
      const fwdPart = edgePillPart(forward, forwardCategory);
      const revPart = edgePillPart(reverse, reverseCategory);

      let leftPart = fwdPart;
      let rightPart = revPart;
      const srcPos = options.srcPos;
      const dstPos = options.dstPos;
      if (
        srcPos &&
        dstPos &&
        (srcPos.x > dstPos.x || (srcPos.x === dstPos.x && srcPos.y > dstPos.y))
      ) {
        leftPart = revPart;
        rightPart = fwdPart;
      }

      if (leftPart === rightPart) {
        if (
          forward.desiredAccess &&
          forward.desiredAccess !== 'none' &&
          reverse.desiredAccess &&
          reverse.desiredAccess !== 'none' &&
          forward.desiredAccess === reverse.desiredAccess
        ) {
          if (
            edgeItem.asymmetricState &&
            (edgeItem.category === 'failed' ||
              edgeItem.category === 'quarantined' ||
              edgeItem.category === 'drift')
          ) {
            return `${shortAccessLabel(forward.desiredAccess)} · ${edgeItem.category}`;
          }
          return String(forward.desiredAccess);
        }
        return leftPart;
      }
      return `${leftPart} ↔ ${rightPart}`;
    }

    if (forward.desiredAccess && forward.desiredAccess !== 'none') {
      return String(forward.desiredAccess);
    }
    return edgePillPart(forward, forwardCategory);
  }

  function lookupNodeLabel(nodeById, id, fallback) {
    if (nodeById instanceof Map) {
      const hit = nodeById.get(id);
      if (hit && hit.label) return hit.label;
    } else if (nodeById && typeof nodeById === 'object' && nodeById[id] && nodeById[id].label) {
      return nodeById[id].label;
    }
    return fallback || id;
  }

  function describeEdgeAriaLabel(edgeItem, nodeById) {
    const srcLabel = lookupNodeLabel(
      nodeById,
      edgeItem.sourceId,
      edgeItem.forward && edgeItem.forward.sourceLabel,
    );
    const dstLabel = lookupNodeLabel(
      nodeById,
      edgeItem.targetId,
      edgeItem.forward && edgeItem.forward.targetLabel,
    );
    const fwdAccess = (edgeItem.forward && edgeItem.forward.desiredAccess) || 'none';
    const fwdState = humanizeEdgeState(edgeItem.forward && edgeItem.forward.state);

    if (edgeItem.direction === 'bidirectional' && edgeItem.reverse) {
      const revAccess = edgeItem.reverse.desiredAccess || 'none';
      const revState = humanizeEdgeState(edgeItem.reverse.state);
      if (!edgeItem.asymmetricAccess && !edgeItem.asymmetricState) {
        return `${srcLabel} connects to ${dstLabel}, bidirectional, ${fwdAccess}, ${fwdState}`;
      }
      return `${srcLabel} connects to ${dstLabel}, bidirectional, ${srcLabel} to ${dstLabel} ${fwdAccess} ${fwdState}, ${dstLabel} to ${srcLabel} ${revAccess} ${revState}`;
    }

    return `${srcLabel} connects to ${dstLabel}, one-way from ${srcLabel} to ${dstLabel}, ${fwdAccess}, ${fwdState}`;
  }

  function describeNodeAriaLabel(node, counts) {
    const c = counts && typeof counts === 'object' ? counts : {};
    const statusText =
      node.status === 'quarantined'
        ? 'quarantined'
        : node.online === false
          ? 'offline'
          : 'online';
    const meshNote = node.meshEnabled === false ? ', mesh disabled' : '';
    const outCount = Number.isFinite(c.outgoing) ? c.outgoing : 0;
    const inCount = Number.isFinite(c.incoming) ? c.incoming : 0;
    const issueCount = Number.isFinite(c.issues) ? c.issues : 0;
    const issueText =
      issueCount > 0 ? `, ${issueCount} ${issueCount === 1 ? 'issue' : 'issues'}` : '';
    return `${node.label}, ${node.trustTier || 'unknown'} tier, ${statusText}${meshNote}, ${outCount} outgoing, ${inCount} incoming${issueText}`;
  }

  const MeshGraph = Object.freeze({
    STATE_SEVERITY: MESH_STATE_SEVERITY,
    TIER_RANK: MESH_TIER_RANK,
    EDGE_CATEGORIES: MESH_EDGE_CATEGORIES,
    classifyEdgeState,
    classifyDirectedEdge,
    resolvePairCategory,
    isDirectedEdgeActive,
    pairDirectedEdges,
    computeEdgeGeometry,
    computeMeshLayout,
    buildMeshGraphModel,
    edgePillPart,
    formatCompactEdgeLabel,
    describeEdgeAriaLabel,
    describeNodeAriaLabel,
  });

  if (typeof globalThis !== 'undefined') {
    globalThis.__T3HubMeshGraph = MeshGraph;
  }

  let toastTimer = null;
  function showToast(msg, isError = false) {
    const toast = $('toast');
    if (!toast) return;
    toast.textContent = msg;
    toast.className = isError ? 'toast toast-error' : 'toast';
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(() => {
      toast.classList.add('hidden');
    }, 4500);
  }

  // ---- Theme Switcher ----
  function applyTheme(choice) {
    const normalized = choice === 'dark' || choice === 'light' ? choice : 'auto';
    state.theme = normalized;
    if (normalized === 'auto') {
      document.documentElement.removeAttribute('data-theme');
    } else {
      document.documentElement.setAttribute('data-theme', normalized);
    }
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, normalized);
    } catch {
      // ignore storage unavailability
    }
    for (const btn of document.querySelectorAll('.theme-btn')) {
      const isMatch = btn.getAttribute('data-theme-choice') === normalized;
      btn.classList.toggle('active', isMatch);
      btn.setAttribute('aria-pressed', String(isMatch));
    }
  }

  function initTheme() {
    let saved = 'auto';
    try {
      saved = window.localStorage.getItem(THEME_STORAGE_KEY) || 'auto';
    } catch {
      saved = 'auto';
    }
    applyTheme(saved);
  }

  // ---- Base64URL helpers for standard browser WebAuthn ----
  function b64urlToBuf(str) {
    const pad = '='.repeat((4 - (str.length % 4)) % 4);
    const b64 = (str + pad).replace(/-/g, '+').replace(/_/g, '/');
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out.buffer;
  }

  function bufToB64url(buf) {
    const bytes = new Uint8Array(buf);
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
  }

  // ---- API client ----
  async function api(path, opts = {}) {
    const method = (opts.method || 'GET').toUpperCase();
    const headers = { Accept: 'application/json' };
    if (method !== 'GET' && method !== 'HEAD') {
      headers['X-T3-Hub-CSRF'] = (state.auth && state.auth.csrfToken) || '1';
      if (opts.body !== undefined) {
        headers['Content-Type'] = 'application/json';
      }
    }
    const res = await fetch(path, {
      method,
      headers,
      credentials: 'same-origin',
      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
    });
    const text = await res.text();
    let json = null;
    try {
      json = text ? JSON.parse(text) : null;
    } catch {
      json = null;
    }
    if (!res.ok) {
      const errCode = json && json.error;
      if (
        res.status === 403 &&
        errCode === 'step_up_required' &&
        !opts._retriedAfterStepUp &&
        !opts.skipStepUpPrompt
      ) {
        const elevated = await promptStepUpVerification(
          (json && json.message) || 'This sensitive operation requires fresh passkey verification.',
        );
        if (elevated) {
          return api(path, { ...opts, _retriedAfterStepUp: true });
        }
      }
      if (
        res.status === 401 &&
        !path.startsWith('/hub/api/v1/auth/status') &&
        !path.startsWith('/hub/api/v1/auth/webauthn/')
      ) {
        enterLockedGate('Your session expired or was revoked. Sign in with your passkey to continue.');
      }
      const msg = (json && (json.message || json.error)) || `HTTP ${res.status}`;
      const err = new Error(msg);
      err.status = res.status;
      err.code = errCode;
      err.data = json;
      throw err;
    }
    return json;
  }

  // ---- Sidebar Nav Badges ----
  function setNavBadge(id, text, tone = '') {
    const node = $(id);
    if (!node) return;
    if (!text) {
      node.classList.add('hidden');
      node.textContent = '';
      return;
    }
    node.textContent = text;
    node.className = tone ? `nav-badge nav-badge-${tone}` : 'nav-badge';
  }

  function updateNavBadges() {
    const envs = state.environments || [];
    if (envs.length > 0 || state.overview) {
      const total = state.overview ? state.overview.totalHosts : envs.length;
      const quarantined = state.overview
        ? state.overview.quarantinedHosts
        : envs.filter((e) => e.status === 'quarantined').length;
      const offline = state.overview
        ? Math.max(0, state.overview.totalHosts - state.overview.onlineHosts)
        : envs.filter((e) => !e.online).length;
      const tone = quarantined > 0 || offline > 0 ? 'warn' : '';
      setNavBadge('nav-badge-environments', String(total), tone);
    }

    if (state.overview && state.overview.meshEdgesTotal > 0) {
      const ok = state.overview.meshEdgesConverged === state.overview.meshEdgesTotal;
      setNavBadge(
        'nav-badge-mesh',
        `${state.overview.meshEdgesConverged}/${state.overview.meshEdgesTotal}`,
        ok ? 'ok' : 'warn',
      );
    } else if (state.mesh && Array.isArray(state.mesh.edges)) {
      const active = state.mesh.edges.filter((e) => e.desiredAccess !== 'none');
      if (active.length > 0) {
        const conv = active.filter((e) => e.state === 'CONVERGED').length;
        setNavBadge('nav-badge-mesh', `${conv}/${active.length}`, conv === active.length ? 'ok' : 'warn');
      } else {
        setNavBadge('nav-badge-mesh', '');
      }
    }

    if (state.devices && Array.isArray(state.devices.devices)) {
      setNavBadge('nav-badge-devices', String(state.devices.devices.length));
    } else if (state.blastRadius && Array.isArray(state.blastRadius.devices)) {
      setNavBadge('nav-badge-devices', String(state.blastRadius.devices.length));
    }

    const workerCount =
      state.workers && Array.isArray(state.workers.workers)
        ? state.workers.workers.length
        : state.overview
          ? state.overview.ephemeralWorkers
          : 0;
    const poolCount = Array.isArray(state.pools) ? state.pools.length : 0;
    if (workerCount > 0 || poolCount > 0) {
      setNavBadge('nav-badge-workers', String(workerCount + poolCount));
    } else {
      setNavBadge('nav-badge-workers', '');
    }

    if (state.tokensLoaded) {
      const activeToks = (state.tokens || []).filter((t) => t.active && !t.revokedAt).length;
      setNavBadge('nav-badge-tokens', String(activeToks));
    }

    if (state.doctor && state.doctor.overallStatus) {
      const st = String(state.doctor.overallStatus).toLowerCase();
      const tone = st === 'pass' ? 'ok' : st === 'warn' ? 'warn' : 'danger';
      setNavBadge('nav-badge-doctor', st.toUpperCase(), tone);
    }
  }

  // ---- Accessible Dialog Focus Trap & Restore Helpers ----
  function getFocusableElements(container) {
    if (!container) return [];
    const selector = [
      'a[href]',
      'button:not([disabled])',
      'input:not([disabled]):not([type="hidden"])',
      'select:not([disabled])',
      'textarea:not([disabled])',
      '[tabindex]:not([tabindex="-1"])',
    ].join(', ');
    return [...container.querySelectorAll(selector)].filter((node) => {
      if (node.closest('.hidden')) return false;
      const style = window.getComputedStyle(node);
      return style.display !== 'none' && style.visibility !== 'hidden';
    });
  }

  function attachDialogFocusTrap(container) {
    if (!container || container.dataset.focusTrapAttached === '1') return;
    container.dataset.focusTrapAttached = '1';
    container.addEventListener('keydown', (ev) => {
      if (ev.key !== 'Tab' || container.classList.contains('hidden')) return;
      const focusables = getFocusableElements(container);
      if (focusables.length === 0) {
        ev.preventDefault();
        return;
      }
      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      const active = document.activeElement;
      if (ev.shiftKey) {
        if (active === first || !container.contains(active)) {
          ev.preventDefault();
          last.focus();
        }
      } else if (active === last || !container.contains(active)) {
        ev.preventDefault();
        first.focus();
      }
    });
  }

  function restoreFocusSafely(elRef) {
    if (elRef && typeof elRef.focus === 'function' && document.contains(elRef)) {
      elRef.focus();
    }
  }

  // ---- Reusable In-App Confirmation Modal ----
  function closeConfirmModal() {
    if (state.confirmBusy) return;
    state.confirmHandler = null;
    const modal = $('confirm-modal');
    if (modal) modal.classList.add('hidden');
    const prev = state.lastFocusedBeforeModal;
    state.lastFocusedBeforeModal = null;
    restoreFocusSafely(prev);
  }

  function openConfirmModal(opts) {
    const modal = $('confirm-modal');
    const titleEl = $('confirm-modal-title');
    const bodyEl = $('confirm-modal-body');
    const acceptBtn = $('btn-confirm-accept');
    const cancelBtn = $('btn-confirm-cancel');
    const closeBtn = $('btn-confirm-close');
    if (!modal || !titleEl || !bodyEl || !acceptBtn) return;

    if (modal.classList.contains('hidden')) {
      state.lastFocusedBeforeModal = document.activeElement;
    }

    titleEl.textContent = opts.title || 'Confirm Action';
    const contentNodes = [];
    if (opts.bodyNode) contentNodes.push(opts.bodyNode);

    let checkbox = null;
    if (opts.requireCheckboxLabel) {
      checkbox = el('input', { type: 'checkbox', id: 'confirm-modal-optin' });
      contentNodes.push(
        el('label', { class: 'checkbox-item' }, [
          checkbox,
          el('span', { text: opts.requireCheckboxLabel }),
        ]),
      );
    }

    bodyEl.replaceChildren(...contentNodes);
    acceptBtn.textContent = opts.confirmLabel || 'Confirm';
    acceptBtn.className = opts.confirmClass || 'btn btn-danger';
    acceptBtn.disabled = Boolean(checkbox);
    if (cancelBtn) cancelBtn.disabled = false;
    if (closeBtn) closeBtn.disabled = false;

    if (checkbox) {
      checkbox.addEventListener('change', () => {
        acceptBtn.disabled = !checkbox.checked;
      });
    }

    state.confirmHandler = async () => {
      if (state.confirmBusy) return;
      state.confirmBusy = true;
      const origLabel = acceptBtn.textContent;
      acceptBtn.textContent = opts.busyLabel || 'Working…';
      acceptBtn.disabled = true;
      if (cancelBtn) cancelBtn.disabled = true;
      if (closeBtn) closeBtn.disabled = true;
      try {
        await opts.onConfirm(Boolean(checkbox && checkbox.checked));
        state.confirmBusy = false;
        closeConfirmModal();
      } catch (err) {
        state.confirmBusy = false;
        acceptBtn.textContent = origLabel;
        acceptBtn.disabled = Boolean(checkbox && !checkbox.checked);
        if (cancelBtn) cancelBtn.disabled = false;
        if (closeBtn) closeBtn.disabled = false;
        showToast(err.message || 'Action failed', true);
      }
    };

    modal.classList.remove('hidden');
    if (checkbox) checkbox.focus();
    else if (cancelBtn) cancelBtn.focus();
    else if (closeBtn) closeBtn.focus();
  }

  // ---- Hard Door Gate, Passkey Login, Step-Up & Active Sessions ----
  function formatRelativeRemaining(isoStr) {
    if (!isoStr) return '';
    const diffMs = Date.parse(isoStr) - Date.now();
    if (!Number.isFinite(diffMs) || diffMs <= 0) return 'expired';
    const totalMins = Math.ceil(diffMs / 60000);
    if (totalMins < 60) return `${totalMins}m`;
    const hours = Math.floor(totalMins / 60);
    if (hours < 48) return `${hours}h`;
    const days = Math.floor(hours / 24);
    return `${days}d`;
  }

  function clearSensitiveState() {
    if (typeof stopAuditLive === 'function') stopAuditLive();
    state.overview = null;
    state.environments = [];
    state.mesh = null;
    state.devices = null;
    state.blastRadius = null;
    state.workers = null;
    state.recipes = [];
    state.pools = [];
    state.tokens = [];
    state.tokensLoaded = false;
    state.doctor = null;
    state.audit = [];
    state.auditHasMore = false;
    state.sessions = [];
    state.passkeys = [];
    state.lastMintedLinks = [];
    if (typeof clearActiveEnrollSessionUi === 'function') clearActiveEnrollSessionUi();
    if (typeof clearTokenReveal === 'function') clearTokenReveal();
  }

  function setLoginGateNotice(msg, isError = false) {
    const notice = $('login-gate-notice');
    if (!notice) return;
    if (!msg) {
      notice.classList.add('hidden');
      notice.textContent = '';
      notice.className = 'info-banner hidden';
      return;
    }
    notice.textContent = msg;
    notice.className = isError ? 'info-banner banner-danger' : 'info-banner';
  }

  function updateLoginGateUi() {
    const badge = $('login-gate-badge');
    const title = $('login-gate-title');
    const subtitle = $('login-gate-subtitle');
    const btnSignIn = $('btn-gate-signin');
    const btnBootstrap = $('btn-gate-bootstrap');
    const ownerHint = $('login-gate-owner');
    const hasPasskeys = state.auth && state.auth.hasPasskeys;

    if (ownerHint) {
      ownerHint.textContent = (state.auth && state.auth.ownerLogin) || '';
    }
    if (!hasPasskeys) {
      if (badge) {
        badge.textContent = 'First-Run Setup';
        badge.className = 'badge badge-warn';
      }
      if (title) title.textContent = 'Register your first passkey';
      if (subtitle) {
        subtitle.textContent =
          'No passkeys are registered yet. Use the one-time host bootstrap token to register your hardware passkey and open the hub.';
      }
      if (btnSignIn) btnSignIn.classList.add('hidden');
      if (btnBootstrap) btnBootstrap.classList.remove('hidden');
    } else {
      if (badge) {
        badge.textContent = 'Passkey Required';
        badge.className = 'badge badge-warn';
      }
      if (title) title.textContent = 'Sign in with your passkey';
      if (subtitle) {
        subtitle.textContent = state.pendingCliLoginId
          ? 'Sign in with your hardware passkey to review and approve the pending CLI login request.'
          : 'Authenticate with your hardware passkey to unlock fleet telemetry, mesh controls, and diagnostics.';
      }
      if (btnSignIn) btnSignIn.classList.remove('hidden');
      if (btnBootstrap) btnBootstrap.classList.add('hidden');
    }
  }

  function enterLockedGate(noticeMsg = '', isError = false) {
    clearSensitiveState();
    state.auth = {
      ...state.auth,
      authenticated: false,
      sessionId: null,
      sessionExpiresAt: null,
      sessionAbsoluteExpiresAt: null,
      elevatedUntil: null,
      isElevated: false,
      csrfToken: null,
    };
    const drawer = $('drawer');
    if (drawer && !drawer.classList.contains('hidden')) closeDrawer();
    const confirmModal = $('confirm-modal');
    if (confirmModal && !confirmModal.classList.contains('hidden')) closeConfirmModal();
    const addModal = $('add-passkey-modal');
    if (addModal && !addModal.classList.contains('hidden')) closeAddPasskeyModal();
    closeStepUpModal(false);
    closeCliLoginModal();

    const shell = $('app-shell');
    const gate = $('login-gate');
    if (shell) shell.classList.add('hidden');
    if (gate) gate.classList.remove('hidden');
    updateLoginGateUi();
    setLoginGateNotice(noticeMsg, isError);
  }

  async function enterAuthenticatedShell() {
    const shell = $('app-shell');
    const gate = $('login-gate');
    if (gate) gate.classList.add('hidden');
    if (shell) shell.classList.remove('hidden');
    setLoginGateNotice('');
    await loadOverview();
    applyHashEnrollPrefill();
    if (state.pendingCliLoginId) {
      await openCliLoginApproval(state.pendingCliLoginId);
    }
  }

  async function refreshAuthStatus() {
    const data = await api('/hub/api/v1/auth/status');
    state.auth = {
      ...state.auth,
      ...data,
    };
    $('owner-label').textContent = data.ownerLogin || 'Owner';
    const pill = $('auth-pill');
    const btnStepUp = $('btn-step-up');
    const btnUnlock = $('btn-unlock');
    const btnBootstrap = $('btn-bootstrap-passkey');
    const btnLogout = $('btn-logout');
    const railHint = $('rail-auth-hint');

    if (data.authenticated) {
      const idleLeft = formatRelativeRemaining(data.sessionExpiresAt);
      const absLeft = formatRelativeRemaining(data.sessionAbsoluteExpiresAt);
      if (data.isElevated && data.elevatedUntil) {
        const elevLeft = formatRelativeRemaining(data.elevatedUntil);
        pill.textContent = `Elevated · ${elevLeft}`;
        pill.className = 'badge badge-ok';
        pill.title = `Passkey step-up active (${elevLeft}). Session idle: ${idleLeft}, absolute: ${absLeft}.`;
        if (btnStepUp) btnStepUp.classList.add('hidden');
        if (railHint) railHint.textContent = `Elevated · idle ${idleLeft}`;
      } else {
        pill.textContent = `Signed in · ${idleLeft}`;
        pill.className = 'badge badge-ok';
        pill.title = `Session idle expires in ${idleLeft} (max lifetime ${absLeft}). Sensitive actions require passkey step-up.`;
        if (btnStepUp) btnStepUp.classList.remove('hidden');
        if (railHint) railHint.textContent = `Signed in · idle ${idleLeft}`;
      }
      btnUnlock.classList.add('hidden');
      btnBootstrap.classList.add('hidden');
      btnLogout.classList.remove('hidden');
    } else if (!data.hasPasskeys) {
      pill.textContent = 'Bootstrap Required';
      pill.className = 'badge badge-warn';
      if (btnStepUp) btnStepUp.classList.add('hidden');
      btnUnlock.classList.add('hidden');
      btnBootstrap.classList.remove('hidden');
      btnLogout.classList.add('hidden');
      if (railHint) railHint.textContent = 'Bootstrap required';
    } else {
      pill.textContent = 'Locked';
      pill.className = 'badge badge-warn';
      if (btnStepUp) btnStepUp.classList.add('hidden');
      btnUnlock.classList.remove('hidden');
      btnBootstrap.classList.add('hidden');
      btnLogout.classList.add('hidden');
      if (railHint) railHint.textContent = 'Sign in required';
    }
    updateLoginGateUi();
  }

  async function runWebAuthnAssertion(startPath, verifyPath) {
    if (!window.PublicKeyCredential || !navigator.credentials) {
      throw new Error('WebAuthn is not supported in this browser.');
    }
    const start = await api(startPath, { method: 'POST', body: {}, skipStepUpPrompt: true });
    const pubKey = {
      ...start.options,
      challenge: b64urlToBuf(start.options.challenge),
      allowCredentials: (start.options.allowCredentials || []).map((c) => ({
        ...c,
        id: b64urlToBuf(c.id),
      })),
    };
    const assertion = await navigator.credentials.get({ publicKey: pubKey });
    if (!assertion) throw new Error('Passkey prompt dismissed');

    const response = {
      id: assertion.id,
      rawId: bufToB64url(assertion.rawId),
      type: assertion.type,
      clientExtensionResults: assertion.getClientExtensionResults ? assertion.getClientExtensionResults() : {},
      response: {
        clientDataJSON: bufToB64url(assertion.response.clientDataJSON),
        authenticatorData: bufToB64url(assertion.response.authenticatorData),
        signature: bufToB64url(assertion.response.signature),
        userHandle: assertion.response.userHandle ? bufToB64url(assertion.response.userHandle) : undefined,
      },
    };

    const verified = await api(verifyPath, {
      method: 'POST',
      body: { challengeId: start.challengeId, response },
      skipStepUpPrompt: true,
    });
    if (verified && verified.csrfToken) {
      state.auth.csrfToken = verified.csrfToken;
    }
    return verified;
  }

  async function unlockWithPasskey() {
    try {
      await runWebAuthnAssertion(
        '/hub/api/v1/auth/webauthn/login/options',
        '/hub/api/v1/auth/webauthn/login/verify',
      );
      await refreshAuthStatus();
      await enterAuthenticatedShell();
      showToast('Signed in with passkey.');
      return true;
    } catch (err) {
      setLoginGateNotice(`Passkey sign-in failed: ${err.message}`, true);
      showToast(`Passkey sign-in failed: ${err.message}`, true);
      return false;
    }
  }

  async function performStepUpVerification() {
    const wasAuditLive = state.auditLive;
    const verified = await runWebAuthnAssertion(
      '/hub/api/v1/auth/webauthn/step-up/options',
      '/hub/api/v1/auth/webauthn/step-up/verify',
    );
    await refreshAuthStatus();
    if (verified && verified.verified && wasAuditLive) {
      startAuditLive();
    }
    return Boolean(verified && verified.verified);
  }

  function closeStepUpModal(result = false) {
    const modal = $('step-up-modal');
    if (modal) modal.classList.add('hidden');
    const resolver = state.pendingStepUpResolve;
    state.pendingStepUpResolve = null;
    const prev = state.lastFocusedBeforeStepUpModal;
    state.lastFocusedBeforeStepUpModal = null;
    restoreFocusSafely(prev);
    if (typeof resolver === 'function') resolver(Boolean(result));
  }

  function promptStepUpVerification(reasonText) {
    return new Promise((resolve) => {
      const modal = $('step-up-modal');
      if (!modal) {
        resolve(false);
        return;
      }
      if (typeof state.pendingStepUpResolve === 'function') {
        state.pendingStepUpResolve(false);
      }
      state.pendingStepUpResolve = resolve;
      state.lastFocusedBeforeStepUpModal = document.activeElement;
      const reasonEl = $('step-up-reason');
      if (reasonEl) {
        reasonEl.textContent =
          reasonText || 'This sensitive operation requires a fresh hardware passkey verification.';
      }
      modal.classList.remove('hidden');
      const verifyBtn = $('btn-step-up-verify');
      if (verifyBtn) verifyBtn.focus();
    });
  }

  function closeCliLoginModal() {
    const modal = $('cli-login-modal');
    if (modal) modal.classList.add('hidden');
    state.pendingCliLoginInfo = null;
    const prev = state.lastFocusedBeforeCliModal;
    state.lastFocusedBeforeCliModal = null;
    restoreFocusSafely(prev);
  }

  async function openCliLoginApproval(requestId) {
    try {
      const info = await api(`/hub/api/v1/auth/cli/pending/${encodeURIComponent(requestId)}`);
      state.pendingCliLoginId = null;
      if (window.location.hash.includes('cli-login=')) {
        history.replaceState(null, '', window.location.pathname);
      }
      if (info.status !== 'pending') {
        showToast(`CLI login request is already ${info.status}.`, info.status !== 'approved');
        return;
      }
      state.pendingCliLoginInfo = info;
      state.lastFocusedBeforeCliModal = document.activeElement;
      const codeEl = $('cli-login-code');
      if (codeEl) codeEl.textContent = info.userCode || '—';
      const metaEl = $('cli-login-meta');
      if (metaEl) {
        metaEl.replaceChildren(
          el('span', { class: 'kv-key', text: 'Tailscale Node' }),
          el('span', { text: info.requesterNodeName || '—' }),
          el('span', { class: 'kv-key', text: 'Client Host' }),
          el('span', { text: info.clientLabel || '—' }),
          el('span', { class: 'kv-key', text: 'Peer IP' }),
          el('span', { text: info.requesterIp || '—' }),
          el('span', { class: 'kv-key', text: 'Expires' }),
          el('span', { text: info.expiresAt ? new Date(info.expiresAt).toLocaleString() : '—' }),
        );
      }
      const modal = $('cli-login-modal');
      if (modal) {
        modal.classList.remove('hidden');
        const approveBtn = $('btn-cli-approve');
        if (approveBtn) approveBtn.focus();
      }
    } catch (err) {
      state.pendingCliLoginId = null;
      showToast(`Unable to load CLI login request: ${err.message}`, true);
    }
  }

  async function registerPasskeyCeremony(payloadBody, label) {
    if (!window.PublicKeyCredential || !navigator.credentials) {
      showToast('WebAuthn is not supported in this browser.', true);
      return;
    }
    const start = await api('/hub/api/v1/auth/webauthn/register/options', {
      method: 'POST',
      body: payloadBody,
    });
    const pubKey = {
      ...start.options,
      challenge: b64urlToBuf(start.options.challenge),
      user: {
        ...start.options.user,
        id: b64urlToBuf(start.options.user.id),
      },
      excludeCredentials: (start.options.excludeCredentials || []).map((c) => ({
        ...c,
        id: b64urlToBuf(c.id),
      })),
    };
    const cred = await navigator.credentials.create({ publicKey: pubKey });
    if (!cred) throw new Error('Passkey registration dismissed');

    const response = {
      id: cred.id,
      rawId: bufToB64url(cred.rawId),
      type: cred.type,
      clientExtensionResults: cred.getClientExtensionResults ? cred.getClientExtensionResults() : {},
      response: {
        clientDataJSON: bufToB64url(cred.response.clientDataJSON),
        attestationObject: bufToB64url(cred.response.attestationObject),
        transports: cred.response.getTransports ? cred.response.getTransports() : [],
      },
    };

    const wasAuditLive = state.auditLive;
    const verified = await api('/hub/api/v1/auth/webauthn/register/verify', {
      method: 'POST',
      body: { challengeId: start.challengeId, response, label },
    });
    if (verified && verified.csrfToken) {
      state.auth.csrfToken = verified.csrfToken;
    }
    await refreshAuthStatus();
    if (verified && verified.verified && wasAuditLive) {
      startAuditLive();
    }
  }

  function openBootstrapModal() {
    const modal = $('bootstrap-modal');
    if (!modal) return;
    if (modal.classList.contains('hidden')) {
      state.lastFocusedBeforeBootstrapModal = document.activeElement;
    }
    modal.classList.remove('hidden');
    const tokInput = $('bootstrap-token-input');
    if (tokInput) tokInput.focus();
  }

  function closeBootstrapModal() {
    const modal = $('bootstrap-modal');
    if (modal) modal.classList.add('hidden');
    const prev = state.lastFocusedBeforeBootstrapModal;
    state.lastFocusedBeforeBootstrapModal = null;
    restoreFocusSafely(prev);
  }

  function openAddPasskeyModal() {
    const modal = $('add-passkey-modal');
    if (!modal) return;
    if (modal.classList.contains('hidden')) {
      state.lastFocusedBeforeAddPasskeyModal = document.activeElement;
    }
    const labelInput = $('add-passkey-label-input');
    if (labelInput) labelInput.value = '';
    modal.classList.remove('hidden');
    if (labelInput) labelInput.focus();
  }

  function closeAddPasskeyModal() {
    const modal = $('add-passkey-modal');
    if (modal) modal.classList.add('hidden');
    const prev = state.lastFocusedBeforeAddPasskeyModal;
    state.lastFocusedBeforeAddPasskeyModal = null;
    restoreFocusSafely(prev);
  }

  async function registerBootstrapPasskey(bootstrapToken, label) {
    await registerPasskeyCeremony({ bootstrapToken, label }, label);
    closeBootstrapModal();
    await enterAuthenticatedShell();
    showToast('Passkey registered and signed in.');
  }

  async function registerBackupPasskey(label) {
    await registerPasskeyCeremony({ label }, label);
    closeAddPasskeyModal();
    showToast(`Backup passkey "${label}" registered.`);
    if (state.activeTab === 'doctor') await loadDoctor();
  }

  function renderPasskeysList() {
    const wrap = $('doctor-passkey-list');
    const summary = $('doctor-passkey-summary');
    if (!wrap) return;
    const list = state.passkeys || [];
    if (summary) {
      if (list.length === 1) {
        summary.textContent =
          'Warning: Only 1 passkey is registered. Add a backup hardware passkey (YubiKey / secondary device) to prevent control-plane lockout.';
      } else if (list.length > 1) {
        summary.textContent = `${list.length} hardware passkeys registered for owner authentication and step-up verification.`;
      }
    }
    if (list.length === 0) {
      wrap.replaceChildren();
      return;
    }
    wrap.replaceChildren(
      ...list.map((pk) =>
        el('div', { class: 'passkey-row' }, [
          el('div', {}, [
            el('strong', { text: pk.label || 'Owner Passkey' }),
            el('div', {
              class: 'passkey-row-meta',
              text: `Registered ${new Date(pk.createdAt).toLocaleDateString()}${pk.lastUsedAt ? ` · Last used ${new Date(pk.lastUsedAt).toLocaleString()}` : ''}`,
            }),
          ]),
          el('span', { class: 'badge badge-ok', text: 'UV Passkey' }),
        ]),
      ),
    );
  }

  function renderActiveSessionsTable() {
    const tbody = $('sessions-tbody');
    if (!tbody) return;
    const list = state.sessions || [];
    if (list.length === 0) {
      tbody.replaceChildren(
        el('tr', {}, [
          el('td', { colspan: '7', class: 'empty-cell', text: 'No active sessions found.' }),
        ]),
      );
      return;
    }
    tbody.replaceChildren(
      ...list.map((s) => {
        const kindLabel = s.sessionKind === 'cli' ? 'CLI' : 'Browser';
        const kindClass = s.sessionKind === 'cli' ? 'badge badge-info' : 'badge badge-ok';
        const deviceDesc = [s.nodeName || s.lastIp || '—', s.userAgent ? s.userAgent.slice(0, 48) : '']
          .filter(Boolean)
          .join(' · ');
        const idleLeft = formatRelativeRemaining(s.idleExpiresAt);
        const absLeft = formatRelativeRemaining(s.absoluteExpiresAt);
        const elevText = s.isElevated
          ? `Elevated (${formatRelativeRemaining(s.elevatedUntil)})`
          : 'Standard';

        const revokeBtn = el('button', {
          type: 'button',
          class: s.isCurrent ? 'btn btn-ghost btn-sm' : 'btn btn-danger btn-sm',
          text: s.isCurrent ? 'Sign Out' : 'Revoke',
          onClick: () => {
            openConfirmModal({
              title: s.isCurrent ? 'Sign Out Current Session?' : 'Revoke Active Session?',
              confirmLabel: s.isCurrent ? 'Sign Out' : 'Revoke Session',
              danger: true,
              bodyNodes: [
                el('p', {
                  text: s.isCurrent
                    ? 'Revoking your current session will sign you out immediately and return to the passkey login gate.'
                    : `Immediately revoke this ${kindLabel} session on ${s.nodeName || s.lastIp || 'unknown node'}?`,
                }),
              ],
              onConfirm: async () => {
                await api(`/hub/api/v1/auth/sessions/${encodeURIComponent(s.id)}`, {
                  method: 'DELETE',
                  body: {},
                });
                if (s.isCurrent) {
                  enterLockedGate('Session revoked. Sign in with your passkey to continue.');
                  return;
                }
                showToast('Session revoked.');
                await loadSessionsAndPasskeys();
              },
            });
          },
        });

        return el('tr', {}, [
          el('td', {}, [
            el('span', { class: kindClass, text: kindLabel }),
            s.isCurrent ? el('span', { class: 'badge badge-warn', text: ' Current' }) : null,
          ]),
          el('td', { text: deviceDesc }),
          el('td', { text: s.credentialLabel || 'Passkey' }),
          el('td', { text: s.lastSeenAt ? new Date(s.lastSeenAt).toLocaleString() : '—' }),
          el('td', { text: `Idle ${idleLeft} / Max ${absLeft}` }),
          el('td', {}, [
            el('span', {
              class: s.isElevated ? 'badge badge-ok' : 'badge badge-muted',
              text: elevText,
            }),
          ]),
          el('td', {}, [revokeBtn]),
        ]);
      }),
    );
  }

  async function loadSessionsAndPasskeys() {
    try {
      const [sessRes, pkRes] = await Promise.all([
        api('/hub/api/v1/auth/sessions'),
        api('/hub/api/v1/auth/passkeys'),
      ]);
      state.sessions = (sessRes && sessRes.sessions) || [];
      state.passkeys = (pkRes && pkRes.passkeys) || [];
      renderPasskeysList();
      renderActiveSessionsTable();
    } catch {
      // ignore if locked out mid-load
    }
  }

  // ---- Slide-Over Detail Drawer ----
  function openDrawer(title, contentNode) {
    const drawer = $('drawer');
    const wasHidden = drawer && drawer.classList.contains('hidden');
    if (wasHidden) {
      state.lastFocusedBeforeDrawer = document.activeElement;
    }
    $('drawer-title').textContent = title;
    const body = $('drawer-body');
    body.replaceChildren(contentNode);
    $('drawer-backdrop').classList.remove('hidden');
    drawer.classList.remove('hidden');
    const closeBtn = $('btn-drawer-close');
    if (closeBtn) closeBtn.focus();
  }

  function closeDrawer() {
    $('drawer-backdrop').classList.add('hidden');
    $('drawer').classList.add('hidden');
    const prev = state.lastFocusedBeforeDrawer;
    state.lastFocusedBeforeDrawer = null;
    restoreFocusSafely(prev);
  }

  async function refreshTabData(tabName) {
    if (tabName === 'overview') await loadOverview();
    else if (tabName === 'environments') await loadEnvironments();
    else if (tabName === 'mesh') await loadMesh();
    else if (tabName === 'devices') await loadDevices();
    else if (tabName === 'workers') await loadWorkers();
    else if (tabName === 'tokens') await loadTokens();
    else if (tabName === 'doctor') await loadDoctor();
    else if (tabName === 'audit') await loadAudit();
  }

  async function refreshActiveTabAfterMutation(primaryTab) {
    await refreshTabData(primaryTab);
    if (state.activeTab && state.activeTab !== primaryTab) {
      await refreshTabData(state.activeTab);
    }
  }

  // ---- Status badge helpers ----
  function statusBadge(status, online) {
    if (status === 'quarantined') return el('span', { class: 'badge badge-warn', text: 'quarantined' });
    if (status === 'observe_only') return el('span', { class: 'badge badge-info', text: 'observe_only' });
    if (status === 'needs_reauth') return el('span', { class: 'badge badge-danger', text: 'needs_reauth' });
    if (online === false) return el('span', { class: 'badge badge-muted', text: `${status} · offline` });
    return el('span', { class: 'badge badge-ok', text: `${status} · online` });
  }

  function transportBadge(transportClass) {
    const tc = transportClass || 'tailnet';
    if (tc === 'tailnet') return el('span', { class: 'badge badge-ok', text: 'tailnet' });
    if (tc === 't3-relay') return el('span', { class: 'badge badge-warn', text: 't3-relay' });
    if (tc === 'public-https') return el('span', { class: 'badge badge-info', text: 'public-https' });
    if (tc === 'lan-https') return el('span', { class: 'badge badge-muted', text: 'lan-https' });
    return el('span', { class: 'badge badge-muted', text: tc });
  }

  function purposeBadge(purpose) {
    if (purpose === 'control') return el('span', { class: 'badge badge-ok', text: 'control' });
    if (purpose === 'all') return el('span', { class: 'badge badge-info', text: 'all' });
    if (purpose === 'mesh') return el('span', { class: 'badge badge-zone', text: 'mesh' });
    return el('span', { class: 'badge badge-muted', text: purpose || 'human' });
  }

  function probeStatusBadge(ep) {
    if (ep.lastProbeStatus === 'ok') {
      const ms = typeof ep.lastProbeLatencyMs === 'number' ? ` · ${ep.lastProbeLatencyMs}ms` : '';
      return el('span', { class: 'badge badge-ok', text: `ok${ms}` });
    }
    if (ep.lastProbeStatus === 'error') {
      const errText = ep.lastProbeError ? ` · ${ep.lastProbeError}` : '';
      return el('span', {
        class: 'badge badge-danger',
        title: ep.lastProbedAt ? `Last probed ${ep.lastProbedAt}` : undefined,
        text: `error${errText}`,
      });
    }
    return el('span', { class: 'badge badge-muted', text: 'unprobed' });
  }

  function edgeBadge(edgeState) {
    const raw = typeof edgeState === 'string' ? edgeState.trim() : '';
    const norm = raw.toUpperCase();
    if (!norm || norm === 'NONE' || norm === 'REMOVED') {
      return el('span', { class: 'badge badge-muted', text: raw || 'NONE' });
    }
    if (norm === 'CONVERGED') return el('span', { class: 'badge badge-ok', text: raw });
    if (norm === 'UNREACHABLE_ZONE') {
      return el('span', {
        class: 'badge badge-zone',
        title: 'No shared egress zone between source and target (non-error, zero pairing codes minted)',
        text: 'UNREACHABLE_ZONE',
      });
    }
    if (
      norm === 'BACKOFF_ERROR' ||
      norm === 'INCOMPATIBLE' ||
      norm === 'NEEDS_REAUTH' ||
      norm === 'QUARANTINED'
    ) {
      return el('span', { class: 'badge badge-danger', text: raw });
    }
    if (
      norm === 'WAITING_HOST' ||
      norm === 'CO_PRESENCE' ||
      norm === 'DRIFT_UPGRADE_WAIT' ||
      norm === 'OBSERVE_ONLY' ||
      norm === 'PENDING' ||
      norm === 'LINKING' ||
      norm === 'RENEWING' ||
      norm === 'UNLINKING'
    ) {
      return el('span', { class: 'badge badge-warn', text: raw });
    }
    return el('span', { class: 'badge badge-warn', text: raw });
  }

  function formatDaysLeft(iso) {
    if (!iso) return '—';
    const diffMs = Date.parse(iso) - Date.now();
    if (Number.isNaN(diffMs)) return '—';
    const days = Math.floor(diffMs / 86400000);
    return `${days}d`;
  }

  function formatShortTime(iso) {
    if (!iso) return '—';
    return String(iso).replace('T', ' ').replace(/\.\d+Z$/, 'Z');
  }

  function formatOverrideExpiryPill(iso) {
    if (!iso) return '';
    const diffMs = Date.parse(iso) - Date.now();
    if (Number.isNaN(diffMs)) return '';
    if (diffMs <= 0) return 'expired';
    const mins = Math.ceil(diffMs / 60000);
    if (mins < 60) return `expires in ${mins}m`;
    const hours = Math.round((diffMs / 3600000) * 10) / 10;
    if (hours < 24) return `expires in ${hours % 1 === 0 ? Math.round(hours) : hours}h`;
    const days = Math.round((diffMs / 86400000) * 10) / 10;
    return `expires in ${days % 1 === 0 ? Math.round(days) : days}d`;
  }

  function renderCanaryReportNode(report) {
    const overallBadge = doctorStatusBadge(report.overallStatus);
    const rows = (report.checks || []).map((chk) =>
      el('tr', {}, [
        el('td', {}, doctorStatusBadge(chk.status)),
        el('td', {}, el('code', { text: chk.id })),
        el('td', {}, [
          el('div', { class: 'doctor-summary', text: chk.summary }),
          el('div', { class: 'doctor-detail', text: chk.detail }),
          chk.remediation
            ? el('code', { class: 'doctor-remediation', text: chk.remediation })
            : null,
        ]),
        el('td', { text: `${chk.durationMs}ms` }),
      ]),
    );

    return el('div', { class: 'canary-report-box' }, [
      el('div', { class: 'canary-report-header' }, [
        el('strong', { text: `Canary · ${report.label}` }),
        overallBadge,
        el('span', {
          class: 'hint canary-meta',
          text: `v${report.serverVersion || '?'} · proto ${report.protocolVersion ?? '?'} · ${report.durationMs}ms`,
        }),
      ]),
      el('div', { class: 'table-wrap' }, [
        el('table', { class: 'data-table doctor-table' }, [
          el(
            'thead',
            {},
            el('tr', {}, [
              el('th', { text: 'Status' }),
              el('th', { text: 'Check' }),
              el('th', { text: 'Summary & Detail' }),
              el('th', { text: 'Time' }),
            ]),
          ),
          el('tbody', {}, rows),
        ]),
      ]),
    ]);
  }

  // ---- Getting Started Wizard ----
  function computeWizardSteps() {
    const hasPasskey = Boolean(state.auth && state.auth.hasPasskeys);
    const doctorChecks = (state.doctor && state.doctor.checks) || [];
    const bootstrapCheck = doctorChecks.find((c) => c.id === 'auth.bootstrap_token');
    const bootstrapStillSet = Boolean(bootstrapCheck && bootstrapCheck.status === 'warn');

    const envs = state.environments || [];
    const hasCoreEnv = envs.some(
      (e) => e.trustTier === 'core' && e.status !== 'decommissioning',
    );

    const hasMeshEdge = Boolean(state.overview && state.overview.meshEdgesTotal >= 1);
    const hasHumanDevice = Boolean(
      state.devices &&
        ((Array.isArray(state.devices.coverageMatrix) && state.devices.coverageMatrix.length > 0) ||
          (Array.isArray(state.devices.sessions) &&
            state.devices.sessions.some((s) => s.classification === 'human'))),
    );
    const hasPeerOrDevice = envs.length >= 2 || hasHumanDevice || hasMeshEdge;

    const doctorZeroFail = Boolean(
      state.doctor && state.doctor.summary && state.doctor.summary.fail === 0,
    );
    const hasBackupAudit = (state.audit || []).some(
      (a) => a.action === 'backup.create' && a.outcome === 'ok',
    );
    const backupDone = state.backupSavedInSession || hasBackupAudit;
    const doctorAndBackupDone = doctorZeroFail && backupDone;

    return [
      {
        num: 1,
        title: 'Register Owner Passkey',
        done: hasPasskey,
        warn: hasPasskey && bootstrapStillSet,
        detail: !hasPasskey
          ? 'Register a hardware WebAuthn passkey using your one-time bootstrap token.'
          : bootstrapStillSet
            ? 'Passkey registered, but bootstrap token is still configured. Remove the bootstrap credential and restart t3-hub.'
            : 'Owner WebAuthn passkey registered and bootstrap token hygiene is clean.',
        actionLabel: !hasPasskey
          ? 'Register Passkey'
          : bootstrapStillSet
            ? 'Inspect in Doctor'
            : state.auth.authenticated
              ? 'Unlocked'
              : 'Unlock Passkey',
        action: () => {
          if (!hasPasskey) {
            $('bootstrap-modal').classList.remove('hidden');
          } else if (bootstrapStillSet) {
            void switchTab('doctor');
          } else if (!state.auth.authenticated) {
            void unlockWithPasskey();
          }
        },
        actionDisabled: hasPasskey && !bootstrapStillSet && state.auth.authenticated,
      },
      {
        num: 2,
        title: 'Enroll First Core Environment',
        done: hasCoreEnv,
        warn: false,
        detail: hasCoreEnv
          ? 'At least one core environment is enrolled.'
          : 'Pull-enroll your primary T3 Code server and promote its trust tier to core.',
        actionLabel: hasCoreEnv ? 'View Environments' : 'Enroll Core Host',
        action: async () => {
          await switchTab('environments');
          if (!hasCoreEnv) $('form-enroll').classList.remove('hidden');
        },
        actionDisabled: false,
      },
      {
        num: 3,
        title: 'Connect a Peer or Onboard a Device',
        done: hasPeerOrDevice,
        warn: false,
        detail: hasPeerOrDevice
          ? 'Fleet has multiple environments, mesh edges, or an onboarded human device.'
          : 'Enroll a second peer environment or mint 2-minute pairing codes for your desktop/mobile device.',
        actionLabel: 'Pair Device',
        action: async () => {
          await switchTab('devices');
          $('form-onboard').classList.remove('hidden');
        },
        secondaryLabel: 'Enroll Peer',
        secondaryAction: async () => {
          await switchTab('environments');
          $('form-enroll').classList.remove('hidden');
        },
        actionDisabled: false,
      },
      {
        num: 4,
        title: 'Run Doctor & Save Encrypted Backup',
        done: doctorAndBackupDone,
        warn: !doctorZeroFail && Boolean(state.doctor),
        detail: doctorAndBackupDone
          ? 'Fleet Doctor reports 0 failures and an encrypted backup has been saved.'
          : 'Verify Fleet Doctor passes with 0 failures and download an offline t3-hub-backup-v1 encrypted snapshot.',
        actionLabel: 'Open Doctor & Backup',
        action: () => void switchTab('doctor'),
        secondaryLabel: !backupDone ? 'Mark Backup Saved' : undefined,
        secondaryAction: !backupDone
          ? () => {
              state.backupSavedInSession = true;
              renderAllOnboardingWizards();
              showToast('Marked encrypted backup as saved for this session.');
            }
          : undefined,
        actionDisabled: false,
      },
    ];
  }

  function renderWizardInto(container, opts = {}) {
    if (!container) return;
    const steps = computeWizardSteps();
    const steps12Incomplete = !steps[0].done || !steps[1].done;
    const shouldShow = opts.alwaysVisible ? Boolean(opts.open) : steps12Incomplete;

    if (!shouldShow) {
      container.classList.add('hidden');
      container.replaceChildren();
      return;
    }

    const doneCount = steps.filter((s) => s.done).length;
    const collapsed = opts.alwaysVisible ? false : state.wizardCollapsed;

    const headerActions = [];
    if (opts.alwaysVisible) {
      headerActions.push(
        el('button', {
          type: 'button',
          class: 'btn btn-ghost btn-sm',
          text: 'Hide Checklist',
          onclick: () => {
            state.doctorWizardOpen = false;
            renderAllOnboardingWizards();
          },
        }),
      );
    } else {
      headerActions.push(
        el('button', {
          type: 'button',
          class: 'btn btn-ghost btn-sm',
          text: collapsed ? 'Expand' : 'Collapse',
          onclick: () => {
            state.wizardCollapsed = !state.wizardCollapsed;
            renderAllOnboardingWizards();
          },
        }),
      );
    }

    const header = el('div', { class: 'wizard-header' }, [
      el('div', { class: 'wizard-title-group' }, [
        el('h3', { text: 'Getting Started' }),
        el('span', {
          class: doneCount === steps.length ? 'badge badge-ok' : 'badge badge-info',
          text: `${doneCount} / ${steps.length} complete`,
        }),
      ]),
      el('div', { class: 'actions' }, headerActions),
    ]);

    const children = [header];
    if (!collapsed) {
      const list = el(
        'ol',
        { class: 'wizard-steps' },
        steps.map((step) => {
          const badge = step.warn
            ? el('span', { class: 'badge badge-warn', text: 'WARN' })
            : step.done
              ? el('span', { class: 'badge badge-ok', text: 'DONE' })
              : el('span', { class: 'badge badge-muted', text: `STEP ${step.num}` });

          const btnAttrs = {
            type: 'button',
            class: step.done ? 'btn btn-ghost btn-sm' : 'btn btn-primary btn-sm',
            text: step.actionLabel,
            onclick: step.action,
          };
          if (step.actionDisabled) btnAttrs.disabled = 'true';

          const stepButtons = [el('button', btnAttrs)];
          if (step.secondaryLabel && step.secondaryAction) {
            stepButtons.push(
              el('button', {
                type: 'button',
                class: 'btn btn-secondary btn-sm',
                text: step.secondaryLabel,
                onclick: step.secondaryAction,
              }),
            );
          }

          return el('li', { class: step.done ? 'wizard-step wizard-step-done' : 'wizard-step' }, [
            el('div', { class: 'wizard-step-main' }, [
              el('div', { class: 'wizard-step-head' }, [
                badge,
                el('strong', { text: step.title }),
              ]),
              el('div', { class: 'wizard-step-detail', text: step.detail }),
            ]),
            el('div', { class: 'actions' }, stepButtons),
          ]);
        }),
      );
      children.push(list);
    }

    container.classList.remove('hidden');
    container.replaceChildren(...children);
  }

  function renderAllOnboardingWizards() {
    renderWizardInto($('onboarding-wizard'), { alwaysVisible: false });
    renderWizardInto($('doctor-onboarding-wizard'), {
      alwaysVisible: true,
      open: state.doctorWizardOpen,
    });
  }

  // ---- TAB 1: OVERVIEW COMMAND CENTER ----
  function renderOverviewVerdict() {
    const elVerdict = $('overview-verdict');
    if (!elVerdict || !state.overview) return;

    const ov = state.overview;
    const envs = state.environments || [];
    const doc = state.doctor;
    const docFail = doc && doc.summary ? Number(doc.summary.fail || 0) : 0;
    const docWarn = doc && doc.summary ? Number(doc.summary.warn || 0) : 0;
    const reauthHosts = envs.filter((e) => e.status === 'needs_reauth');
    const quarantinedHosts = envs.filter((e) => e.status === 'quarantined');
    const offlineHosts = envs.filter((e) => !e.online && e.status !== 'decommissioning');
    const driftReasons = Array.isArray(ov.driftReasons) ? ov.driftReasons : [];

    let level = 'ok';
    let badgeText = 'HEALTHY';
    let badgeClass = 'badge badge-ok';
    let summary = `${ov.onlineHosts}/${ov.totalHosts} hosts online · ${ov.meshEdgesConverged}/${ov.meshEdgesTotal} mesh edges converged · reconciler ${ov.reconcilerRunning ? 'active' : 'idle'}.`;
    let ctaLabel = 'Run Doctor';
    let ctaAction = () => void switchTab('doctor');

    if (docFail > 0 || reauthHosts.length > 0 || driftReasons.length > 0) {
      level = 'danger';
      badgeText = 'DEGRADED';
      badgeClass = 'badge badge-danger';
      const parts = [];
      if (docFail > 0) parts.push(`${docFail} doctor failure(s)`);
      if (reauthHosts.length > 0) parts.push(`${reauthHosts.length} host(s) require re-authentication`);
      if (driftReasons.length > 0) parts.push(`drift alert (${driftReasons.join(', ')})`);
      summary = `Action required: ${parts.join(' · ')}.`;
      if (reauthHosts.length > 0) {
        ctaLabel = `Inspect ${reauthHosts[0].label}`;
        ctaAction = () => {
          void switchTab('environments').then(() => openEnvDrawer(reauthHosts[0]));
        };
      } else {
        ctaLabel = 'Inspect Doctor Failures';
        ctaAction = () => void switchTab('doctor');
      }
    } else if (
      quarantinedHosts.length > 0 ||
      offlineHosts.length > 0 ||
      ov.expiringLinks > 0 ||
      ov.pendingActions > 0 ||
      docWarn > 0
    ) {
      level = 'warn';
      badgeText = 'ATTENTION NEEDED';
      badgeClass = 'badge badge-warn';
      const parts = [];
      if (quarantinedHosts.length > 0) parts.push(`${quarantinedHosts.length} quarantined host(s) awaiting approval`);
      if (offlineHosts.length > 0) parts.push(`${offlineHosts.length} host(s) offline`);
      if (ov.expiringLinks > 0) parts.push(`${ov.expiringLinks} mesh link(s) expiring within 7d`);
      if (ov.pendingActions > 0) parts.push(`${ov.pendingActions} queued offline revocation(s)`);
      if (docWarn > 0) parts.push(`${docWarn} doctor warning(s)`);
      summary = parts.join(' · ');

      if (quarantinedHosts.length > 0) {
        ctaLabel = `Approve ${quarantinedHosts[0].label}`;
        ctaAction = () => openEnvDrawer(quarantinedHosts[0]);
      } else if (ov.expiringLinks > 0) {
        ctaLabel = 'Inspect Mesh';
        ctaAction = () => void switchTab('mesh');
      } else if (ov.pendingActions > 0) {
        ctaLabel = 'Inspect Devices';
        ctaAction = () => void switchTab('devices');
      } else {
        ctaLabel = 'Review in Doctor';
        ctaAction = () => void switchTab('doctor');
      }
    } else if (ov.totalHosts === 0) {
      level = 'warn';
      badgeText = 'READY TO ENROLL';
      badgeClass = 'badge badge-info';
      summary = 'Control plane is healthy with no environments enrolled yet. Pull-enroll your first core host to begin.';
      ctaLabel = 'Enroll First Host';
      ctaAction = async () => {
        await switchTab('environments');
        $('form-enroll').classList.remove('hidden');
      };
    }

    elVerdict.className = `verdict-banner verdict-${level}`;
    elVerdict.replaceChildren(
      el('div', { class: 'verdict-main' }, [
        el('div', { class: 'verdict-head' }, [
          el('span', { class: badgeClass, text: badgeText }),
          el('strong', { text: 'Fleet Posture Verdict' }),
        ]),
        el('div', { class: 'verdict-summary', text: summary }),
      ]),
      el('button', {
        type: 'button',
        class: level === 'ok' ? 'btn btn-secondary btn-sm' : 'btn btn-primary btn-sm',
        text: ctaLabel,
        onclick: ctaAction,
      }),
    );
  }

  function renderOverviewAlerts() {
    const alerts = $('overview-alerts');
    if (!alerts || !state.overview) return;
    const ov = state.overview;
    const envs = state.environments || [];
    const items = [];

    const quarantined = envs.filter((e) => e.status === 'quarantined');
    for (const host of quarantined) {
      items.push(
        el('div', { class: 'attention-card' }, [
          el('div', { class: 'attention-copy' }, [
            el('strong', { text: `Quarantined host: ${host.label}` }),
            el('span', {
              class: 'hint',
              text: `${host.primaryUrl} (${host.transportClass}) is awaiting owner trust-tier approval.`,
            }),
          ]),
          el('button', {
            type: 'button',
            class: 'btn btn-primary btn-sm',
            text: 'Review & Approve',
            onclick: () => openEnvDrawer(host),
          }),
        ]),
      );
    }

    if (Array.isArray(ov.driftReasons) && ov.driftReasons.length > 0) {
      items.push(
        el('div', { class: 'attention-card attention-card-danger' }, [
          el('div', { class: 'attention-copy' }, [
            el('strong', { text: 'Active Drift Alerts' }),
            el('span', { class: 'hint', text: ov.driftReasons.join(', ') }),
          ]),
          el('button', {
            type: 'button',
            class: 'btn btn-secondary btn-sm',
            text: 'Inspect Mesh',
            onclick: () => void switchTab('mesh'),
          }),
        ]),
      );
    }

    const meshEdges = (state.mesh && state.mesh.edges) || [];
    const expiringOverrides = meshEdges.filter((e) => e.accessOverride && e.overrideExpiresAt);
    if (expiringOverrides.length > 0) {
      items.push(
        el('div', { class: 'attention-card' }, [
          el('div', { class: 'attention-copy' }, [
            el('strong', { text: `${expiringOverrides.length} time-boxed mesh override(s) active` }),
            el('span', {
              class: 'hint',
              text: expiringOverrides
                .slice(0, 3)
                .map((e) => `${e.sourceLabel} → ${e.targetLabel} (${formatOverrideExpiryPill(e.overrideExpiresAt)})`)
                .join(' · '),
            }),
          ]),
          el('button', {
            type: 'button',
            class: 'btn btn-secondary btn-sm',
            text: 'Open Mesh',
            onclick: () => void switchTab('mesh'),
          }),
        ]),
      );
    }

    if (ov.pendingActions > 0) {
      items.push(
        el('div', { class: 'attention-card' }, [
          el('div', { class: 'attention-copy' }, [
            el('strong', { text: `${ov.pendingActions} pending offline revocation(s)` }),
            el('span', {
              class: 'hint',
              text: 'Queued revocations drain automatically when target hosts reconnect.',
            }),
          ]),
          el('button', {
            type: 'button',
            class: 'btn btn-secondary btn-sm',
            text: 'View Devices',
            onclick: () => void switchTab('devices'),
          }),
        ]),
      );
    }

    const docChecks = (state.doctor && state.doctor.checks) || [];
    for (const chk of docChecks) {
      if (
        (chk.id === 'auth.bootstrap_token' || chk.id === 'auth.passkeys') &&
        (chk.status === 'warn' || chk.status === 'fail')
      ) {
        items.push(
          el('div', { class: chk.status === 'fail' ? 'attention-card attention-card-danger' : 'attention-card' }, [
            el('div', { class: 'attention-copy' }, [
              el('strong', { text: `Auth Hygiene: ${chk.summary}` }),
              el('span', { class: 'hint', text: chk.detail }),
            ]),
            el('button', {
              type: 'button',
              class: 'btn btn-secondary btn-sm',
              text: 'Open Doctor & DR',
              onclick: () => void switchTab('doctor'),
            }),
          ]),
        );
      }
    }

    alerts.replaceChildren(...items);
  }

  function renderOverviewSnapshots() {
    // 1. Environments & Mesh Pulse
    const fleetBody = $('overview-snap-fleet-body');
    if (fleetBody) {
      const envs = state.environments || [];
      const nodes = [];
      if (envs.length === 0) {
        nodes.push(el('p', { class: 'hint', text: 'No environments enrolled yet.' }));
      } else {
        nodes.push(
          el(
            'div',
            { class: 'snapshot-list' },
            envs.slice(0, 6).map((env) =>
              el(
                'button',
                {
                  type: 'button',
                  class: 'snapshot-row',
                  onclick: () => openEnvDrawer(env),
                },
                [
                  el('span', { class: 'snapshot-row-left' }, [
                    el('span', {
                      class: env.online ? 'host-dot host-dot-online' : 'host-dot host-dot-offline',
                      'aria-hidden': 'true',
                    }),
                    el('span', { class: 'snapshot-row-title', text: env.label }),
                    el('span', { class: 'badge badge-info', text: env.trustTier }),
                  ]),
                  el('span', { class: 'snapshot-row-meta' }, [
                    el('span', { text: env.serverVersion || '—' }),
                    el('span', { text: `DPoP ${formatDaysLeft(env.dpopWindowExpiresAt)}` }),
                  ]),
                ],
              ),
            ),
          ),
        );
      }

      const ov = state.overview;
      const overridesCount =
        state.mesh && Array.isArray(state.mesh.overrides) ? state.mesh.overrides.length : 0;
      nodes.push(el('div', { class: 'snapshot-divider', text: 'Mesh Convergence' }));
      nodes.push(
        el('div', { class: 'snapshot-row-meta' }, [
          el('span', {
            class:
              ov && ov.meshEdgesTotal > 0 && ov.meshEdgesConverged === ov.meshEdgesTotal
                ? 'badge badge-ok'
                : 'badge badge-muted',
            text: ov ? `${ov.meshEdgesConverged}/${ov.meshEdgesTotal} converged` : '0/0 converged',
          }),
          el('span', { class: 'badge badge-muted', text: `${overridesCount} overrides` }),
          el('span', {
            class: ov && ov.reconcilerRunning ? 'badge badge-ok' : 'badge badge-warn',
            text: ov && ov.reconcilerRunning ? 'reconciler running' : 'reconciler idle',
          }),
        ]),
      );
      fleetBody.replaceChildren(...nodes);
    }

    // 2. Devices & Worker Pools
    const devBody = $('overview-snap-devices-body');
    if (devBody) {
      const blastDevices = (state.blastRadius && state.blastRadius.devices) || [];
      const pools = state.pools || [];
      const nodes = [];
      if (blastDevices.length === 0) {
        nodes.push(el('p', { class: 'hint', text: 'No devices or active sessions recorded.' }));
      } else {
        nodes.push(
          el(
            'div',
            { class: 'snapshot-list' },
            blastDevices.slice(0, 4).map((entry) =>
              el(
                'button',
                {
                  type: 'button',
                  class: 'snapshot-row',
                  onclick: () => openDeviceBlastRadiusDrawer(entry),
                },
                [
                  el('span', { class: 'snapshot-row-left' }, [
                    el('span', { class: 'snapshot-row-title', text: entry.label }),
                    el('span', {
                      class: blastTierBadgeClass(entry.highestAccessTier),
                      text: (entry.highestAccessTier || 'none').toUpperCase(),
                    }),
                  ]),
                  el('span', { class: 'snapshot-row-meta' }, [
                    el('span', { text: `${entry.hostCount} ${entry.hostCount === 1 ? 'host' : 'hosts'}` }),
                    el('span', { text: `${(entry.sessionIds || []).length} sess` }),
                  ]),
                ],
              ),
            ),
          ),
        );
      }

      nodes.push(el('div', { class: 'snapshot-divider', text: 'Worker Pools' }));
      if (pools.length === 0) {
        nodes.push(el('p', { class: 'hint', text: 'No declarative worker pools configured.' }));
      } else {
        nodes.push(
          el(
            'div',
            { class: 'snapshot-list' },
            pools.slice(0, 3).map((p) =>
              el(
                'button',
                {
                  type: 'button',
                  class: 'snapshot-row',
                  onclick: () => void switchTab('workers'),
                },
                [
                  el('span', { class: 'snapshot-row-left' }, [
                    el('span', { class: 'snapshot-row-title', text: p.name }),
                    renderScaleIntentBadge(p.scaleIntent),
                  ]),
                  el('span', { class: 'snapshot-row-meta' }, [
                    el('span', { text: `${p.observedRunning} run · ${p.observedIdle} idle` }),
                  ]),
                ],
              ),
            ),
          ),
        );
      }
      devBody.replaceChildren(...nodes);
    }

    // 3. Recent Audit Activity
    const auditBody = $('overview-snap-audit-body');
    if (auditBody) {
      const entries = (state.audit || []).slice(0, 6);
      if (entries.length === 0) {
        auditBody.replaceChildren(el('p', { class: 'hint', text: 'No recent audit events.' }));
      } else {
        auditBody.replaceChildren(
          el('div', { class: 'table-wrap' }, [
            el('table', { class: 'data-table' }, [
              el(
                'thead',
                {},
                el('tr', {}, [
                  el('th', { text: 'Time (UTC)' }),
                  el('th', { text: 'Actor' }),
                  el('th', { text: 'Action' }),
                  el('th', { text: 'Target' }),
                  el('th', { text: 'Outcome' }),
                ]),
              ),
              el(
                'tbody',
                {},
                entries.map((row) =>
                  el('tr', {}, [
                    el('td', { class: 'mono', text: formatShortTime(row.ts) }),
                    el('td', { text: row.actor }),
                    el('td', {}, el('code', { text: row.action })),
                    el('td', {}, el('code', { text: row.target || '—' })),
                    el(
                      'td',
                      {},
                      el('span', {
                        class: row.outcome === 'ok' ? 'badge badge-ok' : 'badge badge-danger',
                        text: row.outcome,
                      }),
                    ),
                  ]),
                ),
              ),
            ]),
          ]),
        );
      }
    }
  }

  async function loadOverview() {
    const [ov, envsRes, meshRes, blastRes, poolsRes, docRes, auditRes, devRes] = await Promise.all([
      api('/hub/api/v1/overview'),
      api('/hub/api/v1/environments').catch(() => ({ environments: [] })),
      api('/hub/api/v1/mesh').catch(() => null),
      api('/hub/api/v1/devices/blast-radius').catch(() => ({ devices: [] })),
      api('/hub/api/v1/pools').catch(() => ({ pools: [] })),
      api('/hub/api/v1/doctor').catch(() => null),
      api('/hub/api/v1/audit?limit=50').catch(() => ({ entries: [] })),
      api('/hub/api/v1/devices').catch(() => null),
    ]);

    state.overview = ov;
    state.environments = envsRes.environments || [];
    if (meshRes) state.mesh = meshRes;
    state.blastRadius = blastRes;
    state.pools = poolsRes.pools || [];
    if (docRes) state.doctor = docRes;
    state.audit = auditRes.entries || [];
    if (devRes) state.devices = devRes;

    const registeredCount =
      devRes && Array.isArray(devRes.devices) ? devRes.devices.length : 0;
    const observedTotal =
      blastRes && Array.isArray(blastRes.devices) ? blastRes.devices.length : 0;
    const observedOnlyCount = Math.max(0, observedTotal - registeredCount);
    const devicesSubParts = [];
    if (observedOnlyCount > 0) devicesSubParts.push(`+${observedOnlyCount} observed`);
    devicesSubParts.push(`${ov.pendingActions} pending revocations`);

    const cards = [
      {
        label: 'Online Hosts',
        value: `${ov.onlineHosts} / ${ov.totalHosts}`,
        sub: `${ov.activeHosts} active · ${ov.quarantinedHosts} quarantined`,
        tab: 'environments',
      },
      {
        label: 'Mesh Converged',
        value: `${ov.meshEdgesConverged} / ${ov.meshEdgesTotal}`,
        sub: `${ov.expiringLinks} expiring <7d`,
        tab: 'mesh',
      },
      {
        label: 'Registered Devices',
        value: String(registeredCount),
        sub: devicesSubParts.join(' · '),
        tab: 'devices',
      },
      {
        label: 'Workers & Pools',
        value: `${ov.ephemeralWorkers} / ${state.pools.length}`,
        sub: 'ephemeral workers / pools',
        tab: 'workers',
      },
      {
        label: 'Doctor Posture',
        value: docRes ? String(docRes.overallStatus || 'ok').toUpperCase() : '—',
        sub: docRes && docRes.summary ? `${docRes.summary.pass} pass · ${docRes.summary.warn} warn · ${docRes.summary.fail} fail` : 'run diagnostics',
        tab: 'doctor',
      },
      {
        label: 'Drift Health',
        value: String(ov.driftStatus || 'ok').toUpperCase(),
        sub: ov.reconcilerRunning ? 'reconciler running' : 'reconciler stopped',
        tab: 'mesh',
      },
    ];

    const grid = $('overview-cards');
    grid.replaceChildren(
      ...cards.map((c) =>
        el(
          'button',
          {
            type: 'button',
            class: 'stat-card stat-card-clickable',
            onclick: () => void switchTab(c.tab),
          },
          [
            el('div', { class: 'stat-label', text: c.label }),
            el('div', { class: 'stat-value', text: c.value }),
            el('div', { class: 'stat-sub', text: c.sub }),
          ],
        ),
      ),
    );

    renderOverviewVerdict();
    renderOverviewAlerts();
    renderOverviewSnapshots();
    renderAllOnboardingWizards();
    updateNavBadges();
  }

  // ---- TAB 2: ENVIRONMENTS ----
  function renderEnvironmentsTable() {
    const tbody = $('env-tbody');
    const emptyEl = $('env-empty-state');
    const tableWrap = $('env-table-wrap');
    const countPill = $('env-count-pill');
    if (!tbody) return;

    const query = (state.envFilter || '').trim().toLowerCase();
    const filtered = (state.environments || []).filter((env) => {
      if (!query) return true;
      const hay = `${env.label} ${env.primaryUrl} ${env.trustTier} ${env.transportClass} ${env.status} ${env.lifecycle}`.toLowerCase();
      return hay.includes(query);
    });

    if (countPill) {
      countPill.textContent =
        filtered.length === state.environments.length
          ? `${state.environments.length} ${state.environments.length === 1 ? 'host' : 'hosts'}`
          : `${filtered.length} / ${state.environments.length} hosts`;
    }

    if (state.environments.length === 0) {
      if (tableWrap) tableWrap.classList.add('hidden');
      if (emptyEl) {
        emptyEl.classList.remove('hidden');
        emptyEl.replaceChildren(
          el('div', { class: 'empty-state-title', text: 'No environments enrolled yet' }),
          el('p', {
            class: 'hint',
            text: 'Pull-enroll your first T3 Code server over Tailscale, T3 Relay, or an allowlisted HTTPS origin.',
          }),
          el('button', {
            type: 'button',
            class: 'btn btn-primary btn-sm',
            text: 'Pull-Enroll Host',
            onclick: () => $('form-enroll').classList.remove('hidden'),
          }),
        );
      }
      return;
    }

    if (filtered.length === 0) {
      if (tableWrap) tableWrap.classList.add('hidden');
      if (emptyEl) {
        emptyEl.classList.remove('hidden');
        emptyEl.replaceChildren(
          el('div', { class: 'empty-state-title', text: 'No environments match your filter' }),
          el('button', {
            type: 'button',
            class: 'btn btn-ghost btn-sm',
            text: 'Clear Filter',
            onclick: () => {
              state.envFilter = '';
              const inp = $('env-search-input');
              if (inp) inp.value = '';
              renderEnvironmentsTable();
            },
          }),
        );
      }
      return;
    }

    if (emptyEl) emptyEl.classList.add('hidden');
    if (tableWrap) tableWrap.classList.remove('hidden');

    tbody.replaceChildren(
      ...filtered.map((env) => {
        const approveBtn =
          env.status === 'quarantined'
            ? el('button', {
                type: 'button',
                class: 'btn btn-primary btn-sm',
                text: 'Approve',
                onclick: (ev) => {
                  ev.stopPropagation();
                  openEnvDrawer(env);
                },
              })
            : null;
        const inspectBtn = el('button', {
          type: 'button',
          class: 'btn btn-ghost btn-sm',
          text: 'Inspect',
          onclick: (ev) => {
            ev.stopPropagation();
            openEnvDrawer(env);
          },
        });
        return el('tr', { class: 'row-clickable', onclick: () => openEnvDrawer(env) }, [
          el('td', {}, el('strong', { text: env.label })),
          el('td', {}, transportBadge(env.transportClass)),
          el('td', {}, el('span', { class: 'badge badge-info', text: env.trustTier })),
          el('td', { text: env.lifecycle }),
          el('td', {}, statusBadge(env.status, env.online)),
          el('td', { class: 'mono', text: env.serverVersion || '—' }),
          el('td', {}, el('code', { text: env.primaryUrl })),
          el('td', { class: 'mono', text: formatDaysLeft(env.dpopWindowExpiresAt) }),
          el('td', {}, el('div', { class: 'actions' }, [approveBtn, inspectBtn])),
        ]);
      }),
    );
  }

  async function loadEnvironments() {
    const data = await api('/hub/api/v1/environments');
    state.environments = data.environments || [];
    renderEnvironmentsTable();
    updateNavBadges();
  }

  function openEnvDrawer(env) {
    const wrap = el('div');
    const egressZones = Array.isArray(env.egressZones) ? env.egressZones : ['tailnet', 'internet'];
    const endpoints = Array.isArray(env.endpoints) ? env.endpoints : [];

    wrap.appendChild(
      el('div', { class: 'kv-list' }, [
        el('span', { class: 'kv-key', text: 'Hub ID' }),
        el('code', { text: env.id }),
        el('span', { class: 'kv-key', text: 'T3 Env ID' }),
        el('code', { text: env.environmentId }),
        el('span', { class: 'kv-key', text: 'Transport' }),
        transportBadge(env.transportClass),
        el('span', { class: 'kv-key', text: 'Primary URL' }),
        el('code', { text: env.primaryUrl }),
        el('span', { class: 'kv-key', text: 'Egress Zones' }),
        el('span', { text: egressZones.join(', ') || 'none' }),
        el('span', { class: 'kv-key', text: 'Status' }),
        statusBadge(env.status, env.online),
        el('span', { class: 'kv-key', text: 'Version' }),
        el('span', { class: 'mono', text: `${env.serverVersion || '?'} (proto ${env.orchestrationProto ?? '?'})` }),
        el('span', { class: 'kv-key', text: 'DPoP Session' }),
        el('code', { text: env.dpopSessionId || '—' }),
        el('span', { class: 'kv-key', text: 'DPoP Window' }),
        el('span', { class: 'mono', text: `${formatDaysLeft(env.dpopWindowExpiresAt)} (${env.dpopWindowExpiresAt})` }),
      ]),
    );

    const allowedTiers =
      env.transportClass === 't3-relay'
        ? ['workstation', 'sandbox']
        : ['core', 'workstation', 'worker', 'sandbox'];
    const tierSel = el(
      'select',
      {},
      allowedTiers.map((t) => {
        const o = el('option', { value: t, text: t });
        if (t === env.trustTier) o.selected = true;
        return o;
      }),
    );
    const statusSel = el(
      'select',
      {},
      ['active', 'quarantined', 'observe_only'].map((s) => {
        const o = el('option', { value: s, text: s });
        if (s === env.status) o.selected = true;
        return o;
      }),
    );
    const meshChk = el('input', { type: 'checkbox' });
    meshChk.checked = env.meshEnabled;

    const zoneCheckboxes = ['tailnet', 'internet', 'lan'].map((zone) => {
      const chk = el('input', { type: 'checkbox', value: zone });
      chk.checked = egressZones.includes(zone);
      return { zone, chk, node: el('label', { class: 'checkbox-item' }, [chk, el('span', { text: zone })]) };
    });

    const form = el('form', {
      onsubmit: async (ev) => {
        ev.preventDefault();
        const selectedZones = zoneCheckboxes.filter((z) => z.chk.checked).map((z) => z.zone);
        try {
          await api(`/hub/api/v1/environments/${encodeURIComponent(env.id)}`, {
            method: 'PATCH',
            body: {
              trustTier: tierSel.value,
              status: statusSel.value,
              meshEnabled: meshChk.checked,
              egressZones: selectedZones,
            },
          });
          showToast(`Updated ${env.label}`);
          closeDrawer();
          await refreshActiveTabAfterMutation('environments');
        } catch (err) {
          showToast(err.message, true);
        }
      },
    });

    form.appendChild(el('label', {}, [el('span', { text: 'Trust Tier' }), tierSel]));
    if (env.transportClass === 't3-relay') {
      form.appendChild(
        el('p', {
          class: 'hint',
          text: 't3-relay hosts are capped at workstation or sandbox trust tier (core is disabled).',
        }),
      );
    }
    form.appendChild(el('label', {}, [el('span', { text: 'Status' }), statusSel]));
    form.appendChild(
      el('div', { class: 'drawer-section' }, [
        el('span', { class: 'kv-key', text: 'Outbound Egress Zones' }),
        el('div', { class: 'checkbox-row' }, zoneCheckboxes.map((z) => z.node)),
      ]),
    );
    form.appendChild(
      el('label', { class: 'checkbox-item' }, [meshChk, el('span', { text: 'Enable Mesh Convergence' })]),
    );

    const canaryResultWrap = el('div', { class: 'drawer-canary-result' });
    const existingCanary = state.canaryResultsByEnv[env.id];
    if (existingCanary) {
      canaryResultWrap.replaceChildren(renderCanaryReportNode(existingCanary));
    }

    const canaryBtnAttrs = {
      type: 'button',
      class: 'btn btn-secondary',
      text: 'Run Canary',
      onclick: async () => {
        canaryResultWrap.replaceChildren(
          el('p', { class: 'hint', text: `Running 5-check upgrade canary against ${env.label}…` }),
        );
        try {
          const report = await api('/hub/api/v1/canary/run', {
            method: 'POST',
            body: { envId: env.id },
          });
          state.canaryResultsByEnv[env.id] = report;
          canaryResultWrap.replaceChildren(renderCanaryReportNode(report));
          showToast(
            `Canary for ${env.label}: ${String(report.overallStatus).toUpperCase()} (${report.durationMs}ms).`,
            report.overallStatus === 'fail',
          );
        } catch (err) {
          canaryResultWrap.replaceChildren(
            el('div', { class: 'warning-banner', text: `Canary error: ${err.message}` }),
          );
          showToast(err.message, true);
        }
      },
    };
    if (env.status === 'quarantined' || env.status === 'decommissioning') {
      canaryBtnAttrs.disabled = 'true';
    }

    const actions = el('div', { class: 'form-actions' }, [
      el('button', { type: 'submit', class: 'btn btn-primary', text: 'Save Policy' }),
      el('button', canaryBtnAttrs),
      el('button', {
        type: 'button',
        class: 'btn btn-secondary',
        text: 'Renew DPoP Token',
        onclick: async () => {
          try {
            const res = await api(`/hub/api/v1/environments/${encodeURIComponent(env.id)}/renew`, {
              method: 'POST',
              body: {},
            });
            showToast(`Renewed DPoP token for ${env.label}.`);
            await refreshActiveTabAfterMutation('environments');
            if (res && res.environment) openEnvDrawer(res.environment);
          } catch (err) {
            showToast(`Token renewal failed: ${err.message}`, true);
          }
        },
      }),
      el('button', {
        type: 'button',
        class: 'btn btn-secondary',
        text: 'Reconcile Host',
        onclick: async () => {
          try {
            await api(`/hub/api/v1/environments/${encodeURIComponent(env.id)}/reconcile`, {
              method: 'POST',
              body: {},
            });
            showToast(`Reconciled ${env.label}`);
            await refreshActiveTabAfterMutation('environments');
          } catch (err) {
            showToast(err.message, true);
          }
        },
      }),
      el('button', {
        type: 'button',
        class: 'btn btn-danger',
        text: 'Lost Host (Quarantine + Revoke)',
        onclick: () => {
          openConfirmModal({
            title: `Execute Lost Host · ${env.label}`,
            confirmLabel: 'Quarantine & Revoke Host',
            confirmClass: 'btn btn-danger-solid',
            bodyNode: el('div', {}, [
              el('p', {
                text: `This immediately quarantines "${env.label}" (${env.trustTier}), revokes all outbound peer sessions on fleet hosts, unlinks inbound peers, revokes bound agent tokens, and revokes human sessions.`,
              }),
            ]),
            onConfirm: async () => {
              const res = await api(`/hub/api/v1/environments/${encodeURIComponent(env.id)}/lost-host`, {
                method: 'POST',
                body: {},
              });
              showToast(`Lost Host complete: ${res.revokedPeerSessions.length} peer session(s) revoked.`);
              closeDrawer();
              await refreshActiveTabAfterMutation('environments');
            },
          });
        },
      }),
      el('button', {
        type: 'button',
        class: 'btn btn-ghost',
        text: 'Delete Host',
        onclick: () => {
          openConfirmModal({
            title: `Delete Environment · ${env.label}`,
            confirmLabel: 'Decommission & Delete',
            confirmClass: 'btn btn-danger-solid',
            bodyNode: el('p', {
              text: `Decommission "${env.label}" (${env.primaryUrl}), unlink all peers, and permanently delete it from t3-hub?`,
            }),
            onConfirm: async () => {
              await api(`/hub/api/v1/environments/${encodeURIComponent(env.id)}`, { method: 'DELETE' });
              showToast(`Deleted ${env.label}`);
              closeDrawer();
              await refreshActiveTabAfterMutation('environments');
            },
          });
        },
      }),
    ]);

    form.appendChild(actions);
    wrap.appendChild(form);
    wrap.appendChild(canaryResultWrap);

    // Multi-Route Table Manager (control / all / mesh / human routes)
    const epSection = el('div', { class: 'drawer-section' });
    const epHeader = el('div', { class: 'routes-section-header' }, [
      el('h4', { text: 'Routes (Control · All · Mesh · Human)' }),
      el('button', {
        type: 'button',
        class: 'btn btn-secondary btn-sm',
        text: 'Probe All Routes',
        onclick: async () => {
          try {
            const res = await api(`/hub/api/v1/environments/${encodeURIComponent(env.id)}/endpoints/probe`, {
              method: 'POST',
              body: { includeHuman: true },
            });
            const okCount = (res.results || []).filter((r) => r.ok).length;
            const total = (res.results || []).length;
            showToast(`Probed ${total} route(s): ${okCount} healthy.`);
            await refreshActiveTabAfterMutation('environments');
            if (res.environment) openEnvDrawer(res.environment);
          } catch (err) {
            showToast(err.message, true);
          }
        },
      }),
    ]);
    epSection.appendChild(epHeader);

    if (endpoints.length === 0) {
      epSection.appendChild(el('p', { class: 'hint', text: 'Only primary control route configured.' }));
    } else {
      const routesTable = el('table', { class: 'data-table routes-table' }, [
        el(
          'thead',
          {},
          el('tr', {}, [
            el('th', { text: 'Label' }),
            el('th', { text: 'URL' }),
            el('th', { text: 'Transport' }),
            el('th', { text: 'Purpose' }),
            el('th', { text: 'Priority' }),
            el('th', { text: 'Last Probe' }),
            el('th', { text: 'Actions' }),
          ]),
        ),
        el(
          'tbody',
          {},
          endpoints.map((ep) => {
            const isPending = ep.approvalStatus === 'pending';
            const routeActionBtns = [];
            if (isPending) {
              routeActionBtns.push(
                el('button', {
                  type: 'button',
                  class: 'btn btn-primary btn-sm',
                  text: 'Approve',
                  onclick: async () => {
                    try {
                      const res = await api(
                        `/hub/api/v1/environments/${encodeURIComponent(env.id)}/endpoints/${encodeURIComponent(ep.id)}/approve`,
                        { method: 'POST', body: {} },
                      );
                      showToast(`Approved ${ep.url}.`);
                      await refreshActiveTabAfterMutation('environments');
                      if (res.environment) openEnvDrawer(res.environment);
                    } catch (err) {
                      showToast(err.message, true);
                    }
                  },
                }),
              );
            } else if (ep.purpose !== 'control' && ep.purpose !== 'human') {
              routeActionBtns.push(
                el('button', {
                  type: 'button',
                  class: 'btn btn-secondary btn-sm',
                  text: 'Promote',
                  onclick: async () => {
                    try {
                      const res = await api(
                        `/hub/api/v1/environments/${encodeURIComponent(env.id)}/endpoints/${encodeURIComponent(ep.id)}/promote`,
                        { method: 'POST', body: {} },
                      );
                      showToast(`Promoted ${ep.url} to primary control route.`);
                      await refreshActiveTabAfterMutation('environments');
                      if (res.environment) openEnvDrawer(res.environment);
                    } catch (err) {
                      showToast(err.message, true);
                    }
                  },
                }),
              );
            }
            if (ep.purpose !== 'control') {
              routeActionBtns.push(
                el('button', {
                  type: 'button',
                  class: 'btn btn-ghost btn-sm',
                  text: 'Remove',
                  onclick: async () => {
                    try {
                      const res = await api(
                        `/hub/api/v1/environments/${encodeURIComponent(env.id)}/endpoints/${encodeURIComponent(ep.id)}`,
                        { method: 'DELETE' },
                      );
                      showToast(`Removed ${ep.purpose} route.`);
                      await refreshActiveTabAfterMutation('environments');
                      if (res.environment) openEnvDrawer(res.environment);
                    } catch (err) {
                      showToast(err.message, true);
                    }
                  },
                }),
              );
            }
            const routeActions =
              ep.purpose === 'control'
                ? el('span', { class: 'badge badge-muted', text: 'primary' })
                : el('div', { class: 'actions' }, routeActionBtns);
            const purposeCellChildren = [purposeBadge(ep.purpose)];
            if (isPending) {
              purposeCellChildren.push(
                el('span', {
                  class: 'badge badge-warn',
                  text: ep.addedBy ? `pending · ${ep.addedBy}` : 'pending',
                }),
              );
            }
            return el('tr', {}, [
              el('td', { text: ep.label || (ep.purpose === 'control' ? 'Primary' : '—') }),
              el('td', {}, el('code', { class: 'route-url-code', text: ep.url })),
              el('td', {}, transportBadge(ep.transportClass)),
              el('td', {}, el('div', { class: 'actions' }, purposeCellChildren)),
              el('td', { class: 'mono', text: String(ep.priority) }),
              el('td', {}, probeStatusBadge(ep)),
              el('td', {}, routeActions),
            ]);
          }),
        ),
      ]);
      epSection.appendChild(el('div', { class: 'table-wrap routes-table-wrap' }, routesTable));
    }

    const epUrlInput = el('input', {
      type: 'url',
      placeholder: 'https://prod-xxxx.t3coderelay.com',
      required: 'true',
    });
    const epLabelInput = el('input', {
      type: 'text',
      placeholder: 'Optional label (e.g. Tailscale Backup, T3 Connect)',
      maxlength: '80',
    });
    const epPurposeSel = el('select', {}, [
      el('option', { value: 'all', text: 'all (mesh + human onboarding)' }),
      el('option', { value: 'mesh', text: 'mesh (peer-link routing)' }),
      el('option', { value: 'human', text: 'human (onboarding links only)' }),
    ]);
    const epPriorityInput = el('input', {
      type: 'number',
      min: '1',
      max: '1000',
      placeholder: 'Auto (by transport)',
    });
    const epForm = el(
      'form',
      {
        class: 'endpoint-form',
        onsubmit: async (ev) => {
          ev.preventDefault();
          const payload = {
            url: epUrlInput.value.trim(),
            purpose: epPurposeSel.value,
          };
          const lbl = epLabelInput.value.trim();
          if (lbl) payload.label = lbl;
          const prioRaw = epPriorityInput.value.trim();
          if (prioRaw) {
            const prioNum = Number.parseInt(prioRaw, 10);
            if (Number.isInteger(prioNum)) payload.priority = prioNum;
          }
          try {
            const res = await api(`/hub/api/v1/environments/${encodeURIComponent(env.id)}/endpoints`, {
              method: 'POST',
              body: payload,
            });
            showToast(`Added ${epPurposeSel.value} route.`);
            await refreshActiveTabAfterMutation('environments');
            if (res.environment) openEnvDrawer(res.environment);
          } catch (err) {
            showToast(err.message, true);
          }
        },
      },
      [
        el('div', { class: 'form-grid' }, [
          el('label', {}, [el('span', { text: 'Route HTTPS URL' }), epUrlInput]),
          el('label', {}, [el('span', { text: 'Label (optional)' }), epLabelInput]),
          el('label', {}, [el('span', { text: 'Purpose' }), epPurposeSel]),
          el('label', {}, [el('span', { text: 'Priority (1–1000)' }), epPriorityInput]),
        ]),
        el('button', { type: 'submit', class: 'btn btn-secondary btn-sm', text: 'Add Route' }),
      ],
    );
    epSection.appendChild(epForm);
    wrap.appendChild(epSection);

    // ---- Policy v1A: Owner-Managed Tags Editor ----
    const tagsSection = el('div', { class: 'drawer-section' });
    tagsSection.appendChild(el('h4', { text: 'Owner-Managed Tags (Hub-Governed)' }));
    tagsSection.appendChild(
      el('p', {
        class: 'hint',
        text: 'Used by meshing policy selectors (tag:* and same-tag). Never self-declared by hosts or agent tokens.',
      }),
    );
    const currentTags = Array.isArray(env.tags) ? [...env.tags] : [];
    const tagListWrap = el('div', { class: 'tag-chip-list' });
    const renderTagChips = () => {
      if (currentTags.length === 0) {
        tagListWrap.replaceChildren(el('span', { class: 'hint', text: 'No tags assigned.' }));
        return;
      }
      tagListWrap.replaceChildren(
        ...currentTags.map((t) =>
          el('span', { class: 'tag-chip' }, [
            el('span', { text: t }),
            el('button', {
              type: 'button',
              class: 'tag-chip-remove',
              'aria-label': `Remove ${t}`,
              text: '×',
              onclick: () => {
                const idx = currentTags.indexOf(t);
                if (idx >= 0) currentTags.splice(idx, 1);
                renderTagChips();
              },
            }),
          ]),
        ),
      );
    };
    renderTagChips();

    const tagInput = el('input', {
      type: 'text',
      placeholder: 'tag:prod-db',
      'aria-label': 'Add environment tag',
      maxlength: '68',
    });
    const addTagLocal = () => {
      let val = tagInput.value.trim().toLowerCase();
      if (!val) return;
      if (!val.startsWith('tag:')) val = `tag:${val}`;
      if (!/^tag:[a-z0-9][a-z0-9._/-]{0,62}$/.test(val)) {
        showToast('Invalid tag format (must match tag:[a-z0-9][a-z0-9._/-]{0,62}).', true);
        return;
      }
      if (!currentTags.includes(val)) {
        currentTags.push(val);
        currentTags.sort();
      }
      tagInput.value = '';
      renderTagChips();
    };
    const tagForm = el(
      'form',
      {
        onsubmit: async (ev) => {
          ev.preventDefault();
          if (tagInput.value.trim()) addTagLocal();
          try {
            const res = await api(`/hub/api/v1/environments/${encodeURIComponent(env.id)}/tags`, {
              method: 'PUT',
              body: { tags: currentTags },
            });
            showToast(`Saved ${res.tags.length} tag(s) on ${env.label}.`);
            await refreshActiveTabAfterMutation('environments');
            if (res.environment) openEnvDrawer(res.environment);
          } catch (err) {
            showToast(err.message, true);
          }
        },
      },
      [
        tagListWrap,
        el('div', { class: 'form-actions' }, [
          tagInput,
          el('button', {
            type: 'button',
            class: 'btn btn-secondary btn-sm',
            text: 'Add Tag',
            onclick: addTagLocal,
          }),
          el('button', { type: 'submit', class: 'btn btn-primary btn-sm', text: 'Save Tags' }),
        ]),
      ],
    );
    tagsSection.appendChild(tagForm);
    wrap.appendChild(tagsSection);

    // ---- Policy v1A: Node Meshing Policy Preset & Client Consent ----
    const nodePolicySection = el('div', { class: 'drawer-section' });
    nodePolicySection.appendChild(el('h4', { text: 'Node Meshing Policy & Client Consent' }));
    const existingNodePolicy =
      state.policy && state.policy.canonical && state.policy.canonical.nodes
        ? state.policy.canonical.nodes[env.id] || null
        : null;
    const nodePresetSel = el(
      'select',
      { 'aria-label': `Meshing policy preset for ${env.label}` },
      [
        el('option', { value: '', text: '(Inherit default environment preset)' }),
        ...['tier-default', 'grants-only', 'hub-and-spoke', 'same-tag', 'trusted-only', 'inbound-only', 'isolated'].map(
          (p) => {
            const o = el('option', { value: p, text: p });
            if (existingNodePolicy && existingNodePolicy.preset === p) o.selected = true;
            return o;
          },
        ),
      ],
    );
    const defaultAllowClients = env.trustTier === 'core' || env.trustTier === 'workstation';
    const allowClientsChk = el('input', { type: 'checkbox' });
    allowClientsChk.checked =
      existingNodePolicy && existingNodePolicy.clientConsent
        ? Boolean(existingNodePolicy.clientConsent.allowClients)
        : defaultAllowClients;
    const maxClientProfSel = el(
      'select',
      { 'aria-label': `Client consent max profile for ${env.label}` },
      ['full', 'operate', 'read-only', 'none'].map((p) => {
        const o = el('option', { value: p, text: p });
        const curProf =
          existingNodePolicy && existingNodePolicy.clientConsent && existingNodePolicy.clientConsent.defaultMaxProfile
            ? existingNodePolicy.clientConsent.defaultMaxProfile
            : defaultAllowClients
              ? 'full'
              : 'none';
        if (curProf === p) o.selected = true;
        return o;
      }),
    );
    const nodePolForm = el(
      'form',
      {
        onsubmit: async (ev) => {
          ev.preventDefault();
          const body = {
            clientConsent: {
              allowClients: allowClientsChk.checked,
              defaultMaxProfile: allowClientsChk.checked ? maxClientProfSel.value : 'none',
            },
          };
          if (nodePresetSel.value) body.preset = nodePresetSel.value;
          try {
            const res = await api(`/hub/api/v1/environments/${encodeURIComponent(env.id)}/policy`, {
              method: 'PUT',
              body,
            });
            showToast(`Saved node policy for ${env.label} (Rev #${res.revision}).`);
            await loadMeshPolicy();
            await refreshActiveTabAfterMutation('environments');
          } catch (err) {
            showToast(err.message, true);
          }
        },
      },
      [
        el('label', {}, [el('span', { text: 'Node Preset' }), nodePresetSel]),
        el('label', { class: 'checkbox-item' }, [
          allowClientsChk,
          el('span', { text: 'Allow human client device links (clientConsent.allowClients)' }),
        ]),
        el('label', {}, [el('span', { text: 'Client Max Profile' }), maxClientProfSel]),
        el('div', { class: 'form-actions' }, [
          el('button', { type: 'submit', class: 'btn btn-primary btn-sm', text: 'Save Node Policy' }),
          el('button', {
            type: 'button',
            class: 'btn btn-ghost btn-sm',
            text: 'Reset to Default',
            onclick: async () => {
              try {
                const res = await api(`/hub/api/v1/environments/${encodeURIComponent(env.id)}/policy`, {
                  method: 'PUT',
                  body: { clear: true },
                });
                showToast(`Cleared node policy override for ${env.label} (Rev #${res.revision}).`);
                await loadMeshPolicy();
              } catch (err) {
                showToast(err.message, true);
              }
            },
          }),
        ]),
      ],
    );
    nodePolicySection.appendChild(nodePolForm);
    wrap.appendChild(nodePolicySection);

    openDrawer(`Environment · ${env.label}`, wrap);
  }

  // ---- TAB 3: MESH ----
  function renderTierMatrixTable(tierMatrix) {
    const wrap = $('mesh-tier-matrix-wrap');
    if (!wrap) return;
    if (!tierMatrix) {
      wrap.replaceChildren(el('p', { class: 'hint', text: 'No tier matrix loaded.' }));
      return;
    }

    const headerCells = [
      el('th', { text: 'Source \\ Target' }),
      ...TRUST_TIERS.map((t) => el('th', { text: t })),
    ];
    const rows = TRUST_TIERS.map((src) =>
      el('tr', {}, [
        el('th', { text: src }),
        ...TRUST_TIERS.map((dst) => {
          const val = (tierMatrix[src] && tierMatrix[src][dst]) || 'none';
          const cls =
            val === 'full-access'
              ? 'badge badge-danger'
              : val === 'none'
                ? 'badge badge-muted'
                : 'badge badge-info';
          return el('td', {}, el('span', { class: cls, text: val }));
        }),
      ]),
    );

    wrap.replaceChildren(
      el('table', { class: 'data-table tier-matrix-table' }, [
        el('thead', {}, el('tr', {}, headerCells)),
        el('tbody', {}, rows),
      ]),
    );
  }

  function openTierMatrixEditorDrawer() {
    const current = (state.mesh && state.mesh.tierMatrix) || {};
    const selects = {};
    const rows = TRUST_TIERS.map((src) => {
      selects[src] = {};
      return el('tr', {}, [
        el('th', { text: src }),
        ...TRUST_TIERS.map((dst) => {
          const curVal = (current[src] && current[src][dst]) || 'none';
          const sel = el(
            'select',
            { 'aria-label': `${src} to ${dst}` },
            PEER_ACCESS_LEVELS.map((lvl) => {
              const opt = el('option', { value: lvl, text: lvl });
              if (lvl === curVal) opt.selected = true;
              return opt;
            }),
          );
          selects[src][dst] = sel;
          return el('td', {}, sel);
        }),
      ]);
    });

    const form = el(
      'form',
      {
        onsubmit: async (ev) => {
          ev.preventDefault();
          const tierMatrix = {};
          for (const src of TRUST_TIERS) {
            tierMatrix[src] = {};
            for (const dst of TRUST_TIERS) {
              tierMatrix[src][dst] = selects[src][dst].value;
            }
          }
          try {
            await api('/hub/api/v1/mesh/policy', {
              method: 'POST',
              body: { tierMatrix },
            });
            showToast('Updated trust-tier default matrix.');
            closeDrawer();
            await refreshActiveTabAfterMutation('mesh');
          } catch (err) {
            showToast(err.message, true);
          }
        },
      },
      [
        el('p', {
          class: 'hint',
          text: 'Changes apply to all directed edges without an explicit per-edge override. Requires an unlocked owner passkey session.',
        }),
        el('div', { class: 'table-wrap' }, [
          el('table', { class: 'data-table tier-matrix-table' }, [
            el('thead', {}, el('tr', {}, [el('th', { text: 'Src \\ Dst' }), ...TRUST_TIERS.map((t) => el('th', { text: t }))])),
            el('tbody', {}, rows),
          ]),
        ]),
        el('div', { class: 'form-actions' }, [
          el('button', { type: 'submit', class: 'btn btn-primary', text: 'Save Tier Matrix' }),
          el('button', { type: 'button', class: 'btn btn-ghost', text: 'Cancel', onclick: closeDrawer }),
        ]),
      ],
    );

    openDrawer('Edit Trust-Tier Default Matrix', form);
  }

  function applyMeshViewUI() {
    const isGraph = state.meshView !== 'matrix';
    const btnGraph = $('btn-mesh-view-graph');
    const btnMatrix = $('btn-mesh-view-matrix');
    const graphWrap = $('mesh-graph-wrap');
    const graphControls = $('mesh-graph-controls');
    const matrixWrap = $('mesh-matrix-wrap');

    if (btnGraph) {
      btnGraph.classList.toggle('active', isGraph);
      btnGraph.setAttribute('aria-pressed', String(isGraph));
    }
    if (btnMatrix) {
      btnMatrix.classList.toggle('active', !isGraph);
      btnMatrix.setAttribute('aria-pressed', String(!isGraph));
    }
    if (graphWrap) graphWrap.classList.toggle('hidden', !isGraph);
    if (graphControls) graphControls.classList.toggle('hidden', !isGraph);
    if (matrixWrap) matrixWrap.classList.toggle('hidden', isGraph);
  }

  function setMeshViewMode(mode) {
    const normalized = mode === 'matrix' ? 'matrix' : 'graph';
    state.meshView = normalized;
    try {
      window.localStorage.setItem(MESH_VIEW_STORAGE_KEY, normalized);
    } catch {
      // ignore storage unavailability
    }
    applyMeshViewUI();
    if (state.mesh && normalized === 'graph') {
      renderMeshGraph(state.mesh);
    }
  }

  function initMeshView() {
    let saved = 'graph';
    try {
      const raw = window.localStorage.getItem(MESH_VIEW_STORAGE_KEY);
      if (raw === 'matrix' || raw === 'graph') saved = raw;
    } catch {
      saved = 'graph';
    }
    state.meshView = saved;
    applyMeshViewUI();
  }

  function captureMeshGraphFocusKey(elRef) {
    if (!elRef || typeof elRef.getAttribute !== 'function') return null;
    const nodeId = elRef.getAttribute('data-node-id');
    if (nodeId) return { kind: 'node', id: nodeId };
    const edgeId = elRef.getAttribute('data-edge-id');
    if (edgeId) return { kind: 'edge', id: edgeId };
    if (elRef.id === 'mesh-graph-svg') return { kind: 'svg', id: '' };
    return null;
  }

  function stashMeshFocusBeforeDrawerClose() {
    const key = captureMeshGraphFocusKey(state.lastFocusedBeforeDrawer);
    if (key) state.pendingMeshGraphFocusKey = key;
  }

  function applyMeshGraphViewBox(svgRef) {
    const vp = state.meshGraphViewport;
    const svg = svgRef || $('mesh-graph-svg');
    if (!vp || !svg) return;
    const c = vp.current;
    svg.setAttribute(
      'viewBox',
      `${round1(c.x)} ${round1(c.y)} ${round1(c.width)} ${round1(c.height)}`,
    );
    svg.classList.toggle('mg-is-zoomed', vp.zoom > 1.001);
    const label = $('mesh-graph-zoom-label');
    if (label) label.textContent = `${Math.round(vp.zoom * 100)}%`;
  }

  function applyMeshGraphSearchHighlight(svg, envs, rawQuery) {
    if (!svg) return;
    const query = String(rawQuery || '').trim().toLowerCase();
    const envList = Array.isArray(envs) ? envs : [];
    const nodeNodes = svg.querySelectorAll('.mg-node');
    const edgeNodes = svg.querySelectorAll('.mg-edge');

    if (!query) {
      svg.classList.remove('mg-has-search');
      for (const nEl of nodeNodes) {
        nEl.classList.remove('is-search-match', 'is-search-dim');
      }
      for (const eEl of edgeNodes) {
        eEl.classList.remove('is-search-dim');
      }
      return;
    }

    const matchedIds = new Set();
    for (const env of envList) {
      const hay =
        `${env.label || ''} ${env.trustTier || ''} ${env.transportClass || ''} ${env.status || ''}`.toLowerCase();
      if (hay.includes(query)) matchedIds.add(env.id);
    }

    svg.classList.add('mg-has-search');
    for (const nEl of nodeNodes) {
      const id = nEl.getAttribute('data-node-id');
      const match = Boolean(id && matchedIds.has(id));
      nEl.classList.toggle('is-search-match', match);
      nEl.classList.toggle('is-search-dim', !match);
    }
    for (const eEl of edgeNodes) {
      const src = eEl.getAttribute('data-source-id');
      const dst = eEl.getAttribute('data-target-id');
      const keep = Boolean((src && matchedIds.has(src)) || (dst && matchedIds.has(dst)));
      eEl.classList.toggle('is-search-dim', !keep);
    }
  }

  function zoomMeshGraph(factor, anchorRatioX = 0.5, anchorRatioY = 0.5) {
    const vp = state.meshGraphViewport;
    if (!vp) return;
    const nextZoom = Math.min(3.5, Math.max(0.4, vp.zoom * factor));
    const nextW = vp.base.width / nextZoom;
    const nextH = vp.base.height / nextZoom;
    const anchorX = vp.current.x + vp.current.width * anchorRatioX;
    const anchorY = vp.current.y + vp.current.height * anchorRatioY;
    vp.zoom = nextZoom;
    vp.current = {
      x: anchorX - nextW * anchorRatioX,
      y: anchorY - nextH * anchorRatioY,
      width: nextW,
      height: nextH,
    };
    applyMeshGraphViewBox();
  }

  function resetMeshGraphZoom() {
    const vp = state.meshGraphViewport;
    if (!vp) return;
    vp.zoom = 1;
    vp.current = { ...vp.base };
    applyMeshGraphViewBox();
  }

  function truncateLabel(text, maxChars) {
    const s = String(text || '');
    if (s.length <= maxChars) return s;
    return `${s.slice(0, Math.max(1, maxChars - 1))}…`;
  }

  function tierShortCode(tier) {
    if (tier === 'core') return 'CORE';
    if (tier === 'workstation') return 'WS';
    if (tier === 'worker') return 'WRK';
    if (tier === 'sandbox') return 'SBX';
    return String(tier || 'HOST').slice(0, 4).toUpperCase();
  }

  function renderMeshGraphLegend() {
    const legend = $('mesh-graph-legend');
    if (!legend) return;

    function lineItem(cls, label) {
      return el('span', { class: 'mg-legend-item' }, [
        svgEl('svg', { class: 'mg-legend-swatch', viewBox: '0 0 32 10', width: 32, height: 10, 'aria-hidden': 'true' }, [
          svgEl('line', { x1: 1, y1: 5, x2: 31, y2: 5, class: `mg-legend-line ${cls}` }),
        ]),
        el('span', { text: label }),
      ]);
    }

    function dirItem(symbol, label) {
      return el('span', { class: 'mg-legend-item' }, [
        el('strong', { class: 'mono', text: symbol }),
        el('span', { text: label }),
      ]);
    }

    function tierItem(cls, label) {
      return el('span', { class: 'mg-legend-item' }, [
        el('span', { class: `mg-legend-tier-dot ${cls}`, 'aria-hidden': 'true' }),
        el('span', { text: label }),
      ]);
    }

    legend.replaceChildren(
      el('div', { class: 'mg-legend-group' }, [
        dirItem('→', 'One-way'),
        dirItem('↔', 'Bidirectional'),
      ]),
      el('span', { class: 'mg-legend-sep', 'aria-hidden': 'true' }),
      el('div', { class: 'mg-legend-group' }, [
        lineItem('mg-legend-line-converged', 'Converged'),
        lineItem('mg-legend-line-pending', 'Pending'),
        lineItem('mg-legend-line-drift', 'Drift'),
        lineItem('mg-legend-line-quarantined', 'Quarantined'),
        lineItem('mg-legend-line-failed', 'Failed'),
        lineItem('mg-legend-line-unreachable', 'Unreachable'),
      ]),
      el('span', { class: 'mg-legend-sep', 'aria-hidden': 'true' }),
      el('div', { class: 'mg-legend-group' }, [
        tierItem('mg-legend-tier-core', 'CORE'),
        tierItem('mg-legend-tier-workstation', 'WS'),
        tierItem('mg-legend-tier-worker', 'WRK'),
        tierItem('mg-legend-tier-sandbox', 'SBX'),
      ]),
    );
  }

  function renderMeshGraph(data) {
    const canvasWrap = $('mesh-graph-canvas-wrap');
    const hud = $('mesh-graph-hud');
    if (!canvasWrap) return;

    // P1-5: Capture focus target inside current SVG or pending post-mutation focus key
    let restoreKey = null;
    const activeEl = document.activeElement;
    if (activeEl && canvasWrap.contains(activeEl)) {
      restoreKey = captureMeshGraphFocusKey(activeEl);
    } else if (state.pendingMeshGraphFocusKey) {
      restoreKey = state.pendingMeshGraphFocusKey;
    }
    state.pendingMeshGraphFocusKey = null;

    const btnFocusNodes = $('btn-mesh-focus-nodes');
    const btnFocusEdges = $('btn-mesh-focus-edges');

    const envs = (data && data.environments) || [];
    renderMeshGraphLegend();

    if (envs.length === 0) {
      state.meshGraphViewport = null;
      state.meshGraphFocusControls = null;
      if (btnFocusNodes) {
        btnFocusNodes.textContent = 'Hosts (0)';
        btnFocusNodes.disabled = true;
      }
      if (btnFocusEdges) {
        btnFocusEdges.textContent = 'Edges (0)';
        btnFocusEdges.disabled = true;
      }
      if (hud) hud.textContent = '0 hosts enrolled';
      canvasWrap.replaceChildren(
        el('div', { class: 'empty-state' }, [
          el('div', { class: 'empty-state-title', text: 'No environments enrolled for mesh routing' }),
          el('p', {
            class: 'hint',
            text: 'Enroll at least two environments to visualize directed peer-link topology.',
          }),
          el('button', {
            type: 'button',
            class: 'btn btn-primary btn-sm',
            text: 'Enroll Host',
            onclick: async () => {
              await switchTab('environments');
              $('form-enroll').classList.remove('hidden');
            },
          }),
        ]),
      );
      return;
    }

    const model = MeshGraph.buildMeshGraphModel(data, {
      includeUnreachable: state.meshGraphShowUnreachable,
      statusFilter: state.meshGraphStatusFilter || 'all',
    });
    const pairedEdges = model.pairedEdges;
    const filteredEdges = model.filteredEdges;
    const layout = model.layout;
    const nodeById = new Map(envs.map((e) => [e.id, e]));
    const posById = new Map(layout.nodes.map((p) => [p.id, p]));

    if (btnFocusNodes) {
      btnFocusNodes.textContent = `Hosts (${envs.length})`;
      btnFocusNodes.disabled = envs.length === 0;
    }
    if (btnFocusEdges) {
      btnFocusEdges.textContent = `Edges (${filteredEdges.length})`;
      btnFocusEdges.disabled = filteredEdges.length === 0;
    }

    // Per-node connection counts for ARIA labels & HUD
    const countsByNode = new Map();
    for (const env of envs) {
      countsByNode.set(env.id, { outgoing: 0, incoming: 0, issues: 0 });
    }
    for (const item of pairedEdges) {
      const srcCounts = countsByNode.get(item.sourceId);
      const dstCounts = countsByNode.get(item.targetId);
      const isIssue = (cat) =>
        cat === 'failed' || cat === 'quarantined' || cat === 'drift' || cat === 'pending';
      if (srcCounts) {
        srcCounts.outgoing += 1;
        if (isIssue(item.forwardCategory)) srcCounts.issues += 1;
      }
      if (dstCounts) {
        dstCounts.incoming += 1;
        if (item.direction === 'bidirectional') {
          dstCounts.outgoing += 1;
          if (srcCounts) srcCounts.incoming += 1;
          if (isIssue(item.reverseCategory)) dstCounts.issues += 1;
        }
      }
    }

    const bidirCount = filteredEdges.filter((e) => e.direction === 'bidirectional').length;
    const oneWayCount = filteredEdges.length - bidirCount;
    const defaultHudText =
      `${envs.length} ${envs.length === 1 ? 'host' : 'hosts'} · ` +
      `${bidirCount} bidirectional · ${oneWayCount} one-way` +
      (model.inactivePairCount > 0 ? ` · ${model.inactivePairCount} inactive omitted` : '') +
      ' · click any edge or host to inspect';

    const setHudDefault = () => {
      if (hud) hud.textContent = defaultHudText;
    };
    setHudDefault();

    const safeMarkerCat = (cat) =>
      MeshGraph.EDGE_CATEGORIES.includes(cat) ? cat : 'pending';

    const halfNodeW = layout.nodeWidth / 2;
    const halfNodeH = layout.nodeHeight / 2;
    const defs = svgEl('defs', {}, [
      ...MeshGraph.EDGE_CATEGORIES.map((cat) =>
        svgEl(
          'marker',
          {
            id: `mg-arrow-${cat}`,
            viewBox: '0 0 10 8',
            refX: '8.5',
            refY: '4',
            markerWidth: '10',
            markerHeight: '8',
            markerUnits: 'userSpaceOnUse',
            orient: 'auto-start-reverse',
          },
          [
            svgEl('path', {
              d: 'M 0.5 0.8 L 9 4 L 0.5 7.2 L 2.3 4 Z',
              class: `mg-arrow-path mg-arrow-${cat}`,
            }),
          ],
        ),
      ),
      svgEl('clipPath', { id: 'mg-node-text-clip' }, [
        svgEl('rect', {
          x: round1(-halfNodeW + 10),
          y: round1(-halfNodeH + 2),
          width: round1(layout.nodeWidth - 18),
          height: round1(layout.nodeHeight - 4),
          rx: 4,
        }),
      ]),
    ]);

    const svgClasses = ['mesh-graph-svg'];
    if (envs.length > 8 || filteredEdges.length > 10) svgClasses.push('mg-compact-labels');

    const svg = svgEl('svg', {
      id: 'mesh-graph-svg',
      class: svgClasses.join(' '),
      role: 'group',
      tabindex: '0',
      'aria-describedby': 'mesh-graph-kbd-hint',
      'aria-label': `Directed mesh topology graph with ${envs.length} hosts and ${filteredEdges.length} rendered edges`,
      viewBox: `${layout.viewBox.x} ${layout.viewBox.y} ${layout.viewBox.width} ${layout.viewBox.height}`,
    });

    svg.appendChild(defs);

    const edgeLayer = svgEl('g', { class: 'mg-edges-layer' });
    const nodeLayer = svgEl('g', { class: 'mg-nodes-layer' });

    const edgeEls = [];
    const nodeEls = new Map();
    const nodeElList = [];

    const clearFocus = () => {
      svg.classList.remove('mg-has-focus');
      for (const entry of edgeEls) {
        entry.el.classList.remove('is-active', 'is-adjacent');
      }
      for (const nEl of nodeEls.values()) {
        nEl.classList.remove('is-active', 'is-adjacent');
      }
      setHudDefault();
    };

    const handleGraphBlur = (ev) => {
      const next = ev && ev.relatedTarget;
      if (
        next &&
        typeof next.closest === 'function' &&
        svg.contains(next) &&
        next.closest('.mg-node, .mg-edge')
      ) {
        return;
      }
      clearFocus();
    };

    const focusNode = (envId) => {
      svg.classList.add('mg-has-focus');
      const adjacentNodes = new Set([envId]);
      for (const entry of edgeEls) {
        const incident = entry.item.sourceId === envId || entry.item.targetId === envId;
        entry.el.classList.toggle('is-adjacent', incident);
        entry.el.classList.remove('is-active');
        if (incident) {
          adjacentNodes.add(entry.item.sourceId);
          adjacentNodes.add(entry.item.targetId);
        }
      }
      for (const [id, nEl] of nodeEls.entries()) {
        nEl.classList.toggle('is-active', id === envId);
        nEl.classList.toggle('is-adjacent', id !== envId && adjacentNodes.has(id));
      }
      const env = nodeById.get(envId);
      const cnt = countsByNode.get(envId) || { outgoing: 0, incoming: 0, issues: 0 };
      if (hud && env) {
        hud.replaceChildren(
          el('strong', { text: env.label }),
          document.createTextNode(
            ` · ${tierShortCode(env.trustTier)} · ${env.status === 'quarantined' ? 'quarantined' : env.online === false ? 'offline' : 'online'}` +
              ` · ${cnt.outgoing} out / ${cnt.incoming} in` +
              (cnt.issues > 0 ? ` · ${cnt.issues} issue(s)` : '') +
              ` · ${env.transportClass || 'tailnet'}`,
          ),
        );
      }
    };

    const focusEdge = (edgeItem, gEl) => {
      svg.classList.add('mg-has-focus');
      for (const entry of edgeEls) {
        entry.el.classList.toggle('is-active', entry.el === gEl);
        entry.el.classList.remove('is-adjacent');
      }
      for (const [id, nEl] of nodeEls.entries()) {
        nEl.classList.remove('is-active');
        nEl.classList.toggle(
          'is-adjacent',
          id === edgeItem.sourceId || id === edgeItem.targetId,
        );
      }
      if (hud) {
        const src = nodeById.get(edgeItem.sourceId);
        const dst = nodeById.get(edgeItem.targetId);
        const srcName = (src && src.label) || edgeItem.sourceId;
        const dstName = (dst && dst.label) || edgeItem.targetId;
        if (edgeItem.direction === 'bidirectional' && edgeItem.reverse) {
          const fwdUrl = edgeItem.forward && edgeItem.forward.lastLinkedUrl;
          const revUrl = edgeItem.reverse && edgeItem.reverse.lastLinkedUrl;
          const routeParts = [];
          if (fwdUrl) routeParts.push(`${srcName}→${dstName} via ${fwdUrl}`);
          if (revUrl) routeParts.push(`${dstName}→${srcName} via ${revUrl}`);
          hud.replaceChildren(
            el('strong', { text: `${srcName} ↔ ${dstName}` }),
            document.createTextNode(
              ` · ${srcName}→${dstName}: ${edgeItem.forward.desiredAccess} (${edgeItem.forward.state})` +
                ` · ${dstName}→${srcName}: ${edgeItem.reverse.desiredAccess} (${edgeItem.reverse.state})` +
                (routeParts.length > 0 ? ` · ${routeParts.join(' · ')}` : ''),
            ),
          );
        } else {
          const routeUrl = (edgeItem.forward && edgeItem.forward.lastLinkedUrl) || null;
          hud.replaceChildren(
            el('strong', { text: `${srcName} → ${dstName}` }),
            document.createTextNode(
              ` · one-way · ${edgeItem.forward.desiredAccess} (${edgeItem.forward.state})` +
                (routeUrl ? ` · ${routeUrl}` : ''),
            ),
          );
        }
      }
    };

    const activateEdge = (edgeItem) => {
      if (edgeItem.direction === 'bidirectional' && edgeItem.reverse) {
        openEdgePairDrawer(edgeItem);
      } else {
        openEdgeDrawer(edgeItem.forward, edgeItem.reverse);
      }
    };

    let activeGroup = layout.nodes.length > 0 ? 'node' : 'edge';
    let activeNodeIdx = Math.max(
      0,
      layout.nodes.findIndex((p) => p.id === state.meshGraphActiveNodeId),
    );
    let activeEdgeIdx = Math.max(
      0,
      layout.edges.findIndex((e) => e.id === state.meshGraphActiveEdgeId),
    );

    const setRovingTabindex = (group, idx) => {
      for (const nEl of nodeElList) nEl.setAttribute('tabindex', '-1');
      for (const entry of edgeEls) entry.el.setAttribute('tabindex', '-1');
      if (group === 'node' && nodeElList.length > 0) {
        activeNodeIdx = ((idx % nodeElList.length) + nodeElList.length) % nodeElList.length;
        activeGroup = 'node';
        const target = nodeElList[activeNodeIdx];
        state.meshGraphActiveNodeId = target.getAttribute('data-node-id');
        target.setAttribute('tabindex', '0');
        return target;
      }
      if (group === 'edge' && edgeEls.length > 0) {
        activeEdgeIdx = ((idx % edgeEls.length) + edgeEls.length) % edgeEls.length;
        activeGroup = 'edge';
        const target = edgeEls[activeEdgeIdx].el;
        state.meshGraphActiveEdgeId = target.getAttribute('data-edge-id');
        target.setAttribute('tabindex', '0');
        return target;
      }
      return null;
    };

    const setRovingFocus = (group, idx) => {
      const target = setRovingTabindex(group, idx);
      if (target && typeof target.focus === 'function') target.focus();
    };

    for (let eIdx = 0; eIdx < layout.edges.length; eIdx += 1) {
      const edgeItem = layout.edges[eIdx];
      const geom = edgeItem.geometry;
      const aria = MeshGraph.describeEdgeAriaLabel(edgeItem, nodeById);
      const safeCat = safeMarkerCat(edgeItem.category);
      const safeFwdCat = safeMarkerCat(edgeItem.forwardCategory);
      const lineAttrs = {
        class: 'mg-edge-line',
        d: geom.pathD,
        'marker-end': `url(#mg-arrow-${safeFwdCat})`,
      };
      if (edgeItem.direction === 'bidirectional' && edgeItem.reverseCategory) {
        lineAttrs['marker-start'] = `url(#mg-arrow-${safeMarkerCat(edgeItem.reverseCategory)})`;
      }

      const labelText = MeshGraph.formatCompactEdgeLabel(edgeItem, {
        srcPos: posById.get(edgeItem.sourceId),
        dstPos: posById.get(edgeItem.targetId),
      });
      const pillW = Math.max(
        46,
        Math.round(labelText.length * 6.3 + 16 + (edgeItem.hasOverride ? 10 : 0)),
      );
      const pillH = 20;
      const pillChildren = [
        svgEl('rect', {
          class: 'mg-edge-label-bg mg-edge-pill-bg',
          x: round1(geom.labelX - pillW / 2),
          y: round1(geom.labelY - pillH / 2),
          width: pillW,
          height: pillH,
          rx: 5,
        }),
        svgEl('text', {
          class: 'mg-edge-label-text',
          x: round1(geom.labelX - (edgeItem.hasOverride ? 4 : 0)),
          y: round1(geom.labelY),
          text: labelText,
        }),
      ];
      if (edgeItem.hasOverride) {
        pillChildren.push(
          svgEl('circle', {
            class: 'mg-edge-override-dot',
            cx: round1(geom.labelX + pillW / 2 - 7),
            cy: round1(geom.labelY),
            r: 3,
          }),
        );
      }

      const gEdge = svgEl(
        'g',
        {
          class: `mg-edge mg-cat-${safeCat} mg-dir-${edgeItem.direction}`,
          role: 'button',
          tabindex: '-1',
          'aria-label': aria,
          'data-edge-id': edgeItem.id,
          'data-source-id': edgeItem.sourceId,
          'data-target-id': edgeItem.targetId,
        },
        [
          svgEl('title', { text: aria }),
          svgEl('path', { class: 'mg-edge-hit', d: geom.pathD }),
          svgEl('path', { class: 'mg-edge-focus-halo', d: geom.pathD }),
          svgEl('path', lineAttrs),
          svgEl('g', { class: 'mg-edge-label' }, pillChildren),
        ],
      );

      gEdge.addEventListener('mouseenter', () => focusEdge(edgeItem, gEdge));
      gEdge.addEventListener('mouseleave', clearFocus);
      gEdge.addEventListener('focus', () => {
        setRovingTabindex('edge', eIdx);
        focusEdge(edgeItem, gEdge);
      });
      gEdge.addEventListener('blur', handleGraphBlur);
      gEdge.addEventListener('click', (ev) => {
        ev.stopPropagation();
        setRovingTabindex('edge', eIdx);
        activateEdge(edgeItem);
      });
      gEdge.addEventListener('keydown', (ev) => {
        if (ev.key === 'Enter' || ev.key === ' ') {
          ev.preventDefault();
          activateEdge(edgeItem);
        }
      });

      edgeLayer.appendChild(gEdge);
      edgeEls.push({ item: edgeItem, el: gEdge });
    }

    const sizeClass =
      envs.length <= 8
        ? 'mg-node-size-lg'
        : envs.length <= 20
          ? 'mg-node-size-md'
          : 'mg-node-size-sm';
    const maxLabelChars = envs.length <= 8 ? 15 : envs.length <= 20 ? 13 : 12;

    for (let nIdx = 0; nIdx < layout.nodes.length; nIdx += 1) {
      const pNode = layout.nodes[nIdx];
      const env = pNode.node;
      const w = pNode.width;
      const h = pNode.height;
      const hw = w / 2;
      const hh = h / 2;
      const health =
        env.status === 'quarantined'
          ? 'quarantined'
          : env.online === false
            ? 'offline'
            : 'online';
      const tier = env.trustTier || 'sandbox';
      const aria = MeshGraph.describeNodeAriaLabel(env, countsByNode.get(env.id));

      const nodeClasses = [
        'mg-node',
        sizeClass,
        `mg-tier-${tier}`,
        `mg-health-${health}`,
      ];
      if (env.meshEnabled === false || env.status === 'decommissioning') {
        nodeClasses.push('mg-mesh-disabled');
      }

      const tierCode = tierShortCode(tier);
      const chipW = tierCode.length * 6.2 + 10;
      const row1Y = round1(-h * 0.16);
      const row2Y = round1(h * 0.22);
      const dotX = round1(-hw + 15);
      const labelX = round1(-hw + 25);
      const chipX = round1(-hw + 11);

      const metaParts = [];
      if (env.lifecycle === 'ephemeral') metaParts.push('EPH');
      if (health === 'quarantined') metaParts.push('QUAR');
      else if (health === 'offline') metaParts.push('OFFLINE');
      else if (env.meshEnabled === false) metaParts.push('MESH OFF');
      else if (env.transportClass && env.transportClass !== 'tailnet') {
        metaParts.push(env.transportClass);
      }
      const metaText = metaParts.join(' · ');

      const gNode = svgEl(
        'g',
        {
          class: nodeClasses.join(' '),
          transform: `translate(${round1(pNode.x)}, ${round1(pNode.y)})`,
          role: 'button',
          tabindex: '-1',
          'aria-label': aria,
          'data-node-id': env.id,
        },
        [
          svgEl('title', { text: aria }),
          svgEl('rect', {
            class: 'mg-node-bg',
            x: round1(-hw),
            y: round1(-hh),
            width: w,
            height: h,
            rx: 8,
          }),
          svgEl('rect', {
            class: 'mg-node-accent',
            x: round1(-hw + 1.5),
            y: round1(-hh + 5),
            width: 4,
            height: round1(h - 10),
            rx: 2,
          }),
          svgEl('circle', {
            class: 'mg-node-dot',
            cx: dotX,
            cy: row1Y,
            r: envs.length <= 20 ? 3.8 : 3.2,
          }),
          svgEl('text', {
            class: 'mg-node-label',
            x: labelX,
            y: row1Y,
            'clip-path': 'url(#mg-node-text-clip)',
            text: truncateLabel(env.label, maxLabelChars),
          }),
          svgEl('rect', {
            class: 'mg-node-tier-chip',
            x: chipX,
            y: round1(row2Y - 7),
            width: round1(chipW),
            height: 14,
            rx: 3.5,
          }),
          svgEl('text', {
            class: 'mg-node-tier-text',
            x: round1(chipX + 5),
            y: row2Y,
            text: tierCode,
          }),
          metaText
            ? svgEl('text', {
                class: 'mg-node-meta',
                x: round1(chipX + chipW + 6),
                y: row2Y,
                'clip-path': 'url(#mg-node-text-clip)',
                text: truncateLabel(metaText, 12),
              })
            : null,
        ],
      );

      gNode.addEventListener('mouseenter', () => focusNode(env.id));
      gNode.addEventListener('mouseleave', clearFocus);
      gNode.addEventListener('focus', () => {
        setRovingTabindex('node', nIdx);
        focusNode(env.id);
      });
      gNode.addEventListener('blur', handleGraphBlur);
      gNode.addEventListener('click', (ev) => {
        ev.stopPropagation();
        setRovingTabindex('node', nIdx);
        openMeshNodeDrawer(env);
      });
      gNode.addEventListener('keydown', (ev) => {
        if (ev.key === 'Enter' || ev.key === ' ') {
          ev.preventDefault();
          openMeshNodeDrawer(env);
        }
      });

      nodeLayer.appendChild(gNode);
      nodeEls.set(env.id, gNode);
      nodeElList.push(gNode);
    }

    // P1-6: Initialize roving tabindex so Hosts always come first (1 Tab stop total inside SVG)
    if (nodeElList.length > 0) {
      setRovingTabindex('node', activeNodeIdx);
    } else if (edgeEls.length > 0) {
      setRovingTabindex('edge', activeEdgeIdx);
    }

    state.meshGraphFocusControls = {
      focusNodes: () => setRovingFocus('node', activeNodeIdx),
      focusEdges: () => setRovingFocus('edge', activeEdgeIdx),
    };

    svg.appendChild(edgeLayer);
    svg.appendChild(nodeLayer);

    // Search highlight (in-place helper)
    applyMeshGraphSearchHighlight(svg, envs, state.meshGraphSearch);

    // Pan & Zoom state (P2-1: preserve viewport when base viewBox dimensions are unchanged)
    const prevVp = state.meshGraphViewport;
    if (
      prevVp &&
      prevVp.base &&
      prevVp.base.width === layout.viewBox.width &&
      prevVp.base.height === layout.viewBox.height &&
      prevVp.base.x === layout.viewBox.x &&
      prevVp.base.y === layout.viewBox.y
    ) {
      state.meshGraphViewport = {
        base: { ...layout.viewBox },
        current: { ...prevVp.current },
        zoom: prevVp.zoom,
      };
    } else {
      state.meshGraphViewport = {
        base: { ...layout.viewBox },
        current: { ...layout.viewBox },
        zoom: 1,
      };
    }
    applyMeshGraphViewBox(svg);

    let panState = null;
    svg.addEventListener('pointerdown', (ev) => {
      if (ev.button !== 0 || panState !== null) return;
      if (ev.target && ev.target.closest && ev.target.closest('.mg-node, .mg-edge')) return;
      const vp = state.meshGraphViewport;
      if (!vp) return;
      if (ev.pointerType === 'touch' && vp.zoom <= 1.001) return;
      panState = {
        pointerId: ev.pointerId,
        clientX: ev.clientX,
        clientY: ev.clientY,
        startX: vp.current.x,
        startY: vp.current.y,
      };
      svg.classList.add('is-panning');
      if (typeof svg.setPointerCapture === 'function') {
        try {
          svg.setPointerCapture(ev.pointerId);
        } catch {
          // ignore
        }
      }
    });

    svg.addEventListener('pointermove', (ev) => {
      if (!panState || ev.pointerId !== panState.pointerId || !state.meshGraphViewport) return;
      const rect = svg.getBoundingClientRect();
      if (!rect.width || !rect.height) return;
      const vp = state.meshGraphViewport;
      const dx = ((ev.clientX - panState.clientX) / rect.width) * vp.current.width;
      const dy = ((ev.clientY - panState.clientY) / rect.height) * vp.current.height;
      vp.current.x = panState.startX - dx;
      vp.current.y = panState.startY - dy;
      applyMeshGraphViewBox(svg);
    });

    const endPan = (ev) => {
      if (!panState || ev.pointerId !== panState.pointerId) return;
      svg.classList.remove('is-panning');
      if (typeof svg.releasePointerCapture === 'function') {
        try {
          svg.releasePointerCapture(ev.pointerId);
        } catch {
          // ignore
        }
      }
      panState = null;
    };
    svg.addEventListener('pointerup', endPan);
    svg.addEventListener('pointercancel', endPan);

    svg.addEventListener(
      'wheel',
      (ev) => {
        ev.preventDefault();
        const rect = svg.getBoundingClientRect();
        const rx = rect.width ? (ev.clientX - rect.left) / rect.width : 0.5;
        const ry = rect.height ? (ev.clientY - rect.top) / rect.height : 0.5;
        const factor = ev.deltaY < 0 ? 1.15 : 1 / 1.15;
        zoomMeshGraph(factor, rx, ry);
      },
      { passive: false },
    );

    svg.addEventListener('keydown', (ev) => {
      if (ev.ctrlKey || ev.metaKey || ev.altKey) return;
      if (ev.key === '+' || ev.key === '=') {
        ev.preventDefault();
        zoomMeshGraph(1.2);
      } else if (ev.key === '-' || ev.key === '_') {
        ev.preventDefault();
        zoomMeshGraph(1 / 1.2);
      } else if (ev.key === '0') {
        ev.preventDefault();
        resetMeshGraphZoom();
      } else if (
        ev.key === 'ArrowUp' ||
        ev.key === 'ArrowDown' ||
        ev.key === 'ArrowLeft' ||
        ev.key === 'ArrowRight'
      ) {
        const vp = state.meshGraphViewport;
        if (!vp) return;
        ev.preventDefault();
        const stepX = vp.current.width * 0.12;
        const stepY = vp.current.height * 0.12;
        if (ev.key === 'ArrowLeft') vp.current.x -= stepX;
        else if (ev.key === 'ArrowRight') vp.current.x += stepX;
        else if (ev.key === 'ArrowUp') vp.current.y -= stepY;
        else if (ev.key === 'ArrowDown') vp.current.y += stepY;
        applyMeshGraphViewBox(svg);
      } else if (ev.key === '[' || ev.key === 'PageUp') {
        ev.preventDefault();
        const target = ev.target;
        const isEdge = Boolean(
          target && typeof target.closest === 'function' && target.closest('.mg-edge'),
        );
        if (isEdge || (activeGroup === 'edge' && nodeElList.length === 0)) {
          setRovingFocus('edge', activeEdgeIdx - 1);
        } else {
          setRovingFocus('node', activeNodeIdx - 1);
        }
      } else if (ev.key === ']' || ev.key === 'PageDown') {
        ev.preventDefault();
        const target = ev.target;
        const isEdge = Boolean(
          target && typeof target.closest === 'function' && target.closest('.mg-edge'),
        );
        if (isEdge || (activeGroup === 'edge' && nodeElList.length === 0)) {
          setRovingFocus('edge', activeEdgeIdx + 1);
        } else {
          setRovingFocus('node', activeNodeIdx + 1);
        }
      } else if (ev.key === 'n' || ev.key === 'N') {
        if (nodeElList.length > 0) {
          ev.preventDefault();
          setRovingFocus('node', activeNodeIdx);
        }
      } else if (ev.key === 'e' || ev.key === 'E') {
        if (edgeEls.length > 0) {
          ev.preventDefault();
          setRovingFocus('edge', activeEdgeIdx);
        }
      } else if (ev.key === 'Escape') {
        ev.preventDefault();
        clearFocus();
        if (state.meshGraphSearch) {
          state.meshGraphSearch = '';
          const searchInput = $('mesh-graph-search');
          if (searchInput) searchInput.value = '';
          applyMeshGraphSearchHighlight(svg, envs, '');
        }
        svg.focus();
      }
    });

    canvasWrap.replaceChildren(svg);

    // P1-5: Restore focus to matching node/edge in new SVG (or fallback to SVG)
    if (restoreKey) {
      if (restoreKey.kind === 'node') {
        const idx = layout.nodes.findIndex((p) => p.id === restoreKey.id);
        if (idx >= 0) {
          setRovingFocus('node', idx);
        } else {
          svg.focus();
        }
      } else if (restoreKey.kind === 'edge') {
        const idx = edgeEls.findIndex((entry) => entry.item.id === restoreKey.id);
        if (idx >= 0) {
          setRovingFocus('edge', idx);
        } else {
          svg.focus();
        }
      } else {
        svg.focus();
      }
    }
  }

  function renderMeshMatrix(data) {
    const envs = (data && data.environments) || [];
    const edgeByKey = new Map(((data && data.edges) || []).map((e) => [`${e.sourceEnvId}:${e.targetEnvId}`, e]));
    const wrap = $('mesh-matrix-wrap');
    if (!wrap) return;

    if (envs.length === 0) {
      wrap.replaceChildren(
        el('div', { class: 'empty-state' }, [
          el('div', { class: 'empty-state-title', text: 'No environments enrolled for mesh routing' }),
          el('p', {
            class: 'hint',
            text: 'Enroll at least two environments to inspect and manage directed N × N mesh edges.',
          }),
          el('button', {
            type: 'button',
            class: 'btn btn-primary btn-sm',
            text: 'Enroll Host',
            onclick: async () => {
              await switchTab('environments');
              $('form-enroll').classList.remove('hidden');
            },
          }),
        ]),
      );
      return;
    }

    const headerCells = [
      el('th', { text: 'Source \\ Target' }),
      ...envs.map((t) => el('th', { text: `${t.label} (${t.trustTier})` })),
    ];

    const bodyRows = envs.map((src) => {
      const cells = [el('th', { text: `${src.label} (${src.trustTier})` })];
      for (const dst of envs) {
        if (src.id === dst.id) {
          cells.push(el('td', { class: 'mesh-self', text: '—' }));
          continue;
        }
        const edge = edgeByKey.get(`${src.id}:${dst.id}`);
        if (!edge) {
          cells.push(el('td', { text: '—' }));
          continue;
        }
        const reverseEdge = edgeByKey.get(`${dst.id}:${src.id}`) || null;
        const expiryPillText =
          edge.accessOverride && edge.overrideExpiresAt
            ? formatOverrideExpiryPill(edge.overrideExpiresAt)
            : '';
        const btn = el(
          'button',
          {
            type: 'button',
            class: 'mesh-cell-btn',
            onclick: () => openEdgeDrawer(edge, reverseEdge),
          },
          [
            el('strong', { text: edge.desiredAccess }),
            edgeBadge(edge.state),
            edge.accessOverride ? el('span', { class: 'badge badge-info', text: 'override' }) : null,
            expiryPillText
              ? el('span', { class: 'badge badge-warn override-expiry-pill', text: expiryPillText })
              : null,
          ],
        );
        cells.push(el('td', {}, btn));
      }
      return el('tr', {}, cells);
    });

    wrap.replaceChildren(
      el('table', { class: 'data-table' }, [
        el('thead', {}, el('tr', {}, headerCells)),
        el('tbody', {}, bodyRows),
      ]),
    );
  }

  async function loadMesh() {
    const data = await api('/hub/api/v1/mesh');
    state.mesh = data;

    const strip = $('mesh-telemetry-strip');
    if (strip) {
      const rec = data.reconcilerStatus || {};
      const overridesCount = Array.isArray(data.overrides) ? data.overrides.length : 0;
      const lastDurMs =
        typeof rec.lastDurationMs === 'number'
          ? rec.lastDurationMs
          : rec.lastCycle && typeof rec.lastCycle.durationMs === 'number'
            ? rec.lastCycle.durationMs
            : null;
      const lastDur = lastDurMs !== null && (rec.cyclesTotal || 0) > 0 ? `${lastDurMs}ms` : '—';
      const cycleCount = typeof rec.cyclesTotal === 'number' ? String(rec.cyclesTotal) : '0';
      strip.replaceChildren(
        el('div', { class: 'telemetry-item' }, [
          el('span', { class: 'telemetry-key', text: 'Reconciler' }),
          el('span', {
            class: rec.running ? 'badge badge-ok' : 'badge badge-warn',
            text: rec.running ? 'RUNNING' : 'IDLE',
          }),
        ]),
        el('div', { class: 'telemetry-item' }, [
          el('span', { class: 'telemetry-key', text: 'Cycles' }),
          el('span', { class: 'telemetry-val', text: cycleCount }),
        ]),
        el('div', { class: 'telemetry-item' }, [
          el('span', { class: 'telemetry-key', text: 'Last Duration' }),
          el('span', { class: 'telemetry-val', text: lastDur }),
        ]),
        el('div', { class: 'telemetry-item' }, [
          el('span', { class: 'telemetry-key', text: 'Drift' }),
          el('span', {
            class: rec.lastDriftStatus === 'ok' || !rec.lastDriftStatus ? 'badge badge-ok' : 'badge badge-danger',
            text: String(rec.lastDriftStatus || 'ok').toUpperCase(),
          }),
        ]),
        el('div', { class: 'telemetry-item' }, [
          el('span', { class: 'telemetry-key', text: 'Overrides' }),
          el('span', { class: 'telemetry-val', text: String(overridesCount) }),
        ]),
      );
    }

    renderMeshGraph(data);
    renderMeshMatrix(data);
    applyMeshViewUI();
    renderTierMatrixTable(data.tierMatrix);
    await loadMeshPolicy();
    updateNavBadges();
  }

  // ---- Policy v1A Cockpit, Selector Builder, Diff Graph Preview & Explain-Why ----
  const ENV_PRESET_NAMES = [
    'tier-default',
    'grants-only',
    'hub-and-spoke',
    'same-tag',
    'trusted-only',
    'inbound-only',
    'isolated',
  ];

  const DEVICE_PRESET_NAMES = [
    'all-enrolled',
    'trusted-only',
    'core-only',
    'manual',
    'isolated',
    'custom',
  ];

  function collectKnownSelectorAtoms() {
    const base = [
      '*',
      'tier:core',
      'tier:workstation',
      'tier:worker',
      'tier:sandbox',
      'kind:persistent',
      'kind:ephemeral',
      'transport:tailnet',
      'transport:lan-https',
      'transport:public-https',
      'transport:t3-relay',
      'same-tag',
    ];
    const tags = new Set();
    const envs = (state.mesh && state.mesh.environments) || state.environments || [];
    for (const env of envs) {
      if (Array.isArray(env.tags)) {
        for (const t of env.tags) tags.add(t);
      }
    }
    return [...base, ...[...tags].sort()];
  }

  function renderPolicySelectorBuilder() {
    const fromWrap = $('policy-builder-from-chips');
    const toWrap = $('policy-builder-to-chips');
    const exWrap = $('policy-builder-exclude-chips');
    if (!fromWrap || !toWrap || !exWrap) return;

    const atoms = collectKnownSelectorAtoms();
    const makeChipRow = (container, setRef, isExclude) => {
      container.replaceChildren(
        ...atoms.map((atom) => {
          const active = setRef.has(atom);
          return el('button', {
            type: 'button',
            class: isExclude ? 'policy-chip-btn policy-chip-exclude' : 'policy-chip-btn',
            'aria-pressed': active ? 'true' : 'false',
            text: atom,
            onclick: () => {
              if (setRef.has(atom)) setRef.delete(atom);
              else setRef.add(atom);
              renderPolicySelectorBuilder();
            },
          });
        }),
      );
    };

    makeChipRow(fromWrap, state.policyBuilderFrom, false);
    makeChipRow(toWrap, state.policyBuilderTo, false);
    makeChipRow(exWrap, state.policyBuilderExclude, true);

    const kindSel = $('policy-builder-kind');
    const isDeny = kindSel && kindSel.value === 'deny';
    const accessWrap = $('policy-builder-access-wrap');
    const bidirWrap = $('policy-builder-bidir-wrap');
    if (accessWrap) accessWrap.classList.toggle('hidden', isDeny);
    if (bidirWrap) bidirWrap.classList.toggle('hidden', isDeny);
  }

  function renderPolicyErrors(err) {
    const box = $('mesh-policy-errors');
    if (!box) return;
    if (!err) {
      box.classList.add('hidden');
      box.replaceChildren();
      return;
    }
    const issues =
      err.data && Array.isArray(err.data.issues) && err.data.issues.length > 0
        ? err.data.issues
        : [{ code: err.code || 'invalid_policy', pointer: '#', message: err.message }];
    box.classList.remove('hidden');
    box.replaceChildren(
      el('strong', { text: `Policy validation failed (${issues.length} issue${issues.length === 1 ? '' : 's'}):` }),
      el(
        'ul',
        { class: 'policy-errors-list mono' },
        issues.map((issue) => {
          const loc =
            typeof issue.line === 'number' && typeof issue.col === 'number'
              ? `line ${issue.line}:${issue.col} · `
              : '';
          return el('li', {
            text: `${loc}${issue.pointer || '#'} [${issue.code || 'error'}]: ${issue.message}`,
          });
        }),
      ),
    );
  }

  function renderPolicyDiffGraphSvg(graph) {
    const envNodes = (graph && graph.envNodes) || [];
    const deviceNodes = (graph && graph.deviceNodes) || [];
    const envEdges = (graph && graph.envEdges) || [];
    const deviceEdges = (graph && graph.deviceEdges) || [];

    const width = 760;
    const colGap = 170;
    const rowGap = 76;
    const leftCount = Math.max(1, deviceNodes.length);
    const rightCount = Math.max(1, envNodes.length);
    const height = Math.max(220, Math.max(leftCount, rightCount) * rowGap + 70);

    const svg = svgEl('svg', {
      class: 'policy-diff-svg',
      viewBox: `0 0 ${width} ${height}`,
      role: 'img',
      'aria-label': 'Desired versus actual policy diff graph across environments and devices',
    });

    const defs = svgEl('defs');
    const addMarker = (id, color) => {
      defs.appendChild(
        svgEl(
          'marker',
          {
            id,
            viewBox: '0 0 10 10',
            refX: '9',
            refY: '5',
            markerWidth: '6',
            markerHeight: '6',
            orient: 'auto-start-reverse',
          },
          svgEl('path', { d: 'M 0 1 L 10 5 L 0 9 z', fill: color }),
        ),
      );
    };
    addMarker('pd-arrow-added', '#10b981');
    addMarker('pd-arrow-removed', '#ef4444');
    addMarker('pd-arrow-changed', '#f59e0b');
    addMarker('pd-arrow-unchanged', '#64748b');
    svg.appendChild(defs);

    const envPos = new Map();
    const envCx = deviceNodes.length > 0 ? 480 : 380;
    const envCy = height / 2;
    const radius = Math.min(180, Math.max(85, envNodes.length * 26));
    envNodes.forEach((n, idx) => {
      const angle = (2 * Math.PI * idx) / Math.max(1, envNodes.length) - Math.PI / 2;
      const x = envNodes.length === 1 ? envCx : Math.round(envCx + Math.cos(angle) * radius);
      const y = envNodes.length === 1 ? envCy : Math.round(envCy + Math.sin(angle) * (radius * 0.62));
      envPos.set(n.id, { x, y });
    });

    const devPos = new Map();
    deviceNodes.forEach((d, idx) => {
      const x = 95;
      const y = 50 + idx * rowGap;
      devPos.set(d.id, { x, y });
    });

    const markerFor = (kind) =>
      kind === 'added'
        ? 'url(#pd-arrow-added)'
        : kind === 'removed'
          ? 'url(#pd-arrow-removed)'
          : kind === 'upgraded' || kind === 'downgraded'
            ? 'url(#pd-arrow-changed)'
            : 'url(#pd-arrow-unchanged)';

    // Draw env -> env edges
    for (const edge of envEdges) {
      const a = envPos.get(edge.sourceEnvId);
      const b = envPos.get(edge.targetEnvId);
      if (!a || !b) continue;
      const dx = b.x - a.x;
      const dy = b.y - a.y;
      const dist = Math.hypot(dx, dy) || 1;
      const nx = -dy / dist;
      const ny = dx / dist;
      const curve = 18;
      const mx = (a.x + b.x) / 2 + nx * curve;
      const my = (a.y + b.y) / 2 + ny * curve;
      const pad = 34;
      const sx = a.x + (dx / dist) * pad;
      const sy = a.y + (dy / dist) * pad;
      const ex = b.x - (dx / dist) * pad;
      const ey = b.y - (dy / dist) * pad;
      svg.appendChild(
        svgEl('path', {
          d: `M ${sx.toFixed(1)} ${sy.toFixed(1)} Q ${mx.toFixed(1)} ${my.toFixed(1)} ${ex.toFixed(1)} ${ey.toFixed(1)}`,
          class: `policy-diff-edge-${edge.changeKind}`,
          'marker-end': markerFor(edge.changeKind),
        }),
      );
    }

    // Draw device -> env edges
    for (const de of deviceEdges) {
      const a = devPos.get(de.deviceId);
      const b = envPos.get(de.envId);
      if (!a || !b) continue;
      const sx = a.x + 56;
      const sy = a.y;
      const ex = b.x - 42;
      const ey = b.y;
      const cx = (sx + ex) / 2;
      svg.appendChild(
        svgEl('path', {
          d: `M ${sx.toFixed(1)} ${sy.toFixed(1)} Q ${cx.toFixed(1)} ${((sy + ey) / 2 - 12).toFixed(1)} ${ex.toFixed(1)} ${ey.toFixed(1)}`,
          class: `policy-diff-edge-${de.changeKind}`,
          'marker-end': markerFor(de.changeKind),
        }),
      );
    }

    // Draw device nodes
    for (const d of deviceNodes) {
      const p = devPos.get(d.id);
      if (!p) continue;
      const g = svgEl('g');
      g.appendChild(
        svgEl('rect', {
          x: p.x - 56,
          y: p.y - 20,
          width: 112,
          height: 40,
          rx: 6,
          class: 'policy-diff-node-device',
        }),
      );
      g.appendChild(
        svgEl('text', {
          x: p.x,
          y: p.y - 3,
          'text-anchor': 'middle',
          class: 'policy-diff-label',
          text: String(d.label).slice(0, 14),
        }),
      );
      g.appendChild(
        svgEl('text', {
          x: p.x,
          y: p.y + 12,
          'text-anchor': 'middle',
          class: 'policy-diff-sublabel',
          text: `${d.surface} · ${d.preset}`,
        }),
      );
      svg.appendChild(g);
    }

    // Draw env nodes
    for (const n of envNodes) {
      const p = envPos.get(n.id);
      if (!p) continue;
      const g = svgEl('g');
      g.appendChild(
        svgEl('rect', {
          x: p.x - 58,
          y: p.y - 22,
          width: 116,
          height: 44,
          rx: 8,
          class: 'policy-diff-node-env',
        }),
      );
      g.appendChild(
        svgEl('text', {
          x: p.x,
          y: p.y - 3,
          'text-anchor': 'middle',
          class: 'policy-diff-label',
          text: String(n.label).slice(0, 15),
        }),
      );
      g.appendChild(
        svgEl('text', {
          x: p.x,
          y: p.y + 12,
          'text-anchor': 'middle',
          class: 'policy-diff-sublabel',
          text: `${n.trustTier} · ${n.preset}`,
        }),
      );
      svg.appendChild(g);
    }

    void colGap;
    return el('div', { class: 'policy-diff-graph-wrap' }, [
      svg,
      el('div', { class: 'policy-preview-summary' }, [
        el('span', { class: 'badge badge-ok', text: '--- Added' }),
        el('span', { class: 'badge badge-danger', text: '--- Removed' }),
        el('span', { class: 'badge badge-warn', text: '── Upgraded / Downgraded' }),
        el('span', { class: 'badge badge-muted', text: '── Unchanged' }),
      ]),
    ]);
  }

  function renderPolicyPreview(preview) {
    const wrap = $('mesh-policy-preview-wrap');
    if (!wrap) return;
    if (!preview) {
      wrap.classList.add('hidden');
      wrap.replaceChildren();
      return;
    }
    wrap.classList.remove('hidden');
    const a1 = preview.axis1.summary;
    const a2 = preview.axis2.summary;

    const nodes = [
      el('div', { class: 'policy-preview-summary' }, [
        el('strong', { text: 'Dry-Run Desired-vs-Actual Diff:' }),
        el('span', { class: 'badge badge-ok', text: `Env +${a1.added}` }),
        el('span', { class: 'badge badge-danger', text: `Env -${a1.removed}` }),
        el('span', { class: 'badge badge-warn', text: `Env ↑${a1.upgraded} ↓${a1.downgraded}` }),
        el('span', { class: 'badge badge-info', text: `Dev +${a2.added} -${a2.removed} ↑${a2.upgraded} ↓${a2.downgraded}` }),
        a2.pendingApproval > 0
          ? el('span', { class: 'badge badge-warn', text: `${a2.pendingApproval} pending approval` })
          : null,
      ]),
    ];

    if (Array.isArray(preview.warnings) && preview.warnings.length > 0) {
      nodes.push(
        el('div', { class: 'warning-banner' }, [
          el('strong', { text: 'Warnings: ' }),
          el('span', { text: preview.warnings.join(' · ') }),
        ]),
      );
    }

    if (preview.graph) {
      nodes.push(renderPolicyDiffGraphSvg(preview.graph));
    }

    const changedA1 = (preview.axis1.deltas || []).filter((d) => d.changeKind !== 'unchanged');
    if (changedA1.length > 0) {
      nodes.push(el('h4', { text: `Axis 1 — Environment Edge Deltas (${changedA1.length})` }));
      nodes.push(
        el(
          'div',
          { class: 'table-wrap' },
          el('table', { class: 'data-table' }, [
            el(
              'thead',
              {},
              el('tr', {}, [
                el('th', { text: 'Edge' }),
                el('th', { text: 'Change' }),
                el('th', { text: 'Current / Observed' }),
                el('th', { text: 'Candidate' }),
                el('th', { text: 'Explain' }),
              ]),
            ),
            el(
              'tbody',
              {},
              changedA1.map((d) => {
                const badgeCls =
                  d.changeKind === 'added'
                    ? 'badge badge-ok'
                    : d.changeKind === 'removed'
                      ? 'badge badge-danger'
                      : 'badge badge-warn';
                return el('tr', {}, [
                  el('td', { class: 'mono', text: `${d.sourceLabel} → ${d.targetLabel}` }),
                  el('td', {}, el('span', { class: badgeCls, text: d.changeKind })),
                  el('td', { class: 'mono', text: `${d.currentDesired} / ${d.observedAccess || 'none'}` }),
                  el('td', { class: 'mono', text: d.candidateDesired }),
                  el('td', { text: d.explainSummary }),
                ]);
              }),
            ),
          ]),
        ),
      );
    }

    const changedA2 = (preview.axis2.deltas || []).filter((d) => d.changeKind !== 'unchanged');
    if (changedA2.length > 0) {
      nodes.push(el('h4', { text: `Axis 2 — Device Link Deltas (${changedA2.length})` }));
      nodes.push(
        el(
          'div',
          { class: 'table-wrap' },
          el('table', { class: 'data-table' }, [
            el(
              'thead',
              {},
              el('tr', {}, [
                el('th', { text: 'Device → Host' }),
                el('th', { text: 'Change' }),
                el('th', { text: 'Current' }),
                el('th', { text: 'Candidate' }),
                el('th', { text: 'Explain' }),
              ]),
            ),
            el(
              'tbody',
              {},
              changedA2.map((d) => {
                const badgeCls =
                  d.changeKind === 'added'
                    ? 'badge badge-ok'
                    : d.changeKind === 'removed'
                      ? 'badge badge-danger'
                      : 'badge badge-warn';
                return el('tr', {}, [
                  el('td', { class: 'mono', text: `${d.deviceLabel} → ${d.envLabel}` }),
                  el('td', {}, el('span', { class: badgeCls, text: d.changeKind })),
                  el('td', { class: 'mono', text: `${d.currentLinkedProfile || 'none'} (${d.currentState || 'none'})` }),
                  el('td', {
                    class: 'mono',
                    text: `${d.candidateDesiredProfile}${d.candidateRequiresApproval ? ' [approval]' : ''}`,
                  }),
                  el('td', { text: d.explainSummary }),
                ]);
              }),
            ),
          ]),
        ),
      );
    }

    if (changedA1.length === 0 && changedA2.length === 0) {
      nodes.push(el('p', { class: 'hint', text: 'Zero edge or device-link changes compared to current active policy.' }));
    }

    wrap.replaceChildren(...nodes);
  }

  async function loadMeshPolicy() {
    try {
      const data = await api('/hub/api/v1/mesh/policy');
      state.policy = data;
      renderPolicySummaryAndEditor(data);
    } catch (err) {
      showToast(`Failed to load meshing policy: ${err.message}`, true);
    }
  }

  function renderPolicySummaryAndEditor(data) {
    const corruptBanner = $('mesh-policy-corrupt-banner');
    const summaryBar = $('mesh-policy-summary-bar');
    const editor = $('mesh-policy-editor');
    const etagBadge = $('mesh-policy-etag-badge');
    const defEnvSel = $('policy-default-env-preset');
    const defFanoutSel = $('policy-default-fanout');

    if (corruptBanner) {
      if (data && data.compileError) {
        corruptBanner.classList.remove('hidden');
        const lkg = data.lastKnownGoodRevision;
        corruptBanner.replaceChildren(
          el('div', {}, [
            el('strong', { text: `FAIL-CLOSED: Active Policy Rev #${data.revision ?? '?'} Failed to Compile` }),
            el('p', { class: 'mono', text: data.compileError }),
          ]),
          lkg
            ? el('button', {
                type: 'button',
                class: 'btn btn-danger-solid btn-sm',
                text: `Rollback to Last Known Good (Rev #${lkg.revision})`,
                onclick: async () => {
                  try {
                    const res = await api('/hub/api/v1/mesh/policy/rollback', {
                      method: 'POST',
                      body: { targetRevision: lkg.revision },
                    });
                    showToast(`Rolled back to Rev #${lkg.revision} (committed Rev #${res.revision}).`);
                    await loadMesh();
                  } catch (err) {
                    showToast(err.message, true);
                  }
                },
              })
            : null,
        );
      } else {
        corruptBanner.classList.add('hidden');
        corruptBanner.replaceChildren();
      }
    }

    if (summaryBar && data) {
      const envDef = data.canonical && data.canonical.defaults && data.canonical.defaults.environment;
      const devDef = data.canonical && data.canonical.defaults && data.canonical.defaults.clientDevice;
      summaryBar.replaceChildren(
        el('div', { class: 'policy-summary-metrics' }, [
          el('span', { class: 'badge badge-info mono', text: `Policy Rev #${data.revision ?? '—'}` }),
          el('span', {
            class: 'badge badge-muted',
            text: `Env Default: ${(envDef && envDef.preset) || '—'}`,
          }),
          el('span', {
            class: 'badge badge-muted',
            text: `Client Fan-Out: ${(devDef && devDef.fanoutMode) || '—'}`,
          }),
          el('span', {
            class: 'badge badge-muted mono',
            text: `ETag: ${data.etag || '—'}`,
          }),
        ]),
        el('div', { class: 'actions' }, [
          el('button', {
            type: 'button',
            class: 'btn btn-secondary btn-sm',
            text: 'History & Rollback',
            onclick: () => void openPolicyHistoryDrawer(),
          }),
        ]),
      );
    }

    if (etagBadge && data) {
      etagBadge.textContent = `ETag: ${data.etag || '—'}`;
    }
    if (editor && data && typeof data.rawSource === 'string') {
      editor.value = data.rawSource;
    }
    if (defEnvSel && data && data.canonical && data.canonical.defaults && data.canonical.defaults.environment) {
      defEnvSel.value = data.canonical.defaults.environment.preset || 'tier-default';
    }
    if (defFanoutSel && data && data.canonical && data.canonical.defaults && data.canonical.defaults.clientDevice) {
      defFanoutSel.value = data.canonical.defaults.clientDevice.fanoutMode || 'continuous';
    }
    renderPolicyErrors(null);
    renderPolicySelectorBuilder();
  }

  async function previewMeshPolicy() {
    const editor = $('mesh-policy-editor');
    if (!editor) return;
    renderPolicyErrors(null);
    try {
      const preview = await api('/hub/api/v1/mesh/policy/preview', {
        method: 'POST',
        body: { rawSource: editor.value },
      });
      state.policyPreview = preview;
      renderPolicyPreview(preview);
      showToast('Policy preview computed.');
    } catch (err) {
      renderPolicyErrors(err);
      showToast(err.message, true);
    }
  }

  async function applyMeshPolicy() {
    const editor = $('mesh-policy-editor');
    const summaryInput = $('mesh-policy-summary-input');
    const approveChk = $('mesh-policy-approve-upgrades');
    if (!editor) return;
    renderPolicyErrors(null);

    const expectedEtag = state.policy && state.policy.etag;
    const summary = (summaryInput && summaryInput.value.trim()) || 'Policy updated via UI';
    const approveUpgrades = Boolean(approveChk && approveChk.checked);

    try {
      const res = await api('/hub/api/v1/mesh/policy', {
        method: 'PUT',
        body: {
          rawSource: editor.value,
          expectedEtag,
          summary,
          approveUpgrades,
          reconcileNow: true,
        },
      });
      showToast(`Applied Policy Rev #${res.revision} (${res.etag}).`);
      if (summaryInput) summaryInput.value = '';
      if (approveChk) approveChk.checked = false;
      state.policyPreview = null;
      renderPolicyPreview(null);
      await loadMesh();
    } catch (err) {
      renderPolicyErrors(err);
      showToast(err.message, true);
    }
  }

  async function openPolicyHistoryDrawer() {
    const wrap = el('div');
    wrap.appendChild(el('p', { class: 'hint', text: 'Loading policy revision history…' }));
    openDrawer('Meshing Policy Revision History', wrap);

    try {
      const data = await api('/hub/api/v1/mesh/policy/history?limit=50');
      const revs = Array.isArray(data.revisions) ? data.revisions : [];
      if (revs.length === 0) {
        wrap.replaceChildren(el('p', { class: 'hint', text: 'No policy revisions recorded.' }));
        return;
      }
      const previewArea = el('div', { class: 'drawer-section' });
      const rows = revs.map((r) =>
        el('tr', {}, [
          el('td', { class: 'mono' }, [
            el('strong', { text: `#${r.revision}` }),
            r.active ? el('span', { class: 'badge badge-ok', text: ' active' }) : null,
            r.rolledBackFrom
              ? el('span', { class: 'badge badge-warn', text: ` ← #${r.rolledBackFrom}` })
              : null,
          ]),
          el('td', { class: 'mono', text: r.etag }),
          el('td', { text: r.summary || '—' }),
          el('td', { class: 'mono', text: r.createdBy || '—' }),
          el(
            'td',
            {},
            r.active
              ? el('span', { class: 'hint', text: 'Current' })
              : el('div', { class: 'actions' }, [
                  el('button', {
                    type: 'button',
                    class: 'btn btn-secondary btn-sm',
                    text: 'Preview',
                    onclick: async () => {
                      try {
                        const dry = await api('/hub/api/v1/mesh/policy/rollback', {
                          method: 'POST',
                          body: { targetRevision: r.revision, dryRun: true },
                        });
                        const a1 = dry.axis1.summary;
                        const a2 = dry.axis2.summary;
                        previewArea.replaceChildren(
                          el('div', { class: 'info-banner' }, [
                            el('strong', { text: `Rollback to Rev #${r.revision} Dry-Run: ` }),
                            el('span', {
                              text: `Env +${a1.added}/-${a1.removed}/↑${a1.upgraded}/↓${a1.downgraded} · Dev +${a2.added}/-${a2.removed}`,
                            }),
                          ]),
                        );
                      } catch (err) {
                        showToast(err.message, true);
                      }
                    },
                  }),
                  el('button', {
                    type: 'button',
                    class: 'btn btn-danger btn-sm',
                    text: 'Rollback',
                    onclick: () => {
                      openConfirmModal({
                        title: `Rollback Policy to Rev #${r.revision}`,
                        confirmLabel: `Rollback to #${r.revision}`,
                        confirmClass: 'btn btn-danger-solid',
                        bodyNode: el('p', {
                          text: `Append a new revision reverting active policy to Rev #${r.revision} (${r.summary || r.etag})?`,
                        }),
                        onConfirm: async () => {
                          const res = await api('/hub/api/v1/mesh/policy/rollback', {
                            method: 'POST',
                            body: {
                              targetRevision: r.revision,
                              expectedEtag: state.policy && state.policy.etag,
                            },
                          });
                          showToast(`Rolled back to Rev #${r.revision} (committed Rev #${res.revision}).`);
                          closeDrawer();
                          await loadMesh();
                        },
                      });
                    },
                  }),
                ]),
          ),
        ]),
      );

      wrap.replaceChildren(
        previewArea,
        el(
          'div',
          { class: 'table-wrap' },
          el('table', { class: 'data-table' }, [
            el(
              'thead',
              {},
              el('tr', {}, [
                el('th', { text: 'Rev' }),
                el('th', { text: 'ETag' }),
                el('th', { text: 'Summary' }),
                el('th', { text: 'Actor' }),
                el('th', { text: 'Actions' }),
              ]),
            ),
            el('tbody', {}, rows),
          ]),
        ),
      );
    } catch (err) {
      wrap.replaceChildren(el('div', { class: 'warning-banner', text: err.message }));
    }
  }

  function renderEdgeExplainTraceNode(trace) {
    if (!trace || !trace.steps) {
      return el('div', { class: 'explain-trace-box', text: (trace && trace.summary) || 'No trace available.' });
    }
    const st = trace.steps;
    const stepRow = (label, value) =>
      el('div', { class: 'explain-trace-step' }, [
        el('span', { class: 'kv-key', text: label }),
        el('span', { class: 'mono', text: value }),
      ]);
    return el('div', { class: 'explain-trace-box' }, [
      el('strong', { text: `Explain-Why (Rev #${trace.revision ?? '?'}) · Final: ${trace.desiredAccess}` }),
      el('p', { class: 'hint', text: trace.summary }),
      stepRow('1. Hard Safety Gate', st.hardSafetyGate.blocked ? `BLOCKED (${st.hardSafetyGate.reason})` : 'pass'),
      stepRow(
        '2. Owner Override',
        st.ownerOverride.applied ? `APPLIED (${st.ownerOverride.access} by ${st.ownerOverride.approvedBy || 'owner'})` : 'none',
      ),
      stepRow(
        '3. Global Denies',
        st.explicitDeny.matched ? `DENIED (rule #${st.explicitDeny.ruleIndex}${st.explicitDeny.reason ? `: ${st.explicitDeny.reason}` : ''})` : 'none',
      ),
      stepRow(
        '4. Mutual Consent',
        `min(offer=${st.mutualConsent.sourceOffer} [${st.mutualConsent.sourcePreset}], cap=${st.mutualConsent.targetCap} [${st.mutualConsent.targetPreset}]) = ${st.mutualConsent.nodeEdge}`,
      ),
      stepRow(
        '4b. Global Grants',
        st.globalGrants.gatedOut
          ? 'gated out (allowGlobalGrants=false)'
          : `${st.globalGrants.grantEdge} (${st.globalGrants.matchedGrantIndices.length} matched)`,
      ),
      stepRow(
        '5. Non-Owner Cap',
        st.nonOwnerCap.applied
          ? `${st.nonOwnerCap.source} cap=${st.nonOwnerCap.overrideAccess} vs compiled=${trace.compiledAccess}`
          : 'none',
      ),
    ]);
  }

  async function openDeviceExplainDrawer(deviceId, deviceLabel, envId, envLabel) {
    const wrap = el('div');
    wrap.appendChild(el('p', { class: 'hint', text: `Loading policy explain trace for ${deviceLabel} → ${envLabel}…` }));
    openDrawer(`Device Explain-Why · ${deviceLabel} → ${envLabel}`, wrap);
    try {
      const trace = await api(
        `/hub/api/v1/devices/${encodeURIComponent(deviceId)}/explain?envId=${encodeURIComponent(envId)}`,
      );
      const st = trace.steps || {};
      const stepRow = (label, value) =>
        el('div', { class: 'explain-trace-step' }, [
          el('span', { class: 'kv-key', text: label }),
          el('span', { class: 'mono', text: value }),
        ]);
      wrap.replaceChildren(
        el('div', { class: 'explain-trace-box' }, [
          el('strong', { text: `Desired Profile: ${trace.desiredProfile}` }),
          el('p', { class: 'hint', text: trace.summary }),
          st.hardSafetyGate
            ? stepRow(
                '1. Hard Safety Gate',
                st.hardSafetyGate.blocked ? `BLOCKED (${st.hardSafetyGate.reason})` : 'pass',
              )
            : null,
          st.clientConsent
            ? stepRow(
                '2. Host Client Consent',
                `allowClients=${st.clientConsent.allowClients}, cap=${st.clientConsent.cap}`,
              )
            : null,
          st.devicePolicy
            ? stepRow(
                '3. Device Policy',
                `preset=${st.devicePolicy.preset}, fanout=${st.devicePolicy.fanoutMode}, offer=${st.devicePolicy.offer}`,
              )
            : null,
          st.approvalGate
            ? stepRow(
                '4. Approval Gate',
                st.approvalGate.required ? `REQUIRED (${st.approvalGate.reasons.join(', ')})` : 'auto-approved',
              )
            : null,
          stepRow(
            '5. Actual Link State',
            trace.actual
              ? `state=${trace.actual.state}, linked=${trace.actual.linkedProfile || 'none'}`
              : 'not linked',
          ),
        ]),
      );
    } catch (err) {
      wrap.replaceChildren(el('div', { class: 'warning-banner', text: err.message }));
    }
  }

  function openDevicePolicyDrawer(regRec) {
    const wrap = el('div');
    const devKey = String(regRec.id || '').toLowerCase();
    const curPolicy =
      state.policy && state.policy.canonical && state.policy.canonical.devices
        ? state.policy.canonical.devices[devKey] || null
        : null;
    const presetSel = el(
      'select',
      { 'aria-label': `Device policy preset for ${regRec.label}` },
      DEVICE_PRESET_NAMES.map((p) => {
        const o = el('option', { value: p, text: p });
        if ((curPolicy && curPolicy.preset ? curPolicy.preset : regRec.policy_preset) === p) o.selected = true;
        return o;
      }),
    );
    const profSel = el(
      'select',
      { 'aria-label': `Device scope profile for ${regRec.label}` },
      ['read-only', 'operate', 'full'].map((p) => {
        const o = el('option', { value: p, text: p });
        if ((curPolicy && curPolicy.scopeProfile ? curPolicy.scopeProfile : regRec.default_profile) === p)
          o.selected = true;
        return o;
      }),
    );
    const fanoutSel = el(
      'select',
      { 'aria-label': `Device fan-out mode for ${regRec.label}` },
      ['continuous', 'snapshot', 'manual'].map((m) => {
        const o = el('option', { value: m, text: m });
        if ((curPolicy && curPolicy.fanoutMode ? curPolicy.fanoutMode : regRec.fanout_mode) === m)
          o.selected = true;
        return o;
      }),
    );
    const targetsInput = el('textarea', {
      class: 'policy-editor-textarea mono',
      rows: '4',
      spellcheck: 'false',
      placeholder: '{"match": ["tier:core", "tag:prod"], "exclude": ["kind:ephemeral"]}',
      'aria-label': 'Custom selector JSON for custom preset',
    });
    if (curPolicy && curPolicy.targets) {
      targetsInput.value = JSON.stringify(curPolicy.targets, null, 2);
    }

    const form = el(
      'form',
      {
        onsubmit: async (ev) => {
          ev.preventDefault();
          const body = {
            preset: presetSel.value,
            scopeProfile: profSel.value,
            fanoutMode: fanoutSel.value,
          };
          if (presetSel.value === 'custom') {
            try {
              body.targets = JSON.parse(targetsInput.value.trim());
            } catch {
              showToast('Custom preset requires valid JSON in targets selector.', true);
              return;
            }
          }
          try {
            const res = await api(`/hub/api/v1/devices/${encodeURIComponent(regRec.id)}/policy`, {
              method: 'PUT',
              body,
            });
            showToast(`Updated policy for ${regRec.label} (Rev #${res.revision}).`);
            closeDrawer();
            await loadMeshPolicy();
            await loadDevices();
          } catch (err) {
            showToast(err.message, true);
          }
        },
      },
      [
        el('label', {}, [el('span', { text: 'Device Preset' }), presetSel]),
        el('label', {}, [el('span', { text: 'Scope Profile' }), profSel]),
        el('label', {}, [el('span', { text: 'Fan-Out Mode' }), fanoutSel]),
        el('label', {}, [el('span', { text: 'Custom Selector JSON (for custom preset)' }), targetsInput]),
        el('div', { class: 'form-actions' }, [
          el('button', { type: 'submit', class: 'btn btn-primary btn-sm', text: 'Save Device Policy' }),
        ]),
      ],
    );

    wrap.appendChild(form);
    openDrawer(`Device Policy · ${regRec.label}`, wrap);
  }

  function buildEdgeDirectionPanel(edge, isPrimary = true) {
    const panel = el('div', { class: 'edge-dir-card' });
    const observedUrls = Array.isArray(edge.observedUrls) ? edge.observedUrls : [];

    panel.appendChild(
      el('div', { class: 'edge-dir-card-head' }, [
        el('h4', { text: `${edge.sourceLabel} → ${edge.targetLabel}` }),
        edgeBadge(edge.state),
      ]),
    );

    panel.appendChild(
      el('div', { class: 'kv-list' }, [
        el('span', { class: 'kv-key', text: 'Desired Access' }),
        el('span', { class: 'mono', text: edge.desiredAccess }),
        el('span', { class: 'kv-key', text: 'Observed Access' }),
        el('span', { class: 'mono', text: edge.observedAccess || 'none' }),
        el('span', { class: 'kv-key', text: 'Active Route' }),
        el('code', { class: 'route-url-code', text: edge.lastLinkedUrl || '—' }),
        ...(observedUrls.length > 0
          ? [
              el('span', { class: 'kv-key', text: 'Observed URLs' }),
              el(
                'div',
                { class: 'edge-urls-list' },
                observedUrls.map((u) => el('code', { class: 'route-url-code', text: u })),
              ),
            ]
          : []),
        el('span', { class: 'kv-key', text: 'Target Session' }),
        el('code', { text: edge.targetSessionId || '—' }),
        el('span', { class: 'kv-key', text: 'Link Expires At' }),
        el('span', { class: 'mono', text: edge.observedExpiresAt || '—' }),
        ...(edge.overrideExpiresAt
          ? [
              el('span', { class: 'kv-key', text: 'Override Expires' }),
              el('span', {}, [
                el('span', {
                  class: 'badge badge-warn override-expiry-pill',
                  text: formatOverrideExpiryPill(edge.overrideExpiresAt),
                }),
                document.createTextNode(` (${edge.overrideExpiresAt})`),
              ]),
            ]
          : []),
        ...(edge.lastError
          ? [
              el('span', { class: 'kv-key', text: 'Last Error' }),
              el('span', { class: 'mono', text: edge.lastError }),
            ]
          : []),
      ]),
    );

    if (edge.state === 'UNREACHABLE_ZONE') {
      panel.appendChild(
        el('div', {
          class: 'info-banner',
          text: 'UNREACHABLE_ZONE: Source egress zones do not overlap any control/mesh endpoint on the target. This is an expected asymmetric topology state (non-paging, zero pairing codes minted).',
        }),
      );
    }

    const warnBanner = el('div', {
      class: 'warning-banner hidden',
      text: 'ADMIN-EQUIVALENT · UNFENCED: full-access peer links can access unrelated threads and mint 16-scope pairings on the target.',
    });

    const durationSel = el(
      'select',
      {
        id: isPrimary ? 'edge-override-duration' : 'edge-override-duration-reverse',
        'aria-label': `Override Duration for ${edge.sourceLabel} to ${edge.targetLabel}`,
      },
      [
        el('option', { value: '', text: 'Permanent' }),
        el('option', { value: '30m', text: '30m' }),
        el('option', { value: '2h', text: '2h' }),
        el('option', { value: '8h', text: '8h' }),
        el('option', { value: '24h', text: '24h' }),
      ],
    );

    const accessSel = el(
      'select',
      {
        'aria-label': `Per-Edge Access Override for ${edge.sourceLabel} to ${edge.targetLabel}`,
        onchange: () => {
          warnBanner.classList.toggle('hidden', accessSel.value !== 'full-access');
          durationSel.disabled = !accessSel.value;
          if (!accessSel.value) durationSel.value = '';
        },
      },
      [
        el('option', { value: '', text: '(Use Trust-Tier Default)' }),
        ...PEER_ACCESS_LEVELS.map((a) => {
          const o = el('option', { value: a, text: a });
          if (edge.accessOverride === a) o.selected = true;
          return o;
        }),
      ],
    );
    durationSel.disabled = !accessSel.value;
    if (edge.accessOverride === 'full-access') warnBanner.classList.remove('hidden');

    const form = el('form', {
      onsubmit: async (ev) => {
        ev.preventDefault();
        const body = { accessOverride: accessSel.value || null };
        if (accessSel.value && durationSel.value) {
          body.expiresIn = durationSel.value;
        }
        try {
          await api(
            `/hub/api/v1/mesh/edges/${encodeURIComponent(edge.sourceEnvId)}/${encodeURIComponent(edge.targetEnvId)}`,
            {
              method: 'PATCH',
              body,
            },
          );
          showToast(
            body.expiresIn
              ? `Saved time-boxed override (${body.expiresIn}).`
              : 'Saved edge policy override.',
          );
          stashMeshFocusBeforeDrawerClose();
          closeDrawer();
          await refreshActiveTabAfterMutation('mesh');
        } catch (err) {
          showToast(err.message, true);
        }
      },
    });

    form.appendChild(el('label', {}, [el('span', { text: 'Per-Edge Access Override' }), accessSel]));
    form.appendChild(el('label', {}, [el('span', { text: 'Override Duration' }), durationSel]));
    form.appendChild(warnBanner);
    form.appendChild(
      el('div', { class: 'form-actions' }, [
        el('button', { type: 'submit', class: 'btn btn-primary btn-sm', text: 'Save Override' }),
        el('button', {
          type: 'button',
          class: 'btn btn-secondary btn-sm',
          text: 'Force Re-link Edge',
          onclick: async () => {
            try {
              await api('/hub/api/v1/mesh/reconcile', {
                method: 'POST',
                body: { forceEdges: [{ sourceEnvId: edge.sourceEnvId, targetEnvId: edge.targetEnvId }] },
              });
              showToast('Force re-linked edge.');
              stashMeshFocusBeforeDrawerClose();
              closeDrawer();
              await refreshActiveTabAfterMutation('mesh');
            } catch (err) {
              showToast(err.message, true);
            }
          },
        }),
      ]),
    );

    panel.appendChild(form);

    // Policy v1A: Deterministic Explain-Why rule trace for this directed edge
    const explainWrap = el('div', { class: 'drawer-section' });
    const explainBtn = el('button', {
      type: 'button',
      class: 'btn btn-ghost btn-sm',
      text: 'Explain Why (Policy Trace)',
      onclick: async () => {
        explainBtn.disabled = true;
        explainWrap.replaceChildren(el('p', { class: 'hint', text: 'Loading explain trace…' }));
        try {
          const trace = await api(
            `/hub/api/v1/mesh/explain?sourceEnvId=${encodeURIComponent(edge.sourceEnvId)}&targetEnvId=${encodeURIComponent(edge.targetEnvId)}`,
          );
          explainWrap.replaceChildren(renderEdgeExplainTraceNode(trace));
        } catch (err) {
          explainWrap.replaceChildren(el('div', { class: 'warning-banner', text: err.message }));
        }
      },
    });
    explainWrap.appendChild(explainBtn);
    panel.appendChild(explainWrap);

    return panel;
  }

  function openEdgePairDrawer(pair) {
    const wrap = el('div');
    const srcLabel = pair.forward.sourceLabel || pair.sourceId;
    const dstLabel = pair.forward.targetLabel || pair.targetId;
    const badges = [el('span', { class: 'badge badge-info', text: 'bidirectional' })];
    if (pair.asymmetricAccess) {
      badges.push(el('span', { class: 'badge badge-warn', text: 'asymmetric access' }));
    }
    if (pair.asymmetricState) {
      badges.push(el('span', { class: 'badge badge-warn', text: 'asymmetric state' }));
    }
    if (pair.hasOverride) {
      badges.push(el('span', { class: 'badge badge-info', text: 'override' }));
    }

    wrap.appendChild(
      el('div', { class: 'edge-pair-banner' }, [
        el('strong', { text: `${srcLabel} ↔ ${dstLabel}` }),
        el('div', { class: 'blast-badges' }, badges),
      ]),
    );
    wrap.appendChild(buildEdgeDirectionPanel(pair.forward, true));
    if (pair.reverse) {
      wrap.appendChild(buildEdgeDirectionPanel(pair.reverse, false));
    }
    openDrawer(`Bidirectional Edge · ${srcLabel} ↔ ${dstLabel}`, wrap);
  }

  function openEdgeDrawer(edge, reverseEdge = null) {
    const wrap = el('div');
    wrap.appendChild(buildEdgeDirectionPanel(edge));

    let rev = reverseEdge;
    if (!rev && state.mesh && Array.isArray(state.mesh.edges)) {
      rev =
        state.mesh.edges.find(
          (e) => e.sourceEnvId === edge.targetEnvId && e.targetEnvId === edge.sourceEnvId,
        ) || null;
    }

    if (rev) {
      wrap.appendChild(
        el('div', { class: 'drawer-section' }, [
          el('h4', { text: 'Reverse Direction' }),
          el('p', {
            class: 'hint',
            text: `${rev.sourceLabel} → ${rev.targetLabel}: desired ${rev.desiredAccess} · state ${rev.state}`,
          }),
          el('button', {
            type: 'button',
            class: 'btn btn-secondary btn-sm',
            text: `Inspect / Configure ${rev.sourceLabel} → ${rev.targetLabel}`,
            onclick: () => openEdgeDrawer(rev, edge),
          }),
        ]),
      );
    }

    openDrawer(`Edge · ${edge.sourceLabel} → ${edge.targetLabel}`, wrap);
  }

  function openMeshNodeDrawer(env) {
    const wrap = el('div');
    const allEdges = (state.mesh && state.mesh.edges) || [];
    const edgeByKey = new Map(allEdges.map((e) => [`${e.sourceEnvId}:${e.targetEnvId}`, e]));
    const outgoing = allEdges.filter(
      (e) => e.sourceEnvId === env.id && MeshGraph.isDirectedEdgeActive(e, { includeUnreachable: true }),
    );
    const incoming = allEdges.filter(
      (e) => e.targetEnvId === env.id && MeshGraph.isDirectedEdgeActive(e, { includeUnreachable: true }),
    );
    const blockedOrOverridden = allEdges.filter(
      (e) =>
        (e.sourceEnvId === env.id || e.targetEnvId === env.id) &&
        !MeshGraph.isDirectedEdgeActive(e, { includeUnreachable: true }) &&
        e.accessOverride !== null &&
        e.accessOverride !== undefined,
    );
    const otherInactiveEdges = allEdges.filter(
      (e) =>
        (e.sourceEnvId === env.id || e.targetEnvId === env.id) &&
        !MeshGraph.isDirectedEdgeActive(e, { includeUnreachable: true }) &&
        (e.accessOverride === null || e.accessOverride === undefined),
    );

    wrap.appendChild(
      el('div', { class: 'kv-list' }, [
        el('span', { class: 'kv-key', text: 'Trust Tier' }),
        el('span', { class: 'badge badge-info', text: env.trustTier }),
        el('span', { class: 'kv-key', text: 'Health' }),
        statusBadge(env.status, env.online),
        el('span', { class: 'kv-key', text: 'Lifecycle' }),
        el('span', { class: 'mono', text: env.lifecycle || 'persistent' }),
        el('span', { class: 'kv-key', text: 'Transport' }),
        transportBadge(env.transportClass),
        el('span', { class: 'kv-key', text: 'Mesh Routing' }),
        el('span', {
          class: env.meshEnabled ? 'badge badge-ok' : 'badge badge-muted',
          text: env.meshEnabled ? 'enabled' : 'disabled',
        }),
        el('span', { class: 'kv-key', text: 'Egress Zones' }),
        el('span', {
          class: 'mono',
          text: Array.isArray(env.egressZones) && env.egressZones.length ? env.egressZones.join(', ') : '—',
        }),
        el('span', { class: 'kv-key', text: 'Primary URL' }),
        el('code', { class: 'route-url-code', text: env.primaryUrl || '—' }),
      ]),
    );

    wrap.appendChild(
      el('div', { class: 'form-actions' }, [
        el('button', {
          type: 'button',
          class: 'btn btn-primary btn-sm',
          text: 'Open Host Details',
          onclick: () => openEnvDrawer(env),
        }),
        el('button', {
          type: 'button',
          class: 'btn btn-secondary btn-sm',
          text: 'Reconcile Host',
          onclick: async () => {
            try {
              await api(`/hub/api/v1/environments/${encodeURIComponent(env.id)}/reconcile`, {
                method: 'POST',
                body: {},
              });
              showToast(`Reconciled ${env.label}.`);
              stashMeshFocusBeforeDrawerClose();
              closeDrawer();
              await refreshActiveTabAfterMutation('mesh');
            } catch (err) {
              showToast(err.message, true);
            }
          },
        }),
      ]),
    );

    const buildConnRow = (edge, dirArrow, peerLabel) =>
      el(
        'button',
        {
          type: 'button',
          class: 'mesh-node-conn-row',
          onclick: () => openEdgeDrawer(edge, edgeByKey.get(`${edge.targetEnvId}:${edge.sourceEnvId}`) || null),
        },
        [
          el('strong', { text: `${dirArrow} ${peerLabel}` }),
          el('div', { class: 'blast-badges' }, [
            el('span', { class: 'badge badge-muted', text: edge.desiredAccess }),
            edge.accessOverride !== null && edge.accessOverride !== undefined
              ? el('span', { class: 'badge badge-info', text: 'override' })
              : null,
            edgeBadge(edge.state),
          ]),
        ],
      );

    wrap.appendChild(
      el('div', { class: 'drawer-section' }, [
        el('h4', { text: `Outgoing Connections (${outgoing.length})` }),
        outgoing.length > 0
          ? el(
              'div',
              { class: 'mesh-node-conn-list' },
              outgoing.map((e) => buildConnRow(e, '→', e.targetLabel)),
            )
          : el('p', { class: 'hint', text: 'No active outgoing mesh edges.' }),
      ]),
    );

    wrap.appendChild(
      el('div', { class: 'drawer-section' }, [
        el('h4', { text: `Incoming Connections (${incoming.length})` }),
        incoming.length > 0
          ? el(
              'div',
              { class: 'mesh-node-conn-list' },
              incoming.map((e) => buildConnRow(e, '←', e.sourceLabel)),
            )
          : el('p', { class: 'hint', text: 'No active incoming mesh edges.' }),
      ]),
    );

    if (blockedOrOverridden.length > 0) {
      wrap.appendChild(
        el('div', { class: 'drawer-section' }, [
          el('h4', { text: `Blocked / Overridden Peers (${blockedOrOverridden.length})` }),
          el(
            'div',
            { class: 'mesh-node-conn-list' },
            blockedOrOverridden.map((e) =>
              buildConnRow(
                e,
                e.sourceEnvId === env.id ? '→' : '←',
                e.sourceEnvId === env.id ? e.targetLabel : e.sourceLabel,
              ),
            ),
          ),
        ]),
      );
    }

    if (otherInactiveEdges.length > 0) {
      const peerSelect = el(
        'select',
        { 'aria-label': `Select inactive peer edge for ${env.label}` },
        otherInactiveEdges.map((e) => {
          const isOut = e.sourceEnvId === env.id;
          const label = isOut
            ? `→ ${e.targetLabel} (${e.desiredAccess} · ${e.state})`
            : `← ${e.sourceLabel} (${e.desiredAccess} · ${e.state})`;
          return el('option', {
            value: `${e.sourceEnvId}:${e.targetEnvId}`,
            text: label,
          });
        }),
      );
      wrap.appendChild(
        el('div', { class: 'drawer-section' }, [
          el('h4', { text: 'Inspect / Override Other Peer' }),
          el('div', { class: 'mesh-node-peer-picker' }, [
            peerSelect,
            el('button', {
              type: 'button',
              class: 'btn btn-secondary btn-sm',
              text: 'Inspect',
              onclick: () => {
                const chosen = edgeByKey.get(peerSelect.value);
                if (!chosen) return;
                const rev = edgeByKey.get(`${chosen.targetEnvId}:${chosen.sourceEnvId}`) || null;
                openEdgeDrawer(chosen, rev);
              },
            }),
          ]),
        ]),
      );
    }

    openDrawer(`Mesh Host · ${env.label}`, wrap);
  }

  // ---- TAB 4: DEVICES & DEVICE REMOVAL UX ----
  function blastTierBadgeClass(tier) {
    if (tier === 'core') return 'badge badge-danger';
    if (tier === 'workstation') return 'badge badge-warn';
    if (tier === 'worker' || tier === 'sandbox') return 'badge badge-info';
    return 'badge badge-muted';
  }

  function renderBlastRadiusBadges(entry) {
    const items = [
      el('span', {
        class: blastTierBadgeClass(entry.highestAccessTier),
        text: (entry.highestAccessTier || 'none').toUpperCase(),
      }),
      el('span', {
        class: 'badge badge-muted',
        text: `${entry.hostCount} ${entry.hostCount === 1 ? 'host' : 'hosts'}`,
      }),
    ];
    if (entry.protected) {
      items.push(el('span', { class: 'badge badge-warn', text: 'protected' }));
    }
    if (entry.offlinePendingCount > 0) {
      items.push(
        el('span', {
          class: 'badge badge-muted',
          text: `${entry.offlinePendingCount} pending`,
        }),
      );
    }
    return el('div', { class: 'blast-badges' }, items);
  }

  function isRegisteredDeviceId(deviceId) {
    if (!deviceId || !state.devices || !Array.isArray(state.devices.devices)) return false;
    return state.devices.devices.some((d) => d.id === deviceId);
  }

  async function fetchFreshDeviceBlastEntry(deviceId, fallbackEntry) {
    if (!deviceId) return fallbackEntry || null;
    try {
      const report = await api(`/hub/api/v1/devices/blast-radius?device=${encodeURIComponent(deviceId)}`);
      if (report && report.device) return report.device;
      if (report && Array.isArray(report.devices)) {
        const q = String(deviceId).toLowerCase();
        const exact = report.devices.find(
          (d) =>
            (typeof d.deviceId === 'string' && d.deviceId.toLowerCase() === q) ||
            (typeof d.deviceKey === 'string' && d.deviceKey.toLowerCase() === q) ||
            (typeof d.label === 'string' && d.label.toLowerCase() === q),
        );
        if (exact) return exact;
        if (report.devices.length === 1) return report.devices[0];
      }
    } catch {
      // Fall back gracefully to cached blastEntry on error
    }
    return fallbackEntry || null;
  }

  function buildDeviceBlastSummaryNodes(deviceLabel, deviceId, blastEntry, opts = {}) {
    const mode = opts.mode || 'remove';
    const envs = blastEntry && Array.isArray(blastEntry.environments) ? blastEntry.environments : [];
    const activeSessions = blastEntry && Array.isArray(blastEntry.sessionIds) ? blastEntry.sessionIds : [];
    const hasActiveSessions = activeSessions.length > 0;
    const pendingCount =
      blastEntry && typeof blastEntry.offlinePendingCount === 'number' ? blastEntry.offlinePendingCount : 0;
    const hasPendingRevokes = pendingCount > 0;
    const hasProtected = Boolean(blastEntry && blastEntry.protected);
    const highestTier = (blastEntry && blastEntry.highestAccessTier) || 'none';

    const bodyNodes = [
      el('div', {}, [
        el('strong', { text: deviceLabel }),
        deviceId ? document.createTextNode(' ') : null,
        deviceId ? el('code', { text: deviceId }) : null,
      ]),
    ];

    if (hasActiveSessions || hasPendingRevokes || mode === 'revoke') {
      const badgeItems = [
        el('span', {
          class: blastTierBadgeClass(highestTier === 'none' ? null : highestTier),
          text: `Highest tier: ${highestTier.toUpperCase()}`,
        }),
        el('span', {
          class: hasActiveSessions ? 'badge badge-danger' : 'badge badge-muted',
          text: `${activeSessions.length} active ${activeSessions.length === 1 ? 'session' : 'sessions'}`,
        }),
      ];
      if (hasPendingRevokes) {
        badgeItems.push(
          el('span', {
            class: 'badge badge-warn',
            text: `${pendingCount} pending offline ${pendingCount === 1 ? 'revoke' : 'revokes'}`,
          }),
        );
      }
      if (hasProtected) {
        badgeItems.push(el('span', { class: 'badge badge-warn', text: 'protected' }));
      }
      bodyNodes.push(el('div', { class: 'blast-badges' }, badgeItems));
    }

    if (mode === 'remove') {
      if (hasActiveSessions || hasPendingRevokes) {
        bodyNodes.push(
          el('p', {
            text: hasActiveSessions
              ? 'Removing this device will immediately revoke its active sessions on online hosts, queue or preserve offline revocations, revoke unredeemed pairing links, and delete the device record from hub inventory.'
              : `This device has ${pendingCount} pending offline revocation(s) queued across offline host(s). Removing it will preserve offline revocation enforcement, revoke any unredeemed pairing links, and delete the device record from hub inventory.`,
          }),
        );
      } else {
        bodyNodes.push(
          el('div', {
            class: 'info-banner',
            text: '0 active sessions across 0 hosts — routine inventory cleanup. Any unredeemed pairing links will be revoked and this device record will be deleted from t3-hub.',
          }),
        );
      }
    } else {
      bodyNodes.push(
        el('p', {
          text: `Revoke "${deviceLabel}" across all fleet hosts? Online sessions are terminated immediately and offline hosts are queued.${hasPendingRevokes ? ` (${pendingCount} offline revocation(s) already queued.)` : ''} The registered device record remains in inventory for future re-pairing.`,
        }),
      );
    }

    if (envs.length > 0) {
      bodyNodes.push(
        el(
          'div',
          { class: 'confirm-host-list' },
          envs.map((e) =>
            el('div', { class: 'confirm-host-item' }, [
              el('span', {}, [
                el('strong', { text: e.envLabel }),
                document.createTextNode(` (${e.trustTier})`),
              ]),
              el('span', { class: 'blast-badges' }, [
                el('span', {
                  class: e.online ? 'badge badge-ok' : 'badge badge-muted',
                  text: e.online ? 'online' : 'offline',
                }),
                el('span', {
                  class: 'badge badge-muted',
                  text: `${(e.sessionIds || []).length} sess`,
                }),
                e.pendingRevocationCount > 0
                  ? el('span', {
                      class: 'badge badge-warn',
                      text: `${e.pendingRevocationCount} pending`,
                    })
                  : null,
                e.protected ? el('span', { class: 'badge badge-warn', text: 'protected' }) : null,
              ]),
            ]),
          ),
        ),
      );
    }

    if (hasProtected) {
      bodyNodes.push(
        el('div', {
          class: 'warning-banner',
          text:
            mode === 'remove'
              ? `Protected sessions block removal: this device holds ${(blastEntry.protectedSessionIds || []).length} protected session(s). Check the confirmation box below to atomically unprotect and revoke them server-side.`
              : `This device holds ${(blastEntry.protectedSessionIds || []).length} protected session(s).${opts.allowUnprotectToggle ? ' Check the confirmation box below to also unprotect and revoke them.' : ' Protected sessions are preserved unless unprotected first.'}`,
        }),
      );
    }

    return el('div', {}, bodyNodes);
  }

  async function openRemoveDeviceModal(deviceMeta, cachedBlastEntry) {
    const deviceId = deviceMeta.id || (cachedBlastEntry && cachedBlastEntry.deviceId);
    const label = deviceMeta.label || (cachedBlastEntry && cachedBlastEntry.label) || deviceId;
    if (!deviceId) return;

    const blastEntry = await fetchFreshDeviceBlastEntry(deviceId, cachedBlastEntry);
    const activeSessions = blastEntry && Array.isArray(blastEntry.sessionIds) ? blastEntry.sessionIds : [];
    const hasActiveSessions = activeSessions.length > 0;
    const hasPendingRevokes = Boolean(blastEntry && blastEntry.offlinePendingCount > 0);
    const hasProtected = Boolean(blastEntry && blastEntry.protected);
    const needsRevoke = hasActiveSessions || hasProtected || hasPendingRevokes;

    openConfirmModal({
      title: needsRevoke ? `Revoke & Remove Device · ${label}` : `Remove Device · ${label}`,
      bodyNode: buildDeviceBlastSummaryNodes(label, deviceId, blastEntry, { mode: 'remove' }),
      confirmLabel: needsRevoke ? 'Revoke Sessions & Remove' : 'Remove Device',
      confirmClass: needsRevoke ? 'btn btn-danger-solid' : 'btn btn-danger',
      busyLabel: 'Removing…',
      requireCheckboxLabel: hasProtected ? 'Also unprotect and revoke protected sessions' : undefined,
      onConfirm: async (unprotectConfirmed) => {
        if (!state.auth.authenticated) {
          throw new Error('Unlock with your WebAuthn passkey first.');
        }
        const body = { revokeSessions: needsRevoke };
        if (hasProtected && unprotectConfirmed) {
          body.unprotectProtectedSessions = true;
        }
        const res = await api(`/hub/api/v1/devices/${encodeURIComponent(deviceId)}`, {
          method: 'DELETE',
          body,
        });
        const revokedCount = Array.isArray(res.revokedOnline) ? res.revokedOnline.length : 0;
        const queuedCount = Array.isArray(res.queuedOfflineHosts) ? res.queuedOfflineHosts.length : 0;
        const summary =
          revokedCount > 0 || queuedCount > 0
            ? `Removed ${label} (${revokedCount} revoked online, ${queuedCount} offline queued).`
            : `Removed ${label} from hub inventory.`;
        showToast(summary);
        closeDrawer();
        await refreshActiveTabAfterMutation('devices');
      },
    });
  }

  function openDeviceBlastRadiusDrawer(entry) {
    const wrap = el('div', {});
    const isRegistered = isRegisteredDeviceId(entry.deviceId);
    const registeredRec = isRegistered
      ? state.devices.devices.find((d) => d.id === entry.deviceId)
      : null;

    wrap.appendChild(
      el('div', { class: 'drawer-section' }, [
        el('h4', { text: 'Device Identity & Blast Radius' }),
        el('div', { class: 'blast-badges' }, [
          el('span', {
            class: isRegistered ? 'badge badge-ok' : 'badge badge-muted',
            text: isRegistered ? 'registered' : 'observed',
          }),
          entry.surface ? el('span', { class: 'badge badge-info', text: entry.surface }) : null,
          entry.defaultProfile ? el('span', { class: 'badge badge-muted', text: entry.defaultProfile }) : null,
          renderBlastRadiusBadges(entry),
        ]),
        el('p', {
          class: 'hint',
          text: `Key: ${entry.deviceId || entry.deviceKey} · Role: ${entry.role} · Sessions: ${(entry.sessionIds || []).length} · Last seen: ${entry.lastSeenAt || '—'}`,
        }),
      ]),
    );

    const envs = Array.isArray(entry.environments) ? entry.environments : [];
    const envSection = el('div', { class: 'drawer-section' }, [
      el('h4', { text: `Affected Environments (${envs.length})` }),
    ]);

    if (envs.length === 0) {
      envSection.appendChild(
        el('p', { class: 'hint', text: 'No active or pending sessions recorded for this device.' }),
      );
    } else {
      envSection.appendChild(
        el('div', { class: 'table-wrap' }, [
          el('table', { class: 'data-table' }, [
            el(
              'thead',
              {},
              el('tr', {}, [
                el('th', { text: 'Environment' }),
                el('th', { text: 'Tier' }),
                el('th', { text: 'State' }),
                el('th', { text: 'Role' }),
                el('th', { text: 'Protected' }),
                el('th', { text: 'Sessions' }),
                el('th', { text: 'Pending' }),
              ]),
            ),
            el(
              'tbody',
              {},
              envs.map((envRow) =>
                el('tr', {}, [
                  el('td', {}, el('strong', { text: envRow.envLabel })),
                  el('td', {}, el('span', { class: blastTierBadgeClass(envRow.trustTier), text: envRow.trustTier })),
                  el(
                    'td',
                    {},
                    el('span', {
                      class: envRow.online ? 'badge badge-ok' : 'badge badge-muted',
                      text: `${envRow.online ? 'online' : 'offline'} (${envRow.source})`,
                    }),
                  ),
                  el('td', { text: envRow.role }),
                  el(
                    'td',
                    {},
                    envRow.protected
                      ? el('span', {
                          class: 'badge badge-warn',
                          text:
                            (envRow.protectedReasons || []).length > 0
                              ? `protected (${envRow.protectedReasons.join(', ')})`
                              : 'protected',
                        })
                      : el('span', { class: 'hint', text: 'no' }),
                  ),
                  el(
                    'td',
                    {},
                    (envRow.sessionIds || []).length > 0
                      ? el('code', { text: envRow.sessionIds.join(', ') })
                      : el('span', { class: 'hint', text: '—' }),
                  ),
                  el('td', { class: 'mono', text: String(envRow.pendingRevocationCount || 0) }),
                ]),
              ),
            ),
          ]),
        ]),
      );
    }
    wrap.appendChild(envSection);

    if (isRegistered && entry.deviceId) {
      const routesSection = el('div', { class: 'drawer-section' }, [
        el('h4', { text: 'Per-Route Pairing & Revocation' }),
      ]);
      const routesBody = el('div', {}, [
        el('p', { class: 'hint', text: 'Loading per-route state…' }),
      ]);
      routesSection.appendChild(routesBody);
      wrap.appendChild(routesSection);

      void (async () => {
        try {
          const linkRes = await api(`/hub/api/v1/devices/${encodeURIComponent(entry.deviceId)}/links`);
          const links = Array.isArray(linkRes && linkRes.links) ? linkRes.links : [];
          const routeRows = [];
          for (const lnk of links) {
            for (const rt of Array.isArray(lnk.routes) ? lnk.routes : []) {
              routeRows.push({
                envId: lnk.envId,
                envLabel: lnk.envLabel,
                ...rt,
              });
            }
          }
          if (routeRows.length === 0) {
            routesBody.replaceChildren(
              el('p', { class: 'hint', text: 'No environment routes linked for this device yet.' }),
            );
            return;
          }
          routesBody.replaceChildren(
            el('div', { class: 'table-wrap' }, [
              el('table', { class: 'data-table' }, [
                el(
                  'thead',
                  {},
                  el('tr', {}, [
                    el('th', { text: 'Host' }),
                    el('th', { text: 'Route' }),
                    el('th', { text: 'State' }),
                    el('th', { text: 'Last Seen' }),
                    el('th', { text: 'Action' }),
                  ]),
                ),
                el(
                  'tbody',
                  {},
                  routeRows.map((rr) => {
                    const stCls =
                      rr.state === 'LINKED'
                        ? 'badge badge-ok'
                        : rr.state === 'REVOKED'
                          ? 'badge badge-danger'
                          : 'badge badge-muted';
                    return el('tr', {}, [
                      el('td', { text: rr.envLabel }),
                      el('td', {}, [
                        el('strong', { text: rr.label || rr.transportClass }),
                        el('div', { class: 'hint mono', text: rr.url }),
                      ]),
                      el('td', {}, el('span', { class: stCls, text: rr.state })),
                      el('td', { class: 'mono', text: formatShortTime(rr.lastSeenAt || rr.linkedAt) }),
                      el(
                        'td',
                        {},
                        rr.state === 'LINKED'
                          ? el('button', {
                              type: 'button',
                              class: 'btn btn-danger btn-sm',
                              text: 'Revoke Route',
                              onclick: async () => {
                                try {
                                  await api(
                                    `/hub/api/v1/devices/${encodeURIComponent(entry.deviceId)}/links/${encodeURIComponent(rr.envId)}/routes/${encodeURIComponent(rr.endpointId)}/revoke`,
                                    { method: 'POST', body: {} },
                                  );
                                  showToast(
                                    `Revoked ${rr.label || rr.transportClass} route on ${rr.envLabel}.`,
                                  );
                                  closeDrawer();
                                  await refreshActiveTabAfterMutation('devices');
                                } catch (err) {
                                  showToast(err.message, true);
                                }
                              },
                            })
                          : el('span', { class: 'hint', text: '—' }),
                      ),
                    ]);
                  }),
                ),
              ]),
            ]),
          );
        } catch (err) {
          routesBody.replaceChildren(
            el('p', { class: 'hint', text: `Could not load per-route state: ${err.message}` }),
          );
        }
      })();
    }

    const lifecycleSection = el('div', { class: 'drawer-section' }, [
      el('h4', { text: 'Containment & Lifecycle' }),
    ]);

    const revokeBox = el('div', { class: 'device-lifecycle-box' }, [
      el('div', {}, [
        el('h5', { text: 'Security Containment' }),
        el('p', {
          text: 'Immediately kills active sessions across online hosts and queues offline revocations. Keeps the registered device record so you can re-pair later.',
        }),
      ]),
      el('button', {
        type: 'button',
        class: 'btn btn-danger',
        text: 'Revoke This Device Everywhere',
        onclick: async () => {
          if (!state.auth.authenticated) {
            showToast('Unlock with passkey first.', true);
            return;
          }
          const lookupKey = entry.deviceId || entry.label || entry.deviceKey;
          const freshEntry = (await fetchFreshDeviceBlastEntry(lookupKey, entry)) || entry;
          const freshEnvs = Array.isArray(freshEntry.environments) ? freshEntry.environments : [];
          openConfirmModal({
            title: `Revoke Everywhere · ${freshEntry.label}`,
            confirmLabel: 'Revoke Sessions',
            confirmClass: 'btn btn-danger-solid',
            bodyNode: buildDeviceBlastSummaryNodes(
              freshEntry.label,
              freshEntry.deviceId || freshEntry.deviceKey,
              freshEntry,
              { mode: 'revoke', allowUnprotectToggle: Boolean(freshEntry.protected) },
            ),
            requireCheckboxLabel: freshEntry.protected
              ? 'Also unprotect and revoke protected sessions'
              : undefined,
            onConfirm: async (includeProtected) => {
              if (!state.auth.authenticated) {
                throw new Error('Unlock with your WebAuthn passkey first.');
              }
              let unprotectedAny = false;
              try {
                if (includeProtected) {
                  for (const envRow of freshEnvs) {
                    for (const sid of envRow.protectedSessionIds || []) {
                      await api(
                        `/hub/api/v1/protected-sessions/${encodeURIComponent(envRow.envId)}/${encodeURIComponent(sid)}`,
                        { method: 'DELETE' },
                      );
                      unprotectedAny = true;
                    }
                  }
                }
                const targets = freshEntry.deviceId
                  ? [freshEntry.deviceId]
                  : freshEntry.label
                    ? [freshEntry.label]
                    : freshEntry.sessionIds || [];

                let totalRevoked = 0;
                let totalQueued = 0;
                for (const target of targets) {
                  const res = await api(`/hub/api/v1/devices/${encodeURIComponent(target)}/revoke`, {
                    method: 'POST',
                    body: {},
                  });
                  totalRevoked += (res.revokedOnline || []).length;
                  totalQueued += (res.queuedOfflineHosts || []).length;
                }
                showToast(
                  `Revoked ${totalRevoked} live session(s) for ${freshEntry.label}; queued ${totalQueued} offline host(s).`,
                );
                closeDrawer();
                await refreshActiveTabAfterMutation('devices');
              } catch (err) {
                if (unprotectedAny) {
                  await refreshActiveTabAfterMutation('devices').catch(() => {});
                }
                throw err;
              }
            },
          });
        },
      }),
    ]);

    const lifecycleCards = [revokeBox];
    if (isRegistered && registeredRec) {
      const hasSessionsOrPending =
        (entry.sessionIds || []).length > 0 || (entry.offlinePendingCount || 0) > 0;
      lifecycleCards.push(
        el('div', { class: 'device-lifecycle-box' }, [
          el('div', {}, [
            el('h5', { text: 'Remove from Hub Inventory' }),
            el('p', {
              text: hasSessionsOrPending
                ? 'Revokes remaining sessions (or preserves queued offline revocations) and permanently deletes this device record from t3-hub.'
                : '0 active sessions detected. Revokes any unredeemed pairing links and deletes this retired device record.',
            }),
          ]),
          el('button', {
            type: 'button',
            class: hasSessionsOrPending ? 'btn btn-danger-solid' : 'btn btn-secondary',
            text: 'Remove Device from Hub',
            onclick: () => void openRemoveDeviceModal(registeredRec, entry),
          }),
        ]),
      );
    }

    lifecycleSection.appendChild(el('div', { class: 'device-lifecycle-grid' }, lifecycleCards));
    wrap.appendChild(lifecycleSection);

    openDrawer(`Device · ${entry.label}`, wrap);
  }

  async function loadDevices() {
    const [data, blastData] = await Promise.all([
      api('/hub/api/v1/devices'),
      api('/hub/api/v1/devices/blast-radius').catch(() => ({ devices: [] })),
    ]);
    state.devices = data;
    state.blastRadius = blastData;

    const registeredDevices = Array.isArray(data.devices) ? data.devices : [];
    const registeredById = new Map(registeredDevices.map((d) => [d.id, d]));
    const hostLabelById = new Map((data.hosts || []).map((h) => [h.id, h.label]));

    const blastDevices = Array.isArray(blastData && blastData.devices) ? blastData.devices : [];
    const blastByDeviceId = new Map();
    for (const b of blastDevices) {
      if (b.deviceId) blastByDeviceId.set(b.deviceId, b);
      blastByDeviceId.set(b.deviceKey, b);
    }

    // Populate scalable host picker for onboard form (preserving selection across filter/refresh)
    syncOnboardHostSelection(data.hosts || []);
    renderOnboardHostPicker();
    renderOnboardBlastRadiusBanner();
    renderDevicesFreezeAndApprovals(data);

    // Populate protected env select
    const protSel = $('protected-env-id');
    protSel.replaceChildren(
      ...(data.hosts || []).map((h) => el('option', { value: h.id, text: h.label })),
    );

    // 1. Registered Devices & Host Coverage Matrix
    const covWrap = $('coverage-matrix-wrap');
    const hosts = data.hosts || [];
    const matrix = data.coverageMatrix || [];
    if (matrix.length === 0) {
      covWrap.replaceChildren(
        el('div', { class: 'empty-state' }, [
          el('div', { class: 'empty-state-title', text: 'No human devices registered yet' }),
          el('p', {
            class: 'hint',
            text: 'Mint 2-minute auto-revoking pairing links to onboard your desktop, phone, or browser.',
          }),
          el('button', {
            type: 'button',
            class: 'btn btn-primary btn-sm',
            text: 'Pair New Device',
            onclick: () => {
              $('form-onboard').classList.remove('hidden');
              renderOnboardHostPicker();
            },
          }),
        ]),
      );
    } else {
      const thead = el('thead', {}, [
        el('tr', {}, [
          el('th', { text: 'Device' }),
          el('th', { text: 'Blast Radius' }),
          el('th', { text: 'Coverage' }),
          ...hosts.map((h) => el('th', { text: h.label })),
          el('th', { text: 'Actions' }),
        ]),
      ]);
      const tbody = el(
        'tbody',
        {},
        matrix.map((row) => {
          const blastEntry = blastByDeviceId.get(row.deviceId) || null;
          const regRec = registeredById.get(row.deviceId) || {
            id: row.deviceId,
            label: row.deviceLabel,
            surface: row.surface,
            default_profile: row.defaultProfile,
          };
          const hasSessions = Boolean(blastEntry && (blastEntry.sessionIds || []).length > 0);
          return el('tr', {}, [
            el('td', {}, [
              blastEntry
                ? el('button', {
                    type: 'button',
                    class: 'blast-device-btn',
                    text: row.deviceLabel,
                    onclick: () => openDeviceBlastRadiusDrawer(blastEntry),
                  })
                : el('strong', { text: row.deviceLabel }),
              el('div', { class: 'blast-badges' }, [
                el('span', { class: 'badge badge-muted', text: row.surface }),
                el('span', { class: 'badge badge-info', text: row.defaultProfile }),
                regRec.revoked_at
                  ? el('span', { class: 'badge badge-danger', text: 'revoked' })
                  : regRec.fanout_mode
                    ? el('span', { class: 'badge badge-muted', text: regRec.fanout_mode })
                    : null,
              ]),
            ]),
            el(
              'td',
              {},
              blastEntry
                ? renderBlastRadiusBadges(blastEntry)
                : el('span', { class: 'badge badge-muted', text: '0 hosts' }),
            ),
            el('td', { class: 'mono', text: `${row.pairedCount} / ${row.totalEligibleHosts}` }),
            ...hosts.map((h) => {
              const cell = row.cells[h.id] || { status: 'missing' };
              const cls =
                cell.status === 'paired'
                  ? 'badge badge-ok'
                  : cell.status === 'partial'
                    ? 'badge badge-info'
                    : cell.status === 'offline'
                      ? 'badge badge-muted'
                      : 'badge badge-warn';
              const badgeText =
                cell.status === 'partial' && cell.totalRouteCount > 1
                  ? `${cell.pairedRouteCount || 0}/${cell.totalRouteCount} routes`
                  : cell.status === 'paired' && cell.totalRouteCount > 1
                    ? `paired (${cell.pairedRouteCount || cell.totalRouteCount}/${cell.totalRouteCount})`
                    : cell.status;
              const linkState = cell.linkState || null;
              const needsResync = linkState === 'PENDING_SYNC' || linkState === 'PENDING_APPROVAL';
              return el('td', {}, [
                el('button', {
                  type: 'button',
                  class: 'btn btn-ghost btn-sm',
                  title: `Explain policy for ${row.deviceLabel} → ${h.label}`,
                  onclick: () => void openDeviceExplainDrawer(row.deviceId, row.deviceLabel, h.id, h.label),
                }, [
                  el('span', { class: cls, text: badgeText }),
                  needsResync ? el('span', { class: 'badge badge-warn', text: ' re-sync' }) : null,
                ]),
              ]);
            }),
            el(
              'td',
              {},
              el('div', { class: 'actions' }, [
                el('button', {
                  type: 'button',
                  class: 'btn btn-secondary btn-sm',
                  text: 'Policy',
                  onclick: () => openDevicePolicyDrawer(regRec),
                }),
                blastEntry
                  ? el('button', {
                      type: 'button',
                      class: 'btn btn-secondary btn-sm',
                      text: 'Inspect',
                      onclick: () => openDeviceBlastRadiusDrawer(blastEntry),
                    })
                  : null,
                row.missingEnvIds.length > 0 && !regRec.revoked_at
                  ? el('button', {
                      type: 'button',
                      class: 'btn btn-primary btn-sm',
                      text:
                        row.missingRouteCount && row.missingRouteCount > row.missingEnvIds.length
                          ? `Sync Missing (${row.missingEnvIds.length} · ${row.missingRouteCount} routes)`
                          : `Sync Missing (${row.missingEnvIds.length})`,
                      onclick: () => void syncMissingHostsEnrollOnce(row, regRec),
                    })
                  : null,
                hasSessions
                  ? el('button', {
                      type: 'button',
                      class: 'btn btn-ghost btn-sm',
                      text: 'Revoke',
                      onclick: () => void panicRevokeDevice(row.deviceId, row.deviceLabel, blastEntry),
                    })
                  : null,
                el('button', {
                  type: 'button',
                  class: 'btn btn-danger btn-sm',
                  text: 'Remove',
                  onclick: () => void openRemoveDeviceModal(regRec, blastEntry),
                }),
              ]),
            ),
          ]);
        }),
      );
      covWrap.replaceChildren(el('table', { class: 'data-table' }, [thead, tbody]));
    }

    // 2. Per-Device Blast Radius
    const blastWrap = $('blast-radius-wrap');
    if (blastWrap) {
      if (blastDevices.length === 0) {
        blastWrap.replaceChildren(
          el('p', { class: 'hint', text: 'No devices or active fleet sessions observed yet.' }),
        );
      } else {
        blastWrap.replaceChildren(
          el('table', { class: 'data-table' }, [
            el(
              'thead',
              {},
              el('tr', {}, [
                el('th', { text: 'Device' }),
                el('th', { text: 'Source' }),
                el('th', { text: 'Blast Radius' }),
                el('th', { text: 'Role' }),
                el('th', { text: 'Sessions' }),
                el('th', { text: 'Last Seen' }),
                el('th', { text: 'Actions' }),
              ]),
            ),
            el(
              'tbody',
              {},
              blastDevices.map((entry) => {
                const regRec = entry.deviceId ? registeredById.get(entry.deviceId) || null : null;
                const hasSessions = (entry.sessionIds || []).length > 0;
                return el('tr', {}, [
                  el('td', {}, [
                    el('button', {
                      type: 'button',
                      class: 'blast-device-btn',
                      text: entry.label,
                      onclick: () => openDeviceBlastRadiusDrawer(entry),
                    }),
                    el('div', {
                      class: 'hint mono',
                      text: entry.deviceId || entry.deviceKey,
                    }),
                  ]),
                  el(
                    'td',
                    {},
                    el('span', {
                      class: regRec ? 'badge badge-ok' : 'badge badge-muted',
                      text: regRec ? 'registered' : 'observed',
                    }),
                  ),
                  el('td', {}, renderBlastRadiusBadges(entry)),
                  el('td', {}, el('code', { text: entry.role })),
                  el('td', { class: 'mono', text: String((entry.sessionIds || []).length) }),
                  el('td', { class: 'mono', text: formatShortTime(entry.lastSeenAt) }),
                  el(
                    'td',
                    {},
                    el('div', { class: 'actions' }, [
                      el('button', {
                        type: 'button',
                        class: 'btn btn-secondary btn-sm',
                        text: 'Inspect',
                        onclick: () => openDeviceBlastRadiusDrawer(entry),
                      }),
                      hasSessions
                        ? el('button', {
                            type: 'button',
                            class: 'btn btn-ghost btn-sm',
                            text: 'Revoke',
                            onclick: () =>
                              void panicRevokeDevice(entry.deviceId || entry.label, entry.label, entry),
                          })
                        : null,
                      regRec
                        ? el('button', {
                            type: 'button',
                            class: 'btn btn-danger btn-sm',
                            text: 'Remove',
                            onclick: () => void openRemoveDeviceModal(regRec, entry),
                          })
                        : null,
                    ]),
                  ),
                ]);
              }),
            ),
          ]),
        );
      }
    }

    // 3. Protected sessions list (with human-readable env label alongside env_id)
    const protWrap = $('protected-list');
    const protRows = data.protectedSessions || [];
    if (protRows.length === 0) {
      protWrap.replaceChildren(el('p', { class: 'hint', text: 'No protected sessions configured.' }));
    } else {
      protWrap.replaceChildren(
        el('table', { class: 'data-table' }, [
          el(
            'thead',
            {},
            el('tr', {}, [
              el('th', { text: 'Environment' }),
              el('th', { text: 'Session ID' }),
              el('th', { text: 'Reason' }),
              el('th', { text: '' }),
            ]),
          ),
          el(
            'tbody',
            {},
            protRows.map((p) => {
              const envLabel = hostLabelById.get(p.env_id);
              return el('tr', {}, [
                el('td', {}, [
                  envLabel ? el('strong', { text: `${envLabel} ` }) : null,
                  el('code', { text: p.env_id }),
                ]),
                el('td', {}, el('code', { text: p.session_id })),
                el('td', { text: p.reason }),
                el(
                  'td',
                  {},
                  el('button', {
                    type: 'button',
                    class: 'btn btn-ghost btn-sm',
                    text: 'Remove',
                    onclick: async () => {
                      try {
                        await api(
                          `/hub/api/v1/protected-sessions/${encodeURIComponent(p.env_id)}/${encodeURIComponent(p.session_id)}`,
                          { method: 'DELETE' },
                        );
                        showToast('Removed protected session.');
                        await loadDevices();
                      } catch (err) {
                        showToast(err.message, true);
                      }
                    },
                  }),
                ),
              ]);
            }),
          ),
        ]),
      );
    }

    // 4. Live sessions table (with 1-click Protect button on unprotected non-hub sessions)
    const sessWrap = $('sessions-table-wrap');
    const sessions = data.sessions || [];
    if (sessions.length === 0) {
      sessWrap.replaceChildren(el('p', { class: 'hint', text: 'No live sessions reported.' }));
    } else {
      sessWrap.replaceChildren(
        el('table', { class: 'data-table' }, [
          el(
            'thead',
            {},
            el('tr', {}, [
              el('th', { text: 'Host' }),
              el('th', { text: 'Class' }),
              el('th', { text: 'Client Label' }),
              el('th', { text: 'Session ID' }),
              el('th', { text: 'Method' }),
              el('th', { text: 'Expires' }),
              el('th', { text: 'Actions' }),
            ]),
          ),
          el(
            'tbody',
            {},
            sessions.map((s) => {
              const canProtect = s.classification !== 'hub' && s.classification !== 'protected';
              return el('tr', {}, [
                el('td', { text: s.envLabel }),
                el('td', {}, el('span', { class: 'badge badge-info', text: s.classification })),
                el('td', { text: s.clientLabel || s.protectedReason || '—' }),
                el('td', {}, el('code', { text: s.sessionId })),
                el('td', { text: s.method || '—' }),
                el('td', { class: 'mono', text: formatDaysLeft(s.expiresAt) }),
                el(
                  'td',
                  {},
                  canProtect
                    ? el('button', {
                        type: 'button',
                        class: 'btn btn-secondary btn-sm',
                        text: 'Protect',
                        onclick: async () => {
                          try {
                            await api('/hub/api/v1/protected-sessions', {
                              method: 'POST',
                              body: {
                                envId: s.envId,
                                sessionId: s.sessionId,
                                reason: s.clientLabel || `Protected ${s.classification} session`,
                              },
                            });
                            showToast(`Protected session ${s.sessionId} on ${s.envLabel}.`);
                            await loadDevices();
                          } catch (err) {
                            showToast(err.message, true);
                          }
                        },
                      })
                    : el('span', {
                        class: 'badge badge-muted',
                        text: s.classification === 'hub' ? 'hub' : 'protected',
                      }),
                ),
              ]);
            }),
          ),
        ]),
      );
    }

    updateNavBadges();
  }

  function renderMintedLinks(res) {
    state.lastMintedLinks = res.links || [];
    const box = $('onboard-result');
    box.classList.remove('hidden');

    const revokeNowBtn = el('button', {
      type: 'button',
      class: 'btn btn-danger btn-sm',
      text: 'Revoke Unredeemed Now',
      onclick: async () => {
        try {
          const batchLinks = [];
          const seenKeys = new Set();
          for (const l of state.lastMintedLinks) {
            const routeItems = Array.isArray(l.routes) && l.routes.length > 0 ? l.routes : [l];
            for (const r of routeItems) {
              const pid = r.pairingLinkId || l.pairingLinkId;
              if (!pid) continue;
              const key = `${l.envId}:${pid}`;
              if (seenKeys.has(key)) continue;
              seenKeys.add(key);
              batchLinks.push({ envId: l.envId, pairingLinkId: pid });
            }
          }
          await api('/hub/api/v1/onboard/revoke-batch', {
            method: 'POST',
            body: { links: batchLinks },
          });
          box.classList.add('hidden');
          showToast('Revoked unredeemed pairing links.');
        } catch (err) {
          showToast(err.message, true);
        }
      },
    });

    const cards = (res.links || []).map((l) => {
      const routes =
        Array.isArray(l.routes) && l.routes.length > 0
          ? l.routes
          : [
              {
                endpointId: 'primary',
                label: null,
                url: l.primaryUrl,
                transportClass: l.transportClass || 'tailnet',
                purpose: 'control',
                pairingUrl: l.pairingUrl,
                browserPairUrl: l.browserPairUrl,
                desktopDeepLink: l.desktopDeepLink,
                mobileDeepLink: l.mobileDeepLink || l.mobileNitroDeepLink,
                mobileNitroDeepLink: l.mobileNitroDeepLink,
                qrDataUrl: l.qrDataUrl,
              },
            ];

      // H-04: Always default QR picker to the control route (never routes[0] by lowest priority number!)
      let activeRoute = routes.find((r) => r.purpose === 'control') || routes[0];
      const qrImg = el('img', {
        class: 'qr-img',
        src: activeRoute.qrDataUrl || l.qrDataUrl,
        alt: `QR pairing code for ${l.envLabel}`,
      });
      const routeUrlCode = el('code', { class: 'route-url-code', text: activeRoute.url || l.primaryUrl });
      const desktopLink = el('a', {
        class: 'btn btn-primary btn-sm',
        href: activeRoute.desktopDeepLink || l.desktopDeepLink,
        text: 'Open in Desktop',
      });
      const mobileLink = el('a', {
        class: 'btn btn-secondary btn-sm',
        href:
          activeRoute.mobileDeepLink ||
          activeRoute.mobileNitroDeepLink ||
          l.mobileDeepLink ||
          l.mobileNitroDeepLink,
        text: 'Open in Mobile',
        onclick: async () => {
          const urlToCopy = activeRoute.pairingUrl || l.pairingUrl;
          if (urlToCopy && navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
            try {
              await navigator.clipboard.writeText(urlToCopy);
              showToast(`Copied pairing link for ${l.envLabel} — paste into Address if T3 opens blank.`);
            } catch {
              // ignore clipboard errors when launching deep link
            }
          }
        },
      });
      const browserLink = el('a', {
        class: 'btn btn-secondary btn-sm',
        href: activeRoute.browserPairUrl || l.browserPairUrl,
        target: '_blank',
        rel: 'noopener noreferrer',
        text: 'Browser /pair',
      });
      const copyBtn = el('button', {
        type: 'button',
        class: 'btn btn-ghost btn-sm',
        text: 'Copy Pairing Link',
        onclick: async () => {
          const urlToCopy = activeRoute.pairingUrl || l.pairingUrl;
          if (!urlToCopy || !navigator.clipboard || typeof navigator.clipboard.writeText !== 'function') {
            showToast('Clipboard copy unavailable.', true);
            return;
          }
          try {
            await navigator.clipboard.writeText(urlToCopy);
            showToast(
              `Copied pairing link for ${l.envLabel} — paste into Host/Address in T3 (New Environment or Settings → Environments → Routes → Add route).`,
            );
          } catch {
            showToast('Clipboard copy failed.', true);
          }
        },
      });

      const pillButtons = [];
      let routeSelectorNode = null;
      if (routes.length > 1) {
        routes.forEach((route) => {
          const pillLabel = route.label
            ? `${route.label} (${route.transportClass})`
            : `${route.transportClass} · ${route.purpose}`;
          const pill = el('button', {
            type: 'button',
            class: route === activeRoute ? 'route-pill active' : 'route-pill',
            text: pillLabel,
            onclick: () => {
              activeRoute = route;
              qrImg.setAttribute('src', route.qrDataUrl || l.qrDataUrl);
              routeUrlCode.textContent = route.url || l.primaryUrl;
              desktopLink.setAttribute('href', route.desktopDeepLink || l.desktopDeepLink);
              mobileLink.setAttribute(
                'href',
                route.mobileDeepLink ||
                  route.mobileNitroDeepLink ||
                  l.mobileDeepLink ||
                  l.mobileNitroDeepLink,
              );
              browserLink.setAttribute('href', route.browserPairUrl || l.browserPairUrl);
              for (const b of pillButtons) {
                b.classList.toggle('active', b === pill);
              }
            },
          });
          pillButtons.push(pill);
        });
        routeSelectorNode = el('div', { class: 'route-pills', role: 'group', 'aria-label': 'Select route' }, pillButtons);
      }

      return el('div', { class: 'qr-card' }, [
        el('strong', { text: l.envLabel }),
        routeSelectorNode,
        routeUrlCode,
        qrImg,
        el('p', {
          class: 'hint',
          text:
            routes.length > 1
              ? 'New environment: Open in Desktop/Mobile or Scan inside T3 Mobile. Already saved in T3? Pick a route, click Copy Pairing Link, and paste into Settings → Environments → Routes → Add route.'
              : 'Scan inside T3 Mobile (Add environment), or click Copy Pairing Link and paste into Host/Address (also works in Settings → Environments → Routes → Add route).',
        }),
        el('div', { class: 'actions' }, [desktopLink, mobileLink, browserLink, copyBtn]),
      ]);
    });

    box.replaceChildren(
      el('div', { class: 'panel-header' }, [
        el('h3', { text: `Minted for ${res.device.label} (auto-revokes in 2 min)` }),
        revokeNowBtn,
      ]),
      el('div', { class: 'qr-grid' }, cards),
    );
  }

  function isSafePairingHref(rawUrl, allowT3Code) {
    if (typeof rawUrl !== 'string' || !rawUrl.trim()) return false;
    try {
      const parsed = new URL(rawUrl);
      if (parsed.protocol === 'https:') return true;
      if (allowT3Code && parsed.protocol === 't3code:') return true;
      return false;
    } catch {
      return false;
    }
  }

  function stopEnrollLaunchTimers() {
    state.activeEnrollLaunchToken += 1;
    if (state.activeEnrollLaunchTimer) {
      clearTimeout(state.activeEnrollLaunchTimer);
      state.activeEnrollLaunchTimer = null;
    }
  }

  function stopEnrollSessionPolling() {
    if (state.activeEnrollSessionPollTimer) {
      clearInterval(state.activeEnrollSessionPollTimer);
      state.activeEnrollSessionPollTimer = null;
    }
    if (state.activeEnrollSessionTickTimer) {
      clearInterval(state.activeEnrollSessionTickTimer);
      state.activeEnrollSessionTickTimer = null;
    }
  }

  function clearActiveEnrollSessionUi() {
    stopEnrollSessionPolling();
    stopEnrollLaunchTimers();
    state.activeEnrollSession = null;
    const box = $('onboard-result');
    if (box) {
      box.replaceChildren();
      box.classList.add('hidden');
    }
  }

  function renderDevicesFreezeAndApprovals(data) {
    const freezeEl = $('devices-freeze-banner');
    const frozen = (data && data.reconcileFrozen) || null;
    if (freezeEl) {
      if (frozen && (frozen.deviceFanout || frozen.peerLinks)) {
        freezeEl.classList.remove('hidden');
        const scopes = [];
        if (frozen.deviceFanout) scopes.push('device fan-out');
        if (frozen.peerLinks) scopes.push('peer links');
        freezeEl.replaceChildren(
          el('div', { class: 'card-header-row' }, [
            el('div', {}, [
              el('strong', {
                class: 'freeze-title',
                text: `Incident Containment Active: ${scopes.join(' & ')} frozen`,
              }),
              el('p', {
                class: 'hint',
                text: `New Enroll-Once sessions and automatic fan-out are blocked since ${frozen.frozenAt || 'lockdown'} (${frozen.frozenBy || 'owner'}).`,
              }),
            ]),
            el('button', {
              type: 'button',
              class: 'btn btn-primary btn-sm',
              id: 'btn-unfreeze-fanout',
              text: 'Unfreeze Fan-Out',
              onclick: async () => {
                try {
                  await api('/hub/api/v1/mesh/unfreeze', { method: 'POST', body: {} });
                  showToast('Reconciliation freeze cleared.');
                  await loadDevices();
                } catch (err) {
                  showToast(err.message, true);
                }
              },
            }),
          ]),
        );
      } else {
        freezeEl.classList.add('hidden');
        freezeEl.replaceChildren();
      }
    }

    const appEl = $('devices-pending-approvals-banner');
    if (appEl) {
      const links = Array.isArray(data && data.deviceEnvLinks) ? data.deviceEnvLinks : [];
      const pending = links.filter((l) => l.state === 'PENDING_APPROVAL');
      if (pending.length === 0) {
        appEl.classList.add('hidden');
        appEl.replaceChildren();
        return;
      }
      const devById = new Map(((data && data.devices) || []).map((d) => [d.id, d]));
      const hostById = new Map(((data && data.hosts) || []).map((h) => [h.id, h]));
      appEl.classList.remove('hidden');
      appEl.replaceChildren(
        el('div', { class: 'card-header-row' }, [
          el('div', {}, [
            el('strong', {
              text: `${pending.length} Pending Device-Host Approval${pending.length === 1 ? '' : 's'}`,
            }),
            el('p', {
              class: 'hint',
              text: 'Approve or deny queued device links before they can pair from an Enroll-Once session.',
            }),
          ]),
        ]),
        el(
          'div',
          { class: 'pending-approval-list' },
          pending.map((link) => {
            const dev = devById.get(link.device_id);
            const host = hostById.get(link.env_id);
            return el('div', { class: 'pending-approval-row' }, [
              el('div', { class: 'pending-approval-info' }, [
                el('strong', { text: (dev && dev.label) || link.device_id }),
                el('span', { class: 'hint', text: ' → ' }),
                el('strong', { text: (host && host.label) || link.env_id }),
                el('span', { class: 'badge badge-warn', text: link.desired_profile }),
              ]),
              el('div', { class: 'actions' }, [
                el('button', {
                  type: 'button',
                  class: 'btn btn-primary btn-sm',
                  text: 'Approve',
                  onclick: async () => {
                    try {
                      await api(
                        `/hub/api/v1/devices/${encodeURIComponent(link.device_id)}/links/${encodeURIComponent(link.env_id)}/approve`,
                        { method: 'POST', body: {} },
                      );
                      showToast('Approved device host link.');
                      await loadDevices();
                    } catch (err) {
                      showToast(err.message, true);
                    }
                  },
                }),
                el('button', {
                  type: 'button',
                  class: 'btn btn-danger btn-sm',
                  text: 'Deny',
                  onclick: async () => {
                    try {
                      await api(
                        `/hub/api/v1/devices/${encodeURIComponent(link.device_id)}/links/${encodeURIComponent(link.env_id)}/deny`,
                        { method: 'POST', body: {} },
                      );
                      showToast('Denied device host link.');
                      await loadDevices();
                    } catch (err) {
                      showToast(err.message, true);
                    }
                  },
                }),
              ]),
            ]);
          }),
        ),
      );
    }
  }

  function computePreviewMatchedHosts() {
    const hosts = (state.devices && state.devices.hosts) || [];
    const policy = (state.devices && state.devices.onboardDefaultPolicy) || null;
    const surfaceEl = $('onboard-surface');
    const surface = (surfaceEl && surfaceEl.value) || 'mobile';
    const surfacePolicy =
      (policy && policy.surfaces && policy.surfaces[surface]) || {
        tiers: ['core', 'workstation'],
        includeObserveOnly: false,
      };
    const presetEl = $('onboard-policy-preset');
    const preset = (presetEl && presetEl.value) || 'all-enrolled';

    const statusEligible = hosts.filter((h) => {
      if (
        h.status === 'quarantined' ||
        h.status === 'decommissioning' ||
        h.status === 'needs_reauth'
      ) {
        return false;
      }
      if (h.status === 'observe_only' && !surfacePolicy.includeObserveOnly) {
        return false;
      }
      return true;
    });

    if (preset === 'manual') {
      return statusEligible.filter((h) => state.onboardSelectedIds.has(h.id));
    }
    if (preset === 'core-only') {
      return statusEligible.filter((h) => h.trustTier === 'core');
    }
    const allowedTiers = Array.isArray(surfacePolicy.tiers)
      ? surfacePolicy.tiers
      : ['core', 'workstation'];
    return statusEligible.filter((h) => allowedTiers.includes(h.trustTier));
  }

  function syncOnboardPickerLockState() {
    const presetEl = $('onboard-policy-preset');
    const preset = (presetEl && presetEl.value) || 'all-enrolled';
    const locked = preset !== 'manual';
    const picker = $('onboard-host-picker');
    if (picker) {
      picker.classList.toggle('onboard-picker-locked', locked);
      picker.setAttribute('aria-disabled', locked ? 'true' : 'false');
      for (const ctrl of picker.querySelectorAll('input, button')) {
        if (locked) {
          ctrl.disabled = true;
        } else if (ctrl.type !== 'checkbox') {
          ctrl.disabled = false;
        }
      }
    }
  }

  function renderOnboardBlastRadiusBanner() {
    const banner = $('onboard-blast-radius-banner');
    if (!banner) return;
    const policy = (state.devices && state.devices.onboardDefaultPolicy) || null;
    const profileEl = $('onboard-profile');
    const fanoutEl = $('onboard-fanout-mode');
    const presetEl = $('onboard-policy-preset');
    const profile = (profileEl && profileEl.value) || 'operate';
    const fanout = (fanoutEl && fanoutEl.value) || 'continuous';
    const preset = (presetEl && presetEl.value) || 'all-enrolled';
    const matched = computePreviewMatchedHosts();
    const requireApprovalForCore = Boolean(policy && policy.requireApprovalForCore);
    const approvalRequiredCount = requireApprovalForCore
      ? matched.filter((h) => h.trustTier === 'core').length
      : 0;
    const offlineCount = matched.filter((h) => !h.online).length;

    const tierRank = { core: 4, workstation: 3, worker: 2, sandbox: 1 };
    let highestTier = null;
    for (const h of matched) {
      if (!highestTier || (tierRank[h.trustTier] || 0) > (tierRank[highestTier] || 0)) {
        highestTier = h.trustTier;
      }
    }

    const shellMsg =
      profile === 'full'
        ? 'FULL profile grants host-admin and shell-equivalent access on all matched hosts.'
        : profile === 'operate'
          ? 'OPERATE profile is shell-equivalent on full-access hosts.'
          : 'READ-ONLY profile restricts access to inspection/read scopes.';

    const fanoutMsg =
      fanout === 'continuous'
        ? 'Continuous fan-out: future active matching hosts will auto-queue for this device.'
        : fanout === 'snapshot'
          ? 'One-time snapshot: future hosts will not auto-link.'
          : 'Manual mode: only selected hosts are targeted.';

    banner.className =
      profile === 'full'
        ? 'onboard-blast-banner onboard-blast-danger'
        : profile === 'operate'
          ? 'onboard-blast-banner onboard-blast-warn'
          : 'onboard-blast-banner onboard-blast-info';

    banner.replaceChildren(
      el('div', { class: 'onboard-blast-head' }, [
        el('strong', { text: `Pre-Create Blast Radius · ${matched.length} host${matched.length === 1 ? '' : 's'}` }),
        el('div', { class: 'blast-badges' }, [
          highestTier
            ? el('span', { class: blastTierBadgeClass(highestTier), text: `Highest: ${highestTier.toUpperCase()}` })
            : el('span', { class: 'badge badge-muted', text: 'No matched hosts' }),
          approvalRequiredCount > 0
            ? el('span', { class: 'badge badge-warn', text: `${approvalRequiredCount} require approval` })
            : null,
          offlineCount > 0
            ? el('span', { class: 'badge badge-muted', text: `${offlineCount} offline (queued)` })
            : null,
          el('span', { class: 'badge badge-muted', text: preset }),
          el('span', { class: 'badge badge-info', text: fanout }),
        ]),
      ]),
      el('p', { class: 'onboard-blast-warning', text: shellMsg }),
      el('p', { class: 'hint', text: fanoutMsg }),
      matched.length > 0
        ? el(
            'div',
            { class: 'onboard-blast-hosts' },
            matched.map((h) =>
              el('span', {
                class: h.online ? 'badge badge-muted' : 'badge badge-warn',
                text: h.online ? h.label : `${h.label} (offline)`,
              }),
            ),
          )
        : null,
    );
    syncOnboardPickerLockState();
  }

  function renderEnrollOnceSessionCard(sessionRes) {
    stopEnrollSessionPolling();
    stopEnrollLaunchTimers();
    state.activeEnrollSession = sessionRes;
    const box = $('onboard-result');
    box.classList.remove('hidden');

    const formatMmSs = (sec) => {
      const clamped = Math.max(0, Math.floor(sec));
      const m = Math.floor(clamped / 60);
      const s = clamped % 60;
      return `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
    };

    const countdownSpan = el('span', { class: 'badge badge-warn mono', id: 'enroll-modal-countdown', text: '--:--' });
    const progressText = el('span', { class: 'mono', id: 'enroll-modal-progress-text', text: '' });
    const hostListWrap = el('div', { class: 'enroll-modal-host-list', id: 'enroll-modal-hosts' });
    const desktopRouteNoticeWrap = el('p', {
      class: 'hint hidden',
      id: 'enroll-desktop-add-route-notice',
    });
    const desktopLinksWrap = el('div', { class: 'enroll-desktop-links hidden', id: 'enroll-desktop-links' });

    const renderSessionHosts = (hosts, allPaired, allRoutesPaired) => {
      const list = Array.isArray(hosts) ? hosts : [];
      const linked = list.filter((h) => h.linkState === 'LINKED').length;
      const totalRoutes = list.reduce(
        (sum, h) => sum + ((Array.isArray(h.routes) ? h.routes.length : 0) || 0),
        0,
      );
      const pairedRoutes = list.reduce(
        (sum, h) =>
          sum + (Array.isArray(h.routes) ? h.routes.filter((r) => r.paired).length : 0),
        0,
      );
      progressText.textContent = allRoutesPaired
        ? `All ${list.length} host(s) & ${totalRoutes} route(s) paired ✓`
        : allPaired
          ? `${linked}/${list.length} hosts paired · ${pairedRoutes}/${totalRoutes} routes`
          : `${linked}/${list.length} paired`;
      if (sessionRes.surface === 'desktop') {
        const alreadySavedNeedingRoutes = list.filter(
          (h) => h.linkState === 'LINKED' && (Number(h.unpairedRouteCount) || 0) > 0,
        );
        const netNewHosts = list.filter((h) => h.linkState !== 'LINKED');
        if (alreadySavedNeedingRoutes.length > 0) {
          desktopRouteNoticeWrap.classList.remove('hidden');
          desktopRouteNoticeWrap.textContent =
            netNewHosts.length === 0
              ? 'Already-saved host(s) cannot add backup routes via Desktop Launch-All deep links. Click Open Launchpad to copy each route Pairing Link for T3 Settings → Environments → Routes → Add route.'
              : 'Desktop Launch-All pairs new hosts only. For already-saved host(s) with backup routes, click Open Launchpad to copy each route Pairing Link for T3 Settings → Environments → Routes → Add route.';
        } else {
          desktopRouteNoticeWrap.classList.add('hidden');
          desktopRouteNoticeWrap.textContent = '';
        }
      }
      hostListWrap.replaceChildren(
        ...list.map((h) => {
          const totalR = Array.isArray(h.routes) ? h.routes.length : 0;
          const pairedR = Array.isArray(h.routes) ? h.routes.filter((r) => r.paired).length : 0;
          const stClass =
            h.linkState === 'LINKED'
              ? 'badge badge-ok'
              : h.linkState === 'PENDING_APPROVAL'
                ? 'badge badge-warn'
                : h.linkState === 'OFFLINE_WAIT' || !h.online
                  ? 'badge badge-muted'
                  : 'badge badge-info';
          const stLabel =
            h.linkState === 'LINKED'
              ? totalR > 1
                ? `Paired (${pairedR}/${totalR} routes)`
                : 'Paired ✓'
              : h.linkState === 'PENDING_APPROVAL'
                ? 'Pending Approval'
                : h.linkState === 'OFFLINE_WAIT' || !h.online
                  ? 'Offline'
                  : 'Ready';
          return el('div', { class: 'enroll-modal-host-row' }, [
            el('div', { class: 'enroll-modal-host-name' }, [
              el('strong', { text: h.label }),
              el('span', { class: blastTierBadgeClass(h.trustTier), text: h.trustTier }),
            ]),
            el('span', { class: stClass, text: stLabel }),
          ]);
        }),
      );
    };

    renderSessionHosts(sessionRes.hosts || [], false, false);

    const updateTimer = () => {
      const expMs = Date.parse(sessionRes.expiresAt);
      const rem = Number.isNaN(expMs) ? 0 : Math.max(0, Math.floor((expMs - Date.now()) / 1000));
      if (rem <= 0) {
        clearActiveEnrollSessionUi();
        showToast('Enroll-Once session expired.');
        return;
      }
      countdownSpan.textContent = `Expires in ${formatMmSs(rem)}`;
    };
    updateTimer();

    const copyLinkBtn = el('button', {
      type: 'button',
      class: 'btn btn-secondary btn-sm',
      text: 'Copy Enroll Link',
      onclick: async () => {
        try {
          await navigator.clipboard.writeText(sessionRes.enrollUrl);
          copyLinkBtn.textContent = 'Copied ✓';
          setTimeout(() => {
            if (copyLinkBtn.isConnected) copyLinkBtn.textContent = 'Copy Enroll Link';
          }, 2000);
          showToast('Copied one-time Enroll-Once link.');
        } catch {
          showToast('Clipboard copy failed.', true);
        }
      },
    });

    const enrollHrefSafe = isSafePairingHref(sessionRes.enrollUrl, false);
    const openLaunchpadLink = enrollHrefSafe
      ? el('a', {
          class: 'btn btn-ghost btn-sm',
          href: sessionRes.enrollUrl,
          target: '_blank',
          rel: 'noopener noreferrer',
          text: 'Open Launchpad',
        })
      : el('button', {
          type: 'button',
          class: 'btn btn-ghost btn-sm',
          disabled: true,
          text: 'Open Launchpad',
        });

    const mobileBindWarning =
      sessionRes.surface === 'mobile'
        ? el('p', {
            class: 'enroll-mobile-bind-warning',
            text: 'Warning: opening Open Launchpad on this desktop will bind and lock the enrollment session to this desktop node.',
          })
        : null;

    let desktopLaunchInFlight = false;
    const desktopLaunchBtn =
      sessionRes.surface === 'desktop'
        ? el('button', {
            type: 'button',
            class: 'btn btn-primary btn-sm',
            id: 'btn-enroll-desktop-launch-all',
            text: 'Desktop Launch-All',
            onclick: async () => {
              if (desktopLaunchInFlight) return;
              desktopLaunchInFlight = true;
              desktopLaunchBtn.disabled = true;
              stopEnrollLaunchTimers();
              const launchToken = state.activeEnrollLaunchToken;
              try {
                // Extract one-time ticket from local sessionRes.enrollUrl fragment solely to call /claim
                const parsed = new URL(sessionRes.enrollUrl);
                const hashParams = new URLSearchParams(parsed.hash.replace(/^#/, ''));
                const ticket = hashParams.get('t') || '';
                const claimRes = await fetch(
                  `/hub/api/v1/onboard/sessions/${encodeURIComponent(sessionRes.sessionId)}/claim`,
                  {
                    method: 'POST',
                    headers: {
                      'Content-Type': 'application/json',
                      'X-T3-Hub-Enroll-Ticket': ticket,
                    },
                    credentials: 'omit',
                    referrerPolicy: 'no-referrer',
                    body: JSON.stringify({}),
                  },
                );
                const rawText = await claimRes.text();
                let claimJson = null;
                try {
                  claimJson = rawText ? JSON.parse(rawText) : null;
                } catch {
                  claimJson = null;
                }
                if (!claimRes.ok) {
                  throw new Error(
                    (claimJson && (claimJson.message || claimJson.error)) ||
                      rawText.slice(0, 160) ||
                      `HTTP ${claimRes.status}`,
                  );
                }
                if (state.activeEnrollLaunchToken !== launchToken) return;

                const minted = Array.isArray(claimJson && claimJson.minted) ? claimJson.minted : [];
                const alreadyLinked = Array.isArray(claimJson && claimJson.alreadyLinked)
                  ? claimJson.alreadyLinked
                  : [];
                const pendingApproval = Array.isArray(claimJson && claimJson.pendingApproval)
                  ? claimJson.pendingApproval
                  : [];
                const failed = Array.isArray(claimJson && claimJson.failed) ? claimJson.failed : [];

                const statusNodes = [];
                if (minted.length > 0) {
                  const cancelLaunchBtn = el('button', {
                    type: 'button',
                    class: 'btn btn-ghost btn-sm',
                    id: 'btn-enroll-cancel-launch',
                    text: 'Cancel Launch',
                    onclick: () => {
                      stopEnrollLaunchTimers();
                      cancelLaunchBtn.disabled = true;
                      showToast('Cancelled remaining sequential desktop launches.');
                    },
                  });
                  statusNodes.push(
                    el('div', { class: 'card-header-row' }, [
                      el('div', {
                        class: 'hint',
                        text: `Sequential Desktop Deep-Links (${minted.length} new host(s) minted):`,
                      }),
                      cancelLaunchBtn,
                    ]),
                  );
                  for (const m of minted) {
                    const best = (m.routes && m.routes[0]) || null;
                    const deepSafe = best && isSafePairingHref(best.deepLink, true);
                    const pairSafe = best && isSafePairingHref(best.pairUrl, false);
                    statusNodes.push(
                      el('div', { class: 'enroll-desktop-link-row' }, [
                        el('strong', { text: m.label }),
                        deepSafe
                          ? el('a', {
                              class: 'btn btn-primary btn-sm',
                              href: best.deepLink,
                              text: 'Open in T3 Desktop',
                            })
                          : null,
                        pairSafe
                          ? el('button', {
                              type: 'button',
                              class: 'btn btn-secondary btn-sm',
                              text: 'Copy Pairing Link',
                              onclick: async () => {
                                try {
                                  await navigator.clipboard.writeText(best.pairUrl);
                                  showToast(
                                    `Copied pairing link for ${m.label} — paste into Host/Address in T3 (New Environment or Settings → Environments → Routes → Add route).`,
                                  );
                                } catch {
                                  showToast('Clipboard copy failed.', true);
                                }
                              },
                            })
                          : null,
                        pairSafe
                          ? el('a', {
                              class: 'btn btn-secondary btn-sm',
                              href: best.pairUrl,
                              target: '_blank',
                              rel: 'noopener noreferrer',
                              text: 'Browser /pair',
                            })
                          : null,
                      ]),
                    );
                  }
                }
                if (alreadyLinked.length > 0) {
                  statusNodes.push(
                    el('div', { class: 'hint', 'data-already-linked-notice': 'true' }, [
                      el('span', { class: 'badge badge-info', text: 'Add Route via Launchpad' }),
                      document.createTextNode(
                        ` ${alreadyLinked.map((a) => a.label || a.envId).join(', ')} — already saved in T3 (deep links only add new environments). Open Launchpad and paste each Pairing Link in T3 Settings → Environments → Routes → Add route.`,
                      ),
                    ]),
                  );
                }
                if (pendingApproval.length > 0) {
                  statusNodes.push(
                    el('div', { class: 'hint' }, [
                      el('span', { class: 'badge badge-warn', text: 'Pending Approval' }),
                      document.createTextNode(
                        ` ${pendingApproval.map((p) => p.label || p.envId).join(', ')}`,
                      ),
                    ]),
                  );
                }
                if (failed.length > 0) {
                  statusNodes.push(
                    el('div', { class: 'hint' }, [
                      el('span', { class: 'badge badge-danger', text: 'Skipped / Failed' }),
                      document.createTextNode(
                        ` ${failed.map((f) => `${f.label || f.envId} (${f.reason || 'error'})`).join(', ')}`,
                      ),
                    ]),
                  );
                }

                if (statusNodes.length > 0) {
                  desktopLinksWrap.classList.remove('hidden');
                  desktopLinksWrap.replaceChildren(...statusNodes);
                }

                if (minted.length === 0) {
                  showToast(
                    alreadyLinked.length > 0
                      ? 'Already-saved host(s) skipped by Desktop Launch-All — open Launchpad to copy Add Route pairing links for T3 Settings.'
                      : pendingApproval.length > 0 || failed.length > 0
                        ? 'No hosts minted; see pending approval / skipped details.'
                        : 'No additional online hosts require pairing.',
                    failed.length > 0,
                  );
                  return;
                }

                // Cancellable step-through launcher with strict t3code: / https: allowlist
                const launchQueue = minted
                  .map((m) => (m.routes && m.routes[0] ? m.routes[0].deepLink : null))
                  .filter((href) => isSafePairingHref(href, true));

                const stepLaunch = (index) => {
                  if (state.activeEnrollLaunchToken !== launchToken) return;
                  if (index >= launchQueue.length) {
                    state.activeEnrollLaunchTimer = null;
                    return;
                  }
                  const href = launchQueue[index];
                  if (isSafePairingHref(href, true)) {
                    const a = document.createElement('a');
                    a.href = href;
                    a.rel = 'noopener noreferrer';
                    a.click();
                  }
                  if (index + 1 < launchQueue.length) {
                    state.activeEnrollLaunchTimer = setTimeout(
                      () => stepLaunch(index + 1),
                      900,
                    );
                  } else {
                    state.activeEnrollLaunchTimer = null;
                  }
                };
                stepLaunch(0);
                showToast(
                  alreadyLinked.length > 0
                    ? `Launched sequential pairing for ${launchQueue.length} new host(s). Open Launchpad to add routes for ${alreadyLinked.length} already-saved host(s).`
                    : `Launched sequential pairing for ${launchQueue.length} host(s).`,
                );
              } catch (err) {
                showToast(err.message, true);
              } finally {
                desktopLaunchInFlight = false;
                if (desktopLaunchBtn.isConnected) {
                  desktopLaunchBtn.disabled = false;
                }
              }
            },
          })
        : null;

    const closeCardBtn = el('button', {
      type: 'button',
      class: 'btn btn-ghost btn-sm',
      id: 'btn-enroll-close-session',
      text: 'Close',
      onclick: () => {
        clearActiveEnrollSessionUi();
      },
    });

    const revokeBtn = el('button', {
      type: 'button',
      class: 'btn btn-danger btn-sm',
      id: 'btn-enroll-revoke-session',
      text: 'Revoke Session',
      onclick: async () => {
        try {
          await api(
            `/hub/api/v1/onboard/sessions/${encodeURIComponent(sessionRes.sessionId)}/revoke`,
            { method: 'POST', body: {} },
          );
          clearActiveEnrollSessionUi();
          showToast('Revoked Enroll-Once session and unredeemed links.');
          await loadDevices();
        } catch (err) {
          showToast(err.message, true);
        }
      },
    });

    const summary = sessionRes.blastRadiusSummary;

    box.replaceChildren(
      el('div', { class: 'enroll-session-modal', id: 'enroll-session-modal' }, [
        el('div', { class: 'panel-header' }, [
          el('div', {}, [
            el('h3', { text: `Enroll-Once QR · ${sessionRes.device.label}` }),
            el('div', { class: 'blast-badges' }, [
              el('span', { class: 'badge badge-muted', text: sessionRes.surface }),
              el('span', { class: 'badge badge-info', text: sessionRes.scopeProfile }),
              countdownSpan,
              progressText,
            ]),
          ]),
          el('div', { class: 'actions' }, [desktopLaunchBtn, revokeBtn, closeCardBtn]),
        ]),
        summary
          ? el('div', { class: 'onboard-blast-banner onboard-blast-warn' }, [
              el('strong', { text: summary.warning }),
              el('p', { class: 'hint', text: summary.fanoutDisclosure }),
            ])
          : null,
        el('div', { class: 'enroll-session-grid' }, [
          el('div', { class: 'enroll-qr-col' }, [
            el('img', {
              class: 'qr-img enroll-single-qr',
              src: sessionRes.qrDataUrl,
              alt: `Single Enroll-Once QR code for ${sessionRes.device.label}`,
            }),
            el('div', { class: 'actions' }, [copyLinkBtn, openLaunchpadLink]),
            mobileBindWarning,
          ]),
          el('div', { class: 'enroll-hosts-col' }, [
            el('h4', { text: 'Live Pairing Progress' }),
            hostListWrap,
            desktopRouteNoticeWrap,
            desktopLinksWrap,
          ]),
        ]),
      ]),
    );

    state.activeEnrollSessionTickTimer = setInterval(updateTimer, 1000);
    state.activeEnrollSessionPollTimer = setInterval(async () => {
      try {
        const poll = await api(
          `/hub/api/v1/onboard/sessions/${encodeURIComponent(sessionRes.sessionId)}`,
        );
        renderSessionHosts(
          poll.hosts || [],
          Boolean(poll.allPaired),
          Boolean(poll.allRoutesPaired),
        );
        if (poll.allRoutesPaired || poll.revokedAt) {
          stopEnrollSessionPolling();
          if (poll.allRoutesPaired) {
            showToast(`All hosts and routes paired for ${sessionRes.device.label}.`);
            await loadDevices();
          }
        }
      } catch {
        // transient poll error
      }
    }, 3000);
  }

  async function syncMissingHostsEnrollOnce(row, regRec) {
    try {
      const preset = (regRec && regRec.policy_preset) || 'manual';
      const body = {
        deviceId: row.deviceId,
        surface: row.surface,
        scopeProfile: row.defaultProfile,
        policyPreset: preset,
        fanoutMode: (regRec && regRec.fanout_mode) || 'manual',
        environmentIds: row.missingEnvIds,
      };
      const res = await api('/hub/api/v1/onboard/sessions', {
        method: 'POST',
        body,
      });
      renderEnrollOnceSessionCard(res);
      showToast(`Created Enroll-Once sync session for ${row.missingEnvIds.length} missing host(s).`);
    } catch (err) {
      showToast(err.message, true);
    }
  }

  async function pairMissingHosts(row) {
    return syncMissingHostsEnrollOnce(row, null);
  }

  async function panicRevokeDevice(deviceId, label, cachedBlastEntry) {
    const blastEntry = await fetchFreshDeviceBlastEntry(deviceId, cachedBlastEntry);
    openConfirmModal({
      title: `Revoke Device · ${label}`,
      confirmLabel: 'Revoke Everywhere',
      confirmClass: 'btn btn-danger-solid',
      bodyNode: buildDeviceBlastSummaryNodes(label, deviceId, blastEntry, { mode: 'revoke' }),
      onConfirm: async () => {
        if (!state.auth.authenticated) {
          throw new Error('Unlock with your WebAuthn passkey first.');
        }
        const res = await api(`/hub/api/v1/devices/${encodeURIComponent(deviceId)}/revoke`, {
          method: 'POST',
          body: {},
        });
        showToast(
          `Panic Revoke complete: ${res.revokedOnline.length} revoked online, ${res.queuedOfflineHosts.length} offline queued.`,
        );
        await refreshActiveTabAfterMutation('devices');
      },
    });
  }

  async function openLockdownDrawer() {
    try {
      const preview = await api('/hub/api/v1/lockdown', {
        method: 'POST',
        body: { dryRun: true, includePeerLinks: false },
      });
      const wrap = el('div');
      wrap.appendChild(
        el('p', {
          class: 'hint',
          text: 'Safe Lockdown revokes non-protected human/unattributed sessions per-session without ever calling revoke-others. Hub sessions and Protected Sessions (e.g. Hermes) are strictly preserved.',
        }),
      );
      wrap.appendChild(
        el('div', { class: 'kv-list' }, [
          el('span', { class: 'kv-key', text: 'Will Revoke' }),
          el('strong', { text: `${preview.revoked.length} online session(s)` }),
          el('span', { class: 'kv-key', text: 'Will Preserve' }),
          el('strong', { text: `${preview.preserved.length} session(s) (hub + protected + peer)` }),
          el('span', { class: 'kv-key', text: 'Offline Queued' }),
          el('strong', { text: `${preview.queuedOfflineHosts.length} offline host(s)` }),
        ]),
      );
      wrap.appendChild(
        el('div', { class: 'form-actions' }, [
          el('button', {
            type: 'button',
            class: 'btn btn-danger-solid',
            text: 'Execute Safe Lockdown',
            onclick: async () => {
              try {
                const res = await api('/hub/api/v1/lockdown', {
                  method: 'POST',
                  body: { dryRun: false, includePeerLinks: false },
                });
                showToast(`Safe Lockdown complete: ${res.revoked.length} revoked, ${res.preserved.length} preserved.`);
                closeDrawer();
                await refreshActiveTabAfterMutation('devices');
              } catch (err) {
                showToast(err.message, true);
              }
            },
          }),
        ]),
      );
      openDrawer('Safe Fleet Lockdown Preview', wrap);
    } catch (err) {
      showToast(err.message, true);
    }
  }

  function isOnboardHostEligible(host) {
    return (
      Boolean(host.online) &&
      host.status !== 'quarantined' &&
      host.status !== 'decommissioning' &&
      host.status !== 'needs_reauth' &&
      host.status !== 'observe_only'
    );
  }

  function syncOnboardHostSelection(hosts) {
    const eligibleIds = new Set(hosts.filter(isOnboardHostEligible).map((h) => h.id));
    if (!state.onboardInitialized) {
      state.onboardSelectedIds = new Set(eligibleIds);
      state.onboardInitialized = true;
      return;
    }
    for (const id of [...state.onboardSelectedIds]) {
      if (!eligibleIds.has(id)) {
        state.onboardSelectedIds.delete(id);
      }
    }
  }

  function updateOnboardSelectionSummary(eligibleCount) {
    const selectedCount = state.onboardSelectedIds.size;
    const summary = $('onboard-selection-summary');
    if (summary) {
      summary.textContent = `Selected: ${selectedCount} / ${eligibleCount} eligible`;
      summary.className = selectedCount > 0 ? 'badge badge-info' : 'badge badge-warn';
    }
    const mintBtn = $('btn-onboard-mint');
    if (mintBtn) {
      mintBtn.disabled = selectedCount === 0;
    }
    renderOnboardBlastRadiusBanner();
  }

  function renderOnboardHostPicker() {
    const hosts = (state.devices && state.devices.hosts) || [];
    const eligible = hosts.filter(isOnboardHostEligible);
    const coreEligible = eligible.filter((h) => h.trustTier === 'core');
    const wsEligible = eligible.filter((h) => h.trustTier === 'workstation');
    const workerEligible = eligible.filter(
      (h) => h.trustTier === 'worker' || h.trustTier === 'sandbox',
    );

    const btnAll = $('btn-onboard-preset-online');
    if (btnAll) btnAll.textContent = `Select all online (${eligible.length})`;
    const btnCore = $('btn-onboard-preset-core');
    if (btnCore) btnCore.textContent = `Core only (${coreEligible.length})`;
    const btnWs = $('btn-onboard-preset-workstations');
    if (btnWs) btnWs.textContent = `Workstations (${wsEligible.length})`;
    const btnWorkers = $('btn-onboard-preset-workers');
    if (btnWorkers) btnWorkers.textContent = `Workers (${workerEligible.length})`;

    const checklist = $('onboard-host-checklist');
    if (!checklist) return;

    const query = (state.onboardFilter || '').trim().toLowerCase();
    const visibleHosts = hosts.filter((h) => {
      const ok = isOnboardHostEligible(h);
      if (!ok && !state.onboardShowIneligible) return false;
      if (!query) return true;
      const haystack = `${h.label || ''} ${h.trustTier || ''} ${h.transportClass || 'tailnet'} ${h.status || ''}`.toLowerCase();
      return haystack.includes(query);
    });

    visibleHosts.sort((a, b) => {
      const aElig = isOnboardHostEligible(a) ? 0 : 1;
      const bElig = isOnboardHostEligible(b) ? 0 : 1;
      if (aElig !== bElig) return aElig - bElig;
      return String(a.label || '').localeCompare(String(b.label || ''));
    });

    if (visibleHosts.length === 0) {
      checklist.replaceChildren(
        el('p', {
          class: 'hint',
          text:
            hosts.length === 0
              ? 'No enrolled hosts available yet.'
              : 'No hosts match the current filter.',
        }),
      );
    } else {
      checklist.replaceChildren(
        ...visibleHosts.map((h) => {
          const eligibleHost = isOnboardHostEligible(h);
          const checked = eligibleHost && state.onboardSelectedIds.has(h.id);
          const chk = el('input', {
            type: 'checkbox',
            value: h.id,
          });
          chk.checked = checked;
          chk.disabled = !eligibleHost;
          chk.addEventListener('change', () => {
            if (!eligibleHost) return;
            if (chk.checked) {
              state.onboardSelectedIds.add(h.id);
              rowNode.classList.add('onboard-host-row-selected');
            } else {
              state.onboardSelectedIds.delete(h.id);
              rowNode.classList.remove('onboard-host-row-selected');
            }
            updateOnboardSelectionSummary(eligible.length);
          });

          const routeCount = typeof h.routeCount === 'number' && h.routeCount > 0 ? h.routeCount : 1;
          const transportLabel = h.transportClass || 'tailnet';
          const routeBadgeText = `${transportLabel} · ${routeCount} ${routeCount === 1 ? 'route' : 'routes'}`;

          const badges = [
            el('span', { class: 'badge badge-muted', text: h.trustTier || 'worker' }),
            el('span', { class: 'badge badge-info', text: routeBadgeText }),
          ];
          if (!eligibleHost) {
            badges.push(
              el('span', {
                class: h.status === 'quarantined' ? 'badge badge-danger' : 'badge badge-warn',
                text: h.status === 'quarantined' ? 'quarantined' : 'offline',
              }),
            );
          }

          const rowClasses = [
            'onboard-host-row',
            checked ? 'onboard-host-row-selected' : '',
            eligibleHost ? '' : 'onboard-host-row-disabled',
          ]
            .filter(Boolean)
            .join(' ');

          const rowNode = el('label', { class: rowClasses }, [
            el('span', { class: 'onboard-host-main' }, [
              chk,
              el('span', {
                class: h.online ? 'host-dot host-dot-online' : 'host-dot host-dot-offline',
                'aria-hidden': 'true',
              }),
              el('span', { class: 'onboard-host-label', text: h.label }),
            ]),
            el('span', { class: 'onboard-host-badges' }, badges),
          ]);
          return rowNode;
        }),
      );
    }

    updateOnboardSelectionSummary(eligible.length);
  }

  function applyOnboardHostPreset(mode) {
    const hosts = (state.devices && state.devices.hosts) || [];
    const eligible = hosts.filter(isOnboardHostEligible);
    if (mode === 'clear') {
      state.onboardSelectedIds = new Set();
    } else if (mode === 'online') {
      state.onboardSelectedIds = new Set(eligible.map((h) => h.id));
    } else if (mode === 'core') {
      state.onboardSelectedIds = new Set(
        eligible.filter((h) => h.trustTier === 'core').map((h) => h.id),
      );
    } else if (mode === 'workstations') {
      state.onboardSelectedIds = new Set(
        eligible.filter((h) => h.trustTier === 'workstation').map((h) => h.id),
      );
    } else if (mode === 'workers') {
      state.onboardSelectedIds = new Set(
        eligible
          .filter((h) => h.trustTier === 'worker' || h.trustTier === 'sandbox')
          .map((h) => h.id),
      );
    }
    renderOnboardHostPicker();
  }

  // ---- TAB 5: WORKERS & POOLS ----
  function renderRecipeProviderCheckboxes() {
    const grid = $('recipe-providers-grid');
    if (!grid) return;
    grid.replaceChildren(
      ...RECIPE_PROVIDERS.map((prov) => {
        const chk = el('input', { type: 'checkbox', value: prov, class: 'recipe-provider-chk' });
        if (prov === 'claudeAgent') chk.checked = true;
        return el('label', { class: 'checkbox-item' }, [chk, el('code', { text: prov })]);
      }),
    );
  }

  function renderScaleIntentBadge(intent) {
    if (!intent) {
      return el('span', { class: 'badge badge-muted pool-intent-badge', text: 'hold' });
    }
    const delta = Number(intent.desiredDelta || 0);
    if (intent.action === 'scale_up') {
      return el('span', {
        class: 'badge badge-ok pool-intent-badge',
        text: `scale_up +${delta}`,
        title: intent.reason || '',
      });
    }
    if (intent.action === 'scale_down') {
      return el('span', {
        class: 'badge badge-warn pool-intent-badge',
        text: `scale_down ${delta}`,
        title: intent.reason || '',
      });
    }
    return el('span', {
      class: 'badge badge-muted pool-intent-badge',
      text: 'hold',
      title: intent.reason || '',
    });
  }

  function openPoolScaleDrawer(pool) {
    const minInput = el('input', {
      type: 'number',
      min: '0',
      max: '64',
      value: String(pool.minIdle ?? 0),
      required: 'true',
    });
    const maxInput = el('input', {
      type: 'number',
      min: '0',
      max: '64',
      value: String(pool.maxTotal ?? 4),
      required: 'true',
    });
    const enabledChk = el('input', { type: 'checkbox' });
    enabledChk.checked = Boolean(pool.enabled);

    const form = el(
      'form',
      {
        onsubmit: async (ev) => {
          ev.preventDefault();
          const minIdle = Number.parseInt(minInput.value, 10);
          const maxTotal = Number.parseInt(maxInput.value, 10);
          if (!Number.isFinite(minIdle) || !Number.isFinite(maxTotal) || minIdle > maxTotal) {
            showToast('minIdle must be <= maxTotal (0..64).', true);
            return;
          }
          try {
            await api(`/hub/api/v1/pools/${encodeURIComponent(pool.id)}`, {
              method: 'PATCH',
              body: {
                minIdle,
                maxTotal,
                enabled: enabledChk.checked,
              },
            });
            showToast(`Updated pool "${pool.name}".`);
            closeDrawer();
            await refreshActiveTabAfterMutation('workers');
          } catch (err) {
            showToast(err.message, true);
          }
        },
      },
      [
        el('div', { class: 'kv-list' }, [
          el('span', { class: 'kv-key', text: 'Pool ID' }),
          el('code', { text: pool.id }),
          el('span', { class: 'kv-key', text: 'Recipe' }),
          el('span', { text: (pool.recipe && pool.recipe.name) || pool.recipeId }),
          el('span', { class: 'kv-key', text: 'Observed' }),
          el('span', { class: 'mono', text: `${pool.observedRunning} running · ${pool.observedIdle} idle` }),
          el('span', { class: 'kv-key', text: 'Scale Intent' }),
          renderScaleIntentBadge(pool.scaleIntent),
        ]),
        el('div', { class: 'form-grid' }, [
          el('label', {}, [el('span', { text: 'Min Idle (0–64)' }), minInput]),
          el('label', {}, [el('span', { text: 'Max Total (0–64)' }), maxInput]),
        ]),
        el('label', { class: 'checkbox-item' }, [enabledChk, el('span', { text: 'Pool enabled' })]),
        el('div', { class: 'form-actions' }, [
          el('button', { type: 'submit', class: 'btn btn-primary', text: 'Save Pool Bounds' }),
          el('button', { type: 'button', class: 'btn btn-ghost', text: 'Cancel', onclick: closeDrawer }),
        ]),
      ],
    );

    openDrawer(`Scale Pool · ${pool.name}`, form);
  }

  async function loadWorkers() {
    const [data, recipesRes, poolsRes, envsRes] = await Promise.all([
      api('/hub/api/v1/workers/tokens'),
      api('/hub/api/v1/recipes').catch(() => ({ recipes: [] })),
      api('/hub/api/v1/pools').catch(() => ({ pools: [] })),
      api('/hub/api/v1/environments').catch(() => ({ environments: [] })),
    ]);
    state.workers = data;
    state.recipes = recipesRes.recipes || [];
    state.pools = poolsRes.pools || [];
    if (Array.isArray(envsRes.environments) && envsRes.environments.length > 0) {
      state.environments = envsRes.environments;
    }

    const envById = new Map((state.environments || []).map((e) => [e.id, e]));

    // 1. Joined Workers (keyboard-accessible button + Inspect action)
    const wrkWrap = $('workers-list-wrap');
    const workers = data.workers || [];
    const openWorkerEnvDrawer = async (w) => {
      const cached = envById.get(w.id);
      if (cached) {
        openEnvDrawer(cached);
        return;
      }
      try {
        const res = await api(`/hub/api/v1/environments/${encodeURIComponent(w.id)}`);
        if (res && res.environment) openEnvDrawer(res.environment);
      } catch (err) {
        showToast(err.message, true);
      }
    };
    if (workers.length === 0) {
      wrkWrap.replaceChildren(el('p', { class: 'hint', text: 'No workers currently joined.' }));
    } else {
      wrkWrap.replaceChildren(
        el('table', { class: 'data-table' }, [
          el(
            'thead',
            {},
            el('tr', {}, [
              el('th', { text: 'Label' }),
              el('th', { text: 'Lifecycle' }),
              el('th', { text: 'Status' }),
              el('th', { text: 'URL' }),
              el('th', { text: 'Stable ID' }),
              el('th', { text: 'Actions' }),
            ]),
          ),
          el(
            'tbody',
            {},
            workers.map((w) =>
              el(
                'tr',
                {
                  class: 'row-clickable',
                  onclick: () => void openWorkerEnvDrawer(w),
                },
                [
                  el(
                    'td',
                    {},
                    el('button', {
                      type: 'button',
                      class: 'blast-device-btn',
                      text: w.label,
                      onclick: (ev) => {
                        ev.stopPropagation();
                        void openWorkerEnvDrawer(w);
                      },
                    }),
                  ),
                  el('td', { text: `${w.lifecycle} (reap ${w.reapAfterMinutes ?? 15}m)` }),
                  el('td', {}, statusBadge(w.status, w.online)),
                  el('td', {}, el('code', { text: w.primaryUrl })),
                  el('td', {}, el('code', { text: w.tailscaleStableId || '—' })),
                  el(
                    'td',
                    {},
                    el('button', {
                      type: 'button',
                      class: 'btn btn-ghost btn-sm',
                      text: 'Inspect',
                      onclick: (ev) => {
                        ev.stopPropagation();
                        void openWorkerEnvDrawer(w);
                      },
                    }),
                  ),
                ],
              ),
            ),
          ),
        ]),
      );
    }

    // 2. Declarative Worker Pools table (with Scale / Edit drawer)
    const poolsWrap = $('pools-table-wrap');
    if (poolsWrap) {
      if (state.pools.length === 0) {
        poolsWrap.replaceChildren(el('p', { class: 'hint', text: 'No worker pools configured yet.' }));
      } else {
        poolsWrap.replaceChildren(
          el('table', { class: 'data-table' }, [
            el(
              'thead',
              {},
              el('tr', {}, [
                el('th', { text: 'Pool' }),
                el('th', { text: 'Recipe' }),
                el('th', { text: 'Bounds' }),
                el('th', { text: 'Observed' }),
                el('th', { text: 'Scale Intent' }),
                el('th', { text: 'Last Heartbeat' }),
                el('th', { text: 'Actions' }),
              ]),
            ),
            el(
              'tbody',
              {},
              state.pools.map((p) =>
                el('tr', {}, [
                  el('td', {}, [
                    el('strong', { text: p.name }),
                    el('div', {}, [
                      el('span', {
                        class: p.enabled ? 'badge badge-ok' : 'badge badge-muted',
                        text: p.enabled ? 'enabled' : 'disabled',
                      }),
                    ]),
                  ]),
                  el('td', { text: (p.recipe && p.recipe.name) || p.recipeId }),
                  el('td', { class: 'mono', text: `minIdle ${p.minIdle} / max ${p.maxTotal}` }),
                  el('td', { class: 'mono', text: `${p.observedRunning} running · ${p.observedIdle} idle` }),
                  el('td', {}, renderScaleIntentBadge(p.scaleIntent)),
                  el('td', {}, [
                    el('code', { text: formatShortTime(p.lastAgentHeartbeatAt) || 'never' }),
                    p.lastAgentNode ? el('div', { class: 'hint', text: p.lastAgentNode }) : null,
                  ]),
                  el(
                    'td',
                    {},
                    el('div', { class: 'actions' }, [
                      el('button', {
                        type: 'button',
                        class: 'btn btn-secondary btn-sm',
                        text: 'Scale / Edit',
                        onclick: () => openPoolScaleDrawer(p),
                      }),
                      el('button', {
                        type: 'button',
                        class: 'btn btn-ghost btn-sm',
                        text: p.enabled ? 'Disable' : 'Enable',
                        onclick: async () => {
                          try {
                            await api(`/hub/api/v1/pools/${encodeURIComponent(p.id)}`, {
                              method: 'PATCH',
                              body: { enabled: !p.enabled },
                            });
                            showToast(`${p.enabled ? 'Disabled' : 'Enabled'} pool "${p.name}".`);
                            await loadWorkers();
                          } catch (err) {
                            showToast(err.message, true);
                          }
                        },
                      }),
                      el('button', {
                        type: 'button',
                        class: 'btn btn-danger btn-sm',
                        text: 'Delete',
                        onclick: () => {
                          openConfirmModal({
                            title: `Delete Pool · ${p.name}`,
                            confirmLabel: 'Delete Pool',
                            confirmClass: 'btn btn-danger-solid',
                            bodyNode: el('p', { text: `Delete declarative worker pool "${p.name}"?` }),
                            onConfirm: async () => {
                              await api(`/hub/api/v1/pools/${encodeURIComponent(p.id)}`, {
                                method: 'DELETE',
                              });
                              showToast(`Deleted pool "${p.name}".`);
                              await loadWorkers();
                            },
                          });
                        },
                      }),
                    ]),
                  ),
                ]),
              ),
            ),
          ]),
        );
      }
    }

    // 3. Workspace Recipes table & pool recipe selector
    const recipeSelect = $('pool-recipe-id');
    if (recipeSelect) {
      const prevVal = recipeSelect.value;
      if (state.recipes.length === 0) {
        recipeSelect.replaceChildren(el('option', { value: '', text: 'Create a recipe first' }));
      } else {
        recipeSelect.replaceChildren(
          ...state.recipes.map((r) =>
            el('option', { value: r.id, text: `${r.name} (${r.trustTier})` }),
          ),
        );
        if (prevVal && state.recipes.some((r) => r.id === prevVal)) {
          recipeSelect.value = prevVal;
        }
      }
    }

    const recWrap = $('recipes-table-wrap');
    if (recWrap) {
      if (state.recipes.length === 0) {
        recWrap.replaceChildren(el('p', { class: 'hint', text: 'No workspace recipes created yet.' }));
      } else {
        recWrap.replaceChildren(
          el('table', { class: 'data-table' }, [
            el(
              'thead',
              {},
              el('tr', {}, [
                el('th', { text: 'Name' }),
                el('th', { text: 'Tier / Lifecycle' }),
                el('th', { text: 'Providers' }),
                el('th', { text: 'Repos' }),
                el('th', { text: 'TTL' }),
                el('th', { text: '' }),
              ]),
            ),
            el(
              'tbody',
              {},
              state.recipes.map((r) =>
                el('tr', {}, [
                  el('td', {}, [
                    el('strong', { text: r.name }),
                    r.description ? el('div', { class: 'hint', text: r.description }) : null,
                  ]),
                  el('td', { text: `${r.trustTier} · ${r.ephemeral ? 'ephemeral' : 'persistent'}` }),
                  el('td', {}, el('code', { text: (r.providers || []).join(', ') || '—' })),
                  el('td', { class: 'mono', text: String((r.repos || []).length) }),
                  el('td', { class: 'mono', text: `${r.ttlSeconds}s` }),
                  el(
                    'td',
                    {},
                    el('button', {
                      type: 'button',
                      class: 'btn btn-danger btn-sm',
                      text: 'Delete',
                      onclick: () => {
                        openConfirmModal({
                          title: `Delete Recipe · ${r.name}`,
                          confirmLabel: 'Delete Recipe',
                          confirmClass: 'btn btn-danger-solid',
                          bodyNode: el('p', { text: `Delete workspace recipe "${r.name}"?` }),
                          onConfirm: async () => {
                            await api(`/hub/api/v1/recipes/${encodeURIComponent(r.id)}`, {
                              method: 'DELETE',
                            });
                            showToast(`Deleted recipe "${r.name}".`);
                            await loadWorkers();
                          },
                        });
                      },
                    }),
                  ),
                ]),
              ),
            ),
          ]),
        );
      }
    }

    // 4. Active Worker Join Tokens
    const tokWrap = $('worker-tokens-wrap');
    const tokens = data.tokens || [];
    if (tokens.length === 0) {
      tokWrap.replaceChildren(el('p', { class: 'hint', text: 'No worker join tokens minted yet.' }));
    } else {
      tokWrap.replaceChildren(
        el('table', { class: 'data-table' }, [
          el(
            'thead',
            {},
            el('tr', {}, [
              el('th', { text: 'ID' }),
              el('th', { text: 'Tag / Tier' }),
              el('th', { text: 'Lifecycle' }),
              el('th', { text: 'Inbound / Outbound' }),
              el('th', { text: 'Uses' }),
              el('th', { text: 'Expires' }),
              el('th', { text: '' }),
            ]),
          ),
          el(
            'tbody',
            {},
            tokens.map((t) =>
              el('tr', {}, [
                el('td', {}, el('code', { text: t.id.slice(0, 8) })),
                el('td', { text: `${t.allowedTag} · ${t.trustTier}` }),
                el('td', { text: `${t.lifecycle} (reap ${t.reapAfterMinutes}m)` }),
                el('td', { class: 'mono', text: `core:${t.inboundFromCore} ws:${t.inboundFromWs} out:${t.outboundAccess}` }),
                el('td', { class: 'mono', text: `${t.usesCount} / ${t.maxUses}` }),
                el('td', { class: 'mono', text: t.revokedAt ? 'revoked' : formatShortTime(t.expiresAt) }),
                el(
                  'td',
                  {},
                  t.active
                    ? el('button', {
                        type: 'button',
                        class: 'btn btn-danger btn-sm',
                        text: 'Revoke',
                        onclick: async () => {
                          try {
                            await api(`/hub/api/v1/workers/tokens/${encodeURIComponent(t.id)}`, {
                              method: 'DELETE',
                            });
                            showToast('Revoked worker join token.');
                            await loadWorkers();
                          } catch (err) {
                            showToast(err.message, true);
                          }
                        },
                      })
                    : el('span', { class: 'badge badge-muted', text: 'inactive' }),
                ),
              ]),
            ),
          ),
        ]),
      );
    }

    updateNavBadges();
  }

  // ---- TAB 8: AUDIT LOG (Filter + Load Older + SSE) ----
  function buildAuditRow(row) {
    return el('tr', {}, [
      el('td', { class: 'mono', text: formatShortTime(row.ts) }),
      el('td', { text: row.actor }),
      el('td', {}, el('code', { text: row.action })),
      el('td', {}, el('code', { text: row.target || '—' })),
      el(
        'td',
        {},
        el('span', {
          class: row.outcome === 'ok' ? 'badge badge-ok' : 'badge badge-danger',
          text: row.outcome,
        }),
      ),
      el('td', {}, el('code', { text: row.detail_json })),
    ]);
  }

  function renderAuditTable() {
    const tbody = $('audit-tbody');
    const countPill = $('audit-count-pill');
    const loadOlderBtn = $('btn-audit-load-older');
    if (!tbody) return;

    const query = (state.auditFilter || '').trim().toLowerCase();
    const outcomeFilter = state.auditOutcomeFilter || 'all';
    const filtered = (state.audit || []).filter((row) => {
      if (outcomeFilter !== 'all' && row.outcome !== outcomeFilter) return false;
      if (!query) return true;
      const hay = `${row.action || ''} ${row.actor || ''} ${row.target || ''} ${row.detail_json || ''}`.toLowerCase();
      return hay.includes(query);
    });

    if (countPill) {
      countPill.textContent =
        filtered.length === state.audit.length
          ? `${state.audit.length} entries`
          : `${filtered.length} / ${state.audit.length} entries`;
    }

    if (loadOlderBtn) {
      loadOlderBtn.classList.toggle('hidden', !state.auditHasMore || state.audit.length === 0);
    }

    if (filtered.length === 0) {
      tbody.replaceChildren(
        el('tr', {}, [
          el('td', { colspan: '6', class: 'hint', text: 'No audit entries match the current filter.' }),
        ]),
      );
      return;
    }

    tbody.replaceChildren(...filtered.map((row) => buildAuditRow(row)));
  }

  function updateAuditLiveButton() {
    const btn = $('btn-audit-live');
    if (!btn) return;
    btn.textContent = state.auditLive ? 'Live: On' : 'Live: Off';
    btn.setAttribute('aria-pressed', String(state.auditLive));
    btn.classList.toggle('live-pill-active', state.auditLive);
  }

  function stopAuditLive() {
    if (state.auditEventSource) {
      try {
        state.auditEventSource.close();
      } catch {
        // ignore
      }
      state.auditEventSource = null;
    }
    state.auditLive = false;
    updateAuditLiveButton();
  }

  function startAuditLive() {
    stopAuditLive();
    if (typeof EventSource !== 'function') {
      showToast('EventSource is not supported in this browser.', true);
      return;
    }
    const maxId = state.audit.reduce((m, r) => Math.max(m, Number(r.id) || 0), 0);
    const streamUrl =
      maxId > 0
        ? `/hub/api/v1/audit/stream?sinceId=${encodeURIComponent(String(maxId))}`
        : '/hub/api/v1/audit/stream';
    const es = new EventSource(streamUrl);
    state.auditEventSource = es;
    state.auditLive = true;
    updateAuditLiveButton();

    es.addEventListener('audit', (ev) => {
      try {
        const row = JSON.parse(ev.data);
        if (!row || typeof row !== 'object') return;
        if (state.audit.some((existing) => existing.id === row.id)) return;
        state.audit.unshift(row);
        if (state.audit.length > 500) state.audit.length = 500;
        renderAuditTable();
      } catch {
        // ignore malformed SSE event
      }
    });

    es.onerror = () => {
      if (es.readyState === EventSource.CLOSED) {
        stopAuditLive();
        showToast('Live audit stream disconnected.', true);
      }
    };
  }

  async function loadAudit() {
    const data = await api('/hub/api/v1/audit?limit=100');
    const entries = data.entries || [];
    state.audit = entries;
    state.auditHasMore = entries.length >= 100;
    renderAuditTable();
  }

  async function loadOlderAudit() {
    if (state.audit.length === 0) return;
    const oldestId = state.audit.reduce(
      (min, r) => Math.min(min, Number(r.id) || min),
      Number(state.audit[state.audit.length - 1].id) || 0,
    );
    if (!oldestId || oldestId <= 1) {
      state.auditHasMore = false;
      renderAuditTable();
      return;
    }
    const btn = $('btn-audit-load-older');
    if (btn) {
      btn.disabled = true;
      btn.textContent = 'Loading…';
    }
    try {
      const data = await api(`/hub/api/v1/audit?limit=100&beforeId=${encodeURIComponent(String(oldestId))}`);
      const older = data.entries || [];
      const seen = new Set(state.audit.map((r) => r.id));
      for (const row of older) {
        if (!seen.has(row.id)) {
          state.audit.push(row);
          seen.add(row.id);
        }
      }
      state.auditHasMore = older.length >= 100;
      renderAuditTable();
    } catch (err) {
      showToast(`Failed to load older audit events: ${err.message}`, true);
    } finally {
      if (btn) {
        btn.disabled = false;
        btn.textContent = 'Load Older';
      }
    }
  }

  // ---- TAB 6: AGENT TOKENS ----
  function clearTokenReveal() {
    const banner = $('token-reveal-banner');
    if (!banner) return;
    banner.replaceChildren();
    banner.classList.add('hidden');
  }

  function updateTokenPrivilegedWarning() {
    const warn = $('token-privileged-warning');
    if (!warn) return;
    const checked = [
      ...document.querySelectorAll('#token-scopes-grid input[type="checkbox"]:checked'),
    ].map((c) => c.value);
    const hasPriv = checked.some((s) => PRIVILEGED_AGENT_SCOPES.has(s));
    warn.classList.toggle('hidden', !hasPriv);
  }

  function renderTokenScopeCheckboxes(selectedScopes) {
    const grid = $('token-scopes-grid');
    if (!grid) return;
    const selectedSet = new Set(selectedScopes);
    grid.replaceChildren(
      ...AGENT_SCOPES.map((scope) => {
        const cb = el('input', {
          type: 'checkbox',
          value: scope,
          onchange: () => {
            const presetSel = $('token-preset');
            if (presetSel) presetSel.value = 'custom';
            updateTokenPrivilegedWarning();
          },
        });
        cb.checked = selectedSet.has(scope);
        const labelClass = PRIVILEGED_AGENT_SCOPES.has(scope)
          ? 'checkbox-item scope-privileged'
          : 'checkbox-item';
        return el('label', { class: labelClass }, [cb, el('code', { text: scope })]);
      }),
    );
    updateTokenPrivilegedWarning();
  }

  function renderTokenReveal(mintResult) {
    const banner = $('token-reveal-banner');
    if (!banner) return;
    const rawToken = String(mintResult.token || '');
    const record = mintResult.record || {};
    const hubOrigin = window.location.origin;
    const snippet = [
      'mkdir -p ~/.config/t3-hub && chmod 700 ~/.config/t3-hub',
      '(umask 077; cat > ~/.config/t3-hub/agent.token)  # paste copied token, then press Enter + Ctrl-D',
      `export T3_HUB_URL='${hubOrigin}'`,
      'export T3_HUB_TOKEN_FILE="$HOME/.config/t3-hub/agent.token"',
      't3-hub status',
    ].join('\n');

    banner.classList.remove('hidden');
    banner.replaceChildren(
      el('div', { class: 'panel-header' }, [
        el('h3', { text: `Agent Token Minted: ${record.label || record.id} (Shown Once)` }),
        el('button', {
          type: 'button',
          class: 'btn btn-ghost btn-sm',
          text: 'Dismiss',
          onclick: clearTokenReveal,
        }),
      ]),
      el('p', {
        class: 'hint',
        text: 'Copy this token now. It is stored only as a keyed HMAC-SHA256 hash and cannot be retrieved again.',
      }),
      el('pre', { class: 'token-secret-pre', text: rawToken }),
      el('div', { class: 'actions' }, [
        el('button', {
          type: 'button',
          class: 'btn btn-primary btn-sm',
          text: 'Copy Token',
          onclick: async () => {
            await navigator.clipboard.writeText(rawToken);
            showToast('Copied agent token to clipboard.');
          },
        }),
        el('button', {
          type: 'button',
          class: 'btn btn-secondary btn-sm',
          text: 'Copy T3_HUB_TOKEN_FILE Setup Snippet',
          onclick: async () => {
            await navigator.clipboard.writeText(snippet);
            showToast('Copied T3_HUB_TOKEN_FILE setup snippet.');
          },
        }),
      ]),
      el('pre', { text: snippet }),
    );
  }

  async function loadTokens() {
    const wrap = $('tokens-table-wrap');
    const form = $('form-agent-token');
    try {
      const data = await api('/hub/api/v1/tokens');
      state.tokens = data.tokens || [];
      state.tokensLoaded = true;
    } catch (err) {
      if (err.status === 401 || err.status === 403) {
        state.tokensLoaded = false;
        wrap.replaceChildren(
          el('div', { class: 'empty-state' }, [
            el('div', { class: 'empty-state-title', text: 'Owner passkey unlock required' }),
            el('p', {
              class: 'hint',
              text: 'Unlock with your WebAuthn passkey to view, mint, and revoke scoped agent API tokens.',
            }),
            el('button', {
              type: 'button',
              class: 'btn btn-primary btn-sm',
              text: 'Unlock with Passkey',
              onclick: () => void unlockWithPasskey(),
            }),
          ]),
        );
        return;
      }
      throw err;
    }

    updateNavBadges();

    if (state.tokens.length === 0) {
      if (form) form.classList.remove('hidden');
      wrap.replaceChildren(el('p', { class: 'hint', text: 'No agent API tokens minted yet.' }));
      return;
    }

    wrap.replaceChildren(
      el('table', { class: 'data-table' }, [
        el(
          'thead',
          {},
          el('tr', {}, [
            el('th', { text: 'Token ID' }),
            el('th', { text: 'Label' }),
            el('th', { text: 'Binding' }),
            el('th', { text: 'Scopes' }),
            el('th', { text: 'Last Used' }),
            el('th', { text: 'Expires' }),
            el('th', { text: 'Status' }),
            el('th', { text: 'Actions' }),
          ]),
        ),
        el(
          'tbody',
          {},
          state.tokens.map((tok) => {
            const statusNode = tok.revokedAt
              ? el('span', { class: 'badge badge-danger', text: 'revoked' })
              : tok.active
                ? el('span', { class: 'badge badge-ok', text: 'active' })
                : el('span', { class: 'badge badge-warn', text: 'expired' });
            const lastUsedText = tok.lastUsedAt
              ? `${formatShortTime(tok.lastUsedAt)}${tok.lastUsedIp ? ` (${tok.lastUsedIp})` : ''}`
              : 'never';
            const revokeBtn = tok.revokedAt
              ? el('span', { class: 'badge badge-muted', text: 'revoked' })
              : el('button', {
                  type: 'button',
                  class: 'btn btn-danger btn-sm',
                  text: 'Revoke',
                  onclick: () => {
                    openConfirmModal({
                      title: `Revoke Agent Token · ${tok.label}`,
                      confirmLabel: 'Revoke Token',
                      confirmClass: 'btn btn-danger-solid',
                      bodyNode: el('div', {}, [
                        el('p', {
                          text: `Immediately revoke agent token "${tok.label}" bound to ${tok.bindingType}=${tok.bindingValue}? Any CLI or MCP client using this token will lose access immediately.`,
                        }),
                      ]),
                      onConfirm: async () => {
                        await api(`/hub/api/v1/tokens/${encodeURIComponent(tok.id)}`, {
                          method: 'DELETE',
                          body: {},
                        });
                        showToast(`Revoked agent token ${tok.label}.`);
                        await loadTokens();
                      },
                    });
                  },
                });
            return el('tr', {}, [
              el('td', {}, el('code', { text: `t3h_${tok.id}…` })),
              el('td', {}, el('strong', { text: tok.label })),
              el('td', {}, el('code', { text: `${tok.bindingType}=${tok.bindingValue}` })),
              el(
                'td',
                {},
                el(
                  'div',
                  { class: 'actions' },
                  (tok.scopes || []).map((s) =>
                    el('span', {
                      class: PRIVILEGED_AGENT_SCOPES.has(s)
                        ? 'badge badge-warn'
                        : 'badge badge-info',
                      text: s,
                    }),
                  ),
                ),
              ),
              el('td', { class: 'mono', text: lastUsedText }),
              el('td', { class: 'mono', text: tok.expiresAt ? formatShortTime(tok.expiresAt) : 'never' }),
              el('td', {}, statusNode),
              el('td', {}, revokeBtn),
            ]);
          }),
        ),
      ]),
    );
  }

  // ---- TAB 7: DOCTOR & DR ----
  function doctorStatusBadge(status) {
    if (status === 'pass') return el('span', { class: 'badge badge-ok', text: 'PASS' });
    if (status === 'warn') return el('span', { class: 'badge badge-warn', text: 'WARN' });
    return el('span', { class: 'badge badge-danger', text: 'FAIL' });
  }

  function syncDoctorEnvFilter(envs) {
    const sel = $('doctor-env-filter');
    if (!sel) return;
    const prev = sel.value;
    sel.replaceChildren(
      el('option', { value: '', text: 'All environments' }),
      ...(envs || []).map((e) => el('option', { value: e.id, text: `${e.label} (${e.status})` })),
    );
    if (prev && [...sel.options].some((o) => o.value === prev)) {
      sel.value = prev;
    }
  }

  function renderDoctorReport(report) {
    const badge = $('doctor-overall-badge');
    if (badge) {
      badge.textContent = String(report.overallStatus || 'unknown').toUpperCase();
      badge.className =
        report.overallStatus === 'pass'
          ? 'badge badge-ok'
          : report.overallStatus === 'warn'
            ? 'badge badge-warn'
            : 'badge badge-danger';
    }

    const summaryGrid = $('doctor-summary-grid');
    if (summaryGrid) {
      const s = report.summary || { pass: 0, warn: 0, fail: 0 };
      summaryGrid.replaceChildren(
        el('div', { class: 'stat-card' }, [
          el('div', { class: 'stat-label', text: 'Passed Checks' }),
          el('div', { class: 'stat-value doctor-count-pass', text: String(s.pass) }),
        ]),
        el('div', { class: 'stat-card' }, [
          el('div', { class: 'stat-label', text: 'Warnings' }),
          el('div', { class: 'stat-value doctor-count-warn', text: String(s.warn) }),
        ]),
        el('div', { class: 'stat-card' }, [
          el('div', { class: 'stat-label', text: 'Failures' }),
          el('div', { class: 'stat-value doctor-count-fail', text: String(s.fail) }),
        ]),
        el('div', { class: 'stat-card' }, [
          el('div', { class: 'stat-label', text: 'Generated (UTC)' }),
          el('div', { class: 'stat-value doctor-ts', text: formatShortTime(report.generatedAt) }),
        ]),
      );
    }

    const passkeySummary = $('doctor-passkey-summary');
    const passkeyCheck = (report.checks || []).find((c) => c.id === 'auth.passkeys');
    if (passkeySummary && passkeyCheck) {
      passkeySummary.textContent = `${passkeyCheck.summary} — ${passkeyCheck.detail}`;
    }

    const wrap = $('doctor-checks-wrap');
    if (!wrap) return;
    const checks = report.checks || [];
    if (checks.length === 0) {
      wrap.replaceChildren(el('p', { class: 'hint', text: 'No diagnostic checks returned.' }));
      return;
    }

    const grouped = new Map();
    for (const chk of checks) {
      const cat = chk.category || 'other';
      const arr = grouped.get(cat) || [];
      arr.push(chk);
      grouped.set(cat, arr);
    }

    const cards = [];
    for (const [category, items] of grouped.entries()) {
      cards.push(
        el('div', { class: 'card' }, [
          el('h3', { text: `${category.toUpperCase()} (${items.length})` }),
          el('div', { class: 'table-wrap' }, [
            el('table', { class: 'data-table doctor-table' }, [
              el(
                'thead',
                {},
                el('tr', {}, [
                  el('th', { text: 'Status' }),
                  el('th', { text: 'Check' }),
                  el('th', { text: 'Target' }),
                  el('th', { text: 'Summary & Detail' }),
                  el('th', { text: 'Remediation' }),
                ]),
              ),
              el(
                'tbody',
                {},
                items.map((item) =>
                  el('tr', {}, [
                    el('td', {}, doctorStatusBadge(item.status)),
                    el('td', {}, el('code', { text: item.id })),
                    el('td', { text: item.target || '—' }),
                    el('td', {}, [
                      el('div', { class: 'doctor-summary', text: item.summary }),
                      el('div', { class: 'doctor-detail', text: item.detail }),
                    ]),
                    el(
                      'td',
                      {},
                      item.remediation
                        ? el('code', { class: 'doctor-remediation', text: item.remediation })
                        : el('span', { class: 'hint', text: '—' }),
                    ),
                  ]),
                ),
              ),
            ]),
          ]),
        ]),
      );
    }
    wrap.replaceChildren(...cards);
  }

  function renderDoctorCanaryActions(envs) {
    const actionsWrap = $('doctor-canary-actions');
    const outputWrap = $('doctor-canary-output');
    if (!actionsWrap) return;

    const eligible = (envs || []).filter(
      (e) => e.status !== 'quarantined' && e.status !== 'decommissioning',
    );
    if (eligible.length === 0) {
      actionsWrap.replaceChildren(
        el('p', {
          class: 'hint',
          text: 'No active or observe_only environments eligible for upgrade canary yet.',
        }),
      );
      return;
    }

    actionsWrap.replaceChildren(
      ...eligible.map((env) =>
        el('button', {
          type: 'button',
          class: 'btn btn-secondary btn-sm',
          text: `Run Canary · ${env.label}`,
          onclick: async () => {
            if (outputWrap) {
              outputWrap.classList.remove('hidden');
              outputWrap.replaceChildren(
                el('p', { class: 'hint', text: `Running 5-check upgrade canary against ${env.label}…` }),
              );
            }
            try {
              const report = await api('/hub/api/v1/canary/run', {
                method: 'POST',
                body: { envId: env.id },
              });
              state.canaryResultsByEnv[env.id] = report;
              if (outputWrap) {
                outputWrap.classList.remove('hidden');
                outputWrap.replaceChildren(renderCanaryReportNode(report));
              }
              showToast(
                `Canary for ${env.label}: ${String(report.overallStatus).toUpperCase()} (${report.durationMs}ms).`,
                report.overallStatus === 'fail',
              );
            } catch (err) {
              if (outputWrap) {
                outputWrap.classList.remove('hidden');
                outputWrap.replaceChildren(
                  el('div', { class: 'warning-banner', text: `Canary error: ${err.message}` }),
                );
              }
              showToast(err.message, true);
            }
          },
        }),
      ),
    );
  }

  async function loadDoctor() {
    try {
      const envData = await api('/hub/api/v1/environments');
      state.environments = envData.environments || [];
    } catch {
      // ignore; doctor still runs fleet-wide
    }
    syncDoctorEnvFilter(state.environments);
    renderDoctorCanaryActions(state.environments);

    const sel = $('doctor-env-filter');
    const envId = sel && sel.value ? sel.value : '';
    const qs = envId ? `?envId=${encodeURIComponent(envId)}` : '';
    const report = await api(`/hub/api/v1/doctor${qs}`);
    state.doctor = report;
    renderDoctorReport(report);
    renderAllOnboardingWizards();
    await loadSessionsAndPasskeys();
    updateNavBadges();
  }

  function triggerJsonFileDownload(filename, jsonText) {
    const blob = new Blob([jsonText], { type: 'application/json;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = el('a', { href: url, download: filename, class: 'hidden' });
    document.body.appendChild(link);
    try {
      link.click();
    } finally {
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    }
  }

  // ---- Tab Switching ----
  async function switchTab(tabName) {
    if (state.activeTab === 'tokens' && tabName !== 'tokens') {
      clearTokenReveal();
    }
    if (state.activeTab === 'audit' && tabName !== 'audit') {
      stopAuditLive();
    }
    if (state.activeTab === 'devices' && tabName !== 'devices') {
      clearActiveEnrollSessionUi();
    }
    state.activeTab = tabName;

    const meta = SECTION_META[tabName] || SECTION_META.overview;
    const topTitle = $('topbar-section-title');
    const topSub = $('topbar-section-subtitle');
    if (topTitle) topTitle.textContent = meta.title;
    if (topSub) topSub.textContent = meta.subtitle;

    for (const btn of document.querySelectorAll('.tab')) {
      const isMatch = btn.getAttribute('data-tab') === tabName;
      btn.classList.toggle('active', isMatch);
      btn.setAttribute('aria-selected', String(isMatch));
      btn.setAttribute('tabindex', isMatch ? '0' : '-1');
    }
    for (const panel of document.querySelectorAll('.panel')) {
      panel.classList.toggle('active', panel.id === `panel-${tabName}`);
    }
    try {
      if (tabName === 'overview') await loadOverview();
      else if (tabName === 'environments') await loadEnvironments();
      else if (tabName === 'mesh') await loadMesh();
      else if (tabName === 'devices') await loadDevices();
      else if (tabName === 'workers') await loadWorkers();
      else if (tabName === 'tokens') await loadTokens();
      else if (tabName === 'doctor') await loadDoctor();
      else if (tabName === 'audit') await loadAudit();
    } catch (err) {
      showToast(`Failed loading ${tabName}: ${err.message}`, true);
    }
  }

  function applyHashEnrollPrefill() {
    if (!window.location.hash || window.location.hash.length < 2) return;
    const params = new URLSearchParams(window.location.hash.slice(1));
    const url = params.get('url');
    const code = params.get('code');
    if (url || code) {
      if (url) $('enroll-url').value = url;
      if (code) $('enroll-code').value = code;
      $('form-enroll').classList.remove('hidden');
      history.replaceState(null, '', window.location.pathname);
      void switchTab('environments');
    }
  }

  function syncNavAriaOrientation() {
    const nav = document.querySelector('.sidebar-nav[role="tablist"]');
    if (!nav) return;
    nav.setAttribute('aria-orientation', window.innerWidth < 960 ? 'horizontal' : 'vertical');
  }

  // ---- Event Wiring ----
  function wireEvents() {
    attachDialogFocusTrap($('confirm-modal'));
    attachDialogFocusTrap($('drawer'));
    attachDialogFocusTrap($('bootstrap-modal'));
    attachDialogFocusTrap($('add-passkey-modal'));
    attachDialogFocusTrap($('step-up-modal'));
    attachDialogFocusTrap($('cli-login-modal'));
    window.addEventListener('resize', syncNavAriaOrientation);

    const tabButtons = [...document.querySelectorAll('.tab')];
    for (const btn of tabButtons) {
      btn.addEventListener('click', () => void switchTab(btn.getAttribute('data-tab')));
      btn.addEventListener('keydown', (ev) => {
        const idx = tabButtons.indexOf(btn);
        if (idx < 0) return;
        let nextIdx = -1;
        if (ev.key === 'ArrowDown' || ev.key === 'ArrowRight') {
          nextIdx = (idx + 1) % tabButtons.length;
        } else if (ev.key === 'ArrowUp' || ev.key === 'ArrowLeft') {
          nextIdx = (idx - 1 + tabButtons.length) % tabButtons.length;
        } else if (ev.key === 'Home') {
          nextIdx = 0;
        } else if (ev.key === 'End') {
          nextIdx = tabButtons.length - 1;
        }
        if (nextIdx >= 0) {
          ev.preventDefault();
          const target = tabButtons[nextIdx];
          target.focus();
          void switchTab(target.getAttribute('data-tab'));
        }
      });
    }

    for (const themeBtn of document.querySelectorAll('.theme-btn')) {
      themeBtn.addEventListener('click', () => {
        applyTheme(themeBtn.getAttribute('data-theme-choice'));
      });
    }

    // Global Escape handler for modals and drawer
    document.addEventListener('keydown', (ev) => {
      if (ev.key !== 'Escape') return;
      if (!$('confirm-modal').classList.contains('hidden')) {
        closeConfirmModal();
      } else if ($('step-up-modal') && !$('step-up-modal').classList.contains('hidden')) {
        closeStepUpModal(false);
      } else if ($('cli-login-modal') && !$('cli-login-modal').classList.contains('hidden')) {
        closeCliLoginModal();
      } else if (!$('add-passkey-modal').classList.contains('hidden')) {
        closeAddPasskeyModal();
      } else if (!$('bootstrap-modal').classList.contains('hidden')) {
        closeBootstrapModal();
      } else if (!$('drawer').classList.contains('hidden')) {
        closeDrawer();
      }
    });

    // Confirmation modal buttons
    $('btn-confirm-accept').addEventListener('click', () => {
      if (typeof state.confirmHandler === 'function') void state.confirmHandler();
    });
    $('btn-confirm-cancel').addEventListener('click', closeConfirmModal);
    $('btn-confirm-close').addEventListener('click', closeConfirmModal);
    $('confirm-modal').addEventListener('click', (ev) => {
      if (ev.target === $('confirm-modal')) closeConfirmModal();
    });

    // Auth controls & Login Gate
    const btnGateSignin = $('btn-gate-signin');
    if (btnGateSignin) btnGateSignin.addEventListener('click', () => void unlockWithPasskey());
    const btnGateBootstrap = $('btn-gate-bootstrap');
    if (btnGateBootstrap) btnGateBootstrap.addEventListener('click', openBootstrapModal);
    const btnStepUp = $('btn-step-up');
    if (btnStepUp) {
      btnStepUp.addEventListener('click', async () => {
        try {
          const ok = await performStepUpVerification();
          if (ok) showToast('Passkey step-up verified.');
        } catch (err) {
          showToast(`Step-up failed: ${err.message}`, true);
        }
      });
    }
    const btnStepUpVerify = $('btn-step-up-verify');
    if (btnStepUpVerify) {
      btnStepUpVerify.addEventListener('click', async () => {
        try {
          const ok = await performStepUpVerification();
          closeStepUpModal(ok);
          if (ok) showToast('Passkey verified.');
        } catch (err) {
          showToast(`Step-up verification failed: ${err.message}`, true);
        }
      });
    }
    const btnStepUpCancel = $('btn-step-up-cancel');
    if (btnStepUpCancel) btnStepUpCancel.addEventListener('click', () => closeStepUpModal(false));
    const stepUpModal = $('step-up-modal');
    if (stepUpModal) {
      stepUpModal.addEventListener('click', (ev) => {
        if (ev.target === stepUpModal) closeStepUpModal(false);
      });
    }
    const btnCliApprove = $('btn-cli-approve');
    if (btnCliApprove) {
      btnCliApprove.addEventListener('click', async () => {
        const info = state.pendingCliLoginInfo;
        if (!info) return;
        try {
          await api('/hub/api/v1/auth/cli/approve', {
            method: 'POST',
            body: { requestId: info.requestId, userCode: info.userCode },
          });
          closeCliLoginModal();
          showToast(`CLI login approved for ${info.requesterNodeName}.`);
          if (state.activeTab === 'doctor') await loadSessionsAndPasskeys();
        } catch (err) {
          showToast(`CLI login approval failed: ${err.message}`, true);
        }
      });
    }
    const btnCliDeny = $('btn-cli-deny');
    if (btnCliDeny) {
      btnCliDeny.addEventListener('click', async () => {
        const info = state.pendingCliLoginInfo;
        if (!info) return;
        try {
          await api('/hub/api/v1/auth/cli/deny', {
            method: 'POST',
            body: { requestId: info.requestId },
          });
          closeCliLoginModal();
          showToast('CLI login request denied.');
        } catch (err) {
          showToast(`CLI login deny failed: ${err.message}`, true);
        }
      });
    }
    const btnRefreshSessions = $('btn-refresh-sessions');
    if (btnRefreshSessions) {
      btnRefreshSessions.addEventListener('click', () => void loadSessionsAndPasskeys());
    }
    const btnRevokeOthers = $('btn-revoke-other-sessions');
    if (btnRevokeOthers) {
      btnRevokeOthers.addEventListener('click', () => {
        openConfirmModal({
          title: 'Revoke All Other Active Sessions?',
          confirmLabel: 'Revoke Other Sessions',
          danger: true,
          bodyNodes: [
            el('p', {
              text: 'Every other browser and CLI session for this owner account will be revoked immediately server-side. Your current browser session will remain active.',
            }),
          ],
          onConfirm: async () => {
            const res = await api('/hub/api/v1/auth/sessions/revoke-others', {
              method: 'POST',
              body: {},
            });
            showToast(`Revoked ${res.revokedCount ?? 0} other session(s).`);
            await loadSessionsAndPasskeys();
          },
        });
      });
    }
    $('btn-unlock').addEventListener('click', () => void unlockWithPasskey());
    $('btn-bootstrap-passkey').addEventListener('click', openBootstrapModal);
    $('btn-bootstrap-cancel').addEventListener('click', closeBootstrapModal);
    $('bootstrap-modal').addEventListener('click', (ev) => {
      if (ev.target === $('bootstrap-modal')) closeBootstrapModal();
    });
    $('form-bootstrap-passkey').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        await registerBootstrapPasskey(
          $('bootstrap-token-input').value.trim(),
          $('bootstrap-label-input').value.trim() || 'Owner Passkey',
        );
      } catch (err) {
        showToast(`Passkey bootstrap failed: ${err.message}`, true);
      }
    });
    $('btn-logout').addEventListener('click', async () => {
      try {
        await api('/hub/api/v1/auth/logout', { method: 'POST', body: {}, skipStepUpPrompt: true });
      } catch {
        // Always lock client UI even if session was already expired
      }
      enterLockedGate('You have signed out. Your session has been revoked.');
      await refreshAuthStatus().catch(() => {});
      showToast('Signed out.');
    });

    // Backup passkey modal
    const btnAddBackup = $('btn-add-backup-passkey');
    if (btnAddBackup) {
      btnAddBackup.addEventListener('click', () => {
        if (!state.auth.authenticated) {
          showToast('Unlock with your current passkey first to add a backup passkey.', true);
          return;
        }
        openAddPasskeyModal();
      });
    }
    $('btn-add-passkey-cancel').addEventListener('click', closeAddPasskeyModal);
    $('add-passkey-modal').addEventListener('click', (ev) => {
      if (ev.target === $('add-passkey-modal')) closeAddPasskeyModal();
    });
    $('form-add-passkey').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const label = $('add-passkey-label-input').value.trim() || 'Backup Passkey';
      try {
        await registerBackupPasskey(label);
      } catch (err) {
        showToast(`Backup passkey registration failed: ${err.message}`, true);
      }
    });

    // Drawer
    $('btn-drawer-close').addEventListener('click', closeDrawer);
    $('drawer-backdrop').addEventListener('click', closeDrawer);

    // Quick Overview Actions & Snapshot shortcuts
    $('btn-quick-onboard').addEventListener('click', async () => {
      await switchTab('devices');
      $('form-onboard').classList.remove('hidden');
      renderOnboardHostPicker();
    });
    $('btn-quick-enroll').addEventListener('click', async () => {
      await switchTab('environments');
      $('form-enroll').classList.remove('hidden');
    });
    $('btn-quick-worker').addEventListener('click', async () => {
      await switchTab('workers');
      $('form-worker-token').classList.remove('hidden');
    });
    $('btn-quick-reconcile').addEventListener('click', async () => {
      try {
        const res = await api('/hub/api/v1/mesh/reconcile', { method: 'POST', body: {} });
        showToast(`Reconciled: ${res.result.linkedEdges} linked, ${res.result.relinkedEdges} re-linked.`);
        await loadOverview();
      } catch (err) {
        showToast(err.message, true);
      }
    });
    $('btn-snap-envs').addEventListener('click', () => void switchTab('environments'));
    $('btn-snap-devices').addEventListener('click', () => void switchTab('devices'));
    $('btn-snap-audit').addEventListener('click', () => void switchTab('audit'));

    // Environments
    $('btn-toggle-enroll').addEventListener('click', () => $('form-enroll').classList.toggle('hidden'));
    $('btn-cancel-enroll').addEventListener('click', () => $('form-enroll').classList.add('hidden'));
    $('btn-refresh-envs').addEventListener('click', () => void loadEnvironments());
    $('env-search-input').addEventListener('input', (ev) => {
      state.envFilter = ev.target.value || '';
      renderEnvironmentsTable();
    });
    const transportSel = $('enroll-transport-profile');
    if (transportSel) {
      const profilePlaceholders = {
        tailnet: 'https://host.example.ts.net:7443',
        't3-relay': 'https://prod-0000000000000000.t3coderelay.com',
        'public-https': 'https://t3.example.com',
        'lan-https': 'https://192.168.100.50:7443',
      };
      const profileHints = {
        tailnet: 'Tailnet HTTPS (*.ts.net, ports 443/7443). All trust tiers allowed.',
        't3-relay': 'T3 Connect relay HTTPS (*.t3coderelay.com:443). Capped at workstation or sandbox trust tier (core rejected).',
        'public-https': 'Operator-allowlisted public HTTPS (T3_HUB_ALLOWED_PUBLIC_HOSTS, ports 443/7443).',
        'lan-https': 'Operator-allowlisted LAN HTTPS IP literal (T3_HUB_ALLOWED_LAN_CIDRS minus deny-list). Plaintext http:// is forbidden.',
      };
      transportSel.addEventListener('change', () => {
        const val = transportSel.value;
        $('enroll-url').placeholder = profilePlaceholders[val] || profilePlaceholders.tailnet;
        const hintEl = $('enroll-transport-hint');
        if (hintEl && profileHints[val]) hintEl.textContent = profileHints[val];
      });
    }
    $('form-enroll').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const res = await api('/hub/api/v1/environments', {
          method: 'POST',
          body: {
            url: $('enroll-url').value.trim(),
            pairingCode: $('enroll-code').value.trim(),
            label: $('enroll-label').value.trim() || undefined,
            lifecycle: $('enroll-lifecycle').value,
          },
        });
        $('enroll-code').value = '';
        $('form-enroll').classList.add('hidden');
        showToast(`Enrolled ${res.environment.label} (quarantined).`);
        await loadEnvironments();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    // Mesh
    $('btn-refresh-mesh').addEventListener('click', () => void loadMesh());
    $('btn-edit-tier-matrix').addEventListener('click', openTierMatrixEditorDrawer);
    const btnMeshGraph = $('btn-mesh-view-graph');
    if (btnMeshGraph) btnMeshGraph.addEventListener('click', () => setMeshViewMode('graph'));
    const btnMeshMatrix = $('btn-mesh-view-matrix');
    if (btnMeshMatrix) btnMeshMatrix.addEventListener('click', () => setMeshViewMode('matrix'));
    const meshSearchInput = $('mesh-graph-search');
    if (meshSearchInput) {
      meshSearchInput.addEventListener('input', (ev) => {
        state.meshGraphSearch = ev.target.value || '';
        const svg = $('mesh-graph-svg');
        if (svg && state.mesh) {
          applyMeshGraphSearchHighlight(svg, state.mesh.environments || [], state.meshGraphSearch);
        } else if (state.mesh) {
          renderMeshGraph(state.mesh);
        }
      });
    }
    const btnFocusNodes = $('btn-mesh-focus-nodes');
    if (btnFocusNodes) {
      btnFocusNodes.addEventListener('click', () => {
        if (state.meshGraphFocusControls) state.meshGraphFocusControls.focusNodes();
      });
    }
    const btnFocusEdges = $('btn-mesh-focus-edges');
    if (btnFocusEdges) {
      btnFocusEdges.addEventListener('click', () => {
        if (state.meshGraphFocusControls) state.meshGraphFocusControls.focusEdges();
      });
    }
    const meshStatusFilter = $('mesh-graph-status-filter');
    if (meshStatusFilter) {
      meshStatusFilter.addEventListener('change', (ev) => {
        state.meshGraphStatusFilter = ev.target.value || 'all';
        if (state.mesh) renderMeshGraph(state.mesh);
      });
    }
    const meshShowUnreachable = $('mesh-graph-show-unreachable');
    if (meshShowUnreachable) {
      meshShowUnreachable.addEventListener('change', (ev) => {
        state.meshGraphShowUnreachable = Boolean(ev.target.checked);
        if (state.mesh) renderMeshGraph(state.mesh);
      });
    }
    const btnZoomIn = $('btn-mesh-zoom-in');
    if (btnZoomIn) btnZoomIn.addEventListener('click', () => zoomMeshGraph(1.25));
    const btnZoomOut = $('btn-mesh-zoom-out');
    if (btnZoomOut) btnZoomOut.addEventListener('click', () => zoomMeshGraph(1 / 1.25));
    const btnZoomFit = $('btn-mesh-zoom-fit');
    if (btnZoomFit) btnZoomFit.addEventListener('click', resetMeshGraphZoom);
    $('btn-mesh-reconcile').addEventListener('click', async () => {
      try {
        const res = await api('/hub/api/v1/mesh/reconcile', { method: 'POST', body: {} });
        showToast(`Mesh reconciled (${res.result.durationMs}ms).`);
        await loadMesh();
      } catch (err) {
        showToast(err.message, true);
      }
    });
    $('btn-mesh-force-relink').addEventListener('click', () => {
      openConfirmModal({
        title: 'Force Re-link All Directed Edges',
        confirmLabel: 'Force Re-link All',
        confirmClass: 'btn btn-danger-solid',
        bodyNode: el('p', {
          text: 'Re-link all active directed mesh edges across the fleet? Old peer-link sessions will be revoked automatically after convergence.',
        }),
        onConfirm: async () => {
          const res = await api('/hub/api/v1/mesh/reconcile', { method: 'POST', body: { forceRelink: true } });
          showToast(`Force re-linked ${res.result.relinkedEdges} edge(s), revoked ${res.result.revokedOrphans} orphan(s).`);
          await loadMesh();
        },
      });
    });

    // Policy v1A Cockpit Controls
    const btnPolicyPreview = $('btn-policy-preview');
    if (btnPolicyPreview) btnPolicyPreview.addEventListener('click', () => void previewMeshPolicy());
    const btnPolicyApply = $('btn-policy-apply');
    if (btnPolicyApply) btnPolicyApply.addEventListener('click', () => void applyMeshPolicy());
    const btnPolicyHistory = $('btn-policy-history');
    if (btnPolicyHistory) btnPolicyHistory.addEventListener('click', () => void openPolicyHistoryDrawer());
    const btnPolicyReload = $('btn-policy-reload');
    if (btnPolicyReload) btnPolicyReload.addEventListener('click', () => void loadMeshPolicy());
    const builderKindSel = $('policy-builder-kind');
    if (builderKindSel) builderKindSel.addEventListener('change', () => renderPolicySelectorBuilder());
    const btnSyncDefaults = $('btn-policy-apply-defaults');
    if (btnSyncDefaults) {
      btnSyncDefaults.addEventListener('click', () => {
        const editor = $('mesh-policy-editor');
        const defEnvSel = $('policy-default-env-preset');
        const defFanoutSel = $('policy-default-fanout');
        if (!editor) return;
        let doc = state.policy && state.policy.canonical ? JSON.parse(JSON.stringify(state.policy.canonical)) : null;
        try {
          doc = JSON.parse(editor.value);
        } catch {
          // fallback to last canonical snapshot when editor has HuJSON comments
        }
        if (!doc || typeof doc !== 'object') {
          showToast('Load or fix JSON in the policy editor before syncing defaults.', true);
          return;
        }
        doc.defaults = doc.defaults || {};
        doc.defaults.environment = doc.defaults.environment || {};
        doc.defaults.clientDevice = doc.defaults.clientDevice || {};
        if (defEnvSel) doc.defaults.environment.preset = defEnvSel.value;
        if (defFanoutSel) doc.defaults.clientDevice.fanoutMode = defFanoutSel.value;
        editor.value = `${JSON.stringify(doc, null, 2)}\n`;
        void previewMeshPolicy();
      });
    }
    const btnBuilderInsert = $('btn-policy-builder-insert');
    if (btnBuilderInsert) {
      btnBuilderInsert.addEventListener('click', () => {
        const editor = $('mesh-policy-editor');
        if (!editor) return;
        const fromAtoms = [...state.policyBuilderFrom];
        const toAtoms = [...state.policyBuilderTo];
        const excludeAtoms = [...state.policyBuilderExclude];
        if (fromAtoms.length === 0 || toAtoms.length === 0) {
          showToast('Select at least one From atom and one To atom.', true);
          return;
        }
        let doc = state.policy && state.policy.canonical ? JSON.parse(JSON.stringify(state.policy.canonical)) : null;
        try {
          doc = JSON.parse(editor.value);
        } catch {
          // fallback to last canonical snapshot
        }
        if (!doc || typeof doc !== 'object') {
          showToast('Load valid policy JSON before inserting a rule.', true);
          return;
        }
        const kind = ($('policy-builder-kind') && $('policy-builder-kind').value) || 'grant';
        const fromSel = { match: fromAtoms, ...(excludeAtoms.length > 0 ? { exclude: excludeAtoms } : {}) };
        const toSel = { match: toAtoms, ...(excludeAtoms.length > 0 ? { exclude: excludeAtoms } : {}) };
        if (kind === 'deny') {
          doc.denies = Array.isArray(doc.denies) ? doc.denies : [];
          doc.denies.push({ from: fromSel, to: toSel, reason: 'added via selector builder' });
        } else {
          doc.grants = Array.isArray(doc.grants) ? doc.grants : [];
          const access = ($('policy-builder-access') && $('policy-builder-access').value) || 'tier-default';
          const bidir = Boolean($('policy-builder-bidir') && $('policy-builder-bidir').checked);
          doc.grants.push({ from: fromSel, to: toSel, access, ...(bidir ? { bidirectional: true } : {}) });
        }
        editor.value = `${JSON.stringify(doc, null, 2)}\n`;
        void previewMeshPolicy();
      });
    }

    // Devices
    $('btn-toggle-onboard').addEventListener('click', () => {
      $('form-onboard').classList.toggle('hidden');
      renderOnboardHostPicker();
      renderOnboardBlastRadiusBanner();
    });
    $('btn-cancel-onboard').addEventListener('click', () => $('form-onboard').classList.add('hidden'));
    $('onboard-surface').addEventListener('change', () => renderOnboardBlastRadiusBanner());
    $('onboard-profile').addEventListener('change', () => renderOnboardBlastRadiusBanner());
    $('onboard-policy-preset').addEventListener('change', () => {
      const preset = $('onboard-policy-preset').value;
      if (preset === 'manual') {
        $('onboard-fanout-mode').value = 'manual';
      }
      renderOnboardBlastRadiusBanner();
    });
    $('onboard-fanout-mode').addEventListener('change', () => renderOnboardBlastRadiusBanner());
    $('btn-onboard-enroll-session').addEventListener('click', async () => {
      const deviceName = $('onboard-device-name').value.trim();
      if (!deviceName) {
        showToast('Enter a device name first.', true);
        $('onboard-device-name').focus();
        return;
      }
      const policyPreset = $('onboard-policy-preset').value;
      const fanoutMode = $('onboard-fanout-mode').value;
      const body = {
        label: deviceName,
        surface: $('onboard-surface').value,
        scopeProfile: $('onboard-profile').value,
        policyPreset,
        fanoutMode,
      };
      if (policyPreset === 'manual') {
        const selectedIds = [...state.onboardSelectedIds];
        if (selectedIds.length === 0) {
          showToast('Select at least one eligible online host for manual selection.', true);
          return;
        }
        body.environmentIds = selectedIds;
      }
      try {
        const res = await api('/hub/api/v1/onboard/sessions', {
          method: 'POST',
          body,
        });
        $('form-onboard').classList.add('hidden');
        renderEnrollOnceSessionCard(res);
        showToast(`Created single Enroll-Once QR for ${res.device.label}.`);
        await loadDevices();
      } catch (err) {
        showToast(err.message, true);
      }
    });
    $('btn-onboard-preset-online').addEventListener('click', () => applyOnboardHostPreset('online'));
    $('btn-onboard-preset-core').addEventListener('click', () => applyOnboardHostPreset('core'));
    $('btn-onboard-preset-workstations').addEventListener('click', () => applyOnboardHostPreset('workstations'));
    $('btn-onboard-preset-workers').addEventListener('click', () => applyOnboardHostPreset('workers'));
    $('btn-onboard-preset-clear').addEventListener('click', () => applyOnboardHostPreset('clear'));
    $('onboard-host-filter').addEventListener('input', (ev) => {
      state.onboardFilter = ev.target.value || '';
      renderOnboardHostPicker();
    });
    $('onboard-show-ineligible').addEventListener('change', (ev) => {
      state.onboardShowIneligible = Boolean(ev.target.checked);
      renderOnboardHostPicker();
    });
    $('btn-refresh-devices').addEventListener('click', () => void loadDevices());
    $('btn-lockdown-preview').addEventListener('click', () => void openLockdownDrawer());
    $('form-onboard').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const selectedIds = [...state.onboardSelectedIds];
      if (selectedIds.length === 0) {
        showToast('Select at least one eligible online host.', true);
        return;
      }
      try {
        const res = await api('/hub/api/v1/onboard/mint', {
          method: 'POST',
          body: {
            deviceName: $('onboard-device-name').value.trim(),
            deviceClass: $('onboard-surface').value,
            scopeProfile: $('onboard-profile').value,
            environmentIds: selectedIds,
          },
        });
        $('form-onboard').classList.add('hidden');
        renderMintedLinks(res);
        showToast(`Minted ${res.links.length} pairing link(s).`);
        await loadDevices();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    $('form-protected').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        await api('/hub/api/v1/protected-sessions', {
          method: 'POST',
          body: {
            envId: $('protected-env-id').value,
            sessionId: $('protected-session-id').value.trim(),
            reason: $('protected-reason').value.trim(),
          },
        });
        $('protected-session-id').value = '';
        $('protected-reason').value = '';
        showToast('Added protected session.');
        await loadDevices();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    // Workers & Pools collapsible form toggles
    $('btn-toggle-worker-token').addEventListener('click', () => $('form-worker-token').classList.toggle('hidden'));
    $('btn-cancel-worker-token').addEventListener('click', () => $('form-worker-token').classList.add('hidden'));
    $('btn-toggle-pool-create').addEventListener('click', () => $('form-pool-create').classList.toggle('hidden'));
    $('btn-cancel-pool-create').addEventListener('click', () => $('form-pool-create').classList.add('hidden'));
    $('btn-toggle-recipe-create').addEventListener('click', () => $('form-recipe-create').classList.toggle('hidden'));
    $('btn-cancel-recipe-create').addEventListener('click', () => $('form-recipe-create').classList.add('hidden'));

    $('btn-refresh-workers').addEventListener('click', () => void loadWorkers());
    $('form-worker-token').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const res = await api('/hub/api/v1/workers/tokens', {
          method: 'POST',
          body: {
            trustTier: $('worker-tier').value,
            lifecycle: $('worker-lifecycle').value,
            inboundFromCore: $('worker-inbound-core').value,
            inboundFromWs: $('worker-inbound-ws').value,
            outboundAccess: $('worker-outbound').value,
            ttlMinutes: Number.parseInt($('worker-ttl').value, 10) || 60,
            maxUses: Number.parseInt($('worker-max-uses').value, 10) || 1,
            reapAfterMinutes: Number.parseInt($('worker-reap-min').value, 10) || 15,
          },
        });
        $('form-worker-token').classList.add('hidden');
        const out = $('worker-token-output');
        out.classList.remove('hidden');
        out.replaceChildren(
          el('h3', { text: 'Worker Join Token (Shown Once)' }),
          el('pre', { text: res.dockerComposeEnv }),
          el('button', {
            type: 'button',
            class: 'btn btn-secondary btn-sm',
            text: 'Copy Compose Env Snippet',
            onclick: async () => {
              await navigator.clipboard.writeText(res.dockerComposeEnv);
              showToast('Copied docker compose env snippet.');
            },
          }),
        );
        showToast('Minted worker join token.');
        await loadWorkers();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    renderRecipeProviderCheckboxes();
    const formRecipeCreate = $('form-recipe-create');
    if (formRecipeCreate) {
      formRecipeCreate.addEventListener('submit', async (ev) => {
        ev.preventDefault();
        const providers = [
          ...document.querySelectorAll('#recipe-providers-grid input[type="checkbox"]:checked'),
        ].map((c) => c.value);
        const reposRaw = ($('recipe-repos').value || '').trim();
        const repos = reposRaw
          ? reposRaw
              .split(',')
              .map((s) => s.trim())
              .filter(Boolean)
          : [];
        try {
          await api('/hub/api/v1/recipes', {
            method: 'POST',
            body: {
              name: $('recipe-name').value.trim(),
              description: $('recipe-description').value.trim() || null,
              trustTier: $('recipe-tier').value,
              ephemeral: $('recipe-ephemeral').value === 'true',
              providers,
              repos,
              ttlSeconds: Number.parseInt($('recipe-ttl').value, 10) || 3600,
            },
          });
          $('recipe-name').value = '';
          $('recipe-description').value = '';
          $('recipe-repos').value = '';
          formRecipeCreate.classList.add('hidden');
          showToast('Created workspace recipe.');
          await loadWorkers();
        } catch (err) {
          showToast(err.message, true);
        }
      });
    }

    const formPoolCreate = $('form-pool-create');
    if (formPoolCreate) {
      formPoolCreate.addEventListener('submit', async (ev) => {
        ev.preventDefault();
        const recipeId = $('pool-recipe-id').value;
        if (!recipeId) {
          showToast('Create a workspace recipe first.', true);
          return;
        }
        try {
          await api('/hub/api/v1/pools', {
            method: 'POST',
            body: {
              name: $('pool-name').value.trim(),
              recipeId,
              minIdle: Number.parseInt($('pool-min-idle').value, 10) || 0,
              maxTotal: Number.parseInt($('pool-max-total').value, 10) || 4,
              enabled: $('pool-enabled').value === 'true',
            },
          });
          $('pool-name').value = '';
          formPoolCreate.classList.add('hidden');
          showToast('Created worker pool.');
          await loadWorkers();
        } catch (err) {
          showToast(err.message, true);
        }
      });
    }

    // Agent Tokens
    renderTokenScopeCheckboxes(AGENT_SCOPE_PRESETS.orchestrator);
    $('btn-toggle-agent-token').addEventListener('click', () => $('form-agent-token').classList.toggle('hidden'));
    $('btn-cancel-agent-token').addEventListener('click', () => $('form-agent-token').classList.add('hidden'));
    const btnRefreshTokens = $('btn-refresh-tokens');
    if (btnRefreshTokens) {
      btnRefreshTokens.addEventListener('click', () => void loadTokens());
    }
    const tokenBindingType = $('token-binding-type');
    if (tokenBindingType) {
      const bindingHints = {
        stable_id: 'Find node StableID on the agent host via: tailscale status --json | jq -r .Self.ID',
        tag: 'Tailscale ACL tag (must start with "tag:", e.g. tag:t3-agent). tag:t3-worker is restricted to read scope.',
        owner_login: 'Untagged owner Tailscale login email (e.g. owner@example.com).',
      };
      const bindingPlaceholders = {
        stable_id: 'n1234567890CNTRL',
        tag: 'tag:t3-agent',
        owner_login: 'owner@example.com',
      };
      tokenBindingType.addEventListener('change', () => {
        const val = tokenBindingType.value;
        const hint = $('token-binding-hint');
        const input = $('token-binding-value');
        if (hint && bindingHints[val]) hint.textContent = bindingHints[val];
        if (input && bindingPlaceholders[val]) input.placeholder = bindingPlaceholders[val];
      });
    }
    const tokenPreset = $('token-preset');
    if (tokenPreset) {
      tokenPreset.addEventListener('change', () => {
        const presetScopes = AGENT_SCOPE_PRESETS[tokenPreset.value];
        if (presetScopes) {
          renderTokenScopeCheckboxes(presetScopes);
        }
      });
    }
    const formAgentToken = $('form-agent-token');
    if (formAgentToken) {
      formAgentToken.addEventListener('submit', async (ev) => {
        ev.preventDefault();
        const checkedScopes = [
          ...document.querySelectorAll('#token-scopes-grid input[type="checkbox"]:checked'),
        ].map((c) => c.value);
        if (checkedScopes.length === 0) {
          showToast('Select at least one scope.', true);
          return;
        }
        try {
          const res = await api('/hub/api/v1/tokens', {
            method: 'POST',
            body: {
              label: $('token-label').value.trim(),
              bindingType: $('token-binding-type').value,
              bindingValue: $('token-binding-value').value.trim(),
              scopes: checkedScopes,
              ttl: $('token-ttl').value,
            },
          });
          $('token-label').value = '';
          formAgentToken.classList.add('hidden');
          renderTokenReveal(res);
          showToast(`Minted agent token ${res.record.label}.`);
          await loadTokens();
        } catch (err) {
          showToast(err.message, true);
        }
      });
    }

    // Doctor & Encrypted Backup
    const btnToggleWizard = $('btn-toggle-wizard');
    if (btnToggleWizard) {
      btnToggleWizard.addEventListener('click', () => {
        state.doctorWizardOpen = !state.doctorWizardOpen;
        renderAllOnboardingWizards();
      });
    }
    const btnRunDoctor = $('btn-run-doctor');
    if (btnRunDoctor) {
      btnRunDoctor.addEventListener('click', () => void loadDoctor());
    }
    const doctorEnvFilter = $('doctor-env-filter');
    if (doctorEnvFilter) {
      doctorEnvFilter.addEventListener('change', () => void loadDoctor());
    }
    const formBackup = $('form-backup-create');
    if (formBackup) {
      formBackup.addEventListener('submit', async (ev) => {
        ev.preventDefault();
        const passInput = $('backup-passphrase');
        const confirmInput = $('backup-passphrase-confirm');
        const receipt = $('backup-receipt');
        const passphrase = passInput ? passInput.value : '';
        const confirmPass = confirmInput ? confirmInput.value : '';
        if (passphrase.length < 16) {
          showToast('Backup passphrase must be at least 16 characters.', true);
          return;
        }
        if (passphrase !== confirmPass) {
          showToast('Backup passphrases do not match.', true);
          return;
        }
        try {
          const res = await api('/hub/api/v1/backup/create', {
            method: 'POST',
            body: { passphrase },
          });
          triggerJsonFileDownload(res.filename || 't3-hub-backup.t3hub-backup.json', res.envelopeJson);
          state.backupSavedInSession = true;
          renderAllOnboardingWizards();
          if (receipt) {
            const counts = (res.header && res.header.counts) || {};
            receipt.classList.remove('hidden');
            receipt.replaceChildren(
              el('strong', { text: `Encrypted backup downloaded: ${res.filename}` }),
              el('div', {
                text: `SHA-256: ${res.header ? res.header.dbSha256 : '—'} · envs=${counts.environments ?? 0}, passkeys=${counts.passkeys ?? 0}, edges=${counts.mesh_edges ?? 0}`,
              }),
            );
          }
          showToast('Encrypted backup downloaded. Store the passphrase separately.');
        } catch (err) {
          showToast(`Backup failed: ${err.message}`, true);
        } finally {
          if (passInput) passInput.value = '';
          if (confirmInput) confirmInput.value = '';
        }
      });
    }

    // Audit
    $('btn-refresh-audit').addEventListener('click', () => void loadAudit());
    $('audit-search-input').addEventListener('input', (ev) => {
      state.auditFilter = ev.target.value || '';
      renderAuditTable();
    });
    $('audit-outcome-filter').addEventListener('change', (ev) => {
      state.auditOutcomeFilter = ev.target.value || 'all';
      renderAuditTable();
    });
    $('btn-audit-load-older').addEventListener('click', () => void loadOlderAudit());
    const btnAuditLive = $('btn-audit-live');
    if (btnAuditLive) {
      btnAuditLive.addEventListener('click', () => {
        if (state.auditLive) stopAuditLive();
        else startAuditLive();
      });
    }
    window.addEventListener('beforeunload', () => stopAuditLive());
  }

  function captureCliLoginHash() {
    if (!window.location.hash || window.location.hash.length < 2) return;
    const params = new URLSearchParams(window.location.hash.slice(1));
    const reqId = params.get('cli-login');
    if (reqId && reqId.trim()) {
      state.pendingCliLoginId = reqId.trim();
    }
  }

  async function init() {
    initTheme();
    initMeshView();
    syncNavAriaOrientation();
    captureCliLoginHash();
    wireEvents();
    try {
      await refreshAuthStatus();
      if (state.auth && state.auth.authenticated) {
        await enterAuthenticatedShell();
      } else {
        enterLockedGate(
          state.pendingCliLoginId
            ? 'Sign in with your passkey to approve the pending CLI login.'
            : '',
        );
      }
    } catch (err) {
      enterLockedGate(`Unable to verify session: ${err.message}`, true);
    }
  }

  if (typeof document !== 'undefined' && document && typeof document.addEventListener === 'function') {
    document.addEventListener('DOMContentLoaded', () => void init());
  }
})();
