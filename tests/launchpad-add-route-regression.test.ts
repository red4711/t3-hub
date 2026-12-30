import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';
import type { HubDatabase, TrustTier } from '../src/db.ts';
import { HubServer } from '../src/server.ts';
import type { AuthAccessSnapshot, T3Client } from '../src/t3/client.ts';
import { generateDpopKeyPair } from '../src/t3/dpop.ts';
import {
  makeMockWhoIs,
  makeTempDir,
  makeTestConfig,
  unixRequest,
} from './helpers.ts';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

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
    return this.children.map((c) => ('textContent' in c ? c.textContent : '')).join('');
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
    if (k === 'disabled') this.disabled = true;
    this.attrs.set(k, v);
  }
  getAttribute(k: string) {
    return this.attrs.get(k) ?? null;
  }
  removeAttribute(k: string) {
    if (k === 'disabled') this.disabled = false;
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
    if (this.disabled) return;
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

function mountEnrollLaunchpad(opts: {
  sessionPayload: Record<string, unknown>;
  mintAutoRevokeOffsetMs?: number;
}) {
  const enrollJs = fs.readFileSync(path.join(REPO_ROOT, 'src', 'ui', 'enroll.js'), 'utf8');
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
  const copiedTexts: string[] = [];
  const launchedHrefs: string[] = [];
  const domListeners: Array<() => void> = [];
  const timers: Array<ReturnType<typeof setTimeout>> = [];
  let tickCallback: (() => void) | null = null;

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
      if (ms >= 2000) return 999;
      const h = setTimeout(fn, 0);
      timers.push(h);
      return h;
    },
    clearTimeout: () => {},
    setInterval: (fn: () => void) => {
      tickCallback = fn;
      return 888;
    },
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
      createElement: (tag: string) => {
        const node = new MiniNode(tag);
        if (tag.toLowerCase() === 'a') {
          const origClick = node.click.bind(node);
          node.click = async () => {
            const href = (node as unknown as { href?: string }).href ?? node.getAttribute('href');
            if (href) launchedHrefs.push(href);
            await origClick();
          };
        }
        return node;
      },
      createTextNode: (t: string) => ({ textContent: String(t) }),
      querySelector: () => null,
      execCommand: () => true,
    },
    fetch: async (reqPath: string, fetchOpts?: { method?: string; body?: string }) => {
      if (reqPath.endsWith('/mint-host')) {
        const parsedBody = JSON.parse(fetchOpts?.body ?? '{}') as Record<string, unknown>;
        mintCalls.push(parsedBody);
        const epId = String(parsedBody['endpointId'] ?? 'ep-public');
        const envId = String(parsedBody['envId'] ?? 'env-core');
        const urlMap: Record<string, { url: string; label: string; transportClass: string; purpose: string }> = {
          'ep-tailnet': {
            url: 'https://core-box.example.ts.net',
            label: 'Tailnet',
            transportClass: 'tailnet',
            purpose: 'control',
          },
          'ep-public': {
            url: 'https://core-box.public.example',
            label: 'Public HTTPS',
            transportClass: 'public-https',
            purpose: 'human',
          },
          'ep-lan': {
            url: 'https://core-box.lan.example',
            label: 'LAN HTTPS',
            transportClass: 'lan-https',
            purpose: 'human',
          },
          'ep-new-ts': {
            url: 'https://edge-box.example.ts.net',
            label: 'Tailnet',
            transportClass: 'tailnet',
            purpose: 'control',
          },
        };
        const meta = urlMap[epId] ?? urlMap['ep-public']!;
        const code = `t3p_code_${epId}`;
        const pairUrl = `${meta.url}/pair#token=${encodeURIComponent(code)}`;
        const routeObj = {
          endpointId: epId,
          label: meta.label,
          url: meta.url,
          transportClass: meta.transportClass,
          purpose: meta.purpose,
          priority: 20,
          pairUrl,
          deepLink: `t3code://pair?pairingUrl=${encodeURIComponent(pairUrl)}`,
          mobileDeepLink: `t3code://connections/new?pairingUrl=${encodeURIComponent(pairUrl)}&mode=direct`,
          mobileNitroDeepLink: `t3code://connections/new?pairingUrl=${encodeURIComponent(pairUrl)}&mode=direct`,
        };
        const offsetMs = opts.mintAutoRevokeOffsetMs ?? 120_000;
        const expIso = new Date(Date.now() + offsetMs).toISOString();
        return {
          ok: true,
          status: 200,
          headers: new Headers(),
          text: async () =>
            JSON.stringify({
              sessionId: 'sess-reg-1',
              alreadyLinked: false,
              envId,
              endpointId: epId,
              intent: parsedBody['intent'],
              label: envId === 'env-new' ? 'edge-box' : 'core-box',
              pairingCode: code,
              pairingLinkId: `pl-${epId}`,
              expiresAt: expIso,
              autoRevokeAt: expIso,
              attempts: 1,
              maxAttempts: 3,
              route: routeObj,
              routes: [routeObj],
            }),
        };
      }
      return {
        ok: true,
        status: 200,
        headers: new Headers(),
        text: async () => JSON.stringify(opts.sessionPayload),
      };
    },
  };

  const windowObj = {
    location: {
      search: '?s=sess-reg-1',
      hash: '#t=secret_enroll_ticket_999',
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

  return {
    elementsById,
    storageMap,
    mintCalls,
    copiedTexts,
    launchedHrefs,
    async boot() {
      domListeners[0]!();
      await new Promise((r) => setTimeout(r, 20));
    },
    tick() {
      if (tickCallback) tickCallback();
    },
    cleanup() {
      for (const h of timers) clearTimeout(h);
    },
  };
}

function makeBaseSession(surface: 'desktop' | 'mobile' | 'browser') {
  const nowIso = new Date().toISOString();
  return {
    sessionId: 'sess-reg-1',
    device: { id: 'c1d2', label: `TestClient-${surface}-c1d2` },
    surface,
    scopeProfile: 'operate',
    mode: 'jit',
    expiresAt: new Date(Date.now() + 600_000).toISOString(),
    remainingSeconds: 600,
    revokedAt: null,
    bound: true,
    blastRadiusSummary: { warning: 'OPERATE profile', shellEquivalent: true },
    allPaired: false,
    allRoutesPaired: false,
    hosts: [
      {
        envId: 'env-core',
        label: 'core-box',
        trustTier: 'core',
        status: 'active',
        linkState: 'LINKED',
        desiredProfile: 'operate',
        linkedProfile: 'operate',
        attempts: 0,
        maxAttempts: 3,
        online: true,
        pairedRouteCount: 1,
        unpairedRouteCount: 2,
        totalRouteCount: 3,
        probe: {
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
          unpairedRouteCount: 2,
          totalRouteCount: 3,
          evidence: [],
        },
        routes: [
          {
            endpointId: 'ep-tailnet',
            label: 'Tailnet',
            url: 'https://core-box.example.ts.net',
            transportClass: 'tailnet',
            purpose: 'control',
            priority: 10,
            routeState: 'LINKED',
            paired: true,
            sessionId: 's-1',
            linkedAt: nowIso,
            lastSeenAt: nowIso,
            stale: false,
            revokedAt: null,
            attempts: 1,
            maxAttempts: 3,
          },
          {
            endpointId: 'ep-public',
            label: 'Public HTTPS',
            url: 'https://core-box.public.example',
            transportClass: 'public-https',
            purpose: 'human',
            priority: 20,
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
          {
            endpointId: 'ep-lan',
            label: 'LAN HTTPS',
            url: 'https://core-box.lan.example',
            transportClass: 'lan-https',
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
        envId: 'env-new',
        label: 'edge-box',
        trustTier: 'workstation',
        status: 'active',
        linkState: 'PENDING_SYNC',
        desiredProfile: 'operate',
        linkedProfile: null,
        attempts: 0,
        maxAttempts: 3,
        online: true,
        pairedRouteCount: 0,
        unpairedRouteCount: 1,
        totalRouteCount: 1,
        probe: {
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
          unpairedRouteCount: 1,
          totalRouteCount: 1,
          evidence: [],
        },
        routes: [
          {
            endpointId: 'ep-new-ts',
            label: 'Tailnet',
            url: 'https://edge-box.example.ts.net',
            transportClass: 'tailnet',
            purpose: 'control',
            priority: 10,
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
    ],
  };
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
    meshEnabled: true,
    status: 'active',
    serverVersion: '0.1.17',
    orchestrationProto: 2,
    dpopThumbprint: kp.jkt,
    dpopSessionId: `hub-sid-${opts.id}`,
    dpopPrivateJwk: kp.privateJwk as unknown as Record<string, unknown>,
    dpopAccessToken: 'eyJzaWQiOiJodWItc2lkIn0.sig',
    dpopTokenExpiresAt: future,
    dpopWindowExpiresAt: windowFuture,
    online: true,
    lastSeenAt: new Date().toISOString(),
  });
}

describe('Launchpad Add Route fallback & mode switch regressions', () => {
  it('1. Desktop launchpad: Add Route suppresses t3code:// deeplinks, copies single-paste pairUrl, and cleanly toggles with New Environment', async () => {
    const vmEnv = mountEnrollLaunchpad({ sessionPayload: makeBaseSession('desktop') });
    try {
      await vmEnv.boot();
      const queue = vmEnv.elementsById.get('host-queue-list')!;

      const coreCard = queue.findAll((n) => n.getAttribute('data-env-id') === 'env-core')[0]!;
      const newCard = queue.findAll((n) => n.getAttribute('data-env-id') === 'env-new')[0]!;
      assert.ok(coreCard && newCard);

      // Linked host defaults to Add Route; net-new host defaults to New Environment
      const coreAddPill = coreCard.findAll((n) => n.getAttribute('data-mode-value') === 'add-route')[0]!;
      const coreNewPill = coreCard.findAll((n) => n.getAttribute('data-mode-value') === 'new-environment')[0]!;
      assert.equal(coreAddPill.getAttribute('aria-pressed'), 'true');
      assert.equal(coreNewPill.getAttribute('aria-pressed'), 'false');

      const newNewPill = newCard.findAll((n) => n.getAttribute('data-mode-value') === 'new-environment')[0]!;
      assert.equal(newNewPill.getAttribute('aria-pressed'), 'true');

      // Mint Add Route for ep-public on already-saved desktop host
      const addPublicBtn = coreCard.findAll(
        (n) => n.getAttribute('data-pair-endpoint-id') === 'ep-public',
      )[0]!;
      assert.equal(addPublicBtn.textContent, 'Add Route');
      assert.equal(addPublicBtn.getAttribute('data-pair-intent'), 'add-route');

      await addPublicBtn.click();
      await new Promise((r) => setTimeout(r, 20));

      assert.deepEqual(vmEnv.mintCalls[0], {
        envId: 'env-core',
        endpointId: 'ep-public',
        intent: 'add-route',
      });

      let panel = queue
        .findAll((n) => n.getAttribute('data-minted-route') === 'env-core:ep-public')[0]!;
      assert.ok(panel);
      assert.equal(panel.getAttribute('data-panel-mode'), 'add-route');

      // MUST NOT render any t3code:// deep link or misleading Open in T3 / Open in Browser CTA
      const addRouteAnchors = panel.findAll((n) => n.tagName === 'A');
      assert.equal(
        addRouteAnchors.length,
        0,
        'Desktop Add Route panel must not render t3code:// or browser anchors',
      );
      assert.equal(panel.textContent.includes('Open in T3'), false);
      assert.match(
        panel.textContent,
        /Settings → Environments → core-box → Routes → Add route/,
      );
      assert.match(panel.textContent, /paste the Pairing Link into Host/i);

      // Hero button copies the exact single-paste HTTPS pairing URL
      const heroCopyBtn = panel.findAll(
        (n) => n.tagName === 'BUTTON' && n.getAttribute('data-add-route-action') === 'copy-pairing-link',
      )[0]!;
      assert.ok(heroCopyBtn);
      await heroCopyBtn.click();
      assert.equal(
        vmEnv.copiedTexts.at(-1),
        'https://core-box.public.example/pair#token=t3p_code_ep-public',
      );

      // Separate Host/Address and Pairing Code copy buttons work too
      const copyAddrBtn = panel.findAll(
        (n) => n.tagName === 'BUTTON' && n.textContent.includes('Copy Address'),
      )[0]!;
      await copyAddrBtn.click();
      assert.equal(vmEnv.copiedTexts.at(-1), 'https://core-box.public.example');

      const copyCodeBtn = panel.findAll(
        (n) => n.tagName === 'BUTTON' && n.textContent.includes('Copy Code'),
      )[0]!;
      await copyCodeBtn.click();
      assert.equal(vmEnv.copiedTexts.at(-1), 't3p_code_ep-public');

      // Mode switch: Add Route -> New Environment restores desktop t3code://pair deep link
      // AND updates un-minted route buttons (ep-lan) from Add Route -> Pair Route
      const toggleToNewBtn = queue
        .findAll((n) => n.getAttribute('data-env-id') === 'env-core')[0]!
        .findAll((n) => n.getAttribute('data-mode-value') === 'new-environment')[0]!;
      await toggleToNewBtn.click();

      const coreCardNewMode = queue.findAll((n) => n.getAttribute('data-env-id') === 'env-core')[0]!;
      const lanBtnInNewMode = coreCardNewMode.findAll(
        (n) => n.getAttribute('data-pair-endpoint-id') === 'ep-lan',
      )[0]!;
      assert.equal(lanBtnInNewMode.textContent, 'Pair Route');
      assert.equal(lanBtnInNewMode.getAttribute('data-pair-intent'), 'pair');

      panel = coreCardNewMode.findAll(
        (n) => n.getAttribute('data-minted-route') === 'env-core:ep-public',
      )[0]!;
      assert.equal(panel.getAttribute('data-panel-mode'), 'new-environment');
      const desktopDeepLinkAnchor = panel.findAll(
        (n) => n.tagName === 'A' && (n.getAttribute('href') ?? '').startsWith('t3code://pair?pairingUrl='),
      )[0]!;
      assert.ok(desktopDeepLinkAnchor, 'New Environment mode must render desktop t3code://pair link');
      assert.equal(desktopDeepLinkAnchor.textContent, 'Open in T3');
      assert.equal(
        desktopDeepLinkAnchor.getAttribute('href'),
        `t3code://pair?pairingUrl=${encodeURIComponent('https://core-box.public.example/pair#token=t3p_code_ep-public')}`,
      );

      // Clicking Mint Fresh Code after toggling Add Route -> New Environment must recompute
      // intent from the active mode ('pair') instead of reusing stale minted.intent ('add-route')
      const mintFreshBtn = panel.findAll(
        (n) => n.tagName === 'BUTTON' && n.textContent === 'Mint Fresh Code',
      )[0]!;
      assert.ok(mintFreshBtn, 'New Environment panel must render Mint Fresh Code button');
      await mintFreshBtn.click();
      await new Promise((r) => setTimeout(r, 20));
      assert.deepEqual(vmEnv.mintCalls[1], {
        envId: 'env-core',
        endpointId: 'ep-public',
        intent: 'pair',
      });
      assert.match(
        vmEnv.elementsById.get('enroll-live-region')!.textContent,
        /^Pairing code ready for core-box/,
      );

      // Mode switch back: New Environment -> Add Route removes t3code:// links immediately
      const toggleToAddBtn = queue
        .findAll((n) => n.getAttribute('data-env-id') === 'env-core')[0]!
        .findAll((n) => n.getAttribute('data-mode-value') === 'add-route')[0]!;
      await toggleToAddBtn.click();

      panel = queue
        .findAll((n) => n.getAttribute('data-minted-route') === 'env-core:ep-public')[0]!;
      assert.equal(panel.getAttribute('data-panel-mode'), 'add-route');
      assert.equal(
        panel.findAll((n) => n.tagName === 'A' && (n.getAttribute('href') ?? '').startsWith('t3code:')).length,
        0,
      );

      // Net-new host (edge-box) starts in New Environment mode with Open in T3 deep link
      const pairNewBtn = queue
        .findAll((n) => n.getAttribute('data-env-id') === 'env-new')[0]!
        .findAll((n) => n.getAttribute('data-pair-endpoint-id') === 'ep-new-ts')[0]!;
      assert.equal(pairNewBtn.textContent, 'Pair Route');
      await pairNewBtn.click();
      await new Promise((r) => setTimeout(r, 20));

      const newPanel = queue.findAll(
        (n) => n.getAttribute('data-minted-route') === 'env-new:ep-new-ts',
      )[0]!;
      assert.equal(newPanel.getAttribute('data-panel-mode'), 'new-environment');
      assert.equal(
        newPanel.findAll((n) => n.tagName === 'A' && (n.getAttribute('href') ?? '').startsWith('t3code://pair?')).length,
        1,
      );

      // Verify zero secrets ever stored in localStorage
      const allStored = [...vmEnv.storageMap.values()].join('\n');
      assert.equal(allStored.includes('secret_enroll_ticket_999'), false);
      assert.equal(allStored.includes('t3p_code_'), false);
      assert.equal(allStored.includes('#token='), false);
    } finally {
      vmEnv.cleanup();
    }
  });

  it('2. Mobile, Browser, and expired Add Route panels keep honest guidance, zero broken deeplinks, and clean mode switching', async () => {
    // 2a. Mobile surface: Add Route -> New Environment switch restores mobile deeplink + copy
    const mobileEnv = mountEnrollLaunchpad({ sessionPayload: makeBaseSession('mobile') });
    try {
      await mobileEnv.boot();
      const queue = mobileEnv.elementsById.get('host-queue-list')!;
      const addPublicBtn = queue
        .findAll((n) => n.getAttribute('data-env-id') === 'env-core')[0]!
        .findAll((n) => n.getAttribute('data-pair-endpoint-id') === 'ep-public')[0]!;
      await addPublicBtn.click();
      await new Promise((r) => setTimeout(r, 20));

      let panel = queue.findAll(
        (n) => n.getAttribute('data-minted-route') === 'env-core:ep-public',
      )[0]!;
      assert.equal(panel.getAttribute('data-panel-mode'), 'add-route');
      assert.equal(panel.findAll((n) => n.tagName === 'A').length, 0);
      assert.match(panel.textContent, /T3 Mobile does not support Add Route deep links/);
      assert.match(panel.textContent, /paste the Pairing Link into Address/i);

      // Switch to New Environment -> Copy Link & Open T3 (t3code://connections/new) appears
      const newEnvPill = queue
        .findAll((n) => n.getAttribute('data-env-id') === 'env-core')[0]!
        .findAll((n) => n.getAttribute('data-mode-value') === 'new-environment')[0]!;
      await newEnvPill.click();

      panel = queue.findAll(
        (n) => n.getAttribute('data-minted-route') === 'env-core:ep-public',
      )[0]!;
      assert.equal(panel.getAttribute('data-panel-mode'), 'new-environment');
      const mobileLaunchLink = panel.findAll(
        (n) =>
          n.tagName === 'A' &&
          (n.getAttribute('href') ?? '').startsWith('t3code://connections/new?pairingUrl='),
      )[0]!;
      assert.ok(mobileLaunchLink, 'Mobile New Environment mode must render t3code://connections/new link');
      assert.equal(mobileLaunchLink.textContent, 'Copy Link & Open T3');
      await mobileLaunchLink.click();
      assert.equal(
        mobileEnv.copiedTexts.at(-1),
        'https://core-box.public.example/pair#token=t3p_code_ep-public',
      );
      assert.equal(
        mobileEnv.launchedHrefs.at(-1),
        `t3code://connections/new?pairingUrl=${encodeURIComponent('https://core-box.public.example/pair#token=t3p_code_ep-public')}&mode=direct`,
      );
    } finally {
      mobileEnv.cleanup();
    }

    // 2b. Browser surface: Add Route allows https:// Open in Browser fallback + Copy Pairing Link, never t3code://
    const browserEnv = mountEnrollLaunchpad({ sessionPayload: makeBaseSession('browser') });
    try {
      await browserEnv.boot();
      const queue = browserEnv.elementsById.get('host-queue-list')!;
      const addPublicBtn = queue
        .findAll((n) => n.getAttribute('data-env-id') === 'env-core')[0]!
        .findAll((n) => n.getAttribute('data-pair-endpoint-id') === 'ep-public')[0]!;
      await addPublicBtn.click();
      await new Promise((r) => setTimeout(r, 20));

      const panel = queue.findAll(
        (n) => n.getAttribute('data-minted-route') === 'env-core:ep-public',
      )[0]!;
      assert.equal(panel.getAttribute('data-panel-mode'), 'add-route');
      assert.equal(
        panel.findAll((n) => n.tagName === 'A' && (n.getAttribute('href') ?? '').startsWith('t3code:')).length,
        0,
      );
      const browserOpenLink = panel.findAll(
        (n) =>
          n.tagName === 'A' &&
          n.getAttribute('href') === 'https://core-box.public.example/pair#token=t3p_code_ep-public',
      )[0]!;
      assert.ok(browserOpenLink, 'Browser Add Route mode must keep HTTPS Open in Browser fallback');
      assert.equal(browserOpenLink.textContent, 'Open in Browser');
    } finally {
      browserEnv.cleanup();
    }

    // 2c. Expired Add Route code disables copy buttons and offers Mint Fresh Code
    const expiredEnv = mountEnrollLaunchpad({
      sessionPayload: makeBaseSession('desktop'),
      mintAutoRevokeOffsetMs: -5_000,
    });
    try {
      await expiredEnv.boot();
      const queue = expiredEnv.elementsById.get('host-queue-list')!;
      const addPublicBtn = queue
        .findAll((n) => n.getAttribute('data-env-id') === 'env-core')[0]!
        .findAll((n) => n.getAttribute('data-pair-endpoint-id') === 'ep-public')[0]!;
      await addPublicBtn.click();
      await new Promise((r) => setTimeout(r, 20));
      expiredEnv.tick();

      const panel = queue.findAll(
        (n) => n.getAttribute('data-minted-route') === 'env-core:ep-public',
      )[0]!;
      assert.match(panel.textContent, /Code Expired/);
      assert.match(panel.textContent, /Mint Fresh Code/);
      assert.equal(panel.findAll((n) => n.tagName === 'A').length, 0);
    } finally {
      expiredEnv.cleanup();
    }
  });

  it('3. Desktop Sync Missing + Launch-All /claim skips already-saved multi-route host into alreadyLinked and mints only net-new hosts', async () => {
    const tmpDir = makeTempDir('t3-hub-add-route-claim-');
    const adminSock = path.join(tmpDir, 'admin.sock');
    const desktopIp = '100.64.0.22';
    const config = makeTestConfig(tmpDir, {
      ownerLogin: 'owner@example.com',
      adminSocketPath: adminSock,
    });

    const liveSessionsByUrl = new Map<string, Array<Record<string, unknown>>>();
    const activePairingLinksByUrl = new Map<string, Array<Record<string, unknown>>>();
    let seq = 0;

    const fakeT3Client = {
      async getAuthAccessSnapshot(baseUrl: string): Promise<AuthAccessSnapshot> {
        return {
          clientSessions: liveSessionsByUrl.get(baseUrl) ?? [],
          pairingLinks: activePairingLinksByUrl.get(baseUrl) ?? [],
          connectDevices: [],
        };
      },
      async createPairingToken(baseUrl: string, _auth: unknown, body: { label?: string }) {
        seq += 1;
        const id = `pl-${seq}`;
        const list = activePairingLinksByUrl.get(baseUrl) ?? [];
        list.push({ id, label: body.label });
        activePairingLinksByUrl.set(baseUrl, list);
        return {
          id,
          credential: `t3p_claim_${seq}`,
          label: body.label,
          expiresAt: new Date(Date.now() + 120_000).toISOString(),
        };
      },
      async revokePairingLink(baseUrl: string, _auth: unknown, pairingLinkId: string) {
        const list = (activePairingLinksByUrl.get(baseUrl) ?? []).filter(
          (p) => p['id'] !== pairingLinkId,
        );
        activePairingLinksByUrl.set(baseUrl, list);
        return { revoked: true };
      },
      async revokeSession() {},
    } as unknown as T3Client;

    const whois = makeMockWhoIs({
      [desktopIp]: {
        peerIp: desktopIp,
        nodeStableId: 'node-desktop-1',
        nodeName: 'win-desktop.example.ts.net',
        nodeTags: [],
        userLogin: config.ownerLogin,
        capMap: { [config.adminCapability!]: [{}] },
      },
    });

    const server = new HubServer({
      config,
      whois,
      t3Client: fakeT3Client,
    });

    try {
      const sock = await server.listenUnix(config.socketPath);
      await server.listenAdminUnix(adminSock);

      const coreBox = await seedEnv(server.db, {
        id: 'env-core-box',
        label: 'core-box',
        primaryUrl: 'https://core-box.example.ts.net',
        trustTier: 'core',
      });
      const corePublicEp = server.db.insertEnvironmentEndpoint({
        envId: coreBox.id,
        url: 'https://core-box.public.example',
        label: 'Public HTTPS',
        transportClass: 'public-https',
        purpose: 'human',
        priority: 30,
        approvalStatus: 'approved',
      });
      const edgeBox = await seedEnv(server.db, {
        id: 'env-edge-box',
        label: 'edge-box',
        primaryUrl: 'https://edge-box.example.ts.net',
        trustTier: 'workstation',
      });

      // Register desktop device already paired to core-box route 1 (Tailnet), missing route 2 & edge-box
      const device = server.db.upsertDevice({
        id: 'd3a4',
        label: 'Workstation-d3a4',
        surface: 'desktop',
        defaultProfile: 'operate',
        policyPreset: 'manual',
        fanoutMode: 'manual',
      });
      const coreTailnetEp = server.db
        .listEnvironmentEndpoints(coreBox.id)
        .find((e) => e.transport_class === 'tailnet')!;
      const nowIso = new Date().toISOString();
      server.db.upsertDeviceEnvLink({
        deviceId: device.id,
        envId: coreBox.id,
        desiredProfile: 'operate',
        linkedProfile: 'operate',
        state: 'LINKED',
        approvalStatus: 'approved',
        updatedAt: nowIso,
      });
      server.db.upsertDeviceRouteLink({
        deviceId: device.id,
        envId: coreBox.id,
        endpointId: coreTailnetEp.id,
        state: 'LINKED',
        sessionId: 'sess-core-ts-1',
        linkedAt: nowIso,
        lastSeenAt: nowIso,
        updatedAt: nowIso,
      });
      liveSessionsByUrl.set(coreBox.primary_url, [
        {
          sessionId: 'sess-core-ts-1',
          subject: 'human',
          method: 'one-time-token',
          client: { label: 'Workstation [tailnet]-d3a4', deviceType: 'desktop' },
          connected: true,
          issuedAt: nowIso,
          lastConnectedAt: nowIso,
          expiresAt: new Date(Date.now() + 86_400_000).toISOString(),
        },
      ]);
      liveSessionsByUrl.set(edgeBox.primary_url, []);

      // Create Desktop Sync Missing session targeting both core-box (partial) and edge-box (new)
      const createRes = await unixRequest(adminSock, {
        method: 'POST',
        path: '/hub/api/v1/onboard/sessions',
        body: {
          deviceId: device.id,
          surface: 'desktop',
          scopeProfile: 'operate',
          policyPreset: 'manual',
          fanoutMode: 'manual',
          environmentIds: [coreBox.id, edgeBox.id],
        },
      });
      assert.equal(createRes.status, 201);
      const { sessionId, ticket } = parseEnrollUrl(String(createRes.json?.['enrollUrl']));

      // Desktop Launch-All calls /claim -> MUST mint only edge-box and classify core-box as alreadyLinked
      const claimRes = await unixRequest(sock, {
        method: 'POST',
        path: `/hub/api/v1/onboard/sessions/${encodeURIComponent(sessionId)}/claim`,
        headers: {
          'x-forwarded-for': desktopIp,
          'x-t3-hub-enroll-ticket': ticket,
        },
        body: {},
      });
      assert.equal(claimRes.status, 200);
      const minted = claimRes.json?.['minted'] as Array<{ envId: string }>;
      const alreadyLinked = claimRes.json?.['alreadyLinked'] as Array<{ envId: string; label: string }>;
      assert.deepEqual(
        minted.map((m) => m.envId),
        [edgeBox.id],
        'Desktop Launch-All /claim must never mint t3code://pair links for already-linked hosts',
      );
      assert.deepEqual(alreadyLinked, [{ envId: coreBox.id, label: 'core-box' }]);

      // Launchpad Add Route per-route JIT mint for core-box Public HTTPS still succeeds cleanly
      const mintRouteRes = await unixRequest(sock, {
        method: 'POST',
        path: `/hub/api/v1/onboard/sessions/${encodeURIComponent(sessionId)}/mint-host`,
        headers: {
          'x-forwarded-for': desktopIp,
          'x-t3-hub-enroll-ticket': ticket,
        },
        body: {
          envId: coreBox.id,
          endpointId: corePublicEp.id,
          intent: 'add-route',
        },
      });
      assert.equal(mintRouteRes.status, 200);
      assert.equal(mintRouteRes.json?.['intent'], 'add-route');
      const route = mintRouteRes.json?.['route'] as { url: string; pairUrl: string };
      assert.equal(route.url, 'https://core-box.public.example');
      assert.match(route.pairUrl, /^https:\/\/core-box\.public\.example\/pair#token=t3p_claim_/);
    } finally {
      await server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('4. Admin UI (app.js) surfaces alreadyLinked Desktop Launch-All guidance and legacy QR Add Route copy flow', () => {
    const appJs = fs.readFileSync(path.join(REPO_ROOT, 'src', 'ui', 'app.js'), 'utf8');
    assert.match(
      appJs,
      /enroll-desktop-add-route-notice/,
      'app.js must warn when desktop Sync Missing sessions include already-saved hosts needing backup routes',
    );
    assert.match(
      appJs,
      /claimJson\.alreadyLinked/,
      'Desktop Launch-All must read and display claimJson.alreadyLinked instead of dropping it silently',
    );
    assert.match(
      appJs,
      /Add Route via Launchpad/,
      'Desktop Launch-All must direct already-linked hosts to the Launchpad Add Route copy flow',
    );
    assert.match(
      appJs,
      /Settings → Environments → Routes → Add route/,
      'app.js must cite the exact T3 Settings Add route navigation path',
    );
  });
});
