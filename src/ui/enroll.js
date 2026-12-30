(() => {
  'use strict';

  // ---- Immediate URL fragment scrub BEFORE any network request ----
  const searchParams = new URLSearchParams(window.location.search);
  const sessionId = (searchParams.get('s') || '').trim();
  const rawHash = window.location.hash || '';
  const hashParams = new URLSearchParams(rawHash.startsWith('#') ? rawHash.slice(1) : rawHash);
  const enrollTicket = (hashParams.get('t') || '').trim();

  if (window.location.hash) {
    window.history.replaceState(null, '', window.location.pathname + window.location.search);
  }

  // Non-secret local browser hint store (ZERO tokens/tickets/codes stored!)
  const BROWSER_HINT_STORAGE_KEY = 't3hub_enroll_route_hints_v1';
  const BROWSER_HINT_MAX_AGE_MS = 30 * 24 * 60 * 60 * 1000;

  function loadBrowserHints() {
    try {
      const raw = window.localStorage.getItem(BROWSER_HINT_STORAGE_KEY);
      if (!raw) return {};
      const parsed = JSON.parse(raw);
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return {};
      return parsed;
    } catch {
      return {};
    }
  }

  function recordBrowserRouteHint(envId, envLabel, route, eventKind) {
    if (!envId || !route || !route.endpointId) return;
    try {
      const hints = loadBrowserHints();
      const nowIso = new Date().toISOString();
      const entry =
        hints[envId] && typeof hints[envId] === 'object'
          ? hints[envId]
          : { envLabel: envLabel || envId, updatedAt: nowIso, routes: {} };
      entry.envLabel = envLabel || entry.envLabel || envId;
      entry.updatedAt = nowIso;
      if (!entry.routes || typeof entry.routes !== 'object') entry.routes = {};
      const prevRoute =
        entry.routes[route.endpointId] && typeof entry.routes[route.endpointId] === 'object'
          ? entry.routes[route.endpointId]
          : {};
      entry.routes[route.endpointId] = {
        label: route.label || null,
        transportClass: route.transportClass || 'tailnet',
        url: route.url || '',
        openedAt: eventKind === 'opened' ? nowIso : prevRoute.openedAt || null,
        pairedAt: eventKind === 'paired' ? nowIso : prevRoute.pairedAt || null,
      };
      hints[envId] = entry;
      // Prune stale hints > 30d
      const cutoff = Date.now() - BROWSER_HINT_MAX_AGE_MS;
      for (const [k, v] of Object.entries(hints)) {
        const ts = v && typeof v.updatedAt === 'string' ? Date.parse(v.updatedAt) : NaN;
        if (Number.isNaN(ts) || ts < cutoff) delete hints[k];
      }
      window.localStorage.setItem(BROWSER_HINT_STORAGE_KEY, JSON.stringify(hints));
    } catch {
      // Private browsing / storage quota disabled: ignore safely
    }
  }

  function getBrowserHintForEnv(envId) {
    const hints = loadBrowserHints();
    const entry = hints[envId];
    if (!entry || typeof entry !== 'object') return null;
    const ts = typeof entry.updatedAt === 'string' ? Date.parse(entry.updatedAt) : NaN;
    if (Number.isNaN(ts) || Date.now() - ts > BROWSER_HINT_MAX_AGE_MS) return null;
    return entry;
  }

  const state = {
    session: null,
    // Keyed by `${envId}:${endpointId}` so multiple routes per host never clobber one another
    mintedByRouteKey: new Map(),
    activeMintedRouteKeyByEnvId: new Map(),
    expiredMintedRouteKeys: new Set(),
    mintingRouteKey: null,
    modeOverrideByEnvId: new Map(), // 'new-environment' | 'add-route'
    skippedEnvIds: new Set(),
    copiedKey: null,
    copiedTimer: null,
    errorByEnvId: new Map(),
    previousPairedRouteKeys: new Set(),
    previousLinkedEnvIds: new Set(),
    pollTimer: null,
    pollInFlight: false,
    pollPaused: false,
    tickTimer: null,
    sessionExpired: false,
    lastRenderSignature: '',
    stopped: false,
  };

  function $(id) {
    return document.getElementById(id);
  }

  function routeKey(envId, endpointId) {
    return `${envId}:${endpointId}`;
  }

  function isSafeExternalHref(rawUrl, allowT3Code) {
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

  function launchSafeExternalHref(rawUrl, allowT3Code) {
    if (!isSafeExternalHref(rawUrl, allowT3Code)) return false;
    const anchor = document.createElement('a');
    anchor.href = rawUrl;
    anchor.rel = 'noopener noreferrer';
    anchor.click();
    return true;
  }

  function markCopied(key, announcement) {
    state.copiedKey = key;
    if (state.copiedTimer) clearTimeout(state.copiedTimer);
    state.copiedTimer = setTimeout(() => {
      state.copiedKey = null;
      state.copiedTimer = null;
      if (!state.stopped) render(true);
    }, 2500);
    announce(announcement);
    render(true);
  }

  async function copyTextWithFallback(text) {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      try {
        await navigator.clipboard.writeText(text);
        return true;
      } catch {
        // Fallback below
      }
    }
    try {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.setAttribute('readonly', '');
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      const ok = document.execCommand('copy');
      ta.remove();
      return Boolean(ok);
    } catch {
      return false;
    }
  }

  function el(tag, attrs, children) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v === null || v === undefined || v === false) continue;
        if (k === 'text') {
          node.textContent = String(v);
        } else if (k === 'class') {
          node.className = String(v);
        } else if (k.startsWith('on') && typeof v === 'function') {
          node.addEventListener(k.slice(2), v);
        } else if (v === true) {
          node.setAttribute(k, '');
        } else {
          node.setAttribute(k, String(v));
        }
      }
    }
    if (children !== undefined && children !== null) {
      const list = Array.isArray(children) ? children : [children];
      for (const child of list) {
        if (child === null || child === undefined || child === false) continue;
        if (typeof child === 'string' || typeof child === 'number') {
          node.appendChild(document.createTextNode(String(child)));
        } else {
          node.appendChild(child);
        }
      }
    }
    return node;
  }

  function announce(msg) {
    const region = $('enroll-live-region');
    if (region) {
      region.textContent = '';
      region.textContent = msg;
    }
  }

  function formatMmSs(totalSeconds) {
    const clamped = Math.max(0, Math.floor(totalSeconds));
    const m = Math.floor(clamped / 60);
    const s = clamped % 60;
    return `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
  }

  function formatRelativeTimestamp(iso) {
    if (!iso || typeof iso !== 'string') return 'unknown time';
    const ms = Date.parse(iso);
    if (Number.isNaN(ms)) return 'unknown time';
    const diffSec = Math.max(0, Math.floor((Date.now() - ms) / 1000));
    if (diffSec < 45) return 'just now';
    if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
    if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
    const days = Math.floor(diffSec / 86400);
    const dateLabel = new Date(ms).toISOString().slice(0, 16).replace('T', ' ') + ' UTC';
    return `${days}d ago (${dateLabel})`;
  }

  function routeDisplayName(rt) {
    if (!rt) return 'Route';
    if (rt.label && rt.label.trim()) return `${rt.label.trim()} (${rt.transportClass})`;
    if (rt.transportClass === 'tailnet') return 'Tailnet';
    if (rt.transportClass === 'lan-https') return 'LAN HTTPS';
    if (rt.transportClass === 'public-https') return 'Public HTTPS';
    if (rt.transportClass === 't3-relay') return 'T3 Relay';
    return rt.transportClass || 'Route';
  }

  function showError(title, message) {
    state.stopped = true;
    stopTimers();
    $('enroll-loading').classList.add('hidden');
    $('enroll-workspace').classList.add('hidden');
    $('enroll-error').classList.remove('hidden');
    $('enroll-error-title').textContent = title;
    $('enroll-error-message').textContent = message;
    announce(`${title}: ${message}`);
  }

  function stopTimers() {
    if (state.pollTimer) {
      clearTimeout(state.pollTimer);
      state.pollTimer = null;
    }
    if (state.tickTimer) {
      clearInterval(state.tickTimer);
      state.tickTimer = null;
    }
    if (state.copiedTimer) {
      clearTimeout(state.copiedTimer);
      state.copiedTimer = null;
    }
  }

  function scheduleNextPoll(delayMs = 3000) {
    if (state.stopped || state.pollPaused) return;
    if (state.pollTimer) {
      clearTimeout(state.pollTimer);
      state.pollTimer = null;
    }
    state.pollTimer = setTimeout(() => {
      state.pollTimer = null;
      void pollSession();
    }, Math.max(500, delayMs));
  }

  function resumePollingIfPaused() {
    if (state.stopped || state.sessionExpired) return;
    if (state.pollPaused) {
      state.pollPaused = false;
      const ind = $('poll-indicator');
      if (ind) ind.textContent = 'Live sync · 3s';
      scheduleNextPoll(1200);
    }
  }

  function parseRetryAfterSeconds(headerValue) {
    if (!headerValue) return null;
    const trimmed = String(headerValue).trim();
    if (/^\d+$/.test(trimmed)) {
      return Math.max(1, Math.min(120, Number.parseInt(trimmed, 10)));
    }
    const parsedDate = Date.parse(trimmed);
    if (!Number.isNaN(parsedDate)) {
      const diffSec = Math.ceil((parsedDate - Date.now()) / 1000);
      return Math.max(1, Math.min(120, diffSec));
    }
    return null;
  }

  async function enrollApi(path, opts) {
    const method = (opts && opts.method) || 'GET';
    const headers = {
      'X-T3-Hub-Enroll-Ticket': enrollTicket,
    };
    let body;
    if (opts && opts.body !== undefined) {
      headers['Content-Type'] = 'application/json';
      body = JSON.stringify(opts.body);
    }
    const res = await fetch(path, {
      method,
      headers,
      body,
      credentials: 'omit',
      referrerPolicy: 'no-referrer',
    });
    const text = await res.text();
    let json = null;
    try {
      json = text ? JSON.parse(text) : null;
    } catch {
      json = null;
    }
    if (!res.ok) {
      const err = new Error(
        (json && (json.message || json.error)) || `Request failed (HTTP ${res.status})`,
      );
      err.status = res.status;
      err.code = (json && json.error) || `http_${res.status}`;
      err.retryAfterSeconds =
        parseRetryAfterSeconds(res.headers.get('retry-after')) ||
        (json && typeof json.retryAfter === 'number' ? json.retryAfter : null);
      throw err;
    }
    return json;
  }

  function tierBadgeClass(tier) {
    if (tier === 'core') return 'badge badge-danger';
    if (tier === 'workstation') return 'badge badge-info';
    if (tier === 'worker') return 'badge badge-warn';
    return 'badge badge-muted';
  }

  function getEffectiveRouteAttempts(host, route) {
    const rk = routeKey(host.envId, route.endpointId);
    const minted = state.mintedByRouteKey.get(rk) || null;
    const hostAttempts = Number(route.attempts) || 0;
    const mintedAttempts = minted && Number(minted.attempts) ? Number(minted.attempts) : 0;
    const maxAttempts =
      (minted && Number(minted.maxAttempts)) || Number(route.maxAttempts) || 3;
    return {
      attempts: Math.max(hostAttempts, mintedAttempts),
      maxAttempts,
    };
  }

  function getEffectiveExperienceMode(host) {
    const override = state.modeOverrideByEnvId.get(host.envId);
    if (override === 'add-route' || override === 'new-environment') return override;
    const probe = host.probe || null;
    if (
      host.linkState === 'LINKED' ||
      host.pairedRouteCount > 0 ||
      (probe && (probe.recommendedExperience === 'add_route' || probe.recommendedExperience === 'paired_all_routes'))
    ) {
      return 'add-route';
    }
    return 'new-environment';
  }

  function hostStatusBadge(host) {
    const probe = host.probe || null;
    if (host.linkState === 'PENDING_APPROVAL') {
      return el('span', { class: 'badge badge-warn', text: 'Awaiting Approval' });
    }
    if (host.linkState === 'OFFLINE_WAIT' || !host.online) {
      return el('span', { class: 'badge badge-muted', text: 'Offline' });
    }
    if (host.linkState === 'DENIED') {
      return el('span', { class: 'badge badge-danger', text: 'Denied' });
    }
    if (host.linkState === 'REVOKED') {
      return el('span', { class: 'badge badge-danger', text: 'Revoked' });
    }
    if (probe && probe.status === 'paired_stale') {
      return el('span', { class: 'badge badge-warn', text: 'Stale Evidence' });
    }
    if (probe && (probe.status === 'possible_same_node' || probe.status === 'possible_unattributed')) {
      return el('span', { class: 'badge badge-warn', text: 'Possible Match' });
    }
    if (host.linkState === 'LINKED') {
      if (host.unpairedRouteCount > 0) {
        return el('span', {
          class: 'badge badge-ok',
          text: `Paired · ${host.pairedRouteCount}/${host.totalRouteCount} routes`,
        });
      }
      return el('span', { class: 'badge badge-ok', text: 'Paired ✓' });
    }
    return el('span', { class: 'badge badge-info', text: 'New Environment' });
  }

  const FATAL_MINT_ERROR_CODES = new Set([
    'session_bound_to_other_node',
    'device_fanout_frozen',
    'session_or_device_revoked',
    'device_revoked',
    'enroll_session_revoked',
    'enroll_session_expired',
    'invalid_enroll_ticket',
  ]);

  async function mintRouteJit(host, route, explicitIntent) {
    if (state.mintingRouteKey || state.sessionExpired || state.stopped) return;
    if (!route || !route.endpointId) return;
    const rk = routeKey(host.envId, route.endpointId);
    const mode = getEffectiveExperienceMode(host);
    const intent =
      explicitIntent ||
      (route.paired ? 're-pair' : mode === 'add-route' ? 'add-route' : 'pair');

    state.mintingRouteKey = rk;
    state.errorByEnvId.delete(host.envId);
    state.skippedEnvIds.delete(host.envId);
    render(true);
    try {
      const res = await enrollApi(
        `/hub/api/v1/onboard/sessions/${encodeURIComponent(sessionId)}/mint-host`,
        {
          method: 'POST',
          body: {
            envId: host.envId,
            endpointId: route.endpointId,
            intent,
          },
        },
      );
      if (res.alreadyLinked) {
        state.mintedByRouteKey.delete(rk);
        state.expiredMintedRouteKeys.delete(rk);
        announce(`${host.label} is already paired.`);
        await pollSession();
      } else {
        state.expiredMintedRouteKeys.delete(rk);
        state.mintedByRouteKey.set(rk, {
          ...res,
          targetEndpointId: route.endpointId,
          intent,
          mintedAtMs: Date.now(),
        });
        state.activeMintedRouteKeyByEnvId.set(host.envId, rk);
        resumePollingIfPaused();
        announce(
          `${intent === 'add-route' ? 'Add-route' : intent === 're-pair' ? 'Re-pair' : 'Pairing'} code ready for ${host.label} (${routeDisplayName(route)}).`,
        );
      }
    } catch (err) {
      if (FATAL_MINT_ERROR_CODES.has(err.code) || err.status === 401) {
        showError('Enrollment session locked, frozen, or revoked', err.message);
        return;
      }
      state.errorByEnvId.set(host.envId, err.message);
      announce(`Could not mint pairing code for ${host.label}: ${err.message}`);
    } finally {
      state.mintingRouteKey = null;
      if (!state.stopped) {
        render(true);
      }
    }
  }

  function updateCountdowns() {
    if (!state.session) return;
    const nowMs = Date.now();
    const expMs = Date.parse(state.session.expiresAt);
    const remSec = Number.isNaN(expMs) ? 0 : Math.max(0, Math.floor((expMs - nowMs) / 1000));
    const pill = $('session-countdown');
    if (pill) {
      pill.classList.remove('hidden');
      pill.textContent = formatMmSs(remSec);
      pill.classList.toggle('countdown-low', remSec <= 60);
    }
    if (remSec <= 0 && !state.session.allRoutesPaired) {
      const hosts = Array.isArray(state.session.hosts) ? state.session.hosts : [];
      const pairedCount = hosts.filter((h) => h.linkState === 'LINKED').length;
      if (pairedCount > 0) {
        if (!state.sessionExpired) {
          state.sessionExpired = true;
          state.stopped = true;
          stopTimers();
          $('poll-indicator').textContent = 'Expired';
          announce(
            `Enrollment session expired with ${pairedCount} of ${hosts.length} host(s) paired.`,
          );
          render(true);
        }
        return;
      }
      showError(
        'Enrollment session expired',
        'This one-time enrollment link has expired. Generate a fresh QR code from t3-hub.',
      );
      return;
    }

    let expiryChanged = false;
    for (const [rk, minted] of state.mintedByRouteKey.entries()) {
      const timerNode = document.getElementById(`mint-timer-${rk}`);
      const autoExpMs = Date.parse(minted.autoRevokeAt || minted.expiresAt);
      const tokenRem = Number.isNaN(autoExpMs)
        ? 0
        : Math.max(0, Math.floor((autoExpMs - nowMs) / 1000));
      if (tokenRem <= 0 && !state.expiredMintedRouteKeys.has(rk)) {
        state.expiredMintedRouteKeys.add(rk);
        expiryChanged = true;
      }
      if (timerNode) {
        timerNode.textContent =
          tokenRem > 0 ? `Expires in ${formatMmSs(tokenRem)}` : 'Code expired · mint fresh code';
      }
    }
    if (expiryChanged) {
      render(true);
    }
  }

  function computeRenderSignature() {
    const sess = state.session;
    if (!sess) return '';
    const hosts = Array.isArray(sess.hosts) ? sess.hosts : [];
    return JSON.stringify({
      sessionId: sess.sessionId,
      surface: sess.surface,
      scopeProfile: sess.scopeProfile,
      allPaired: Boolean(sess.allPaired),
      allRoutesPaired: Boolean(sess.allRoutesPaired),
      sessionExpired: state.sessionExpired,
      mintingRouteKey: state.mintingRouteKey,
      copiedKey: state.copiedKey,
      hosts: hosts.map((h) => {
        const activeRk = state.activeMintedRouteKeyByEnvId.get(h.envId) || null;
        const activeMinted = activeRk ? state.mintedByRouteKey.get(activeRk) || null : null;
        const probe = h.probe || null;
        return {
          envId: h.envId,
          label: h.label,
          trustTier: h.trustTier,
          linkState: h.linkState,
          online: h.online,
          pairedRouteCount: h.pairedRouteCount,
          unpairedRouteCount: h.unpairedRouteCount,
          probeStatus: probe ? probe.status : null,
          probeRec: probe ? probe.recommendedExperience : null,
          probeLastSeen: probe ? probe.lastSeenAt : null,
          probeEvidenceCount: probe && Array.isArray(probe.evidence) ? probe.evidence.length : 0,
          mode: getEffectiveExperienceMode(h),
          skipped: state.skippedEnvIds.has(h.envId),
          activeRk,
          activeMintedId: activeMinted ? activeMinted.pairingLinkId : null,
          activeMintedExpired: activeRk ? state.expiredMintedRouteKeys.has(activeRk) : false,
          err: state.errorByEnvId.get(h.envId) || null,
          routes: (h.routes || []).map((r) => {
            const rk = routeKey(h.envId, r.endpointId);
            const m = state.mintedByRouteKey.get(rk) || null;
            return {
              endpointId: r.endpointId,
              routeState: r.routeState,
              paired: r.paired,
              stale: r.stale,
              lastSeenAt: r.lastSeenAt,
              attempts: r.attempts,
              mintedId: m ? m.pairingLinkId : null,
              mintedExpired: state.expiredMintedRouteKeys.has(rk),
            };
          }),
        };
      }),
    });
  }

  function renderProbeBanner(host, isHostBlocked) {
    const probe = host.probe || null;
    const browserHint = getBrowserHintForEnv(host.envId);
    if (!probe && !browserHint) return null;

    const status = probe ? probe.status : 'unverifiable';
    let tone = 'probe-info';
    let title = 'New environment — Pair';
    let detail = 'No active session observed for this device on this host.';
    const evidenceLines = [];

    if (probe && Array.isArray(probe.evidence)) {
      for (const item of probe.evidence.slice(0, 3)) {
        const tsText = item.observedAt ? formatRelativeTimestamp(item.observedAt) : 'no timestamp';
        const tag =
          item.confidence === 'verified'
            ? item.stale
              ? 'Verified · Stale'
              : 'Verified on host'
            : item.confidence === 'inferred'
              ? 'Inferred'
              : 'Unverified';
        evidenceLines.push(`${tag}: ${item.summary} · ${tsText}`);
      }
    }

    if (status === 'paired_live') {
      tone = 'probe-ok';
      const pairedLabels = (host.routes || [])
        .filter((r) => r.paired)
        .map((r) => routeDisplayName(r));
      const routeText =
        pairedLabels.length > 0 ? pairedLabels.join(', ') : 'active session (route unattributed)';
      const seenText = probe.lastSeenAt ? formatRelativeTimestamp(probe.lastSeenAt) : 'active now';
      title = `Already paired (${routeText}, last seen ${seenText})`;
      detail =
        host.unpairedRouteCount > 0
          ? `${host.unpairedRouteCount} backup route${host.unpairedRouteCount === 1 ? '' : 's'} still available. Choose Add Route below, Re-pair an existing route, or Skip.`
          : 'All approved routes are paired. You can Re-pair any route below or Skip.';
    } else if (status === 'paired_stale') {
      tone = 'probe-warn';
      const seenText = probe.lastSeenAt ? formatRelativeTimestamp(probe.lastSeenAt) : 'unknown time';
      title = `Previously paired — stale evidence (last seen ${seenText})`;
      detail =
        'Evidence is stale or the host was offline; T3 app state on this device may have changed. Verify in T3 before choosing Add Route vs New Environment.';
    } else if (status === 'possible_same_node') {
      tone = 'probe-warn';
      const seenText = probe.lastSeenAt ? formatRelativeTimestamp(probe.lastSeenAt) : 'unknown time';
      title = `Possible existing pairing on this Tailscale device (last seen ${seenText})`;
      detail =
        'Inferred from an earlier enrollment on this same Tailscale node. If this host is already in T3, switch to Add Route; otherwise pair as New Environment.';
    } else if (status === 'possible_unattributed') {
      tone = 'probe-warn';
      const seenText = probe.lastSeenAt ? formatRelativeTimestamp(probe.lastSeenAt) : 'unknown time';
      title = `Unverified ${state.session.surface} session seen on host (last seen ${seenText})`;
      detail =
        'Hub sees another session on this host but cannot prove it belongs to this device. Already connected in T3? Choose Add Route; otherwise choose New Environment.';
    } else if (status === 'not_paired') {
      tone = 'probe-info';
      const checkedText = probe.snapshotCheckedAt
        ? formatRelativeTimestamp(probe.snapshotCheckedAt)
        : 'just now';
      title = 'New environment — Pair';
      detail = `No active session observed on host (checked ${checkedText}). Pick your preferred route below.`;
      if (browserHint && browserHint.updatedAt) {
        evidenceLines.push(
          `Unverified browser hint: pairing link opened in this browser ${formatRelativeTimestamp(browserHint.updatedAt)}, but server currently shows no active session.`,
        );
      }
    } else {
      tone = 'probe-muted';
      title = 'Host status unverifiable';
      detail = 'Host is offline or unreachable right now; live session probe unavailable.';
    }

    const canSkip =
      !isHostBlocked &&
      (status === 'paired_live' ||
        status === 'paired_stale' ||
        status === 'possible_same_node' ||
        status === 'possible_unattributed');

    return el('div', { class: `probe-panel ${tone}`, 'data-probe-status': status }, [
      el('div', { class: 'probe-head' }, [
        el('div', { class: 'probe-title', text: title }),
        canSkip
          ? el('button', {
              type: 'button',
              class: 'btn btn-secondary btn-sm probe-skip-btn',
              'data-skip-env-id': host.envId,
              text: 'Skip',
              onclick: () => {
                state.skippedEnvIds.add(host.envId);
                announce(`Skipped ${host.label}. You can expand it anytime.`);
                render(true);
              },
            })
          : null,
      ]),
      el('p', { class: 'hint', text: detail }),
      evidenceLines.length > 0
        ? el(
            'ul',
            { class: 'probe-evidence-list' },
            evidenceLines.map((line) => el('li', { text: line })),
          )
        : null,
      el('p', {
        class: 'probe-footnote',
        text: 'Hub probes server-side sessions only; native T3 app storage cannot be read from the browser.',
      }),
    ]);
  }

  function renderMintedRoutePanel(sess, host, route, minted, effectiveMode) {
    const rk = routeKey(host.envId, route.endpointId);
    const isMintedExpired = state.expiredMintedRouteKeys.has(rk) || state.sessionExpired;
    const { attempts: effectiveAttempts, maxAttempts: effectiveMaxAttempts } =
      getEffectiveRouteAttempts(host, route);
    const activeRoute =
      (minted.route && minted.route.endpointId === route.endpointId ? minted.route : null) ||
      (Array.isArray(minted.routes)
        ? minted.routes.find((r) => r.endpointId === route.endpointId) || minted.routes[0]
        : null);
    if (!activeRoute) return null;

    const isMobileSurface = sess.surface === 'mobile';
    const isBrowserSurface = sess.surface === 'browser';
    const isAddRouteMode = effectiveMode === 'add-route';
    const rawPrimaryHref = isBrowserSurface
      ? activeRoute.pairUrl
      : isMobileSurface
        ? activeRoute.mobileDeepLink || activeRoute.mobileNitroDeepLink || activeRoute.deepLink
        : activeRoute.deepLink;
    const primarySafe = isSafeExternalHref(rawPrimaryHref, !isBrowserSurface);
    const browserSafe = isSafeExternalHref(activeRoute.pairUrl, false);

    const primaryText = isBrowserSurface
      ? 'Open in Browser'
      : isMobileSurface
        ? state.copiedKey === `${rk}:launch`
          ? 'Link Copied · Opening T3…'
          : 'Copy Link & Open T3'
        : 'Open in T3';

    const addRouteGuidanceText = isMobileSurface
      ? `T3 Mobile does not support Add Route deep links for saved environments. Open T3 → Settings → Environments → ${host.label} → Routes → Add route, then paste the Pairing Link into Address (fills both Address and Code).`
      : isBrowserSurface
        ? `In T3 Web, open Settings → Environments → ${host.label} → Routes → Add route and paste the Pairing Link into Host (fills both Host and Pairing code) — or open this route directly in a new tab.`
        : `T3 Desktop does not support Add Route deep links for saved environments. Open Settings → Environments → ${host.label} → Routes → Add route, then paste the Pairing Link into Host (fills both Host and Pairing code).`;

    const guidanceCallout = !isMintedExpired
      ? isAddRouteMode
        ? el('div', { class: 'mobile-pair-callout callout-add-route' }, [
            el('strong', {
              class: 'mobile-pair-callout-title',
              text: `Add Route to ${host.label} (Already in T3)`,
            }),
            el('p', {
              class: 'hint',
              text: addRouteGuidanceText,
            }),
            el('p', {
              class: 'hint',
              text: 'Not saved in T3 on this device? Switch to New Environment above for direct deep-link pairing.',
            }),
          ])
        : isMobileSurface
          ? el('div', { class: 'mobile-pair-callout' }, [
              el('strong', {
                class: 'mobile-pair-callout-title',
                text: 'New Environment · Stock T3 Mobile (Play Store / App Store)',
              }),
              el('p', {
                class: 'hint',
                text: 'T3 mobile store builds ignore deep-link prefill for security. Tap Copy Link & Open T3, then paste once into Address — T3 fills both Address and Code automatically.',
              }),
            ])
          : el('div', { class: 'mobile-pair-callout' }, [
              el('strong', {
                class: 'mobile-pair-callout-title',
                text: `New Environment · ${routeDisplayName(route)}`,
              }),
              el('p', {
                class: 'hint',
                text: isBrowserSurface
                  ? 'First time connecting this browser to this host. Open in Browser or copy the Pairing Link below to pair.'
                  : 'First time connecting this device to this host. Open in T3 or copy the Pairing Link below to pair.',
              }),
            ])
      : null;

    // In Add Route mode, stock T3 clients intentionally reject external t3code:// deep links
    // for already-saved environments. Offer one-tap copy of the full Pairing Link (which T3's
    // Settings → Environments → <host> → Routes → Add route form auto-splits into Host/Address + Code)
    // and never emit a broken t3code://pair or t3code://connections/new deeplink.
    const addRouteHeroNode = isAddRouteMode
      ? !isMintedExpired && browserSafe
        ? el('button', {
            type: 'button',
            class: 'btn btn-primary',
            'data-add-route-action': 'copy-pairing-link',
            text:
              state.copiedKey === `${rk}:addRoutePairUrl`
                ? 'Pairing Link Copied ✓'
                : 'Copy Pairing Link (Paste in Add Route)',
            onclick: async () => {
              const copied = await copyTextWithFallback(activeRoute.pairUrl);
              recordBrowserRouteHint(host.envId, host.label, activeRoute, 'opened');
              if (copied) {
                markCopied(
                  `${rk}:addRoutePairUrl`,
                  `Copied pairing link for ${host.label}. Paste into ${isMobileSurface ? 'Address' : 'Host'} under Settings → Environments → ${host.label} → Routes → Add route.`,
                );
              } else {
                announce('Clipboard copy unavailable; copy the Address and Pairing Code below manually.');
              }
            },
          })
        : el('button', {
            type: 'button',
            class: 'btn btn-primary',
            disabled: true,
            text: isMintedExpired ? 'Code Expired' : 'Unsafe Link Blocked',
          })
      : null;

    const addRouteBrowserOpenNode =
      isAddRouteMode && isBrowserSurface
        ? !isMintedExpired && browserSafe
          ? el('a', {
              class: 'btn btn-secondary',
              href: activeRoute.pairUrl,
              target: '_blank',
              rel: 'noopener noreferrer',
              text: 'Open in Browser',
              onclick: () => {
                recordBrowserRouteHint(host.envId, host.label, activeRoute, 'opened');
              },
            })
          : el('button', {
              type: 'button',
              class: 'btn btn-secondary',
              disabled: true,
              text: isMintedExpired ? 'Code Expired' : 'Unsafe Link Blocked',
            })
        : null;

    const primaryActionNode = !isAddRouteMode
      ? !isMintedExpired && primarySafe
        ? el('a', {
            class: 'btn btn-primary',
            href: rawPrimaryHref,
            target: isBrowserSurface ? '_blank' : null,
            rel: isBrowserSurface ? 'noopener noreferrer' : null,
            text: primaryText,
            onclick: isMobileSurface
              ? async (ev) => {
                  ev.preventDefault();
                  const copied = await copyTextWithFallback(activeRoute.pairUrl);
                  recordBrowserRouteHint(host.envId, host.label, activeRoute, 'opened');
                  if (copied) {
                    markCopied(
                      `${rk}:launch`,
                      `Copied pairing link for ${host.label}. Paste into Address in T3.`,
                    );
                  } else {
                    announce(
                      `Opening T3 for ${host.label}. Copy the pairing link below and paste into Address.`,
                    );
                  }
                  launchSafeExternalHref(rawPrimaryHref, true);
                }
              : () => {
                  recordBrowserRouteHint(host.envId, host.label, activeRoute, 'opened');
                },
          })
        : el('button', {
            type: 'button',
            class: 'btn btn-primary',
            disabled: true,
            text: isMintedExpired ? 'Code Expired' : 'Unsafe Link Blocked',
          })
      : null;

    const copyPairingLinkNode =
      !isAddRouteMode && !isMintedExpired && browserSafe
        ? el('button', {
            type: 'button',
            class: 'btn btn-secondary',
            text:
              state.copiedKey === `${rk}:pairUrl`
                ? 'Pairing Link Copied ✓'
                : 'Copy Pairing Link (Paste in Address)',
            onclick: async () => {
              const copied = await copyTextWithFallback(activeRoute.pairUrl);
              recordBrowserRouteHint(host.envId, host.label, activeRoute, 'opened');
              if (copied) {
                markCopied(
                  `${rk}:pairUrl`,
                  `Copied pairing link for ${host.label}. Paste into Address in T3.`,
                );
              } else {
                announce('Clipboard copy unavailable; use the address and code below.');
              }
            },
          })
        : null;

    const secondaryActionNode =
      !isAddRouteMode && !isBrowserSurface
        ? !isMintedExpired && browserSafe
          ? el('a', {
              class: 'btn btn-secondary',
              href: activeRoute.pairUrl,
              target: '_blank',
              rel: 'noopener noreferrer',
              text: 'Open in Browser',
              onclick: () => {
                recordBrowserRouteHint(host.envId, host.label, activeRoute, 'opened');
              },
            })
          : el('button', {
              type: 'button',
              class: 'btn btn-secondary',
              disabled: true,
              text: isMintedExpired ? 'Code Expired' : 'Unsafe Link Blocked',
            })
        : null;

    return el(
      'div',
      {
        class: 'minted-panel',
        'data-minted-route': rk,
        'data-panel-mode': isAddRouteMode ? 'add-route' : 'new-environment',
      },
      [
        el('div', { class: 'minted-header' }, [
          el('span', {
            id: `mint-timer-${rk}`,
            class: 'mono',
            text: isMintedExpired ? 'Code expired · mint fresh code' : 'Expires in 02:00',
          }),
          el('span', {
            class: 'mono',
            text: `${routeDisplayName(route)} · Attempt ${effectiveAttempts}/${effectiveMaxAttempts}`,
          }),
        ]),
        guidanceCallout,
        el('div', { class: 'minted-actions' }, [
          addRouteHeroNode,
          addRouteBrowserOpenNode,
          primaryActionNode,
          copyPairingLinkNode,
          secondaryActionNode,
        ]),
        el('div', { class: 'code-row' }, [
          el('div', { class: 'copy-field-meta' }, [
            el('span', {
              class: 'copy-field-label',
              text: isMobileSurface ? 'Address' : 'Host / Address',
            }),
            el('span', { class: 'code-value', text: activeRoute.url }),
          ]),
          el('button', {
            type: 'button',
            class: 'btn btn-secondary btn-sm',
            disabled: isMintedExpired,
            text: state.copiedKey === `${rk}:url` ? 'Copied ✓' : 'Copy Address',
            onclick: async () => {
              const copied = await copyTextWithFallback(activeRoute.url);
              recordBrowserRouteHint(host.envId, host.label, activeRoute, 'opened');
              if (copied) {
                markCopied(`${rk}:url`, `Copied host address for ${host.label}`);
              } else {
                announce('Clipboard copy unavailable; select and copy the address manually.');
              }
            },
          }),
        ]),
        el('div', { class: 'code-row' }, [
          el('div', { class: 'copy-field-meta' }, [
            el('span', { class: 'copy-field-label', text: 'Pairing Code' }),
            el('span', { class: 'code-value', text: minted.pairingCode }),
          ]),
          el('button', {
            type: 'button',
            class: 'btn btn-secondary btn-sm',
            disabled: isMintedExpired,
            text: state.copiedKey === `${rk}:code` ? 'Copied ✓' : 'Copy Code',
            onclick: async () => {
              const copied = await copyTextWithFallback(minted.pairingCode);
              if (copied) {
                markCopied(`${rk}:code`, `Copied pairing code for ${host.label}`);
              } else {
                announce('Clipboard copy unavailable; select and copy the code manually.');
              }
            },
          }),
        ]),
        isAddRouteMode
          ? el('p', {
              class: 'hint',
              text: isMobileSurface
                ? 'Paste the Pairing Link into Address (or enter Address and Code separately), then tap the checkmark to save the route. Unused codes expire automatically in 2 minutes.'
                : 'Paste the Pairing Link into Host (or copy Address and Pairing Code separately), then click Add route. Unused codes expire automatically in 2 minutes.',
            })
          : null,
        el('div', { class: 'minted-footer-actions' }, [
          effectiveAttempts < effectiveMaxAttempts
            ? el('button', {
                type: 'button',
                class: 'btn btn-secondary btn-sm',
                disabled: state.mintingRouteKey === rk,
                text:
                  state.mintingRouteKey === rk ? 'Minting fresh code…' : 'Mint Fresh Code',
                onclick: () => void mintRouteJit(host, route, minted.intent),
              })
            : el('span', {
                class: 'hint',
                text: `Retry limit reached (${effectiveAttempts}/${effectiveMaxAttempts}) for this route.`,
              }),
          el('button', {
            type: 'button',
            class: 'btn btn-secondary btn-sm',
            text: 'Hide Panel',
            onclick: () => {
              if (state.activeMintedRouteKeyByEnvId.get(host.envId) === rk) {
                state.activeMintedRouteKeyByEnvId.delete(host.envId);
              }
              render(true);
            },
          }),
        ]),
      ],
    );
  }

  function render(force = false) {
    const sess = state.session;
    if (!sess) return;

    const nextSignature = computeRenderSignature();
    if (!force && nextSignature === state.lastRenderSignature) {
      updateCountdowns();
      return;
    }
    state.lastRenderSignature = nextSignature;

    $('enroll-loading').classList.add('hidden');
    $('enroll-error').classList.add('hidden');
    $('enroll-workspace').classList.remove('hidden');

    $('device-label').textContent = (sess.device && sess.device.label) || 'Device';
    $('surface-badge').textContent = sess.surface || 'mobile';

    const profileBadge = $('profile-badge');
    profileBadge.textContent = sess.scopeProfile || 'operate';
    profileBadge.className =
      sess.scopeProfile === 'full'
        ? 'badge badge-danger'
        : sess.scopeProfile === 'operate'
          ? 'badge badge-warn'
          : 'badge badge-info';

    const disclosureEl = $('blast-disclosure');
    const summary = sess.blastRadiusSummary;
    if (state.sessionExpired) {
      disclosureEl.classList.remove('hidden');
      disclosureEl.className = 'disclosure-banner disclosure-danger';
      disclosureEl.setAttribute('role', 'alert');
      disclosureEl.replaceChildren(
        el('div', {
          class: 'disclosure-title',
          text: 'Enrollment session expired — paired hosts below remain active.',
        }),
        el('div', {
          text: 'Generate a fresh Sync Missing / Enroll-Once QR in t3-hub to pair any remaining hosts or routes.',
        }),
      );
    } else if (summary && (summary.shellEquivalent || summary.warning)) {
      disclosureEl.classList.remove('hidden');
      disclosureEl.className =
        sess.scopeProfile === 'full'
          ? 'disclosure-banner disclosure-danger'
          : 'disclosure-banner';
      disclosureEl.removeAttribute('role');
      disclosureEl.replaceChildren(
        el('div', { class: 'disclosure-title', text: summary.warning }),
        summary.fanoutDisclosure ? el('div', { text: summary.fanoutDisclosure }) : null,
      );
    } else {
      disclosureEl.classList.add('hidden');
    }

    const hosts = Array.isArray(sess.hosts) ? sess.hosts : [];
    const totalHostCount = hosts.length;
    const pairedHostCount = hosts.filter((h) => h.linkState === 'LINKED').length;
    const totalRouteCount = hosts.reduce(
      (sum, h) => sum + ((Array.isArray(h.routes) ? h.routes.length : 0) || 0),
      0,
    );
    const pairedRouteCount = hosts.reduce(
      (sum, h) =>
        sum + (Array.isArray(h.routes) ? h.routes.filter((r) => r.paired).length : 0),
      0,
    );
    const progressTotal = totalRouteCount > totalHostCount ? totalRouteCount : totalHostCount;
    const progressDone = totalRouteCount > totalHostCount ? pairedRouteCount : pairedHostCount;
    const pct = progressTotal > 0 ? Math.round((progressDone / progressTotal) * 100) : 0;

    $('progress-label').textContent =
      totalRouteCount > totalHostCount
        ? `${pairedHostCount}/${totalHostCount} host${totalHostCount === 1 ? '' : 's'} · ${pairedRouteCount}/${totalRouteCount} routes paired`
        : `${pairedHostCount} of ${totalHostCount} host${totalHostCount === 1 ? '' : 's'} paired`;
    $('progress-pct').textContent = `${pct}%`;
    const bar = $('progress-bar');
    bar.max = Math.max(1, progressTotal);
    bar.value = progressDone;

    const completeBanner = $('enroll-complete-banner');
    const completeTitle = $('complete-banner-title');
    const completeHint = $('complete-banner-hint');
    if (sess.allRoutesPaired) {
      completeBanner.classList.remove('hidden');
      if (completeTitle) completeTitle.textContent = 'All matched hosts and routes paired ✓';
      if (completeHint) {
        completeHint.textContent =
          'Every approved route across matched hosts is paired. You can still re-pair any route below while this session is active, or close this page.';
      }
      if (!state.sessionExpired) {
        $('poll-indicator').textContent = state.pollPaused ? 'All paired · idle' : 'Live sync · 3s';
      }
    } else if (sess.allPaired) {
      completeBanner.classList.remove('hidden');
      if (completeTitle) {
        completeTitle.textContent = 'All matched hosts paired ✓ — additional routes available';
      }
      if (completeHint) {
        completeHint.textContent =
          'Every host has at least one active route. You can close this page now, or add backup routes (Tailnet / LAN / Public / Relay) right below.';
      }
    } else {
      completeBanner.classList.add('hidden');
    }

    // Identify next actionable host (unpaired host first, then partially-paired host with remaining routes)
    const nextHost = !state.sessionExpired
      ? hosts.find(
          (h) =>
            !state.skippedEnvIds.has(h.envId) &&
            h.linkState === 'PENDING_SYNC' &&
            h.online &&
            (h.routes || []).some((r) => r.routeState !== 'REVOKED' && !r.paired),
        ) ||
        hosts.find(
          (h) =>
            !state.skippedEnvIds.has(h.envId) &&
            h.linkState === 'LINKED' &&
            h.online &&
            h.unpairedRouteCount > 0,
        )
      : null;
    const activeEnvId = nextHost ? nextHost.envId : null;

    const listEl = $('host-queue-list');
    if (hosts.length === 0) {
      listEl.replaceChildren(
        el('div', { class: 'card' }, [
          el('p', { class: 'hint', text: 'No eligible hosts matched this enrollment session.' }),
        ]),
      );
      updateCountdowns();
      return;
    }

    const cards = hosts.map((host) => {
      const routes = Array.isArray(host.routes) ? host.routes : [];
      const isLinked = host.linkState === 'LINKED';
      const isSkipped = state.skippedEnvIds.has(host.envId);
      const isHostBlocked =
        state.sessionExpired ||
        host.linkState === 'PENDING_APPROVAL' ||
        host.linkState === 'OFFLINE_WAIT' ||
        !host.online ||
        host.linkState === 'DENIED' ||
        host.linkState === 'REVOKED';
      const isActive = !isHostBlocked && !isSkipped && host.envId === activeEnvId;
      const hostError = state.errorByEnvId.get(host.envId) || null;
      const effectiveMode = getEffectiveExperienceMode(host);
      const activeRk = state.activeMintedRouteKeyByEnvId.get(host.envId) || null;
      const probe = host.probe || null;

      const cardClasses = ['host-card'];
      if (isSkipped) cardClasses.push('host-card-skipped');
      else if (isLinked && (!probe || !probe.stale)) cardClasses.push('host-card-linked');
      else if (probe && (probe.status === 'paired_stale' || probe.status === 'possible_same_node' || probe.status === 'possible_unattributed')) {
        cardClasses.push('host-card-warn');
      } else if (isActive) {
        cardClasses.push('host-card-active');
      }

      const bodyNodes = [];

      if (isSkipped) {
        bodyNodes.push(
          el('div', { class: 'skipped-row' }, [
            el('span', {
              class: 'hint',
              text: `${host.pairedRouteCount}/${host.totalRouteCount} routes paired · skipped for now.`,
            }),
            el('button', {
              type: 'button',
              class: 'btn btn-secondary btn-sm',
              'data-unskip-env-id': host.envId,
              text: 'Show Routes',
              onclick: () => {
                state.skippedEnvIds.delete(host.envId);
                render(true);
              },
            }),
          ]),
        );
      } else {
        const probeBanner = renderProbeBanner(host, isHostBlocked);
        if (probeBanner) bodyNodes.push(probeBanner);

        if (state.sessionExpired) {
          bodyNodes.push(
            el('p', {
              class: 'hint',
              text: 'Session expired. Generate a fresh Sync Missing / Enroll-Once QR in t3-hub to add more routes.',
            }),
          );
        } else if (host.linkState === 'PENDING_APPROVAL') {
          bodyNodes.push(
            el('p', {
              class: 'hint',
              text: 'Owner approval is required in t3-hub before this host can issue a pairing code.',
            }),
          );
        } else if (host.linkState === 'OFFLINE_WAIT' || !host.online) {
          bodyNodes.push(
            el('p', {
              class: 'hint',
              text: 'Host is currently offline. Pair remaining hosts now and sync this host once it comes online.',
            }),
          );
        } else if (host.linkState === 'DENIED' || host.linkState === 'REVOKED') {
          bodyNodes.push(
            el('p', {
              class: 'hint',
              text: `Host link is ${host.linkState.toLowerCase()} and cannot be paired from this session.`,
            }),
          );
        } else {
          // Single coherent inline mode toggle: New Environment vs Add Route (NO separate page!)
          const modeSwitcher = el(
            'div',
            {
              class: 'route-pills mode-pills',
              role: 'group',
              'aria-label': `Enrollment mode for ${host.label}`,
            },
            [
              el('button', {
                type: 'button',
                class: effectiveMode === 'new-environment' ? 'route-pill active' : 'route-pill',
                'aria-pressed': effectiveMode === 'new-environment' ? 'true' : 'false',
                'data-mode-env-id': host.envId,
                'data-mode-value': 'new-environment',
                text: 'New Environment',
                onclick: () => {
                  state.modeOverrideByEnvId.set(host.envId, 'new-environment');
                  render(true);
                },
              }),
              el('button', {
                type: 'button',
                class: effectiveMode === 'add-route' ? 'route-pill active' : 'route-pill',
                'aria-pressed': effectiveMode === 'add-route' ? 'true' : 'false',
                'data-mode-env-id': host.envId,
                'data-mode-value': 'add-route',
                text: 'Add Route (Already in T3)',
                onclick: () => {
                  state.modeOverrideByEnvId.set(host.envId, 'add-route');
                  render(true);
                },
              }),
            ],
          );
          bodyNodes.push(modeSwitcher);

          if (routes.length === 0) {
            bodyNodes.push(
              el('p', {
                class: 'hint',
                text: 'No approved routes configured on this host in t3-hub.',
              }),
            );
          } else {
            const routeRows = routes.map((rt) => {
              const rk = routeKey(host.envId, rt.endpointId);
              const minted = state.mintedByRouteKey.get(rk) || null;
              const isMintedOpen = activeRk === rk && minted !== null;
              const isMinting = state.mintingRouteKey === rk;
              const isRouteRevoked = rt.routeState === 'REVOKED' || rt.routeState === 'REMOVED';
              const { attempts: effAttempts, maxAttempts: effMax } = getEffectiveRouteAttempts(
                host,
                rt,
              );
              const atLimit = effAttempts >= effMax;

              let statusBadge;
              if (isRouteRevoked) {
                statusBadge = el('span', { class: 'badge badge-danger', text: 'Revoked' });
              } else if (rt.paired && rt.stale) {
                statusBadge = el('span', { class: 'badge badge-warn', text: 'Stale' });
              } else if (rt.paired) {
                statusBadge = el('span', { class: 'badge badge-ok', text: 'Paired ✓' });
              } else if (atLimit) {
                statusBadge = el('span', {
                  class: 'badge badge-danger',
                  text: `Limit ${effAttempts}/${effMax}`,
                });
              } else {
                statusBadge = el('span', { class: 'badge badge-info', text: 'Available' });
              }

              const metaParts = [rt.transportClass];
              if (rt.paired && rt.lastSeenAt) {
                metaParts.push(`last seen ${formatRelativeTimestamp(rt.lastSeenAt)}`);
              } else if (isRouteRevoked && rt.revokedAt) {
                metaParts.push(`revoked ${formatRelativeTimestamp(rt.revokedAt)}`);
              } else if (rt.lastProbeStatus === 'ok' && rt.lastProbeLatencyMs !== null) {
                metaParts.push(`probe ${rt.lastProbeLatencyMs}ms`);
              }

              let actionBtn;
              if (isRouteRevoked) {
                actionBtn = el('button', {
                  type: 'button',
                  class: 'btn btn-secondary btn-sm',
                  disabled: true,
                  text: 'Revoked',
                });
              } else if (minted && !state.expiredMintedRouteKeys.has(rk)) {
                actionBtn = el('button', {
                  type: 'button',
                  class: isMintedOpen ? 'btn btn-secondary btn-sm' : 'btn btn-primary btn-sm',
                  'data-pair-env-id': host.envId,
                  'data-pair-endpoint-id': rt.endpointId,
                  text: isMintedOpen ? 'Active Below' : 'Show Code',
                  onclick: () => {
                    if (isMintedOpen) {
                      state.activeMintedRouteKeyByEnvId.delete(host.envId);
                    } else {
                      state.activeMintedRouteKeyByEnvId.set(host.envId, rk);
                    }
                    render(true);
                  },
                });
              } else if (atLimit) {
                actionBtn = el('button', {
                  type: 'button',
                  class: 'btn btn-secondary btn-sm',
                  disabled: true,
                  text: `Limit ${effAttempts}/${effMax}`,
                });
              } else {
                const isAddAction = !rt.paired && effectiveMode === 'add-route';
                const btnIntent = rt.paired ? 're-pair' : isAddAction ? 'add-route' : 'pair';
                const btnLabel = isMinting
                  ? 'Minting…'
                  : rt.paired
                    ? 'Re-pair'
                    : isAddAction
                      ? 'Add Route'
                      : effAttempts > 0
                        ? `Retry (${effAttempts}/${effMax})`
                        : 'Pair Route';
                actionBtn = el('button', {
                  type: 'button',
                  class:
                    !rt.paired && (isActive || isAddAction)
                      ? 'btn btn-primary btn-sm'
                      : 'btn btn-secondary btn-sm',
                  disabled: Boolean(state.mintingRouteKey),
                  'data-pair-env-id': host.envId,
                  'data-pair-endpoint-id': rt.endpointId,
                  'data-pair-intent': btnIntent,
                  text: btnLabel,
                  onclick: () => void mintRouteJit(host, rt, btnIntent),
                });
              }

              const mintedPanelNode = isMintedOpen
                ? renderMintedRoutePanel(sess, host, rt, minted, effectiveMode)
                : null;

              return el(
                'div',
                {
                  class: isMintedOpen
                    ? 'route-item route-item-active'
                    : rt.paired
                      ? 'route-item route-item-paired'
                      : isRouteRevoked
                        ? 'route-item route-item-revoked'
                        : 'route-item',
                  'data-route-id': rt.endpointId,
                },
                [
                  el('div', { class: 'route-item-row' }, [
                    el('div', { class: 'route-item-info' }, [
                      el('div', { class: 'route-item-head' }, [
                        el('span', { class: 'route-item-name', text: routeDisplayName(rt) }),
                        statusBadge,
                      ]),
                      el('div', { class: 'route-url-caption', text: rt.url }),
                      el('div', { class: 'route-meta-line', text: metaParts.join(' · ') }),
                      isRouteRevoked
                        ? el('div', {
                            class: 'route-revoked-hint',
                            text: 'Revoked by owner — generate a new session with route override in t3-hub to re-enable.',
                          })
                        : null,
                    ]),
                    el('div', { class: 'route-item-action' }, [actionBtn]),
                  ]),
                  mintedPanelNode,
                ],
              );
            });

            bodyNodes.push(
              el(
                'div',
                { class: 'route-list', role: 'list', 'aria-label': `Routes for ${host.label}` },
                routeRows,
              ),
            );
          }
        }
      }

      if (hostError) {
        bodyNodes.push(el('div', { class: 'host-error-note', text: hostError }));
      }

      return el('article', { class: cardClasses.join(' '), 'data-env-id': host.envId }, [
        el('div', { class: 'host-card-head' }, [
          el('div', { class: 'host-identity' }, [
            el('div', { class: 'host-name', text: host.label }),
            el('div', { class: 'host-meta-row' }, [
              el('span', { class: tierBadgeClass(host.trustTier), text: host.trustTier }),
              el('span', {
                class: 'badge badge-muted',
                text: `${host.pairedRouteCount || 0}/${routes.length} route${routes.length === 1 ? '' : 's'}`,
              }),
            ]),
          ]),
          hostStatusBadge(host),
        ]),
        ...bodyNodes,
      ]);
    });

    listEl.replaceChildren(...cards);
    updateCountdowns();
  }

  async function pollSession() {
    if (state.stopped || state.pollInFlight) return;
    state.pollInFlight = true;
    let nextDelayMs = 3000;
    try {
      const data = await enrollApi(
        `/hub/api/v1/onboard/sessions/${encodeURIComponent(sessionId)}`,
      );
      const hosts = Array.isArray(data.hosts) ? data.hosts : [];
      let newlyPairedAnnouncement = null;

      for (const h of hosts) {
        const routes = Array.isArray(h.routes) ? h.routes : [];
        for (const rt of routes) {
          const rk = routeKey(h.envId, rt.endpointId);
          if (rt.paired) {
            const minted = state.mintedByRouteKey.get(rk) || null;
            // Clear only THIS route's minted panel once paired (and not freshly re-minted after pairing)
            if (minted && minted.intent !== 're-pair') {
              state.mintedByRouteKey.delete(rk);
              state.expiredMintedRouteKeys.delete(rk);
              if (state.activeMintedRouteKeyByEnvId.get(h.envId) === rk) {
                state.activeMintedRouteKeyByEnvId.delete(h.envId);
              }
            }
            if (!state.previousPairedRouteKeys.has(rk) && state.session !== null) {
              newlyPairedAnnouncement = `${h.label} (${routeDisplayName(rt)}) paired successfully.`;
              recordBrowserRouteHint(h.envId, h.label, rt, 'paired');
            }
            state.previousPairedRouteKeys.add(rk);
          }
        }
        if (h.linkState === 'LINKED') {
          if (!state.previousLinkedEnvIds.has(h.envId) && state.session !== null && !newlyPairedAnnouncement) {
            newlyPairedAnnouncement = `${h.label} paired successfully.`;
          }
          state.previousLinkedEnvIds.add(h.envId);
        }
      }

      state.session = data;

      // Never lock out the launchpad when allPaired is true while backup routes remain or Re-pair is available!
      // Only pause background polling when every route is paired AND no active minted code is waiting.
      if (data.allRoutesPaired && state.mintedByRouteKey.size === 0) {
        state.pollPaused = true;
        $('poll-indicator').textContent = 'All paired · idle';
      } else {
        state.pollPaused = false;
        $('poll-indicator').textContent = 'Live sync · 3s';
      }

      render(false);

      if (newlyPairedAnnouncement) {
        announce(newlyPairedAnnouncement);
      }
    } catch (err) {
      if (err.status === 429) {
        const retrySec = err.retryAfterSeconds || 5;
        nextDelayMs = retrySec * 1000;
        const indicator = $('poll-indicator');
        if (indicator) {
          indicator.textContent = `Rate limited · retry in ${retrySec}s`;
        }
        announce(`Rate limited; retrying status sync in ${retrySec} seconds.`);
      } else if (
        err.status === 401 ||
        err.status === 403 ||
        err.status === 404 ||
        err.status === 409
      ) {
        showError('Enrollment session unavailable', err.message);
      }
    } finally {
      state.pollInFlight = false;
      if (!state.stopped && !state.pollPaused) {
        scheduleNextPoll(nextDelayMs);
      }
    }
  }

  async function boot() {
    if (!sessionId || !enrollTicket) {
      showError(
        'Missing enrollment ticket',
        'Open the full QR link generated by t3-hub (including the one-time ticket fragment) to begin device enrollment.',
      );
      return;
    }

    await pollSession();
    if (!state.stopped) {
      state.tickTimer = setInterval(() => updateCountdowns(), 1000);
    }
  }

  window.addEventListener('DOMContentLoaded', () => void boot());
})();
