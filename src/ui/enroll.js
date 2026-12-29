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

  const state = {
    session: null,
    mintedByEnvId: new Map(),
    activeRouteIdxByEnvId: new Map(),
    expiredMintedEnvIds: new Set(),
    mintingEnvId: null,
    copiedKey: null,
    copiedTimer: null,
    errorByEnvId: new Map(),
    previousLinkedEnvIds: new Set(),
    pollTimer: null,
    pollInFlight: false,
    tickTimer: null,
    sessionExpired: false,
    lastRenderSignature: '',
    stopped: false,
  };

  function $(id) {
    return document.getElementById(id);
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

  function markCopied(envId, field, announcement) {
    state.copiedKey = `${envId}:${field}`;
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
    if (state.stopped) return;
    if (state.pollTimer) {
      clearTimeout(state.pollTimer);
      state.pollTimer = null;
    }
    state.pollTimer = setTimeout(() => {
      state.pollTimer = null;
      void pollSession();
    }, Math.max(500, delayMs));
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

  function getEffectiveAttempts(host) {
    const minted = state.mintedByEnvId.get(host.envId) || null;
    const hostAttempts = Number(host.attempts) || 0;
    const mintedAttempts = minted && Number(minted.attempts) ? Number(minted.attempts) : 0;
    const maxAttempts =
      (minted && Number(minted.maxAttempts)) || Number(host.maxAttempts) || 3;
    return {
      attempts: Math.max(hostAttempts, mintedAttempts),
      maxAttempts,
    };
  }

  function linkStateBadge(host) {
    const { attempts, maxAttempts } = getEffectiveAttempts(host);
    if (host.linkState === 'LINKED') {
      return el('span', { class: 'badge badge-ok', text: 'Paired ✓' });
    }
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
    if (attempts >= maxAttempts) {
      return el('span', { class: 'badge badge-danger', text: `Limit ${attempts}/${maxAttempts}` });
    }
    return el('span', { class: 'badge badge-info', text: 'Ready to Pair' });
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

  async function mintHostJit(host) {
    if (state.mintingEnvId || state.sessionExpired || state.stopped) return;
    const priorMinted = state.mintedByEnvId.get(host.envId) || null;
    const priorIdx = state.activeRouteIdxByEnvId.get(host.envId) || 0;
    const priorEndpointId =
      priorMinted &&
      Array.isArray(priorMinted.routes) &&
      priorMinted.routes[priorIdx] &&
      priorMinted.routes[priorIdx].endpointId
        ? priorMinted.routes[priorIdx].endpointId
        : null;

    state.mintingEnvId = host.envId;
    state.errorByEnvId.delete(host.envId);
    render(true);
    try {
      const res = await enrollApi(
        `/hub/api/v1/onboard/sessions/${encodeURIComponent(sessionId)}/mint-host`,
        {
          method: 'POST',
          body: { envId: host.envId },
        },
      );
      if (res.alreadyLinked) {
        state.mintedByEnvId.delete(host.envId);
        state.expiredMintedEnvIds.delete(host.envId);
        announce(`${host.label} is already paired.`);
        await pollSession();
      } else {
        state.expiredMintedEnvIds.delete(host.envId);
        state.mintedByEnvId.set(host.envId, {
          ...res,
          mintedAtMs: Date.now(),
        });
        // Preserve previously selected route across retry when possible
        let nextRouteIdx = 0;
        if (priorEndpointId && Array.isArray(res.routes)) {
          const foundIdx = res.routes.findIndex((rt) => rt.endpointId === priorEndpointId);
          if (foundIdx >= 0) nextRouteIdx = foundIdx;
        } else if (Array.isArray(res.routes) && res.routes.length > 0) {
          nextRouteIdx = Math.min(priorIdx, res.routes.length - 1);
        }
        state.activeRouteIdxByEnvId.set(host.envId, nextRouteIdx);
        announce(`Pairing code ready for ${host.label}.`);
      }
    } catch (err) {
      if (FATAL_MINT_ERROR_CODES.has(err.code) || err.status === 401) {
        showError('Enrollment session locked, frozen, or revoked', err.message);
        return;
      }
      state.errorByEnvId.set(host.envId, err.message);
      announce(`Could not mint pairing code for ${host.label}: ${err.message}`);
    } finally {
      state.mintingEnvId = null;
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
    if (remSec <= 0 && !state.session.allPaired) {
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
    for (const [envId, minted] of state.mintedByEnvId.entries()) {
      const timerNode = document.getElementById(`mint-timer-${envId}`);
      const autoExpMs = Date.parse(minted.autoRevokeAt || minted.expiresAt);
      const tokenRem = Number.isNaN(autoExpMs)
        ? 0
        : Math.max(0, Math.floor((autoExpMs - nowMs) / 1000));
      if (tokenRem <= 0 && !state.expiredMintedEnvIds.has(envId)) {
        state.expiredMintedEnvIds.add(envId);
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
      sessionExpired: state.sessionExpired,
      mintingEnvId: state.mintingEnvId,
      copiedKey: state.copiedKey,
      hosts: hosts.map((h) => {
        const minted = state.mintedByEnvId.get(h.envId) || null;
        return {
          envId: h.envId,
          label: h.label,
          trustTier: h.trustTier,
          linkState: h.linkState,
          online: h.online,
          attempts: h.attempts,
          maxAttempts: h.maxAttempts,
          routeCount: Array.isArray(h.routes) ? h.routes.length : 0,
          mintedId: minted ? minted.pairingLinkId : null,
          mintedAttempts: minted ? minted.attempts : null,
          mintedExpired: state.expiredMintedEnvIds.has(h.envId),
          routeIdx: state.activeRouteIdxByEnvId.get(h.envId) || 0,
          err: state.errorByEnvId.get(h.envId) || null,
        };
      }),
    });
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
          text: 'Generate a fresh Sync Missing / Enroll-Once QR in t3-hub to pair any remaining hosts.',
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
    const totalCount = hosts.length;
    const pairedCount = hosts.filter((h) => h.linkState === 'LINKED').length;
    const pct = totalCount > 0 ? Math.round((pairedCount / totalCount) * 100) : 0;

    $('progress-label').textContent = `${pairedCount} of ${totalCount} host${totalCount === 1 ? '' : 's'} paired`;
    $('progress-pct').textContent = `${pct}%`;
    const bar = $('progress-bar');
    bar.max = Math.max(1, totalCount);
    bar.value = pairedCount;

    const completeBanner = $('enroll-complete-banner');
    if (sess.allPaired) {
      completeBanner.classList.remove('hidden');
      $('poll-indicator').textContent = 'Completed';
    } else {
      completeBanner.classList.add('hidden');
    }

    // Identify next actionable host to highlight
    const nextHost = !state.sessionExpired
      ? hosts.find((h) => {
          const eff = getEffectiveAttempts(h);
          return h.linkState === 'PENDING_SYNC' && h.online && eff.attempts < eff.maxAttempts;
        })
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
      const isLinked = host.linkState === 'LINKED';
      const isActive = !isLinked && host.envId === activeEnvId;
      const minted = state.mintedByEnvId.get(host.envId) || null;
      const isMintedExpired = state.expiredMintedEnvIds.has(host.envId) || state.sessionExpired;
      const hostError = state.errorByEnvId.get(host.envId) || null;
      const { attempts: effectiveAttempts, maxAttempts: effectiveMaxAttempts } =
        getEffectiveAttempts(host);
      const canPair =
        !state.sessionExpired &&
        host.linkState === 'PENDING_SYNC' &&
        host.online &&
        effectiveAttempts < effectiveMaxAttempts;

      const cardClasses = ['host-card'];
      if (isLinked) cardClasses.push('host-card-linked');
      else if (isActive) cardClasses.push('host-card-active');

      const bodyNodes = [];

      if (isLinked) {
        bodyNodes.push(
          el('p', {
            class: 'hint',
            text: `Session active (${host.linkedProfile || host.desiredProfile}). Ready to use in T3.`,
          }),
        );
      } else if (state.sessionExpired) {
        bodyNodes.push(
          el('p', {
            class: 'hint',
            text: 'Session expired before this host was paired. Create a new sync session in t3-hub.',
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
      } else if (minted && Array.isArray(minted.routes) && minted.routes.length > 0) {
        const activeIdx = Math.min(
          state.activeRouteIdxByEnvId.get(host.envId) || 0,
          minted.routes.length - 1,
        );
        const activeRoute = minted.routes[activeIdx] || minted.routes[0];
        const isMobileSurface = sess.surface === 'mobile';
        const rawPrimaryHref =
          sess.surface === 'browser'
            ? activeRoute.pairUrl
            : isMobileSurface
              ? activeRoute.mobileDeepLink || activeRoute.mobileNitroDeepLink || activeRoute.deepLink
              : activeRoute.deepLink;
        const primarySafe = isSafeExternalHref(rawPrimaryHref, sess.surface !== 'browser');
        const browserSafe = isSafeExternalHref(activeRoute.pairUrl, false);
        const primaryText =
          sess.surface === 'browser'
            ? 'Open in Browser'
            : isMobileSurface
              ? state.copiedKey === `${host.envId}:launch`
                ? 'Link Copied · Opening T3…'
                : 'Copy Link & Open T3'
              : 'Open in T3';

        const routeSwitcher =
          minted.routes.length > 1
            ? el(
                'div',
                { class: 'route-pills', role: 'group', 'aria-label': `Routes for ${host.label}` },
                minted.routes.map((rt, idx) =>
                  el('button', {
                    type: 'button',
                    class: idx === activeIdx ? 'route-pill active' : 'route-pill',
                    'aria-pressed': idx === activeIdx ? 'true' : 'false',
                    text: rt.label ? `${rt.label} (${rt.transportClass})` : rt.transportClass,
                    onclick: () => {
                      state.activeRouteIdxByEnvId.set(host.envId, idx);
                      render(true);
                    },
                  }),
                ),
              )
            : null;

        const mobilePairCallout =
          isMobileSurface && !isMintedExpired
            ? el('div', { class: 'mobile-pair-callout' }, [
                el('strong', {
                  class: 'mobile-pair-callout-title',
                  text: 'Stock T3 Mobile (Play Store / App Store)',
                }),
                el('p', {
                  class: 'hint',
                  text: 'T3 mobile store builds ignore deep-link prefill for security. Tap Copy Link & Open T3, then paste once into Address — T3 fills both Address and Code automatically.',
                }),
              ])
            : null;

        const primaryActionNode =
          !isMintedExpired && primarySafe
            ? el('a', {
                class: 'btn btn-primary',
                href: rawPrimaryHref,
                target: sess.surface === 'browser' ? '_blank' : null,
                rel: sess.surface === 'browser' ? 'noopener noreferrer' : null,
                text: primaryText,
                onclick: isMobileSurface
                  ? async (ev) => {
                      ev.preventDefault();
                      const copied = await copyTextWithFallback(activeRoute.pairUrl);
                      if (copied) {
                        markCopied(
                          host.envId,
                          'launch',
                          `Copied pairing link for ${host.label}. Paste into Address in T3.`,
                        );
                      } else {
                        announce(
                          `Opening T3 for ${host.label}. Copy the pairing link below and paste into Address.`,
                        );
                      }
                      launchSafeExternalHref(rawPrimaryHref, true);
                    }
                  : null,
              })
            : el('button', {
                type: 'button',
                class: 'btn btn-primary',
                disabled: true,
                text: isMintedExpired ? 'Code Expired' : 'Unsafe Link Blocked',
              });

        const copyPairingLinkNode =
          !isMintedExpired && browserSafe
            ? el('button', {
                type: 'button',
                class: 'btn btn-secondary',
                text:
                  state.copiedKey === `${host.envId}:pairUrl`
                    ? 'Pairing Link Copied ✓'
                    : 'Copy Pairing Link (Paste in Address)',
                onclick: async () => {
                  const copied = await copyTextWithFallback(activeRoute.pairUrl);
                  if (copied) {
                    markCopied(
                      host.envId,
                      'pairUrl',
                      `Copied pairing link for ${host.label}. Paste into Address in T3.`,
                    );
                  } else {
                    announce('Clipboard copy unavailable; use the address and code below.');
                  }
                },
              })
            : null;

        const secondaryActionNode =
          sess.surface !== 'browser'
            ? !isMintedExpired && browserSafe
              ? el('a', {
                  class: 'btn btn-secondary',
                  href: activeRoute.pairUrl,
                  target: '_blank',
                  rel: 'noopener noreferrer',
                  text: 'Open in Browser',
                })
              : el('button', {
                  type: 'button',
                  class: 'btn btn-secondary',
                  disabled: true,
                  text: isMintedExpired ? 'Code Expired' : 'Unsafe Link Blocked',
                })
            : null;

        bodyNodes.push(
          el('div', { class: 'minted-panel' }, [
            el('div', { class: 'minted-header' }, [
              el('span', {
                id: `mint-timer-${host.envId}`,
                class: 'mono',
                text: isMintedExpired ? 'Code expired · mint fresh code' : 'Expires in 02:00',
              }),
              el('span', {
                class: 'mono',
                text: `Attempt ${effectiveAttempts}/${effectiveMaxAttempts}`,
              }),
            ]),
            routeSwitcher,
            mobilePairCallout,
            el('div', { class: 'minted-actions' }, [
              primaryActionNode,
              copyPairingLinkNode,
              secondaryActionNode,
            ]),
            el('div', { class: 'code-row' }, [
              el('div', { class: 'copy-field-meta' }, [
                el('span', { class: 'copy-field-label', text: 'Address' }),
                el('span', { class: 'code-value', text: activeRoute.url }),
              ]),
              el('button', {
                type: 'button',
                class: 'btn btn-secondary btn-sm',
                disabled: isMintedExpired,
                text: state.copiedKey === `${host.envId}:url` ? 'Copied ✓' : 'Copy Address',
                onclick: async () => {
                  const copied = await copyTextWithFallback(activeRoute.url);
                  if (copied) {
                    markCopied(host.envId, 'url', `Copied host address for ${host.label}`);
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
                text: state.copiedKey === `${host.envId}:code` ? 'Copied ✓' : 'Copy Code',
                onclick: async () => {
                  const copied = await copyTextWithFallback(minted.pairingCode);
                  if (copied) {
                    markCopied(host.envId, 'code', `Copied pairing code for ${host.label}`);
                  } else {
                    announce('Clipboard copy unavailable; select and copy the code manually.');
                  }
                },
              }),
            ]),
            effectiveAttempts < effectiveMaxAttempts
              ? el('button', {
                  type: 'button',
                  class: 'btn btn-secondary btn-sm',
                  disabled: state.mintingEnvId === host.envId,
                  text:
                    state.mintingEnvId === host.envId
                      ? 'Minting fresh code…'
                      : 'Mint Fresh Code',
                  onclick: () => void mintHostJit(host),
                })
              : el('p', {
                  class: 'hint',
                  text: `Retry limit reached (${effectiveAttempts}/${effectiveMaxAttempts}).`,
                }),
          ]),
        );
      } else if (canPair) {
        const isMinting = state.mintingEnvId === host.envId;
        bodyNodes.push(
          el('button', {
            type: 'button',
            class: isActive ? 'btn btn-primary' : 'btn btn-secondary',
            'data-pair-env-id': host.envId,
            disabled: Boolean(state.mintingEnvId),
            text: isMinting
              ? 'Generating pairing code…'
              : effectiveAttempts > 0
                ? `Retry Pair (${effectiveAttempts}/${effectiveMaxAttempts})`
                : 'Pair Now',
            onclick: () => void mintHostJit(host),
          }),
        );
      } else {
        bodyNodes.push(
          el('p', {
            class: 'hint',
            text: `Retry limit reached (${effectiveAttempts}/${effectiveMaxAttempts}) for this session.`,
          }),
        );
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
                text: `${(host.routes && host.routes.length) || 0} route${(host.routes && host.routes.length) === 1 ? '' : 's'}`,
              }),
            ]),
          ]),
          linkStateBadge(host),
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
      let newlyPairedHost = null;

      for (const h of hosts) {
        if (h.linkState === 'LINKED') {
          if (state.mintedByEnvId.has(h.envId)) {
            state.mintedByEnvId.delete(h.envId);
            state.expiredMintedEnvIds.delete(h.envId);
          }
          if (!state.previousLinkedEnvIds.has(h.envId) && state.session !== null) {
            newlyPairedHost = h;
          }
          state.previousLinkedEnvIds.add(h.envId);
        }
      }

      state.session = data;
      $('poll-indicator').textContent = data.allPaired ? 'Completed' : 'Live sync · 3s';
      render(false);

      if (newlyPairedHost) {
        announce(`${newlyPairedHost.label} paired successfully.`);
        const nextBtn = document.querySelector('.host-card-active [data-pair-env-id]');
        if (nextBtn && typeof nextBtn.focus === 'function') {
          nextBtn.focus();
        }
      }

      if (data.allPaired) {
        state.stopped = true;
        stopTimers();
        announce('All matched hosts are paired.');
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
      if (!state.stopped) {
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
