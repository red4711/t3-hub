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
    mintingEnvId: null,
    errorByEnvId: new Map(),
    previousLinkedEnvIds: new Set(),
    pollTimer: null,
    tickTimer: null,
    stopped: false,
  };

  function $(id) {
    return document.getElementById(id);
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
      clearInterval(state.pollTimer);
      state.pollTimer = null;
    }
    if (state.tickTimer) {
      clearInterval(state.tickTimer);
      state.tickTimer = null;
    }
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

  function linkStateBadge(host) {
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
    if (host.attempts >= host.maxAttempts) {
      return el('span', { class: 'badge badge-danger', text: `Limit ${host.attempts}/${host.maxAttempts}` });
    }
    return el('span', { class: 'badge badge-info', text: 'Ready to Pair' });
  }

  async function mintHostJit(host) {
    if (state.mintingEnvId) return;
    state.mintingEnvId = host.envId;
    state.errorByEnvId.delete(host.envId);
    render();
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
        announce(`${host.label} is already paired.`);
        await pollSession();
      } else {
        state.mintedByEnvId.set(host.envId, {
          ...res,
          mintedAtMs: Date.now(),
        });
        state.activeRouteIdxByEnvId.set(host.envId, 0);
        announce(`Pairing code ready for ${host.label}.`);
      }
    } catch (err) {
      if (err.code === 'session_bound_to_other_node' || err.status === 401) {
        showError('Enrollment session locked or expired', err.message);
        return;
      }
      state.errorByEnvId.set(host.envId, err.message);
      announce(`Could not mint pairing code for ${host.label}: ${err.message}`);
    } finally {
      state.mintingEnvId = null;
      render();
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
      showError(
        'Enrollment session expired',
        'This one-time enrollment link has expired. Generate a fresh QR code from t3-hub.',
      );
      return;
    }

    for (const [envId, minted] of state.mintedByEnvId.entries()) {
      const timerNode = document.getElementById(`mint-timer-${envId}`);
      if (!timerNode) continue;
      const autoExpMs = Date.parse(minted.autoRevokeAt || minted.expiresAt);
      const tokenRem = Number.isNaN(autoExpMs)
        ? 0
        : Math.max(0, Math.floor((autoExpMs - nowMs) / 1000));
      timerNode.textContent = tokenRem > 0 ? `Expires in ${formatMmSs(tokenRem)}` : 'Code expired · tap retry';
    }
  }

  function render() {
    const sess = state.session;
    if (!sess) return;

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
    if (summary && (summary.shellEquivalent || summary.warning)) {
      disclosureEl.classList.remove('hidden');
      disclosureEl.className =
        sess.scopeProfile === 'full'
          ? 'disclosure-banner disclosure-danger'
          : 'disclosure-banner';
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
    const nextHost = hosts.find(
      (h) => h.linkState === 'PENDING_SYNC' && h.online && h.attempts < h.maxAttempts,
    );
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
      const hostError = state.errorByEnvId.get(host.envId) || null;
      const canPair =
        host.linkState === 'PENDING_SYNC' && host.online && host.attempts < host.maxAttempts;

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
        const primaryHref =
          sess.surface === 'browser' ? activeRoute.pairUrl : activeRoute.deepLink;
        const primaryText =
          sess.surface === 'browser' ? 'Open in Browser' : 'Open in T3';

        const routeSwitcher =
          minted.routes.length > 1
            ? el(
                'div',
                { class: 'route-pills', role: 'group', 'aria-label': `Routes for ${host.label}` },
                minted.routes.map((rt, idx) =>
                  el('button', {
                    type: 'button',
                    class: idx === activeIdx ? 'route-pill active' : 'route-pill',
                    text: rt.label ? `${rt.label} (${rt.transportClass})` : rt.transportClass,
                    onclick: () => {
                      state.activeRouteIdxByEnvId.set(host.envId, idx);
                      render();
                    },
                  }),
                ),
              )
            : null;

        bodyNodes.push(
          el('div', { class: 'minted-panel' }, [
            el('div', { class: 'minted-header' }, [
              el('span', {
                id: `mint-timer-${host.envId}`,
                class: 'mono',
                text: 'Expires in 02:00',
              }),
              el('span', {
                class: 'mono',
                text: `Attempt ${minted.attempts || host.attempts}/${minted.maxAttempts || host.maxAttempts}`,
              }),
            ]),
            routeSwitcher,
            el('div', { class: 'route-url-caption', text: activeRoute.url }),
            el('div', { class: 'minted-actions' }, [
              el('a', {
                class: 'btn btn-primary',
                href: primaryHref,
                target: sess.surface === 'browser' ? '_blank' : null,
                rel: sess.surface === 'browser' ? 'noopener noreferrer' : null,
                text: primaryText,
              }),
              sess.surface !== 'browser'
                ? el('a', {
                    class: 'btn btn-secondary',
                    href: activeRoute.pairUrl,
                    target: '_blank',
                    rel: 'noopener noreferrer',
                    text: 'Open in Browser',
                  })
                : null,
            ]),
            el('div', { class: 'code-row' }, [
              el('span', { class: 'code-value', text: minted.pairingCode }),
              el('button', {
                type: 'button',
                class: 'btn btn-secondary btn-sm',
                text: 'Copy Code',
                onclick: async () => {
                  try {
                    await navigator.clipboard.writeText(minted.pairingCode);
                    announce(`Copied pairing code for ${host.label}`);
                  } catch {
                    announce('Clipboard copy unavailable');
                  }
                },
              }),
            ]),
            host.attempts < host.maxAttempts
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
              : null,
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
              : host.attempts > 0
                ? `Retry Pair (${host.attempts}/${host.maxAttempts})`
                : 'Pair Now',
            onclick: () => void mintHostJit(host),
          }),
        );
      } else {
        bodyNodes.push(
          el('p', {
            class: 'hint',
            text: `Maximum pairing attempts (${host.attempts}/${host.maxAttempts}) reached for this session.`,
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
    if (state.stopped) return;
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
          }
          if (!state.previousLinkedEnvIds.has(h.envId) && state.session !== null) {
            newlyPairedHost = h;
          }
          state.previousLinkedEnvIds.add(h.envId);
        }
      }

      state.session = data;
      render();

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
      if (
        err.status === 401 ||
        err.status === 403 ||
        err.status === 404 ||
        err.status === 409 ||
        err.status === 429
      ) {
        showError('Enrollment session unavailable', err.message);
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
      state.pollTimer = setInterval(() => void pollSession(), 3000);
      state.tickTimer = setInterval(() => updateCountdowns(), 1000);
    }
  }

  window.addEventListener('DOMContentLoaded', () => void boot());
})();
