'use strict';

(() => {
  const state = {
    activeTab: 'overview',
    auth: { authenticated: false, ownerLogin: '', hasPasskeys: false, sessionExpiresAt: null },
    overview: null,
    environments: [],
    mesh: null,
    devices: null,
    blastRadius: null,
    workers: null,
    recipes: [],
    pools: [],
    onboardSelectedIds: new Set(),
    onboardFilter: '',
    onboardShowIneligible: false,
    onboardInitialized: false,
    tokens: [],
    doctor: null,
    audit: [],
    auditLive: false,
    auditEventSource: null,
    lastMintedLinks: [],
    wizardCollapsed: false,
    doctorWizardOpen: false,
    backupSavedInSession: false,
    canaryResultsByEnv: {},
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

  // ---- DOM helpers ----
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

  let toastTimer = null;
  function showToast(msg, isError = false) {
    const toast = $('toast');
    toast.textContent = msg;
    toast.className = isError ? 'toast toast-error' : 'toast';
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(() => {
      toast.classList.add('hidden');
    }, 4500);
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
      headers['X-T3-Hub-CSRF'] = '1';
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
      const msg = (json && (json.message || json.error)) || `HTTP ${res.status}`;
      const err = new Error(msg);
      err.status = res.status;
      err.code = json && json.error;
      throw err;
    }
    return json;
  }

  // ---- WebAuthn Passkey Bootstrap & Unlock ----
  async function refreshAuthStatus() {
    const data = await api('/hub/api/v1/auth/status');
    state.auth = data;
    $('owner-label').textContent = data.ownerLogin || 'Owner';
    const pill = $('auth-pill');
    const btnUnlock = $('btn-unlock');
    const btnBootstrap = $('btn-bootstrap-passkey');
    const btnLogout = $('btn-logout');

    if (data.authenticated) {
      const minsLeft = data.sessionExpiresAt
        ? Math.max(0, Math.ceil((Date.parse(data.sessionExpiresAt) - Date.now()) / 60000))
        : 0;
      pill.textContent = `Unlocked · ${minsLeft}m`;
      pill.className = 'badge badge-ok';
      btnUnlock.classList.add('hidden');
      btnBootstrap.classList.add('hidden');
      btnLogout.classList.remove('hidden');
    } else if (!data.hasPasskeys) {
      pill.textContent = 'Bootstrap Required';
      pill.className = 'badge badge-warn';
      btnUnlock.classList.add('hidden');
      btnBootstrap.classList.remove('hidden');
      btnLogout.classList.add('hidden');
    } else {
      pill.textContent = 'Locked (Read-Only)';
      pill.className = 'badge badge-warn';
      btnUnlock.classList.remove('hidden');
      btnBootstrap.classList.add('hidden');
      btnLogout.classList.add('hidden');
    }
  }

  async function unlockWithPasskey() {
    if (!window.PublicKeyCredential || !navigator.credentials) {
      showToast('WebAuthn is not supported in this browser.', true);
      return;
    }
    try {
      const start = await api('/hub/api/v1/auth/webauthn/login/options', { method: 'POST', body: {} });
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

      await api('/hub/api/v1/auth/webauthn/login/verify', {
        method: 'POST',
        body: { challengeId: start.challengeId, response },
      });
      await refreshAuthStatus();
      showToast('Passkey verified. Session unlocked for 10 minutes.');
    } catch (err) {
      showToast(`Passkey unlock failed: ${err.message}`, true);
    }
  }

  async function registerBootstrapPasskey(bootstrapToken, label) {
    if (!window.PublicKeyCredential || !navigator.credentials) {
      showToast('WebAuthn is not supported in this browser.', true);
      return;
    }
    const start = await api('/hub/api/v1/auth/webauthn/register/options', {
      method: 'POST',
      body: { bootstrapToken, label },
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

    await api('/hub/api/v1/auth/webauthn/register/verify', {
      method: 'POST',
      body: { challengeId: start.challengeId, response, label },
    });
    $('bootstrap-modal').classList.add('hidden');
    await refreshAuthStatus();
    showToast('Passkey registered and session unlocked.');
  }

  // ---- Layer 2 Drawer ----
  function openDrawer(title, contentNode) {
    $('drawer-title').textContent = title;
    const body = $('drawer-body');
    body.replaceChildren(contentNode);
    $('drawer-backdrop').classList.remove('hidden');
    $('drawer').classList.remove('hidden');
  }

  function closeDrawer() {
    $('drawer-backdrop').classList.add('hidden');
    $('drawer').classList.add('hidden');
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
    if (edgeState === 'CONVERGED') return el('span', { class: 'badge badge-ok', text: edgeState });
    if (edgeState === 'UNREACHABLE_ZONE') {
      return el('span', {
        class: 'badge badge-zone',
        title: 'No shared egress zone between source and target (non-error, zero pairing codes minted)',
        text: 'UNREACHABLE_ZONE',
      });
    }
    if (edgeState === 'WAITING_HOST' || edgeState === 'CO_PRESENCE' || edgeState === 'DRIFT_UPGRADE_WAIT') {
      return el('span', { class: 'badge badge-warn', text: edgeState });
    }
    if (edgeState === 'BACKOFF_ERROR' || edgeState === 'INCOMPATIBLE') {
      return el('span', { class: 'badge badge-danger', text: edgeState });
    }
    return el('span', { class: 'badge badge-muted', text: edgeState });
  }

  function formatDaysLeft(iso) {
    if (!iso) return '—';
    const diffMs = Date.parse(iso) - Date.now();
    if (Number.isNaN(diffMs)) return '—';
    const days = Math.floor(diffMs / 86400000);
    return `${days}d`;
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
            ? 'Passkey registered, but bootstrap token is still configured. Remove /etc/credstore.encrypted/t3-hub-bootstrap.token and restart t3-hub.'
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

  async function refreshWizardContext() {
    const tasks = [];
    tasks.push(
      api('/hub/api/v1/environments')
        .then((d) => {
          state.environments = d.environments || [];
        })
        .catch(() => {}),
    );
    tasks.push(
      api('/hub/api/v1/doctor')
        .then((d) => {
          state.doctor = d;
        })
        .catch(() => {}),
    );
    tasks.push(
      api('/hub/api/v1/audit?limit=50')
        .then((d) => {
          state.audit = d.entries || [];
        })
        .catch(() => {}),
    );
    await Promise.all(tasks);
    renderAllOnboardingWizards();
  }

  // ---- Tab Renderers ----
  async function loadOverview() {
    const data = await api('/hub/api/v1/overview');
    state.overview = data;

    const cards = [
      { label: 'Online Hosts', value: `${data.onlineHosts} / ${data.totalHosts}` },
      { label: 'Active / Quarantined', value: `${data.activeHosts} / ${data.quarantinedHosts}` },
      { label: 'Ephemeral Workers', value: String(data.ephemeralWorkers) },
      { label: 'Mesh Converged', value: `${data.meshEdgesConverged} / ${data.meshEdgesTotal}` },
      { label: 'Expiring Links (<7d)', value: String(data.expiringLinks) },
      { label: 'Pending Revocations', value: String(data.pendingActions) },
      { label: 'Drift Health', value: data.driftStatus || 'ok' },
    ];

    const grid = $('overview-cards');
    grid.replaceChildren(
      ...cards.map((c) =>
        el('div', { class: 'stat-card' }, [
          el('div', { class: 'stat-label', text: c.label }),
          el('div', { class: 'stat-value', text: c.value }),
        ]),
      ),
    );

    const alerts = $('overview-alerts');
    const items = [];
    if (data.quarantinedHosts > 0) {
      items.push(
        el('div', { class: 'card' }, [
          el('strong', { text: `${data.quarantinedHosts} host(s) awaiting approval` }),
          el('p', { class: 'hint', text: 'Inspect enrolled hosts under Environments and approve with WebAuthn.' }),
        ]),
      );
    }
    if (Array.isArray(data.driftReasons) && data.driftReasons.length > 0) {
      items.push(
        el('div', { class: 'warning-banner' }, [
          el('strong', { text: 'Active Drift Alerts: ' }),
          document.createTextNode(data.driftReasons.join(', ')),
        ]),
      );
    }
    alerts.replaceChildren(...items);
    await refreshWizardContext();
  }

  async function loadEnvironments() {
    const data = await api('/hub/api/v1/environments');
    state.environments = data.environments || [];
    const tbody = $('env-tbody');
    tbody.replaceChildren(
      ...state.environments.map((env) => {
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
        return el('tr', { onclick: () => openEnvDrawer(env) }, [
          el('td', { text: env.label }),
          el('td', {}, transportBadge(env.transportClass)),
          el('td', {}, el('span', { class: 'badge badge-info', text: env.trustTier })),
          el('td', { text: env.lifecycle }),
          el('td', {}, statusBadge(env.status, env.online)),
          el('td', { text: env.serverVersion || '—' }),
          el('td', {}, el('code', { text: env.primaryUrl })),
          el('td', { text: formatDaysLeft(env.dpopWindowExpiresAt) }),
          el('td', {}, el('div', { class: 'actions' }, [approveBtn, inspectBtn])),
        ]);
      }),
    );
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
        el('span', { text: `${env.serverVersion || '?'} (proto ${env.orchestrationProto ?? '?'})` }),
        el('span', { class: 'kv-key', text: 'DPoP Session' }),
        el('code', { text: env.dpopSessionId || '—' }),
        el('span', { class: 'kv-key', text: 'DPoP Window' }),
        el('span', { text: `${formatDaysLeft(env.dpopWindowExpiresAt)} (${env.dpopWindowExpiresAt})` }),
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
          await loadEnvironments();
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
        text: 'Reconcile Host',
        onclick: async () => {
          try {
            await api(`/hub/api/v1/environments/${encodeURIComponent(env.id)}/reconcile`, {
              method: 'POST',
              body: {},
            });
            showToast(`Reconciled ${env.label}`);
            await loadEnvironments();
          } catch (err) {
            showToast(err.message, true);
          }
        },
      }),
      el('button', {
        type: 'button',
        class: 'btn btn-danger',
        text: 'Lost Host (Quarantine + Revoke)',
        onclick: async () => {
          if (!confirm(`Execute Lost Host on "${env.label}"? This quarantines the host and revokes all its outbound peer links and human sessions.`)) {
            return;
          }
          try {
            const res = await api(`/hub/api/v1/environments/${encodeURIComponent(env.id)}/lost-host`, {
              method: 'POST',
              body: {},
            });
            showToast(`Lost Host complete: ${res.revokedPeerSessions.length} peer session(s) revoked.`);
            closeDrawer();
            await loadEnvironments();
          } catch (err) {
            showToast(err.message, true);
          }
        },
      }),
      el('button', {
        type: 'button',
        class: 'btn btn-ghost',
        text: 'Delete Host',
        onclick: async () => {
          if (!confirm(`Decommission and delete "${env.label}"?`)) return;
          try {
            await api(`/hub/api/v1/environments/${encodeURIComponent(env.id)}`, { method: 'DELETE' });
            showToast(`Deleted ${env.label}`);
            closeDrawer();
            await loadEnvironments();
          } catch (err) {
            showToast(err.message, true);
          }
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
            await loadEnvironments();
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
                      await loadEnvironments();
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
                      await loadEnvironments();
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
                      await loadEnvironments();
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
              el('td', { text: String(ep.priority) }),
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
            await loadEnvironments();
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

    openDrawer(`Environment · ${env.label}`, wrap);
  }

  async function loadMesh() {
    const data = await api('/hub/api/v1/mesh');
    state.mesh = data;
    const envs = data.environments || [];
    const edgeByKey = new Map((data.edges || []).map((e) => [`${e.sourceEnvId}:${e.targetEnvId}`, e]));

    const wrap = $('mesh-matrix-wrap');
    if (envs.length === 0) {
      wrap.replaceChildren(el('p', { class: 'hint', text: 'No environments enrolled yet.' }));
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
        const expiryPillText =
          edge.accessOverride && edge.overrideExpiresAt
            ? formatOverrideExpiryPill(edge.overrideExpiresAt)
            : '';
        const btn = el(
          'button',
          {
            type: 'button',
            class: 'mesh-cell-btn',
            onclick: () => openEdgeDrawer(edge),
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

  function openEdgeDrawer(edge) {
    const wrap = el('div');
    wrap.appendChild(
      el('div', { class: 'kv-list' }, [
        el('span', { class: 'kv-key', text: 'Direction' }),
        el('strong', { text: `${edge.sourceLabel} → ${edge.targetLabel}` }),
        el('span', { class: 'kv-key', text: 'Desired Access' }),
        el('span', { text: edge.desiredAccess }),
        el('span', { class: 'kv-key', text: 'Observed Access' }),
        el('span', { text: edge.observedAccess || 'none' }),
        el('span', { class: 'kv-key', text: 'State' }),
        edgeBadge(edge.state),
        el('span', { class: 'kv-key', text: 'Target Session' }),
        el('code', { text: edge.targetSessionId || '—' }),
        el('span', { class: 'kv-key', text: 'Link Expires At' }),
        el('span', { text: edge.observedExpiresAt || '—' }),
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
      ]),
    );

    if (edge.state === 'UNREACHABLE_ZONE') {
      wrap.appendChild(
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
      { id: 'edge-override-duration', 'aria-label': 'Override Duration' },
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
        onchange: () => {
          warnBanner.classList.toggle('hidden', accessSel.value !== 'full-access');
          durationSel.disabled = !accessSel.value;
          if (!accessSel.value) durationSel.value = '';
        },
      },
      [
        el('option', { value: '', text: '(Use Trust-Tier Default)' }),
        ...['none', 'read-only', 'approval-required', 'auto-accept-edits', 'auto', 'full-access'].map((a) => {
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
          closeDrawer();
          await loadMesh();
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
        el('button', { type: 'submit', class: 'btn btn-primary', text: 'Save Override' }),
        el('button', {
          type: 'button',
          class: 'btn btn-secondary',
          text: 'Force Re-link Edge',
          onclick: async () => {
            try {
              await api('/hub/api/v1/mesh/reconcile', {
                method: 'POST',
                body: { forceEdges: [{ sourceEnvId: edge.sourceEnvId, targetEnvId: edge.targetEnvId }] },
              });
              showToast('Force re-linked edge.');
              closeDrawer();
              await loadMesh();
            } catch (err) {
              showToast(err.message, true);
            }
          },
        }),
      ]),
    );
    wrap.appendChild(form);
    openDrawer(`Edge · ${edge.sourceLabel} → ${edge.targetLabel}`, wrap);
  }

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

  function openDeviceBlastRadiusDrawer(entry) {
    const wrap = el('div', {});

    wrap.appendChild(
      el('div', { class: 'drawer-section' }, [
        el('h4', { text: 'Blast Radius Summary' }),
        renderBlastRadiusBadges(entry),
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
                  el('td', { text: String(envRow.pendingRevocationCount || 0) }),
                ]),
              ),
            ),
          ]),
        ]),
      );
    }
    wrap.appendChild(envSection);

    const revokeSection = el('div', { class: 'drawer-section' }, [
      el('h4', { text: 'Incident Containment' }),
    ]);

    let includeProtectedCheckbox = null;
    if (entry.protected) {
      revokeSection.appendChild(
        el('div', {
          class: 'warning-banner',
          text: `This device holds ${(entry.protectedSessionIds || []).length} protected session(s). Protected sessions are skipped unless explicitly confirmed below.`,
        }),
      );
      includeProtectedCheckbox = el('input', { type: 'checkbox', id: 'blast-include-protected' });
      revokeSection.appendChild(
        el('label', { class: 'checkbox-item' }, [
          includeProtectedCheckbox,
          el('span', { text: 'Also unprotect and revoke protected sessions' }),
        ]),
      );
    }

    const revokeBtn = el('button', {
      type: 'button',
      class: 'btn btn-danger',
      text: 'Revoke This Device Everywhere',
      onclick: async () => {
        if (!state.auth.authenticated) {
          showToast('Unlock with passkey first.', true);
          return;
        }
        const includeProtected = Boolean(includeProtectedCheckbox && includeProtectedCheckbox.checked);
        const promptMsg = includeProtected
          ? `UNPROTECT and revoke "${entry.label}" everywhere, including protected sessions?`
          : `Revoke "${entry.label}" across all ${entry.hostCount} host(s)?${entry.protected ? ' Protected sessions will be skipped.' : ''}`;
        if (!window.confirm(promptMsg)) return;

        try {
          if (includeProtected) {
            for (const envRow of envs) {
              for (const sid of envRow.protectedSessionIds || []) {
                await api(
                  `/hub/api/v1/protected-sessions/${encodeURIComponent(envRow.envId)}/${encodeURIComponent(sid)}`,
                  { method: 'DELETE' },
                );
              }
            }
          }

          const targets = entry.deviceId
            ? [entry.deviceId]
            : entry.label
              ? [entry.label]
              : entry.sessionIds || [];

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
            `Revoked ${totalRevoked} live session(s) for ${entry.label}; queued ${totalQueued} offline host(s).`,
          );
          closeDrawer();
          await loadDevices();
        } catch (err) {
          showToast(`Revoke failed: ${err.message}`, true);
        }
      },
    });

    revokeSection.appendChild(el('div', { class: 'form-actions' }, [revokeBtn]));
    wrap.appendChild(revokeSection);

    openDrawer(`Blast Radius · ${entry.label}`, wrap);
  }

  async function loadDevices() {
    const [data, blastData] = await Promise.all([
      api('/hub/api/v1/devices'),
      api('/hub/api/v1/devices/blast-radius').catch(() => ({ devices: [] })),
    ]);
    state.devices = data;
    state.blastRadius = blastData;

    const blastDevices = Array.isArray(blastData && blastData.devices) ? blastData.devices : [];
    const blastByDeviceId = new Map();
    for (const b of blastDevices) {
      if (b.deviceId) blastByDeviceId.set(b.deviceId, b);
      blastByDeviceId.set(b.deviceKey, b);
    }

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
              blastDevices.map((entry) =>
                el('tr', {}, [
                  el('td', {}, [
                    el('button', {
                      type: 'button',
                      class: 'blast-device-btn',
                      text: entry.label,
                      onclick: () => openDeviceBlastRadiusDrawer(entry),
                    }),
                    el('div', {
                      class: 'hint',
                      text: entry.deviceId || entry.deviceKey,
                    }),
                  ]),
                  el('td', {}, renderBlastRadiusBadges(entry)),
                  el('td', {}, el('code', { text: entry.role })),
                  el('td', { text: String((entry.sessionIds || []).length) }),
                  el('td', { text: entry.lastSeenAt || '—' }),
                  el(
                    'td',
                    {},
                    el('button', {
                      type: 'button',
                      class: 'btn btn-secondary btn-sm',
                      text: 'Inspect',
                      onclick: () => openDeviceBlastRadiusDrawer(entry),
                    }),
                  ),
                ]),
              ),
            ),
          ]),
        );
      }
    }

    // Populate scalable host picker for onboard form (preserving selection across filter/refresh)
    syncOnboardHostSelection(data.hosts || []);
    renderOnboardHostPicker();

    // Populate protected env select
    const protSel = $('protected-env-id');
    protSel.replaceChildren(
      ...(data.hosts || []).map((h) => el('option', { value: h.id, text: h.label })),
    );

    // Coverage matrix
    const covWrap = $('coverage-matrix-wrap');
    const hosts = data.hosts || [];
    const matrix = data.coverageMatrix || [];
    if (matrix.length === 0) {
      covWrap.replaceChildren(el('p', { class: 'hint', text: 'No onboarded human devices yet.' }));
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
              el('div', { class: 'hint', text: `${row.surface} · ${row.defaultProfile}` }),
            ]),
            el(
              'td',
              {},
              blastEntry
                ? renderBlastRadiusBadges(blastEntry)
                : el('span', { class: 'badge badge-muted', text: '0 hosts' }),
            ),
            el('td', { text: `${row.pairedCount} / ${row.totalEligibleHosts}` }),
            ...hosts.map((h) => {
              const cell = row.cells[h.id] || { status: 'missing' };
              const cls =
                cell.status === 'paired'
                  ? 'badge badge-ok'
                  : cell.status === 'offline'
                    ? 'badge badge-muted'
                    : 'badge badge-warn';
              return el('td', {}, el('span', { class: cls, text: cell.status }));
            }),
            el(
              'td',
              {},
              el('div', { class: 'actions' }, [
                blastEntry
                  ? el('button', {
                      type: 'button',
                      class: 'btn btn-secondary btn-sm',
                      text: 'Blast Radius',
                      onclick: () => openDeviceBlastRadiusDrawer(blastEntry),
                    })
                  : null,
                row.missingEnvIds.length > 0
                  ? el('button', {
                      type: 'button',
                      class: 'btn btn-primary btn-sm',
                      text: `Pair Missing (${row.missingEnvIds.length})`,
                      onclick: () => pairMissingHosts(row),
                    })
                  : null,
                el('button', {
                  type: 'button',
                  class: 'btn btn-danger btn-sm',
                  text: 'Panic Revoke',
                  onclick: () => panicRevokeDevice(row.deviceId, row.deviceLabel),
                }),
              ]),
            ),
          ]);
        }),
      );
      covWrap.replaceChildren(el('table', { class: 'data-table' }, [thead, tbody]));
    }

    // Protected sessions list
    const protWrap = $('protected-list');
    const protRows = data.protectedSessions || [];
    if (protRows.length === 0) {
      protWrap.replaceChildren(el('p', { class: 'hint', text: 'No protected sessions configured.' }));
    } else {
      protWrap.replaceChildren(
        el('table', { class: 'data-table' }, [
          el('thead', {}, el('tr', {}, [el('th', { text: 'Env ID' }), el('th', { text: 'Session ID' }), el('th', { text: 'Reason' }), el('th', { text: '' })])),
          el(
            'tbody',
            {},
            protRows.map((p) =>
              el('tr', {}, [
                el('td', {}, el('code', { text: p.env_id })),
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
              ]),
            ),
          ),
        ]),
      );
    }

    // Live sessions table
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
            ]),
          ),
          el(
            'tbody',
            {},
            sessions.map((s) =>
              el('tr', {}, [
                el('td', { text: s.envLabel }),
                el('td', {}, el('span', { class: 'badge badge-info', text: s.classification })),
                el('td', { text: s.clientLabel || s.protectedReason || '—' }),
                el('td', {}, el('code', { text: s.sessionId })),
                el('td', { text: s.method || '—' }),
                el('td', { text: formatDaysLeft(s.expiresAt) }),
              ]),
            ),
          ),
        ]),
      );
    }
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
        href: activeRoute.mobileNitroDeepLink || l.mobileNitroDeepLink,
        text: 'Mobile Nitro',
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
        text: 'Copy URL',
        onclick: async () => {
          await navigator.clipboard.writeText(activeRoute.pairingUrl || l.pairingUrl);
          showToast(`Copied pairing URL for ${l.envLabel}`);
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
              mobileLink.setAttribute('href', route.mobileNitroDeepLink || l.mobileNitroDeepLink);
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

  async function pairMissingHosts(row) {
    try {
      const res = await api('/hub/api/v1/onboard/mint', {
        method: 'POST',
        body: {
          deviceId: row.deviceId,
          deviceClass: row.surface,
          scopeProfile: row.defaultProfile,
          environmentIds: row.missingEnvIds,
        },
      });
      renderMintedLinks(res);
      showToast(`Minted ${res.links.length} pairing link(s) for missing hosts.`);
    } catch (err) {
      showToast(err.message, true);
    }
  }

  async function panicRevokeDevice(deviceId, label) {
    if (!confirm(`Panic Revoke "${label}" across ALL hosts (online immediately + offline queued)?`)) {
      return;
    }
    try {
      const res = await api(`/hub/api/v1/devices/${encodeURIComponent(deviceId)}/revoke`, {
        method: 'POST',
        body: {},
      });
      showToast(
        `Panic Revoke complete: ${res.revokedOnline.length} revoked online, ${res.queuedOfflineHosts.length} offline queued.`,
      );
      await loadDevices();
    } catch (err) {
      showToast(err.message, true);
    }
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
            class: 'btn btn-danger',
            text: 'Execute Safe Lockdown',
            onclick: async () => {
              try {
                const res = await api('/hub/api/v1/lockdown', {
                  method: 'POST',
                  body: { dryRun: false, includePeerLinks: false },
                });
                showToast(`Safe Lockdown complete: ${res.revoked.length} revoked, ${res.preserved.length} preserved.`);
                closeDrawer();
                await loadDevices();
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
    return Boolean(host.online) && host.status !== 'quarantined' && host.status !== 'decommissioning';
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

    // Sort eligible hosts first, then alphabetically by label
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

  async function loadWorkers() {
    const [data, recipesRes, poolsRes] = await Promise.all([
      api('/hub/api/v1/workers/tokens'),
      api('/hub/api/v1/recipes').catch(() => ({ recipes: [] })),
      api('/hub/api/v1/pools').catch(() => ({ pools: [] })),
    ]);
    state.workers = data;
    state.recipes = recipesRes.recipes || [];
    state.pools = poolsRes.pools || [];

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
                el('td', { text: `core:${t.inboundFromCore} ws:${t.inboundFromWs} out:${t.outboundAccess}` }),
                el('td', { text: `${t.usesCount} / ${t.maxUses}` }),
                el('td', { text: t.revokedAt ? 'revoked' : t.expiresAt }),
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

    const wrkWrap = $('workers-list-wrap');
    const workers = data.workers || [];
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
            ]),
          ),
          el(
            'tbody',
            {},
            workers.map((w) =>
              el('tr', {}, [
                el('td', { text: w.label }),
                el('td', { text: `${w.lifecycle} (reap ${w.reapAfterMinutes ?? 15}m)` }),
                el('td', {}, statusBadge(w.status, w.online)),
                el('td', {}, el('code', { text: w.primaryUrl })),
                el('td', {}, el('code', { text: w.tailscaleStableId || '—' })),
              ]),
            ),
          ),
        ]),
      );
    }

    // Workspace Recipes table & pool recipe selector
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
                  el('td', { text: String((r.repos || []).length) }),
                  el('td', { text: `${r.ttlSeconds}s` }),
                  el(
                    'td',
                    {},
                    el('button', {
                      type: 'button',
                      class: 'btn btn-danger btn-sm',
                      text: 'Delete',
                      onclick: async () => {
                        if (!confirm(`Delete workspace recipe "${r.name}"?`)) return;
                        try {
                          await api(`/hub/api/v1/recipes/${encodeURIComponent(r.id)}`, {
                            method: 'DELETE',
                          });
                          showToast(`Deleted recipe "${r.name}".`);
                          await loadWorkers();
                        } catch (err) {
                          showToast(err.message, true);
                        }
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

    // Declarative Worker Pools table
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
                  el('td', { text: `minIdle ${p.minIdle} / max ${p.maxTotal}` }),
                  el('td', { text: `${p.observedRunning} running · ${p.observedIdle} idle` }),
                  el('td', {}, renderScaleIntentBadge(p.scaleIntent)),
                  el('td', {}, [
                    el('code', { text: p.lastAgentHeartbeatAt || 'never' }),
                    p.lastAgentNode ? el('div', { class: 'hint', text: p.lastAgentNode }) : null,
                  ]),
                  el(
                    'td',
                    {},
                    el('div', { class: 'actions' }, [
                      el('button', {
                        type: 'button',
                        class: 'btn btn-secondary btn-sm',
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
                        onclick: async () => {
                          if (!confirm(`Delete worker pool "${p.name}"?`)) return;
                          try {
                            await api(`/hub/api/v1/pools/${encodeURIComponent(p.id)}`, {
                              method: 'DELETE',
                            });
                            showToast(`Deleted pool "${p.name}".`);
                            await loadWorkers();
                          } catch (err) {
                            showToast(err.message, true);
                          }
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
  }

  function buildAuditRow(row) {
    return el('tr', {}, [
      el('td', { text: row.ts }),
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
        if (state.audit.length > 200) state.audit.length = 200;
        const tbody = $('audit-tbody');
        if (tbody) {
          tbody.prepend(buildAuditRow(row));
          while (tbody.children.length > 200) {
            tbody.removeChild(tbody.lastChild);
          }
        }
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
    state.audit = data.entries || [];
    const tbody = $('audit-tbody');
    tbody.replaceChildren(...state.audit.map((row) => buildAuditRow(row)));
  }

  // ---- Agent Tokens Tab ----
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
    try {
      const data = await api('/hub/api/v1/tokens');
      state.tokens = data.tokens || [];
    } catch (err) {
      if (err.status === 401 || err.status === 403) {
        wrap.replaceChildren(
          el('p', {
            class: 'hint',
            text: 'Unlock with your WebAuthn passkey to view and manage scoped agent API tokens.',
          }),
        );
        return;
      }
      throw err;
    }

    if (state.tokens.length === 0) {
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
              ? `${tok.lastUsedAt}${tok.lastUsedIp ? ` (${tok.lastUsedIp})` : ''}`
              : 'never';
            const revokeBtn = tok.revokedAt
              ? el('span', { class: 'badge badge-muted', text: 'revoked' })
              : el('button', {
                  type: 'button',
                  class: 'btn btn-danger btn-sm',
                  text: 'Revoke',
                  onclick: async () => {
                    try {
                      await api(`/hub/api/v1/tokens/${encodeURIComponent(tok.id)}`, {
                        method: 'DELETE',
                        body: {},
                      });
                      showToast(`Revoked agent token ${tok.label}.`);
                      await loadTokens();
                    } catch (err) {
                      showToast(err.message, true);
                    }
                  },
                });
            return el('tr', {}, [
              el('td', {}, el('code', { text: `t3h_${tok.id}…` })),
              el('td', { text: tok.label }),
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
              el('td', { text: lastUsedText }),
              el('td', { text: tok.expiresAt || 'never' }),
              el('td', {}, statusNode),
              el('td', {}, revokeBtn),
            ]);
          }),
        ),
      ]),
    );
  }

  // ---- Doctor & Encrypted Backup Tab ----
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
          el('div', { class: 'stat-value doctor-ts', text: String(report.generatedAt || '—') }),
        ]),
      );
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
    state.activeTab = tabName;
    for (const btn of document.querySelectorAll('.tab')) {
      const isMatch = btn.getAttribute('data-tab') === tabName;
      btn.classList.toggle('active', isMatch);
      btn.setAttribute('aria-selected', String(isMatch));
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

  // ---- Event Wiring ----
  function wireEvents() {
    for (const btn of document.querySelectorAll('.tab')) {
      btn.addEventListener('click', () => void switchTab(btn.getAttribute('data-tab')));
    }

    $('btn-unlock').addEventListener('click', () => void unlockWithPasskey());
    $('btn-bootstrap-passkey').addEventListener('click', () => {
      $('bootstrap-modal').classList.remove('hidden');
    });
    $('btn-bootstrap-cancel').addEventListener('click', () => {
      $('bootstrap-modal').classList.add('hidden');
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
        await api('/hub/api/v1/auth/logout', { method: 'POST', body: {} });
        await refreshAuthStatus();
        showToast('Session locked.');
      } catch (err) {
        showToast(err.message, true);
      }
    });

    $('btn-drawer-close').addEventListener('click', closeDrawer);
    $('drawer-backdrop').addEventListener('click', closeDrawer);

    // Quick Overview Actions
    $('btn-quick-onboard').addEventListener('click', async () => {
      await switchTab('devices');
      $('form-onboard').classList.remove('hidden');
    });
    $('btn-quick-enroll').addEventListener('click', async () => {
      await switchTab('environments');
      $('form-enroll').classList.remove('hidden');
    });
    $('btn-quick-worker').addEventListener('click', () => void switchTab('workers'));
    $('btn-quick-reconcile').addEventListener('click', async () => {
      try {
        const res = await api('/hub/api/v1/mesh/reconcile', { method: 'POST', body: {} });
        showToast(`Reconciled: ${res.result.linkedEdges} linked, ${res.result.relinkedEdges} re-linked.`);
        await loadOverview();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    // Environments
    $('btn-toggle-enroll').addEventListener('click', () => $('form-enroll').classList.toggle('hidden'));
    $('btn-cancel-enroll').addEventListener('click', () => $('form-enroll').classList.add('hidden'));
    $('btn-refresh-envs').addEventListener('click', () => void loadEnvironments());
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
    $('btn-mesh-reconcile').addEventListener('click', async () => {
      try {
        const res = await api('/hub/api/v1/mesh/reconcile', { method: 'POST', body: {} });
        showToast(`Mesh reconciled (${res.result.durationMs}ms).`);
        await loadMesh();
      } catch (err) {
        showToast(err.message, true);
      }
    });
    $('btn-mesh-force-relink').addEventListener('click', async () => {
      if (!confirm('Force re-link all active directed edges? Old sessions will be revoked automatically.')) return;
      try {
        const res = await api('/hub/api/v1/mesh/reconcile', { method: 'POST', body: { forceRelink: true } });
        showToast(`Force re-linked ${res.result.relinkedEdges} edge(s), revoked ${res.result.revokedOrphans} orphan(s).`);
        await loadMesh();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    // Devices
    $('btn-toggle-onboard').addEventListener('click', () => {
      $('form-onboard').classList.toggle('hidden');
      renderOnboardHostPicker();
    });
    $('btn-cancel-onboard').addEventListener('click', () => $('form-onboard').classList.add('hidden'));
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

    // Workers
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
          showToast('Created worker pool.');
          await loadWorkers();
        } catch (err) {
          showToast(err.message, true);
        }
      });
    }

    // Agent Tokens
    renderTokenScopeCheckboxes(AGENT_SCOPE_PRESETS.orchestrator);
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
    const btnAuditLive = $('btn-audit-live');
    if (btnAuditLive) {
      btnAuditLive.addEventListener('click', () => {
        if (state.auditLive) stopAuditLive();
        else startAuditLive();
      });
    }
    window.addEventListener('beforeunload', () => stopAuditLive());
  }

  async function init() {
    wireEvents();
    try {
      await refreshAuthStatus();
      await loadOverview();
      applyHashEnrollPrefill();
    } catch (err) {
      showToast(`Startup error: ${err.message}`, true);
    }
  }

  document.addEventListener('DOMContentLoaded', () => void init());
})();
