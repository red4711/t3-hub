import fs from 'node:fs';
import http from 'node:http';
import net, { type AddressInfo } from 'node:net';
import path from 'node:path';
import type {
  AuthenticationResponseJSON,
  RegistrationResponseJSON,
} from '@simplewebauthn/server';
import type { AuditLogger } from './audit.ts';
import { UrlGuardError, type DnsLookupFn } from './auth/url-guard.ts';
import {
  CLI_CEREMONY_HEADER_NAME,
  CLI_SESSION_TOKEN_PREFIX,
  STRICT_SECURITY_HEADERS,
  WebAuthnService,
  buildClearSessionCookie,
  hasDuplicateSessionCookie,
  hasSessionCookie,
  sanitizeUserAgent,
  verifyCsrfAndOrigin,
} from './auth/webauthn.ts';
import {
  authorizeOwnerWhoIs,
  extractRightmostForwardedIp,
  type WhoIsProvider,
  type WhoIsResult,
} from './auth/whois.ts';
import type { HubConfig } from './config.ts';
import { HubCore } from './core/hub-core.ts';
import { PROMETHEUS_CONTENT_TYPE } from './core/metrics.ts';
import type { AuditLogRecord, HubDatabase, SanitizedEnvironmentDto } from './db.ts';
import type {
  HealthcheckFetchFn,
  MeshReconciler,
  TailscaledStatusFn,
} from './mesh/reconciler.ts';
import { AGENT_SCOPES, CoreError, type Actor } from './ops/types.ts';
import { RedactedError, sanitizeErrorMessage } from './redact.ts';
import type { MeshRoutes } from './routes/mesh.ts';
import type { OnboardRoutes } from './routes/onboard.ts';
import type { WorkerRoutes, WorkerUrlResolverFn } from './routes/workers.ts';
import type { T3Client } from './t3/client.ts';

const MAX_BODY_BYTES = 64 * 1024;
const MAX_SSE_CLIENTS = 16;
const SSE_HEARTBEAT_INTERVAL_MS = 25_000;
const UI_ROUTE_PATHS = new Set<string>([
  '/hub',
  '/hub/',
  '/hub/assets/app.js',
  '/hub/assets/app.css',
  // SOLE ENUMERATED TICKET-AUTHED HUMAN EXCEPTION (Track B Launchpad static shell — zero fleet data):
  // Safe even if publicly exposed without tailnet (public-exposure battle-test bar).
  '/hub/enroll',
  '/hub/enroll/',
  '/hub/assets/enroll.js',
  '/hub/assets/enroll.css',
]);

const ALLOWED_HTTP_METHODS = new Set<string>(['GET', 'POST', 'PATCH', 'PUT', 'DELETE']);
const ONBOARD_SESSION_TICKET_HEADER = 'x-t3-hub-enroll-ticket';
const ONBOARD_SESSION_ROUTE_RE = /^\/hub\/api\/v1\/onboard\/sessions(?:\/|$)/;
const ONBOARD_SESSION_TICKET_API_RE =
  /^\/hub\/api\/v1\/onboard\/sessions\/([^/]+)(?:\/(claim|mint-host))?$/;
const ONBOARD_SESSION_TICKET_ONLY_SUB_RE =
  /^\/hub\/api\/v1\/onboard\/sessions\/[^/]+\/(?:claim|mint-host)$/;
const BEARER_HEADER_RE = /^Bearer\s+(\S+)$/i;
const WORKER_LEAVE_TOKEN_FORMAT_RE = /^t3wl_[A-Za-z0-9_-]{43}$/;

function countRawHeader(req: http.IncomingMessage, headerNameLower: string): number {
  const raw = req.rawHeaders;
  if (!Array.isArray(raw)) return 0;
  let count = 0;
  for (let i = 0; i < raw.length; i += 2) {
    if (raw[i]?.toLowerCase() === headerNameLower) {
      count += 1;
    }
  }
  return count;
}

interface MountedUiAdapter {
  serve(pathname: string, res: http.ServerResponse): boolean;
}

export interface HubServerDependencies {
  config: HubConfig;
  core?: HubCore;
  db?: HubDatabase;
  audit?: AuditLogger;
  whois?: WhoIsProvider;
  t3Client?: T3Client;
  webauthn?: WebAuthnService;
  reconciler?: MeshReconciler;
  dnsLookup?: DnsLookupFn;
  fetchFn?: typeof fetch;
  pingFetchFn?: HealthcheckFetchFn;
  tailscaledStatusFn?: TailscaledStatusFn;
  workerUrlResolver?: WorkerUrlResolverFn;
  localIps?: readonly string[];
  nowFn?: () => number;
}

function decodePathParam(raw: string): string {
  try {
    return decodeURIComponent(raw);
  } catch {
    throw new RedactedError('invalid_uri_encoding', 'Malformed percent-encoding in URL path', 400);
  }
}

function isWebAuthnRoute(pathname: string): boolean {
  return (
    pathname.startsWith('/hub/api/v1/auth/webauthn/') ||
    pathname.startsWith('/hub/api/v1/auth/cli/') ||
    pathname.startsWith('/hub/api/v1/auth/sessions') ||
    pathname === '/hub/api/v1/auth/passkeys' ||
    pathname === '/hub/api/v1/auth/logout'
  );
}

function isCliSessionAllowedAuthRoute(pathname: string): boolean {
  return (
    pathname === '/hub/api/v1/auth/status' ||
    pathname === '/hub/api/v1/auth/whoami' ||
    pathname === '/hub/api/v1/auth/logout' ||
    pathname === '/hub/api/v1/auth/sessions' ||
    pathname === '/hub/api/v1/auth/sessions/revoke-others' ||
    /^\/hub\/api\/v1\/auth\/sessions\/[^/]+$/.test(pathname) ||
    pathname === '/hub/api/v1/auth/passkeys'
  );
}

function isCliPreAuthCeremonyRoute(method: string, pathname: string): boolean {
  return (
    method === 'POST' &&
    (pathname === '/hub/api/v1/auth/cli/start' || pathname === '/hub/api/v1/auth/cli/poll')
  );
}

function isLane2WorkerProtocolRoute(pathname: string): boolean {
  return (
    pathname === '/hub/api/v1/workers/join' ||
    /^\/hub\/api\/v1\/workers\/[^/]+\/leave$/.test(pathname)
  );
}

function hasForbiddenAdminForwardHeaders(req: http.IncomingMessage): boolean {
  return (
    req.headers['x-forwarded-for'] !== undefined ||
    req.headers['forwarded'] !== undefined ||
    req.headers['x-real-ip'] !== undefined
  );
}

/**
 * Layer 2 — Thin HTTP Control-Plane API + Dual-Path Auth Transport Adapter over `HubCore`.
 *
 * - `httpServer` (hub.sock / tailscale serve): Owner WebAuthn + Path 1 WhoIs-bound `t3h_` Bearer tokens
 *   + Lane 2 worker join/leave + optional strict-CSP `/hub` Web UI.
 * - `adminHttpServer` (admin.sock, 0600, NEVER exposed to tailscale serve): Path 2 local-admin Unix socket
 *   with full Control-Plane API parity and strict rejection of proxy forwarding headers.
 */
export class HubServer {
  public readonly core: HubCore;
  public readonly config: HubConfig;
  public readonly db: HubDatabase;
  public readonly audit: AuditLogger;
  public readonly whois: WhoIsProvider;
  public readonly t3Client: T3Client;
  public readonly webauthn: WebAuthnService;
  public readonly reconciler: MeshReconciler;
  public readonly onboardRoutes: OnboardRoutes;
  public readonly meshRoutes: MeshRoutes;
  public readonly workerRoutes: WorkerRoutes;
  public readonly httpServer: http.Server;
  public readonly adminHttpServer: http.Server;
  public readonly serveUi: boolean;

  private readonly ownsCore: boolean;
  private readonly activeSseClients = new Set<{
    res: http.ServerResponse;
    kind: Actor['kind'];
    sessionId: string | null;
    tokenId: string | null;
    cleanup: (closingServer?: boolean) => void;
    verifyCredentialActive: () => boolean;
  }>();
  private uiAdapterPromise: Promise<MountedUiAdapter> | null = null;
  private boundSocketPath: string | null = null;
  private boundAdminSocketPath: string | null = null;
  private boundAddress: AddressInfo | string | null = null;

  constructor(deps: HubServerDependencies) {
    this.config = deps.config;
    this.serveUi = deps.config.serveUi !== false;
    this.ownsCore = !deps.core;
    this.core =
      deps.core ??
      new HubCore({
        config: deps.config,
        db: deps.db,
        audit: deps.audit,
        whois: deps.whois,
        t3Client: deps.t3Client,
        reconciler: deps.reconciler,
        dnsLookup: deps.dnsLookup,
        fetchFn: deps.fetchFn,
        pingFetchFn: deps.pingFetchFn,
        tailscaledStatusFn: deps.tailscaledStatusFn,
        workerUrlResolver: deps.workerUrlResolver,
        localIps: deps.localIps,
        nowFn: deps.nowFn,
      });

    this.db = this.core.db;
    this.audit = this.core.audit;
    this.whois = this.core.whois;
    this.t3Client = this.core.t3Client;
    this.reconciler = this.core.reconciler;
    this.onboardRoutes = this.core.onboardRoutes;
    this.meshRoutes = this.core.meshRoutes;
    this.workerRoutes = this.core.workerRoutes;
    this.webauthn =
      deps.webauthn ?? new WebAuthnService(this.db, deps.config, deps.nowFn, this.audit);

    this.httpServer = http.createServer((req, res) => {
      void this.handleRequest(req, res);
    });
    this.adminHttpServer = http.createServer((req, res) => {
      void this.handleAdminRequest(req, res);
    });
    // H-27: Explicit request & headers timeouts on HTTP servers
    this.httpServer.requestTimeout = 15_000;
    this.httpServer.headersTimeout = 10_000;
    this.adminHttpServer.requestTimeout = 15_000;
    this.adminHttpServer.headersTimeout = 10_000;

    // Battle-test hardening: explicitly deny any WebSocket / protocol Upgrade attempts on both listeners
    const rejectUpgrade = (_req: http.IncomingMessage, socket: net.Socket) => {
      socket.write('HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
      socket.destroy();
    };
    this.httpServer.on('upgrade', rejectUpgrade);
    this.adminHttpServer.on('upgrade', rejectUpgrade);
  }

  public startReconciler(): void {
    this.core.startReconciler();
  }

  private assertSecureSocketDir(dir: string): void {
    if (process.platform === 'win32') return;
    const st = fs.lstatSync(dir);
    if (st.isSymbolicLink() || !st.isDirectory()) {
      throw new Error(`insecure_socket_dir: ${dir} must be a regular directory (not a symlink)`);
    }
    if (typeof process.geteuid === 'function' && st.uid !== process.geteuid()) {
      throw new Error(`insecure_socket_dir: ${dir} must be owned by current euid (${process.geteuid()})`);
    }
    const mode = st.mode & 0o777;
    if ((mode & 0o022) !== 0) {
      throw new Error(
        `insecure_socket_dir: ${dir} has overly permissive mode 0${mode.toString(8)} (group/world write forbidden)`,
      );
    }
  }

  private isUnixSocketLive(socketPath: string): Promise<boolean> {
    return new Promise<boolean>((resolve) => {
      const probe = net.createConnection(socketPath);
      const timer = setTimeout(() => {
        probe.destroy();
        resolve(false);
      }, 500);
      timer.unref();
      probe.once('connect', () => {
        clearTimeout(timer);
        probe.destroy();
        resolve(true);
      });
      probe.once('error', () => {
        clearTimeout(timer);
        probe.destroy();
        resolve(false);
      });
    });
  }

  private async listenUnixServer(server: http.Server, socketPath: string): Promise<string> {
    const dir = path.dirname(socketPath);
    fs.mkdirSync(dir, { recursive: true, mode: 0o750 });
    // H-26: Validate socket directory ownership and permissions (no symlink, no group/world write)
    this.assertSecureSocketDir(dir);

    let existingStat: fs.Stats | null = null;
    try {
      existingStat = fs.lstatSync(socketPath);
    } catch {
      existingStat = null;
    }

    if (existingStat) {
      if (!existingStat.isSocket()) {
        throw new Error(`Refusing to unlink non-socket path: ${socketPath}`);
      }
      // H-26: Single-instance guard — refuse to unlink a live listening socket!
      if (await this.isUnixSocketLive(socketPath)) {
        throw new Error(`already_running: active t3-hub instance already listening on ${socketPath}`);
      }
      fs.unlinkSync(socketPath);
    }

    // P2-13: Set process.umask(0o077) around Unix socket listen() so socket creation is never racy
    const prevUmask = process.umask(0o077);
    try {
      await new Promise<void>((resolve, reject) => {
        const onError = (err: Error) => {
          server.off('listening', onListening);
          reject(err);
        };
        const onListening = () => {
          server.off('error', onError);
          resolve();
        };
        server.once('error', onError);
        server.once('listening', onListening);
        server.listen(socketPath);
      });
    } finally {
      process.umask(prevUmask);
    }

    // H-26: Verify lstat isSocket() before chmod so chmod can never follow a swapped symlink
    const boundStat = fs.lstatSync(socketPath);
    if (boundStat.isSocket()) {
      fs.chmodSync(socketPath, 0o600);
    }
    return socketPath;
  }

  public async listenUnix(socketPath = this.config.socketPath): Promise<string> {
    const bound = await this.listenUnixServer(this.httpServer, socketPath);
    this.boundSocketPath = bound;
    this.boundAddress = bound;
    return bound;
  }

  public async listenAdminUnix(socketPath = this.config.adminSocketPath): Promise<string | null> {
    if (!socketPath) return null;
    if (this.boundSocketPath && path.resolve(socketPath) === path.resolve(this.boundSocketPath)) {
      throw new Error('admin.sock path must be distinct from hub.sock path');
    }
    const bound = await this.listenUnixServer(this.adminHttpServer, socketPath);
    this.boundAdminSocketPath = bound;
    return bound;
  }

  public async listenLoopbackForTests(port = 0): Promise<AddressInfo> {
    if (!this.config.allowLoopbackForTests) {
      throw new Error(
        'TCP listener is forbidden in production mode; use listenUnix() on a 0600 Unix domain socket',
      );
    }

    await new Promise<void>((resolve, reject) => {
      const onError = (err: Error) => {
        this.httpServer.off('listening', onListening);
        reject(err);
      };
      const onListening = () => {
        this.httpServer.off('error', onError);
        resolve();
      };
      this.httpServer.once('error', onError);
      this.httpServer.once('listening', onListening);
      this.httpServer.listen(port, '127.0.0.1');
    });

    const addr = this.httpServer.address();
    if (!addr || typeof addr === 'string') {
      throw new Error('Expected TCP AddressInfo for loopback listener');
    }
    this.boundAddress = addr;
    return addr;
  }

  public getAddress(): AddressInfo | string | null {
    return this.boundAddress;
  }

  public getAdminSocketPath(): string | null {
    return this.boundAdminSocketPath;
  }

  /**
   * H-07: Forcefully closes any remaining keep-alive / active HTTP connections on shutdown.
   */
  public closeAllConnections(): void {
    this.adminHttpServer.closeAllConnections?.();
    this.httpServer.closeAllConnections?.();
  }

  private closeSseClientsBySessionId(sessionId: string | null | undefined): void {
    if (!sessionId) return;
    for (const client of [...this.activeSseClients]) {
      if (client.kind === 'passkey' && client.sessionId === sessionId) {
        client.cleanup(false);
      }
    }
  }

  private closeSseClientsExceptSessionId(keepSessionId: string): void {
    for (const client of [...this.activeSseClients]) {
      if (client.kind === 'passkey' && client.sessionId !== keepSessionId) {
        client.cleanup(false);
      }
    }
  }

  private closeSseClientsByTokenIds(tokenIds: Iterable<string>): void {
    const idSet = new Set<string>();
    for (const id of tokenIds) {
      if (id) idSet.add(id);
    }
    if (idSet.size === 0) return;
    for (const client of [...this.activeSseClients]) {
      if (client.kind === 'agent-token' && client.tokenId && idSet.has(client.tokenId)) {
        client.cleanup(false);
      }
    }
  }

  private pruneInvalidSseClients(): void {
    for (const client of [...this.activeSseClients]) {
      if (!client.verifyCredentialActive()) {
        client.cleanup(false);
      }
    }
  }

  public async close(): Promise<void> {
    // Gracefully terminate all active SSE streams so server.close() never hangs
    for (const client of [...this.activeSseClients]) {
      client.cleanup(true);
    }

    if (this.adminHttpServer.listening) {
      await new Promise<void>((resolve, reject) => {
        this.adminHttpServer.close((err) => (err ? reject(err) : resolve()));
      });
    }
    if (this.boundAdminSocketPath && fs.existsSync(this.boundAdminSocketPath)) {
      try {
        const st = fs.lstatSync(this.boundAdminSocketPath);
        if (st.isSocket()) fs.unlinkSync(this.boundAdminSocketPath);
      } catch {
        // ignore cleanup race
      }
      this.boundAdminSocketPath = null;
    }

    if (this.httpServer.listening) {
      await new Promise<void>((resolve, reject) => {
        this.httpServer.close((err) => (err ? reject(err) : resolve()));
      });
    }
    if (this.boundSocketPath && fs.existsSync(this.boundSocketPath)) {
      try {
        const st = fs.lstatSync(this.boundSocketPath);
        if (st.isSocket()) fs.unlinkSync(this.boundSocketPath);
      } catch {
        // ignore cleanup race
      }
      this.boundSocketPath = null;
    }
    this.webauthn.close();
    if (this.ownsCore) {
      await this.core.close();
    }
  }

  public renewEnvironmentDpopToken(envId: string): Promise<SanitizedEnvironmentDto> {
    return this.core.renewEnvironmentDpopToken(envId);
  }

  private async getUiAdapter(): Promise<MountedUiAdapter> {
    if (!this.uiAdapterPromise) {
      this.uiAdapterPromise = import('./ui-adapter.ts').then((mod) => mod.createUiAdapter());
    }
    return this.uiAdapterPromise;
  }

  /**
   * Path 2 — Dedicated Local Admin Unix Socket (`admin.sock`, 0600, NEVER exposed to tailscale serve).
   */
  private async handleAdminRequest(
    req: http.IncomingMessage,
    res: http.ServerResponse,
  ): Promise<void> {
    this.applySecurityHeaders(res);

    const method = (req.method ?? 'GET').toUpperCase();
    if (!ALLOWED_HTTP_METHODS.has(method)) {
      res.setHeader('Allow', 'GET, POST, PATCH, PUT, DELETE');
      this.sendJson(res, 405, {
        error: 'method_not_allowed',
        coreCode: 'VALIDATION',
        message: `HTTP method ${method} is not allowed`,
      });
      return;
    }

    // Reject duplicate session cookies to prevent cookie-tossing / fixation smuggling
    if (hasDuplicateSessionCookie(req.headers['cookie'])) {
      this.sendJson(res, 400, {
        error: 'duplicate_session_cookie',
        coreCode: 'VALIDATION',
        message: 'Duplicate session cookies are forbidden',
      });
      return;
    }

    let parsedUrl: URL;
    try {
      parsedUrl = new URL(req.url ?? '/', 'http://t3-hub.admin.local');
    } catch {
      this.sendJson(res, 400, { error: 'invalid_request_url' });
      return;
    }

    const pathname = parsedUrl.pathname;

    // Defense-in-depth: NEVER accept proxied requests on admin.sock
    if (hasForbiddenAdminForwardHeaders(req)) {
      this.audit.record({
        actor: 'local-admin',
        action: `admin_sock.${method.toLowerCase()}`,
        target: pathname,
        outcome: 'denied',
        detail: { reason: 'forwarded_headers_forbidden_on_admin_socket' },
      });
      this.sendJson(res, 403, {
        error: 'forwarded_headers_forbidden_on_admin_socket',
        coreCode: 'FORBIDDEN',
        message: 'Proxy forwarding headers (X-Forwarded-For, Forwarded, X-Real-IP) are forbidden on admin.sock',
      });
      return;
    }

    // Only expose Control-Plane API routes (never Web UI, WebAuthn ceremony, or Lane 2 worker join/leave)
    if (
      !pathname.startsWith('/hub/api/v1/') ||
      isWebAuthnRoute(pathname) ||
      isLane2WorkerProtocolRoute(pathname)
    ) {
      this.sendJson(res, 404, { error: 'not_found' });
      return;
    }

    const actor: Actor = {
      kind: 'local-admin',
      id: 'local-admin',
      subject: 'local-admin',
      scopes: AGENT_SCOPES,
    };

    try {
      await this.dispatchApiOperation(req, res, method, pathname, parsedUrl, actor);
    } catch (err) {
      this.handleRouteError(res, actor.id, method, pathname, err);
    }
  }

  private async handleRequest(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    this.applySecurityHeaders(res);

    const method = (req.method ?? 'GET').toUpperCase();
    if (!ALLOWED_HTTP_METHODS.has(method)) {
      res.setHeader('Allow', 'GET, POST, PATCH, PUT, DELETE');
      this.sendJson(res, 405, {
        error: 'method_not_allowed',
        coreCode: 'VALIDATION',
        message: `HTTP method ${method} is not allowed`,
      });
      return;
    }

    // Reject duplicate session cookies to prevent cookie-tossing / fixation smuggling
    if (hasDuplicateSessionCookie(req.headers['cookie'])) {
      this.sendJson(res, 400, {
        error: 'duplicate_session_cookie',
        coreCode: 'VALIDATION',
        message: 'Duplicate session cookies are forbidden',
      });
      return;
    }

    let parsedUrl: URL;
    try {
      parsedUrl = new URL(req.url ?? '/', 'http://t3-hub.local');
    } catch {
      this.sendJson(res, 400, { error: 'invalid_request_url' });
      return;
    }

    const pathname = parsedUrl.pathname;

    // Minimal public healthcheck endpoint (via HubCore)
    if (method === 'GET' && pathname === '/hub/api/v1/health') {
      const payload = await this.core.execute('system.health', {
        kind: 'passkey',
        id: 'anonymous',
        authenticated: false,
      });
      this.sendJson(res, 200, payload);
      return;
    }

    // ---- Lane 2 Worker Routes (Tailscale WhoIs + cryptographic join/leave tokens; rate-limited) ----
    if (method === 'POST' && pathname === '/hub/api/v1/workers/join') {
      const peerIp = extractRightmostForwardedIp(req.headers['x-forwarded-for']);
      if (!peerIp) {
        this.sendJson(res, 403, { error: 'forbidden', message: 'Forbidden' });
        return;
      }
      // P1-2: Verify Tailscale WhoIs BEFORE charging shared worker_join global quota so
      // public-internet probes cannot exhaust quota for legitimate Tailscale workers.
      let joinWhois: WhoIsResult | null;
      try {
        joinWhois = await this.whois.lookup(peerIp);
      } catch (err) {
        this.sendJson(res, 502, {
          error: 'whois_unavailable',
          message: sanitizeErrorMessage(err),
        });
        return;
      }
      if (
        !joinWhois ||
        !joinWhois.nodeStableId ||
        !joinWhois.nodeName ||
        joinWhois.nodeTags.length === 0
      ) {
        const unauthRl = this.webauthn.consumeRateLimit('worker_join_unauth', peerIp, undefined, {
          useGlobal: false,
        });
        if (!unauthRl.allowed) {
          res.setHeader('Retry-After', String(unauthRl.retryAfterSeconds));
          this.sendJson(res, 429, { error: 'rate_limited', coreCode: 'UPSTREAM_ERROR' });
          return;
        }
        this.audit.record({
          actor: joinWhois?.nodeName || joinWhois?.userLogin || peerIp,
          action: 'worker.join.denied',
          outcome: 'denied',
          detail: {
            reason: !joinWhois ? 'whois_not_found' : 'missing_required_worker_tag',
            peerIp,
          },
        });
        this.sendJson(res, 403, {
          error: 'worker_whois_forbidden',
          message: 'Worker join requires a tagged Tailscale node identity',
        });
        return;
      }
      const rl = this.webauthn.consumeRateLimit('worker_join', peerIp);
      if (!rl.allowed) {
        res.setHeader('Retry-After', String(rl.retryAfterSeconds));
        this.sendJson(res, 429, { error: 'rate_limited', coreCode: 'UPSTREAM_ERROR' });
        return;
      }
      try {
        const body = await this.readJsonBody(req);
        const result = await this.core.handleWorkerJoin(peerIp, body);
        this.sendJson(res, result.alreadyEnrolled ? 200 : 201, result);
      } catch (err) {
        this.handleRouteError(res, peerIp, method, pathname, err);
      }
      return;
    }

    const workerLeaveMatch = /^\/hub\/api\/v1\/workers\/([A-Za-z0-9_-]+)\/leave$/.exec(pathname);
    if (method === 'POST' && workerLeaveMatch?.[1]) {
      const peerIp = extractRightmostForwardedIp(req.headers['x-forwarded-for']);
      if (!peerIp) {
        this.sendJson(res, 403, { error: 'forbidden', message: 'Forbidden' });
        return;
      }
      // P1-2: Verify Tailscale WhoIs & leaveToken format BEFORE charging shared worker_leave quota.
      // Always preserve the uniform 403 response body (no existence oracle).
      let leaveWhois: WhoIsResult | null;
      try {
        leaveWhois = await this.whois.lookup(peerIp);
      } catch (err) {
        this.sendJson(res, 502, {
          error: 'whois_unavailable',
          message: sanitizeErrorMessage(err),
        });
        return;
      }
      if (!leaveWhois || !leaveWhois.nodeStableId) {
        const unauthRl = this.webauthn.consumeRateLimit('worker_leave_unauth', peerIp, undefined, {
          useGlobal: false,
        });
        if (!unauthRl.allowed) {
          res.setHeader('Retry-After', String(unauthRl.retryAfterSeconds));
          this.sendJson(res, 429, { error: 'rate_limited', coreCode: 'UPSTREAM_ERROR' });
          return;
        }
        this.audit.record({
          actor: peerIp,
          action: 'worker.leave.denied',
          target: workerLeaveMatch[1],
          outcome: 'denied',
          detail: { reason: 'whois_not_found', peerIp },
        });
        this.sendJson(res, 403, {
          error: 'worker_leave_forbidden',
          message: 'Worker leave denied',
        });
        return;
      }
      try {
        const body = await this.readJsonBody(req);
        const hdrToken = req.headers['x-t3-worker-leave-token'];
        const leaveToken =
          typeof hdrToken === 'string' && hdrToken.trim()
            ? hdrToken.trim()
            : typeof body['leaveToken'] === 'string'
              ? body['leaveToken'].trim()
              : undefined;
        if (!leaveToken || !WORKER_LEAVE_TOKEN_FORMAT_RE.test(leaveToken)) {
          const unauthRl = this.webauthn.consumeRateLimit('worker_leave_unauth', peerIp, undefined, {
            useGlobal: false,
          });
          if (!unauthRl.allowed) {
            res.setHeader('Retry-After', String(unauthRl.retryAfterSeconds));
            this.sendJson(res, 429, { error: 'rate_limited', coreCode: 'UPSTREAM_ERROR' });
            return;
          }
          this.audit.record({
            actor: leaveWhois.nodeName || peerIp,
            action: 'worker.leave.denied',
            target: workerLeaveMatch[1],
            outcome: 'denied',
            detail: { reason: 'invalid_leave_token', peerIp },
          });
          this.sendJson(res, 403, {
            error: 'worker_leave_forbidden',
            message: 'Worker leave denied',
          });
          return;
        }
        const rl = this.webauthn.consumeRateLimit('worker_leave', peerIp);
        if (!rl.allowed) {
          res.setHeader('Retry-After', String(rl.retryAfterSeconds));
          this.sendJson(res, 429, { error: 'rate_limited', coreCode: 'UPSTREAM_ERROR' });
          return;
        }
        const result = await this.core.handleWorkerLeave(peerIp, workerLeaveMatch[1], leaveToken);
        this.sendJson(res, 200, result);
      } catch (err) {
        this.handleRouteError(res, peerIp, method, pathname, err);
      }
      return;
    }

    // Optional Layer 2 Web UI routes: when serveUi === false (T3_HUB_SERVE_UI=0), return 404 immediately!
    const isUiRoute = this.serveUi && method === 'GET' && UI_ROUTE_PATHS.has(pathname);

    if (!isUiRoute && !pathname.startsWith('/hub/api/v1/')) {
      this.sendJson(res, 404, { error: 'not_found' });
      return;
    }

    // Extract peer IP from rightmost X-Forwarded-For hop & perform Tailscale WhoIs lookup
    const peerIp = extractRightmostForwardedIp(req.headers['x-forwarded-for']);
    if (!peerIp) {
      this.audit.record({
        actor: 'unknown',
        action: `http.${method.toLowerCase()}`,
        target: pathname,
        outcome: 'denied',
        detail: { reason: 'missing_or_invalid_forwarded_ip' },
      });
      this.sendJson(res, 403, { error: 'forbidden', message: 'Forbidden' });
      return;
    }

    // P2-5: Uniform WhoIs denial response (zero enumeration oracle in HTTP body; detailed
    // reason preserved in audit_log + separate per-IP denial throttle that never impacts owner).
    const sendWhoIsDenied = (actorLabel: string, action: string, reason: string): void => {
      this.audit.record({
        actor: actorLabel,
        action,
        target: pathname,
        outcome: 'denied',
        detail: { reason, peerIp },
      });
      const rl = this.webauthn.consumeRateLimit('whois_denied', peerIp, undefined, {
        useGlobal: false,
      });
      if (!rl.allowed) {
        res.setHeader('Retry-After', String(rl.retryAfterSeconds));
        this.sendJson(res, 429, {
          error: 'rate_limited',
          coreCode: 'UPSTREAM_ERROR',
          message: 'Too many denied requests; retry shortly',
        });
        return;
      }
      this.sendJson(res, 403, { error: 'forbidden', message: 'Forbidden' });
    };

    let whoisRes: WhoIsResult | null;
    try {
      whoisRes = await this.whois.lookup(peerIp);
    } catch (err) {
      this.sendJson(res, 502, {
        error: 'whois_unavailable',
        message: sanitizeErrorMessage(err),
      });
      return;
    }

    const isMutating =
      method === 'POST' || method === 'PATCH' || method === 'PUT' || method === 'DELETE';

    // ---- Path 1 Auth: Scoped, Tailscale-WhoIs-Bound `Authorization: Bearer t3h_...` or `t3s_...` ----
    // P2-2: Count Authorization headers in req.rawHeaders because Node joins duplicate headers into a string.
    const rawAuthHeader = req.headers['authorization'];
    if (Array.isArray(rawAuthHeader) || countRawHeader(req, 'authorization') > 1) {
      this.sendJson(res, 400, {
        error: 'ambiguous_auth_credentials',
        coreCode: 'VALIDATION',
        message: 'Duplicate Authorization headers are forbidden',
      });
      return;
    }
    const authHeader = rawAuthHeader;
    if (authHeader !== undefined && authHeader.trim() !== '') {
      // Security Invariant (P2-4): reject mixed cookie + Bearer auth with 400 using canonical cookie parser
      if (hasSessionCookie(req.headers['cookie'])) {
        this.audit.record({
          actor: whoisRes?.nodeName || peerIp,
          action: 'auth.agent_token',
          target: pathname,
          outcome: 'denied',
          detail: { reason: 'ambiguous_auth_credentials', peerIp },
        });
        this.sendJson(res, 400, {
          error: 'ambiguous_auth_credentials',
          coreCode: 'VALIDATION',
          message: 'Cannot combine Authorization Bearer token with browser session cookie',
        });
        return;
      }

      // Bearer tokens are strictly confined to Control-Plane API routes (never Web UI)
      if (!pathname.startsWith('/hub/api/v1/')) {
        this.audit.record({
          actor: whoisRes?.nodeName || peerIp,
          action: 'auth.bearer',
          target: pathname,
          outcome: 'denied',
          detail: { reason: 'bearer_not_allowed_on_route', peerIp },
        });
        this.sendJson(res, 403, {
          error: 'bearer_not_allowed_on_route',
          coreCode: 'FORBIDDEN',
          message: 'Bearer authentication is not allowed on this route',
        });
        return;
      }

      if (!whoisRes) {
        sendWhoIsDenied(peerIp, 'auth.bearer', 'whois_not_found');
        return;
      }

      const bearerMatch = BEARER_HEADER_RE.exec(authHeader.trim());
      if (!bearerMatch?.[1]) {
        // NEVER fall back to cookie or owner auth on bad Authorization header!
        this.audit.record({
          actor: whoisRes.nodeName || peerIp,
          action: 'auth.agent_token',
          target: pathname,
          outcome: 'denied',
          detail: { reason: 'invalid_authorization_header', peerIp },
        });
        this.sendJson(res, 401, {
          error: 'invalid_agent_token',
          coreCode: 'UNAUTHORIZED',
          message: 'Authorization header must use Bearer scheme',
        });
        return;
      }

      const rawBearer = bearerMatch[1];

      // ---- Path 1A: Human CLI Passkey Session Bearer Token (`t3s_...`) ----
      if (rawBearer.startsWith(CLI_SESSION_TOKEN_PREFIX)) {
        // CLI session tokens may use owner APIs (including onboard session create/get/revoke
        // subject to stepUpRequired), but NEVER ticket-only /claim or /mint-host endpoints.
        if (
          (isWebAuthnRoute(pathname) && !isCliSessionAllowedAuthRoute(pathname)) ||
          ONBOARD_SESSION_TICKET_ONLY_SUB_RE.test(pathname)
        ) {
          this.audit.record({
            actor: whoisRes.nodeName || peerIp,
            action: 'auth.cli_session',
            target: pathname,
            outcome: 'denied',
            detail: { reason: 'bearer_not_allowed_on_route', peerIp },
          });
          this.sendJson(res, 403, {
            error: 'bearer_not_allowed_on_route',
            coreCode: 'FORBIDDEN',
            message: 'CLI session bearer token is not allowed on this route',
          });
          return;
        }

        const ownerDecision = authorizeOwnerWhoIs(whoisRes, this.config);
        if (!ownerDecision.authorized || !ownerDecision.actor) {
          sendWhoIsDenied(
            ownerDecision.actor ?? peerIp,
            'auth.cli_session',
            ownerDecision.reason ?? 'whois_denied',
          );
          return;
        }
        const ownerActor = ownerDecision.actor;

        // P1-1: Verify cryptographic CLI session token against SQLite FIRST so valid t3s_
        // sessions are NEVER locked out by failure-bucket exhaustion. Only enforce per-IP
        // failure throttling when validation actually fails.
        const cliCheck = this.webauthn.validateCliSessionTokenDetailed(rawBearer, ownerActor, {
          nodeStableId: whoisRes.nodeStableId,
          peerIp,
        });
        if (!cliCheck.session) {
          const failLimited = this.webauthn.isScopedFailureRateLimited('cli_session', peerIp);
          if (failLimited.limited) {
            res.setHeader('Retry-After', String(failLimited.retryAfterSeconds));
            this.audit.record({
              actor: ownerActor,
              action: 'auth.rate_limited',
              target: pathname,
              outcome: 'denied',
              detail: {
                bucket: 'cli_session_fail',
                peerIp,
                retryAfterSeconds: failLimited.retryAfterSeconds,
              },
            });
            this.sendJson(res, 429, {
              error: 'rate_limited',
              coreCode: 'UPSTREAM_ERROR',
              message: 'Too many failed authentication attempts',
            });
            return;
          }
          this.webauthn.recordScopedFailure('cli_session', peerIp);
          this.audit.record({
            actor: ownerActor,
            action: 'auth.session.denied',
            target: pathname,
            outcome: 'denied',
            detail: {
              sessionKind: 'cli',
              reason: cliCheck.reason ?? 'invalid_session',
              peerIp,
              nodeStableId: whoisRes.nodeStableId,
            },
          });
          const errCode =
            cliCheck.reason === 'idle_expired' || cliCheck.reason === 'absolute_expired'
              ? 'session_expired'
              : 'session_required';
          this.sendJson(res, 401, {
            error: errCode,
            coreCode: 'UNAUTHORIZED',
            reason: cliCheck.reason ?? 'invalid_session',
            message:
              errCode === 'session_expired'
                ? 'CLI session has expired; run "t3-hub login" to sign in again'
                : 'Valid CLI passkey session required; run "t3-hub login"',
          });
          return;
        }

        const cliSession = cliCheck.session;
        const isElevated = this.webauthn.isSessionElevated(cliSession);

        try {
          if (
            method === 'GET' &&
            (pathname === '/hub/api/v1/auth/status' || pathname === '/hub/api/v1/auth/whoami')
          ) {
            this.sendJson(res, 200, {
              authenticated: true,
              authKind: 'passkey',
              sessionKind: 'cli',
              actor: ownerActor,
              scopes: [...AGENT_SCOPES],
              tokenId: null,
              tokenLabel: null,
              nodeName: whoisRes.nodeName || null,
              ownerLogin: ownerActor,
              hasPasskeys: this.webauthn.hasRegisteredPasskeys(),
              passkeyCount: this.webauthn.listPasskeys(ownerActor).length,
              sessionId: cliSession.id,
              sessionExpiresAt: cliSession.expires_at,
              sessionAbsoluteExpiresAt: cliSession.absolute_expires_at,
              elevatedUntil: cliSession.elevated_until,
              isElevated,
              stepUpTtlSeconds: this.webauthn.stepUpTtlSeconds,
            });
            return;
          }

          if (method === 'POST' && pathname === '/hub/api/v1/auth/logout') {
            const revoked = this.webauthn.revokeSessionByRawToken(rawBearer, 'logout');
            // P1-4: Immediately terminate any live SSE streams bound to this CLI session
            this.closeSseClientsBySessionId(revoked.sessionId ?? cliSession.id);
            this.audit.record({
              actor: ownerActor,
              action: 'auth.logout',
              target: revoked.sessionId,
              outcome: 'ok',
              detail: { sessionKind: 'cli', peerIp },
            });
            this.sendJson(res, 200, { ok: true, revoked: revoked.revoked });
            return;
          }

          if (method === 'GET' && pathname === '/hub/api/v1/auth/sessions') {
            this.sendJson(res, 200, {
              sessions: this.webauthn.listActiveSessions(ownerActor, cliSession.id),
            });
            return;
          }

          if (method === 'POST' && pathname === '/hub/api/v1/auth/sessions/revoke-others') {
            const revokedCount = this.webauthn.revokeOtherSessions(
              ownerActor,
              cliSession.id,
              'revoke_others',
            );
            this.closeSseClientsExceptSessionId(cliSession.id);
            this.audit.record({
              actor: ownerActor,
              action: 'auth.session.revoke_others',
              target: cliSession.id,
              outcome: 'ok',
              detail: { revokedCount, sessionKind: 'cli' },
            });
            this.sendJson(res, 200, { ok: true, revokedCount });
            return;
          }

          const cliSessDelMatch = /^\/hub\/api\/v1\/auth\/sessions\/([^/]+)$/.exec(pathname);
          if (method === 'DELETE' && cliSessDelMatch?.[1]) {
            const targetId = decodePathParam(cliSessDelMatch[1]);
            const revoked = this.webauthn.revokeSessionById(targetId, ownerActor, 'user_revoked');
            if (revoked) {
              this.closeSseClientsBySessionId(targetId);
            }
            this.audit.record({
              actor: ownerActor,
              action: 'auth.session.revoke',
              target: targetId,
              outcome: revoked ? 'ok' : 'error',
              detail: { revoked, sessionKind: 'cli' },
            });
            if (!revoked) {
              this.sendJson(res, 404, { error: 'session_not_found', coreCode: 'NOT_FOUND' });
              return;
            }
            this.sendJson(res, 200, { ok: true, revoked: true, sessionId: targetId });
            return;
          }

          if (method === 'GET' && pathname === '/hub/api/v1/auth/passkeys') {
            this.sendJson(res, 200, { passkeys: this.webauthn.listPasskeys(ownerActor) });
            return;
          }

          const cliActor: Actor = {
            kind: 'passkey',
            id: ownerActor,
            authenticated: true,
            sessionId: cliSession.id,
            sessionKind: 'cli',
            elevatedUntil: cliSession.elevated_until,
            isElevated,
            nodeName: whoisRes.nodeName || undefined,
            nodeStableId: whoisRes.nodeStableId || undefined,
            peerIp,
          };

          await this.dispatchApiOperation(req, res, method, pathname, parsedUrl, cliActor);
        } catch (err) {
          this.handleRouteError(res, ownerActor, method, pathname, err);
        }
        return;
      }

      // ---- Path 1B: Scoped Agent API Token (`t3h_...`) ----
      // Strictly reject t3h_ Bearer tokens on WebAuthn routes AND ALL /hub/api/v1/onboard/sessions* routes!
      if (isWebAuthnRoute(pathname) || ONBOARD_SESSION_ROUTE_RE.test(pathname)) {
        this.audit.record({
          actor: whoisRes.nodeName || peerIp,
          action: 'auth.agent_token',
          target: pathname,
          outcome: 'denied',
          detail: { reason: 'bearer_not_allowed_on_route', peerIp },
        });
        this.sendJson(res, 403, {
          error: ONBOARD_SESSION_ROUTE_RE.test(pathname)
            ? 'owner_auth_required'
            : 'bearer_not_allowed_on_route',
          coreCode: 'FORBIDDEN',
          message: 'Bearer authentication is not allowed on this route',
        });
        return;
      }

      const verified = this.core.agentTokens.verifyBearerToken(
        rawBearer,
        whoisRes,
        isMutating,
      );
      if (!verified.ok) {
        const { failure } = verified;
        this.audit.record({
          actor: whoisRes.nodeName || peerIp,
          action: 'auth.agent_token',
          target: pathname,
          outcome: 'denied',
          detail: {
            reason: failure.code,
            peerIp,
            nodeStableId: whoisRes.nodeStableId,
          },
        });
        if (failure.retryAfterSeconds !== undefined) {
          res.setHeader('Retry-After', String(failure.retryAfterSeconds));
        }
        this.sendJson(res, failure.statusCode, {
          error: failure.code,
          coreCode:
            failure.statusCode === 401
              ? 'UNAUTHORIZED'
              : failure.statusCode === 403
                ? 'FORBIDDEN'
                : 'UPSTREAM_ERROR',
          message: failure.message,
        });
        return;
      }

      const agentActor = verified.value.actor;
      try {
        await this.dispatchApiOperation(req, res, method, pathname, parsedUrl, agentActor);
      } catch (err) {
        this.handleRouteError(res, agentActor.id, method, pathname, err, agentActor);
      }
      return;
    }

    // ---- Owner WhoIs + WebAuthn Passkey Branch ----
    const decision = authorizeOwnerWhoIs(whoisRes, this.config);
    if (!decision.authorized || !decision.actor) {
      sendWhoIsDenied(
        decision.actor ?? peerIp,
        `http.${method.toLowerCase()}`,
        decision.reason ?? 'whois_denied',
      );
      return;
    }
    const ownerActor = decision.actor;

    // ---- Optional Static Strict-CSP Web UI Shell (/hub and /hub/enroll) ----
    // Note: Both UI shells contain zero fleet data; /hub API data is gated behind a passkey session,
    // and /hub/enroll uses the sole enumerated ticket-authed human exception below.
    if (isUiRoute) {
      const uiAdapter = await this.getUiAdapter();
      if (uiAdapter.serve(pathname, res)) {
        return;
      }
    }

    // =========================================================================
    // SOLE ENUMERATED TICKET-AUTHED HUMAN EXCEPTION TO PASSKEY DOOR GATE
    // Routes:
    //   - GET  /hub/enroll (+ /hub/assets/enroll.{js,css}) -> static empty shell, zero fleet data
    //   - GET  /hub/api/v1/onboard/sessions/:id             (when X-T3-Hub-Enroll-Ticket header present)
    //   - POST /hub/api/v1/onboard/sessions/:id/claim       (ticket-authed)
    //   - POST /hub/api/v1/onboard/sessions/:id/mint-host   (ticket-authed)
    //
    // Security bar (public-exposure battle-test compliant):
    //   1. WhoIs owner + admin capability verified above (tailnet gate).
    //   2. 256-bit ticket in X-T3-Hub-Enroll-Ticket header ONLY (never query string),
    //      constant-time SHA-256 verification, 5-attempt auto-lockout, uniform 401.
    //   3. Per-peer-IP sliding-window rate limit (429 + Retry-After), ignoring spoofed XFF.
    //   4. Atomic first-call bound_stable_id Tailscale node lock across GET /claim /mint-host.
    //   5. Same-origin Origin check when Origin header is present on POST.
    //   6. Referrer-Policy: no-referrer + Cache-Control: no-store on every response.
    //   7. t3h_ agent Bearer tokens strictly rejected (403) above and excluded from MCP;
    //      t3s_ CLI session tokens cannot access /claim or /mint-host.
    //   8. All other Enroll-Once routes (POST /sessions, POST /sessions/:id/revoke, GET/PUT /policy,
    //      GET/POST /devices/:id/links*, POST /mesh/unfreeze) strictly hit the passkey door gate
    //      (401 session_required) and stepUpRequired (403 step_up_required) below!
    // =========================================================================
    const ticketApiMatch = ONBOARD_SESSION_TICKET_API_RE.exec(pathname);
    if (ticketApiMatch?.[1]) {
      res.setHeader('Referrer-Policy', 'no-referrer');
      res.setHeader('Cache-Control', 'no-store');
      const rawTicketHeader = req.headers[ONBOARD_SESSION_TICKET_HEADER];
      const ticketHeader = Array.isArray(rawTicketHeader)
        ? rawTicketHeader[0]
        : rawTicketHeader;
      const actionSub = ticketApiMatch[2] ?? null;
      const isTicketEndpoint =
        (method === 'POST' && (actionSub === 'claim' || actionSub === 'mint-host')) ||
        (method === 'GET' && actionSub === null && ticketHeader !== undefined);

      if (isTicketEndpoint) {
        try {
          if (countRawHeader(req, ONBOARD_SESSION_TICKET_HEADER) > 1) {
            this.audit.record({
              actor: ownerActor,
              action: 'onboard.session.ticket_header_check',
              target: pathname,
              outcome: 'denied',
              detail: { reason: 'duplicate_enroll_ticket_header', peerIp },
            });
            this.sendJson(res, 400, {
              error: 'duplicate_enroll_ticket_header',
              coreCode: 'VALIDATION',
              message: 'Multiple X-T3-Hub-Enroll-Ticket headers are not allowed',
            });
            return;
          }

          if (method === 'POST') {
            const originHeader = req.headers['origin'];
            if (originHeader !== undefined && originHeader !== this.config.origin) {
              this.audit.record({
                actor: ownerActor,
                action: 'onboard.session.origin_check',
                target: pathname,
                outcome: 'denied',
                detail: { reason: 'invalid_origin', peerIp },
              });
              this.sendJson(res, 403, { error: 'csrf_check_failed', reason: 'invalid_origin' });
              return;
            }
            const fetchSite = req.headers['sec-fetch-site'];
            if (
              fetchSite !== undefined &&
              (typeof fetchSite !== 'string' ||
                (fetchSite !== 'same-origin' && fetchSite !== 'none'))
            ) {
              this.audit.record({
                actor: ownerActor,
                action: 'onboard.session.origin_check',
                target: pathname,
                outcome: 'denied',
                detail: { reason: 'invalid_sec_fetch_site', peerIp },
              });
              this.sendJson(res, 403, {
                error: 'csrf_check_failed',
                reason: 'invalid_sec_fetch_site',
              });
              return;
            }
          }

          const sessionId = decodePathParam(ticketApiMatch[1]);
          const callerStableId = whoisRes?.nodeStableId ?? null;
          if (method === 'GET') {
            const payload = await this.onboardRoutes.handleGetOnboardSession(sessionId, {
              authMode: 'ticket',
              ticket: ticketHeader,
              peerKey: peerIp,
              callerStableId,
            });
            this.sendJson(res, 200, payload);
            return;
          }
          if (method === 'POST' && actionSub === 'claim') {
            const payload = await this.onboardRoutes.handleClaimOnboardSession(sessionId, {
              ticket: ticketHeader,
              peerKey: peerIp,
              callerStableId,
              actorId: ownerActor,
            });
            this.sendJson(res, 200, payload);
            return;
          }
          if (method === 'POST' && actionSub === 'mint-host') {
            const body = await this.readJsonBody(req);
            const envId = typeof body['envId'] === 'string' ? body['envId'] : '';
            const endpointId =
              typeof body['endpointId'] === 'string' && body['endpointId'].trim()
                ? body['endpointId'].trim()
                : undefined;
            const intent =
              body['intent'] === 'pair' ||
              body['intent'] === 'add-route' ||
              body['intent'] === 're-pair'
                ? body['intent']
                : undefined;
            const payload = await this.onboardRoutes.handleMintOnboardSessionHost(
              sessionId,
              envId,
              {
                ticket: ticketHeader,
                peerKey: peerIp,
                callerStableId,
                actorId: ownerActor,
                endpointId,
                intent,
              },
            );
            this.sendJson(res, 200, payload);
            return;
          }
        } catch (err) {
          this.handleRouteError(res, ownerActor, method, pathname, err);
          return;
        }
      }
    }

    // ---- Non-Browser CLI Passkey Login Ceremony Endpoints (start / poll) ----
    if (isCliPreAuthCeremonyRoute(method, pathname)) {
      if (hasSessionCookie(req.headers['cookie'])) {
        this.sendJson(res, 400, {
          error: 'cookie_forbidden_on_cli_ceremony',
          coreCode: 'VALIDATION',
          message: 'Browser session cookies are not allowed on CLI login ceremony endpoints',
        });
        return;
      }
      const originHeader = req.headers['origin'];
      if (typeof originHeader === 'string' && originHeader !== this.config.origin) {
        this.sendJson(res, 403, { error: 'csrf_check_failed', reason: 'invalid_origin' });
        return;
      }
      const fetchSite = req.headers['sec-fetch-site'];
      if (typeof fetchSite === 'string' && fetchSite !== 'same-origin' && fetchSite !== 'none') {
        this.sendJson(res, 403, { error: 'csrf_check_failed', reason: 'invalid_sec_fetch_site' });
        return;
      }
      if (req.headers[CLI_CEREMONY_HEADER_NAME] !== '1') {
        this.sendJson(res, 403, {
          error: 'csrf_check_failed',
          reason: 'missing_cli_ceremony_header',
        });
        return;
      }

      const isPoll = pathname === '/hub/api/v1/auth/cli/poll';
      // P1-1: Per-IP ONLY (useGlobal: false) so attacker IPs cannot starve legitimate owner CLI login
      const rl = this.webauthn.consumeRateLimit(
        isPoll ? 'cli_poll' : 'cli_start',
        peerIp,
        isPoll ? Math.max(60, this.webauthn.authRateLimitPerMin * 3) : this.webauthn.authRateLimitPerMin,
        { useGlobal: false },
      );
      if (!rl.allowed) {
        res.setHeader('Retry-After', String(rl.retryAfterSeconds));
        this.audit.record({
          actor: ownerActor,
          action: 'auth.rate_limited',
          target: pathname,
          outcome: 'denied',
          detail: { bucket: isPoll ? 'cli_poll' : 'cli_start', peerIp, retryAfterSeconds: rl.retryAfterSeconds },
        });
        this.sendJson(res, 429, {
          error: 'rate_limited',
          coreCode: 'UPSTREAM_ERROR',
          message: 'Too many CLI login requests; retry shortly',
        });
        return;
      }

      try {
        const body = await this.readJsonBody(req);
        if (!isPoll) {
          if (typeof body['verifierHash'] !== 'string') {
            throw new RedactedError('invalid_payload', 'verifierHash is required', 400);
          }
          const started = this.webauthn.startCliLogin({
            ownerLogin: ownerActor,
            verifierHash: body['verifierHash'],
            nodeStableId: whoisRes?.nodeStableId || '',
            nodeName: whoisRes?.nodeName || peerIp,
            peerIp,
            clientLabel: typeof body['label'] === 'string' ? body['label'] : undefined,
            stepUpOnly: body['stepUp'] === true,
          });
          this.audit.record({
            actor: ownerActor,
            action: 'auth.cli_login.start',
            target: started.requestId,
            outcome: 'ok',
            detail: { nodeName: whoisRes?.nodeName || null, peerIp, stepUp: body['stepUp'] === true },
          });
          this.sendJson(res, 201, started);
          return;
        }

        if (typeof body['requestId'] !== 'string' || typeof body['verifier'] !== 'string') {
          throw new RedactedError('invalid_payload', 'requestId and verifier are required', 400);
        }
        const failLimited = this.webauthn.isScopedFailureRateLimited('cli_poll', peerIp);
        if (failLimited.limited) {
          res.setHeader('Retry-After', String(failLimited.retryAfterSeconds));
          this.sendJson(res, 429, { error: 'rate_limited', coreCode: 'UPSTREAM_ERROR' });
          return;
        }
        let pollRes: ReturnType<WebAuthnService['pollCliLogin']>;
        try {
          pollRes = this.webauthn.pollCliLogin({
            requestId: body['requestId'],
            verifier: body['verifier'],
            ownerLogin: ownerActor,
            nodeStableId: whoisRes?.nodeStableId || '',
          });
        } catch (err) {
          this.webauthn.recordScopedFailure('cli_poll', peerIp);
          throw err;
        }
        if (pollRes.status === 'approved') {
          this.audit.record({
            actor: ownerActor,
            action: 'auth.cli_login.complete',
            target: pollRes.sessionId,
            outcome: 'ok',
            detail: { requestId: body['requestId'], nodeName: whoisRes?.nodeName || null, peerIp },
          });
        }
        this.sendJson(res, 200, pollRes);
        return;
      } catch (err) {
        this.handleRouteError(res, ownerActor, method, pathname, err);
        return;
      }
    }

    const sessionContext = {
      nodeStableId: whoisRes?.nodeStableId || null,
      nodeName: whoisRes?.nodeName || null,
      userAgent: sanitizeUserAgent(req.headers['user-agent']),
      peerIp,
    };

    const sessionCheck = this.webauthn.validateSessionFromRequestDetailed(req, ownerActor, {
      nodeStableId: sessionContext.nodeStableId,
      peerIp,
    });
    const activeSession = sessionCheck.session;
    const activeCsrfToken = activeSession
      ? this.webauthn.computeSessionCsrfToken(activeSession)
      : null;

    // Layer 3 Auth: Strict Origin + Sec-Fetch-Site + Per-Session CSRF Token on all mutating browser routes
    if (isMutating) {
      const csrf = verifyCsrfAndOrigin(req, this.config.origin, activeCsrfToken);
      if (!csrf.ok) {
        this.audit.record({
          actor: ownerActor,
          action: `csrf.${method.toLowerCase()}`,
          target: pathname,
          outcome: 'denied',
          detail: { reason: csrf.reason, authenticated: activeSession !== null },
        });
        this.sendJson(res, 403, { error: 'csrf_check_failed', reason: csrf.reason });
        return;
      }
    }

    // P1-1: Per-IP ceremony limiter (useGlobal: false) — never locks out a distinct owner IP
    const enforcePerIpAuthRateLimit = (bucket: string): boolean => {
      const rl = this.webauthn.consumeRateLimit(bucket, peerIp, undefined, { useGlobal: false });
      if (!rl.allowed) {
        res.setHeader('Retry-After', String(rl.retryAfterSeconds));
        this.audit.record({
          actor: ownerActor,
          action: 'auth.rate_limited',
          target: pathname,
          outcome: 'denied',
          detail: { bucket, peerIp, retryAfterSeconds: rl.retryAfterSeconds },
        });
        this.sendJson(res, 429, {
          error: 'rate_limited',
          coreCode: 'UPSTREAM_ERROR',
          message: 'Too many authentication requests; retry shortly',
        });
        return false;
      }
      return true;
    };

    // P1-1: Per-session limiter for authenticated browser ceremonies (step-up, backup passkey, CLI approve)
    const enforceSessionAuthRateLimit = (bucket: string, sessionId: string): boolean => {
      const rl = this.webauthn.consumeSessionRateLimit(bucket, sessionId);
      if (!rl.allowed) {
        res.setHeader('Retry-After', String(rl.retryAfterSeconds));
        this.audit.record({
          actor: ownerActor,
          action: 'auth.rate_limited',
          target: pathname,
          outcome: 'denied',
          detail: { bucket, sessionId, peerIp, retryAfterSeconds: rl.retryAfterSeconds },
        });
        this.sendJson(res, 429, {
          error: 'rate_limited',
          coreCode: 'UPSTREAM_ERROR',
          message: 'Too many authentication requests; retry shortly',
        });
        return false;
      }
      return true;
    };

    // P1-1: Scoped failure limiter (isolated per endpoint scope + per-IP or per-session)
    const enforceScopedFailLimit = (
      scope: string,
      subject: string,
      isIp = true,
    ): boolean => {
      const fl = this.webauthn.isScopedFailureRateLimited(scope, subject, { isIp });
      if (fl.limited) {
        res.setHeader('Retry-After', String(fl.retryAfterSeconds));
        this.audit.record({
          actor: ownerActor,
          action: 'auth.rate_limited',
          target: pathname,
          outcome: 'denied',
          detail: { bucket: `fail:${scope}`, peerIp, retryAfterSeconds: fl.retryAfterSeconds },
        });
        this.sendJson(res, 429, {
          error: 'rate_limited',
          coreCode: 'UPSTREAM_ERROR',
          message: 'Too many failed authentication attempts; retry shortly',
        });
        return false;
      }
      return true;
    };

    try {
      // ---- Unauthenticated-Allowed Auth Status & Login Ceremony Endpoints (Minimal Surface) ----
      if (
        method === 'GET' &&
        (pathname === '/hub/api/v1/auth/status' || pathname === '/hub/api/v1/auth/whoami')
      ) {
        const hasPasskeys = this.webauthn.hasRegisteredPasskeys();
        if (!activeSession) {
          if (hasSessionCookie(req.headers['cookie'])) {
            res.setHeader('Set-Cookie', buildClearSessionCookie());
          }
          this.sendJson(res, 200, {
            authenticated: false,
            authKind: 'passkey',
            sessionKind: null,
            actor: null,
            scopes: [],
            tokenId: null,
            tokenLabel: null,
            nodeName: null,
            ownerLogin: null,
            hasPasskeys,
            bootstrapRequired: !hasPasskeys,
            passkeyCount: null,
            sessionId: null,
            sessionExpiresAt: null,
            sessionAbsoluteExpiresAt: null,
            elevatedUntil: null,
            isElevated: false,
            stepUpTtlSeconds: this.webauthn.stepUpTtlSeconds,
            csrfToken: null,
          });
          return;
        }
        const isElevated = this.webauthn.isSessionElevated(activeSession);
        this.sendJson(res, 200, {
          authenticated: true,
          authKind: 'passkey',
          sessionKind: 'browser',
          actor: ownerActor,
          scopes: [...AGENT_SCOPES],
          tokenId: null,
          tokenLabel: null,
          nodeName: whoisRes?.nodeName || null,
          ownerLogin: ownerActor,
          hasPasskeys,
          bootstrapRequired: false,
          passkeyCount: this.webauthn.listPasskeys(ownerActor).length,
          sessionId: activeSession.id,
          sessionExpiresAt: activeSession.expires_at,
          sessionAbsoluteExpiresAt: activeSession.absolute_expires_at,
          elevatedUntil: activeSession.elevated_until,
          isElevated,
          stepUpTtlSeconds: this.webauthn.stepUpTtlSeconds,
          csrfToken: activeCsrfToken,
        });
        return;
      }

      if (method === 'POST' && pathname === '/hub/api/v1/auth/webauthn/register/options') {
        if (activeSession) {
          if (!enforceSessionAuthRateLimit('register_options', activeSession.id)) return;
        } else {
          if (!enforcePerIpAuthRateLimit('register_options')) return;
        }
        const isBootstrap = !this.webauthn.hasRegisteredPasskeys();
        if (isBootstrap && !enforceScopedFailLimit('bootstrap_register', peerIp, true)) return;
        const body = await this.readJsonBody(req);
        try {
          const result = await this.webauthn.startRegistration({
            ownerLogin: ownerActor,
            label: typeof body['label'] === 'string' ? body['label'] : undefined,
            bootstrapToken:
              typeof body['bootstrapToken'] === 'string' ? body['bootstrapToken'] : undefined,
            activeSession,
            peerIp,
          });
          this.sendJson(res, 200, result);
        } catch (err) {
          // P1-1: Only charge bootstrap failure bucket during count===0 bootstrap mode;
          // post-bootstrap unauth 401s must NEVER poison login/auth failure buckets.
          if (isBootstrap) {
            this.webauthn.recordScopedFailure('bootstrap_register', peerIp, { isIp: true });
          }
          throw err;
        }
        return;
      }

      if (method === 'POST' && pathname === '/hub/api/v1/auth/webauthn/register/verify') {
        const isBootstrap = !this.webauthn.hasRegisteredPasskeys();
        if (activeSession) {
          if (!enforceSessionAuthRateLimit('register_verify', activeSession.id)) return;
          if (!enforceScopedFailLimit('register_verify_session', activeSession.id, false)) return;
        } else {
          if (!enforcePerIpAuthRateLimit('register_verify')) return;
          if (isBootstrap && !enforceScopedFailLimit('bootstrap_register', peerIp, true)) return;
        }
        const body = await this.readJsonBody(req);
        if (typeof body['challengeId'] !== 'string' || !body['response']) {
          throw new RedactedError('invalid_payload', 'challengeId and response are required', 400);
        }
        try {
          const result = await this.webauthn.finishRegistration({
            ownerLogin: ownerActor,
            challengeId: body['challengeId'],
            response: body['response'] as RegistrationResponseJSON,
            label: typeof body['label'] === 'string' ? body['label'] : undefined,
            previousSessionId: activeSession?.id ?? null,
            activeSession,
            context: sessionContext,
          });
          if (activeSession) {
            this.closeSseClientsBySessionId(activeSession.id);
          }
          this.audit.record({
            actor: ownerActor,
            action: 'auth.webauthn.register',
            target: result.credentialId,
            outcome: 'ok',
            detail: {
              sessionId: result.session.session.id,
              rotatedPreviousSession: result.session.rotatedPreviousSession,
              nodeName: sessionContext.nodeName,
              peerIp,
            },
          });
          res.setHeader('Set-Cookie', result.session.setCookie);
          this.sendJson(res, 200, {
            verified: true,
            credentialId: result.credentialId,
            sessionId: result.session.session.id,
            sessionExpiresAt: result.session.session.expires_at,
            sessionAbsoluteExpiresAt: result.session.session.absolute_expires_at,
            elevatedUntil: result.session.session.elevated_until,
            isElevated: true,
            csrfToken: result.session.csrfToken,
          });
        } catch (err) {
          if (activeSession) {
            this.webauthn.recordScopedFailure('register_verify_session', activeSession.id, {
              isIp: false,
            });
          } else if (isBootstrap) {
            this.webauthn.recordScopedFailure('bootstrap_register', peerIp, { isIp: true });
          }
          throw err;
        }
        return;
      }

      if (method === 'POST' && pathname === '/hub/api/v1/auth/webauthn/login/options') {
        if (!enforcePerIpAuthRateLimit('login_options')) return;
        const result = await this.webauthn.startAuthentication(ownerActor, peerIp);
        this.sendJson(res, 200, result);
        return;
      }

      if (method === 'POST' && pathname === '/hub/api/v1/auth/webauthn/login/verify') {
        if (!enforcePerIpAuthRateLimit('login_verify')) return;
        if (!enforceScopedFailLimit('login_verify', peerIp, true)) return;
        const body = await this.readJsonBody(req);
        if (typeof body['challengeId'] !== 'string' || !body['response']) {
          throw new RedactedError('invalid_payload', 'challengeId and response are required', 400);
        }
        try {
          const result = await this.webauthn.finishAuthentication({
            ownerLogin: ownerActor,
            challengeId: body['challengeId'],
            response: body['response'] as AuthenticationResponseJSON,
            previousSessionId: activeSession?.id ?? null,
            context: sessionContext,
          });
          if (activeSession) {
            this.closeSseClientsBySessionId(activeSession.id);
          }
          this.audit.record({
            actor: ownerActor,
            action: 'auth.webauthn.login',
            target: result.credentialId,
            outcome: 'ok',
            detail: {
              sessionId: result.session.session.id,
              rotatedPreviousSession: result.session.rotatedPreviousSession,
              nodeName: sessionContext.nodeName,
              peerIp,
            },
          });
          res.setHeader('Set-Cookie', result.session.setCookie);
          this.sendJson(res, 200, {
            verified: true,
            credentialId: result.credentialId,
            sessionId: result.session.session.id,
            sessionExpiresAt: result.session.session.expires_at,
            sessionAbsoluteExpiresAt: result.session.session.absolute_expires_at,
            elevatedUntil: result.session.session.elevated_until,
            isElevated: true,
            csrfToken: result.session.csrfToken,
          });
        } catch (err) {
          this.webauthn.recordScopedFailure('login_verify', peerIp, { isIp: true });
          throw err;
        }
        return;
      }

      if (method === 'POST' && pathname === '/hub/api/v1/auth/logout') {
        const revoked = this.webauthn.revokeSessionFromRequest(req, 'logout');
        // P1-4: Immediately terminate any live SSE streams bound to this browser session
        this.closeSseClientsBySessionId(revoked.sessionId ?? activeSession?.id);
        this.audit.record({
          actor: ownerActor,
          action: 'auth.logout',
          target: revoked.sessionId,
          outcome: 'ok',
          detail: { sessionKind: 'browser', revoked: revoked.revoked, peerIp },
        });
        res.setHeader('Set-Cookie', buildClearSessionCookie());
        this.sendJson(res, 200, { ok: true, revoked: revoked.revoked });
        return;
      }

      // ---- HARD DOOR GATE: Mandatory Authenticated Passkey Session for ALL Remaining API Routes (GET + Mutating!) ----
      if (!activeSession) {
        if (hasSessionCookie(req.headers['cookie'])) {
          res.setHeader('Set-Cookie', buildClearSessionCookie());
        }
        const reason = sessionCheck.reason ?? 'missing';
        this.audit.record({
          actor: ownerActor,
          action: 'auth.session.denied',
          target: pathname,
          outcome: 'denied',
          detail: {
            method,
            reason,
            peerIp,
            nodeStableId: sessionContext.nodeStableId,
          },
        });
        const errCode =
          reason === 'idle_expired' || reason === 'absolute_expired'
            ? 'session_expired'
            : 'session_required';
        this.sendJson(res, 401, {
          error: errCode,
          coreCode: 'UNAUTHORIZED',
          reason,
          message:
            errCode === 'session_expired'
              ? 'Passkey session expired; sign in again'
              : 'Authenticated passkey session required',
        });
        return;
      }

      // ---- Authenticated-Only Step-Up, Session Management & CLI Approval Routes ----
      if (method === 'POST' && pathname === '/hub/api/v1/auth/webauthn/step-up/options') {
        // P1-1: Gate step-up strictly per-session (never starved by unauth/global buckets)
        if (!enforceSessionAuthRateLimit('step_up_options', activeSession.id)) return;
        const result = await this.webauthn.startStepUp(ownerActor, activeSession);
        this.sendJson(res, 200, result);
        return;
      }

      if (method === 'POST' && pathname === '/hub/api/v1/auth/webauthn/step-up/verify') {
        if (!enforceSessionAuthRateLimit('step_up_verify', activeSession.id)) return;
        if (!enforceScopedFailLimit('step_up_verify_session', activeSession.id, false)) return;
        const body = await this.readJsonBody(req);
        if (typeof body['challengeId'] !== 'string' || !body['response']) {
          throw new RedactedError('invalid_payload', 'challengeId and response are required', 400);
        }
        try {
          const result = await this.webauthn.finishStepUp({
            ownerLogin: ownerActor,
            activeSession,
            challengeId: body['challengeId'],
            response: body['response'] as AuthenticationResponseJSON,
            context: sessionContext,
          });
          // P1-4: Close SSE streams bound to the rotated-out session ID
          this.closeSseClientsBySessionId(result.oldSessionId);
          this.audit.record({
            actor: ownerActor,
            action: 'auth.webauthn.step_up',
            target: result.credentialId,
            outcome: 'ok',
            detail: {
              oldSessionId: result.oldSessionId,
              newSessionId: result.session.session.id,
              elevatedUntil: result.session.session.elevated_until,
              peerIp,
            },
          });
          res.setHeader('Set-Cookie', result.session.setCookie);
          this.sendJson(res, 200, {
            verified: true,
            credentialId: result.credentialId,
            sessionId: result.session.session.id,
            sessionExpiresAt: result.session.session.expires_at,
            sessionAbsoluteExpiresAt: result.session.session.absolute_expires_at,
            elevatedUntil: result.session.session.elevated_until,
            isElevated: true,
            csrfToken: result.session.csrfToken,
          });
        } catch (err) {
          this.webauthn.recordScopedFailure('step_up_verify_session', activeSession.id, {
            isIp: false,
          });
          throw err;
        }
        return;
      }

      if (method === 'GET' && pathname === '/hub/api/v1/auth/sessions') {
        this.sendJson(res, 200, {
          sessions: this.webauthn.listActiveSessions(ownerActor, activeSession.id),
        });
        return;
      }

      if (method === 'POST' && pathname === '/hub/api/v1/auth/sessions/revoke-others') {
        const revokedCount = this.webauthn.revokeOtherSessions(
          ownerActor,
          activeSession.id,
          'revoke_others',
        );
        this.closeSseClientsExceptSessionId(activeSession.id);
        this.audit.record({
          actor: ownerActor,
          action: 'auth.session.revoke_others',
          target: activeSession.id,
          outcome: 'ok',
          detail: { revokedCount, sessionKind: 'browser', peerIp },
        });
        this.sendJson(res, 200, { ok: true, revokedCount });
        return;
      }

      const sessDelMatch = /^\/hub\/api\/v1\/auth\/sessions\/([^/]+)$/.exec(pathname);
      if (method === 'DELETE' && sessDelMatch?.[1]) {
        const targetId = decodePathParam(sessDelMatch[1]);
        const revoked = this.webauthn.revokeSessionById(targetId, ownerActor, 'user_revoked');
        if (revoked) {
          this.closeSseClientsBySessionId(targetId);
        }
        this.audit.record({
          actor: ownerActor,
          action: 'auth.session.revoke',
          target: targetId,
          outcome: revoked ? 'ok' : 'error',
          detail: { revoked, isSelf: targetId === activeSession.id, peerIp },
        });
        if (!revoked) {
          this.sendJson(res, 404, { error: 'session_not_found', coreCode: 'NOT_FOUND' });
          return;
        }
        if (targetId === activeSession.id) {
          res.setHeader('Set-Cookie', buildClearSessionCookie());
        }
        this.sendJson(res, 200, { ok: true, revoked: true, sessionId: targetId });
        return;
      }

      if (method === 'GET' && pathname === '/hub/api/v1/auth/passkeys') {
        this.sendJson(res, 200, { passkeys: this.webauthn.listPasskeys(ownerActor) });
        return;
      }

      const cliPendingMatch = /^\/hub\/api\/v1\/auth\/cli\/pending\/([^/]+)$/.exec(pathname);
      if (method === 'GET' && cliPendingMatch?.[1]) {
        const reqId = decodePathParam(cliPendingMatch[1]);
        const info = this.webauthn.getPendingCliLogin(reqId, ownerActor);
        this.sendJson(res, 200, info);
        return;
      }

      if (method === 'POST' && pathname === '/hub/api/v1/auth/cli/approve') {
        if (!enforceSessionAuthRateLimit('cli_approve', activeSession.id)) return;
        const body = await this.readJsonBody(req);
        if (typeof body['requestId'] !== 'string') {
          throw new RedactedError('invalid_payload', 'requestId is required', 400);
        }
        const approved = this.webauthn.approveCliLogin({
          requestId: body['requestId'],
          ownerLogin: ownerActor,
          activeSession,
          userCode: typeof body['userCode'] === 'string' ? body['userCode'] : undefined,
        });
        this.audit.record({
          actor: ownerActor,
          action: 'auth.cli_login.approve',
          target: approved.issuedSessionId,
          outcome: 'ok',
          detail: {
            requestId: body['requestId'],
            requesterNodeName: approved.requesterNodeName,
            approvedBySessionId: activeSession.id,
            peerIp,
          },
        });
        this.sendJson(res, 200, approved);
        return;
      }

      if (method === 'POST' && pathname === '/hub/api/v1/auth/cli/deny') {
        if (!enforceSessionAuthRateLimit('cli_deny', activeSession.id)) return;
        const body = await this.readJsonBody(req);
        if (typeof body['requestId'] !== 'string') {
          throw new RedactedError('invalid_payload', 'requestId is required', 400);
        }
        const denied = this.webauthn.denyCliLogin(body['requestId'], ownerActor);
        this.audit.record({
          actor: ownerActor,
          action: 'auth.cli_login.deny',
          target: body['requestId'],
          outcome: denied ? 'ok' : 'error',
          detail: { denied, peerIp },
        });
        this.sendJson(res, 200, { ok: true, denied });
        return;
      }

      const actor: Actor = {
        kind: 'passkey',
        id: ownerActor,
        authenticated: true,
        sessionId: activeSession.id,
        sessionKind: 'browser',
        elevatedUntil: activeSession.elevated_until,
        isElevated: this.webauthn.isSessionElevated(activeSession),
        nodeName: whoisRes?.nodeName || undefined,
        nodeStableId: whoisRes?.nodeStableId || undefined,
        peerIp,
      };

      await this.dispatchApiOperation(req, res, method, pathname, parsedUrl, actor);
    } catch (err) {
      this.handleRouteError(res, ownerActor, method, pathname, err);
    }
  }

  private async dispatchApiOperation(
    req: http.IncomingMessage,
    res: http.ServerResponse,
    method: string,
    pathname: string,
    parsedUrl: URL,
    actor: Actor,
  ): Promise<void> {
    const isMutating =
      method === 'POST' || method === 'PATCH' || method === 'PUT' || method === 'DELETE';
    const dryRunQuery = parsedUrl.searchParams.get('dryRun') === 'true';

    const mergeBody = async (extra: Record<string, unknown> = {}) => {
      const body = isMutating ? await this.readJsonBody(req) : {};
      return {
        ...body,
        ...extra,
        ...(dryRunQuery && body['dryRun'] === undefined ? { dryRun: true } : {}),
      };
    };

    const runOp = async (
      opName: string,
      input: Record<string, unknown> = {},
      successStatus = 200,
    ) => {
      // H-14: Decide audit & status from registry's `dryRunExecuted`, NEVER raw `input.dryRun`!
      const { data: result, dryRunExecuted } = await this.core.executeWithMeta(
        opName,
        actor,
        input,
      );
      // P1-4: Immediately terminate live SSE clients whose backing token/session was revoked
      if (!dryRunExecuted) {
        if (opName === 'token.revoke' && result && typeof result === 'object') {
          const revObj = result as {
            token?: { id?: string };
            cascadedRevokedIds?: string[];
          };
          const revokedIds: string[] = [];
          if (typeof revObj.token?.id === 'string') revokedIds.push(revObj.token.id);
          if (Array.isArray(revObj.cascadedRevokedIds)) {
            for (const cid of revObj.cascadedRevokedIds) {
              if (typeof cid === 'string') revokedIds.push(cid);
            }
          }
          this.closeSseClientsByTokenIds(revokedIds);
        } else if (
          opName === 'env.lost_host' ||
          opName === 'device.panic_revoke' ||
          opName === 'session.lockdown'
        ) {
          this.pruneInvalidSseClients();
        }
      }
      if (
        actor.kind === 'agent-token' &&
        !dryRunExecuted &&
        opName !== 'audit.list' &&
        opName !== 'system.health'
      ) {
        this.audit.record({
          actor: actor.id,
          action: `agent.${opName}`,
          target: pathname,
          outcome: 'ok',
          detail: {
            actor: {
              kind: 'agent-token',
              label: actor.label ?? null,
              tokenId: actor.tokenId ?? null,
              nodeName: actor.nodeName ?? null,
              scopes: actor.scopes ?? [],
            },
          },
        });
      }
      this.sendJson(res, dryRunExecuted ? 200 : successStatus, result);
    };

    if (method === 'GET' && pathname === '/hub/api/v1/health') {
      await runOp('system.health');
      return;
    }

    if (
      method === 'GET' &&
      (pathname === '/hub/api/v1/auth/status' || pathname === '/hub/api/v1/auth/whoami')
    ) {
      await runOp('auth.status');
      return;
    }

    if (method === 'GET' && pathname === '/hub/api/v1/schema') {
      await runOp('schema.get');
      return;
    }

    if (method === 'GET' && pathname === '/hub/api/v1/overview') {
      await runOp('overview.get');
      return;
    }

    if (method === 'GET' && pathname === '/hub/api/v1/environments') {
      await runOp('env.list');
      return;
    }

    if (method === 'POST' && pathname === '/hub/api/v1/environments') {
      await runOp('env.enroll', await mergeBody(), 201);
      return;
    }

    const envEndpointsMatch = /^\/hub\/api\/v1\/environments\/([^/]+)\/endpoints$/.exec(pathname);
    if (method === 'POST' && envEndpointsMatch?.[1]) {
      await runOp(
        'env.endpoint.add',
        await mergeBody({ id: decodePathParam(envEndpointsMatch[1]) }),
        201,
      );
      return;
    }

    const envEndpointsProbeMatch =
      /^\/hub\/api\/v1\/environments\/([^/]+)\/endpoints\/probe$/.exec(pathname);
    if (method === 'POST' && envEndpointsProbeMatch?.[1]) {
      await runOp(
        'env.endpoint.probe',
        await mergeBody({ id: decodePathParam(envEndpointsProbeMatch[1]) }),
      );
      return;
    }

    const envEndpointSingleProbeMatch =
      /^\/hub\/api\/v1\/environments\/([^/]+)\/endpoints\/([^/]+)\/probe$/.exec(pathname);
    if (
      method === 'POST' &&
      envEndpointSingleProbeMatch?.[1] &&
      envEndpointSingleProbeMatch[2]
    ) {
      await runOp(
        'env.endpoint.probe',
        await mergeBody({
          id: decodePathParam(envEndpointSingleProbeMatch[1]),
          endpointId: decodePathParam(envEndpointSingleProbeMatch[2]),
        }),
      );
      return;
    }

    const envEndpointApproveMatch =
      /^\/hub\/api\/v1\/environments\/([^/]+)\/endpoints\/([^/]+)\/approve$/.exec(pathname);
    if (
      method === 'POST' &&
      envEndpointApproveMatch?.[1] &&
      envEndpointApproveMatch[2]
    ) {
      await runOp(
        'env.endpoint.approve',
        await mergeBody({
          id: decodePathParam(envEndpointApproveMatch[1]),
          endpointId: decodePathParam(envEndpointApproveMatch[2]),
        }),
      );
      return;
    }

    const envEndpointPromoteMatch =
      /^\/hub\/api\/v1\/environments\/([^/]+)\/endpoints\/([^/]+)\/promote$/.exec(pathname);
    if (
      method === 'POST' &&
      envEndpointPromoteMatch?.[1] &&
      envEndpointPromoteMatch[2]
    ) {
      await runOp(
        'env.endpoint.promote',
        await mergeBody({
          id: decodePathParam(envEndpointPromoteMatch[1]),
          endpointId: decodePathParam(envEndpointPromoteMatch[2]),
        }),
      );
      return;
    }

    const envEndpointDelMatch =
      /^\/hub\/api\/v1\/environments\/([^/]+)\/endpoints\/([^/]+)$/.exec(pathname);
    if (method === 'DELETE' && envEndpointDelMatch?.[1] && envEndpointDelMatch[2]) {
      await runOp(
        'env.endpoint.remove',
        await mergeBody({
          id: decodePathParam(envEndpointDelMatch[1]),
          endpointId: decodePathParam(envEndpointDelMatch[2]),
        }),
      );
      return;
    }

    const envTagsMatch = /^\/hub\/api\/v1\/environments\/([^/]+)\/tags$/.exec(pathname);
    if (method === 'PUT' && envTagsMatch?.[1]) {
      await runOp('env.tags.set', await mergeBody({ id: decodePathParam(envTagsMatch[1]) }));
      return;
    }

    const envPolicyMatch = /^\/hub\/api\/v1\/environments\/([^/]+)\/policy$/.exec(pathname);
    if (method === 'PUT' && envPolicyMatch?.[1]) {
      const ifMatchHeader = typeof req.headers['if-match'] === 'string'
        ? req.headers['if-match'].trim().replace(/^W\//i, '').replace(/^"|"$/g, '')
        : undefined;
      await runOp(
        'env.policy.set',
        await mergeBody({
          id: decodePathParam(envPolicyMatch[1]),
          ...(ifMatchHeader ? { ifMatch: ifMatchHeader } : {}),
        }),
      );
      return;
    }

    const envRenewMatch = /^\/hub\/api\/v1\/environments\/([^/]+)\/renew$/.exec(pathname);
    if (method === 'POST' && envRenewMatch?.[1]) {
      await runOp('env.renew', await mergeBody({ id: decodePathParam(envRenewMatch[1]) }));
      return;
    }

    const envReconcileMatch = /^\/hub\/api\/v1\/environments\/([^/]+)\/reconcile$/.exec(pathname);
    if (method === 'POST' && envReconcileMatch?.[1]) {
      await runOp('env.reconcile', await mergeBody({ id: decodePathParam(envReconcileMatch[1]) }));
      return;
    }

    const lostHostMatch = /^\/hub\/api\/v1\/environments\/([^/]+)\/lost-host$/.exec(pathname);
    if (method === 'POST' && lostHostMatch?.[1]) {
      await runOp('env.lost_host', await mergeBody({ id: decodePathParam(lostHostMatch[1]) }));
      return;
    }

    const envMatch = /^\/hub\/api\/v1\/environments\/([^/]+)$/.exec(pathname);
    if (envMatch?.[1]) {
      const envId = decodePathParam(envMatch[1]);
      if (method === 'GET') {
        await runOp('env.get', { id: envId });
        return;
      }
      if (method === 'PATCH') {
        await runOp('env.update', await mergeBody({ id: envId }));
        return;
      }
      if (method === 'DELETE') {
        await runOp('env.delete', await mergeBody({ id: envId }));
        return;
      }
    }

    // ---- Mesh Routes ----
    if (method === 'GET' && pathname === '/hub/api/v1/mesh') {
      const incRaw = parsedUrl.searchParams.get('includeNone');
      const includeNone = incRaw === 'false' || incRaw === '0' ? false : undefined;
      await runOp('mesh.get', includeNone === false ? { includeNone: false } : {});
      return;
    }

    if (method === 'GET' && pathname === '/hub/api/v1/mesh/policy') {
      await runOp('mesh.policy.get');
      return;
    }

    if (method === 'PUT' && pathname === '/hub/api/v1/mesh/policy') {
      const ifMatchHeader = typeof req.headers['if-match'] === 'string'
        ? req.headers['if-match'].trim().replace(/^W\//i, '').replace(/^"|"$/g, '')
        : undefined;
      await runOp(
        'mesh.policy.apply',
        await mergeBody(ifMatchHeader ? { ifMatch: ifMatchHeader } : {}),
      );
      return;
    }

    if (method === 'POST' && pathname === '/hub/api/v1/mesh/policy/preview') {
      await runOp('mesh.policy.preview', await mergeBody());
      return;
    }

    if (method === 'GET' && pathname === '/hub/api/v1/mesh/policy/history') {
      const limitParam = parsedUrl.searchParams.get('limit');
      const limitNum = limitParam !== null ? Number.parseInt(limitParam, 10) : Number.NaN;
      await runOp(
        'mesh.policy.history',
        Number.isInteger(limitNum) && limitNum > 0 ? { limit: limitNum } : {},
      );
      return;
    }

    if (method === 'POST' && pathname === '/hub/api/v1/mesh/policy/rollback') {
      const ifMatchHeader = typeof req.headers['if-match'] === 'string'
        ? req.headers['if-match'].trim().replace(/^W\//i, '').replace(/^"|"$/g, '')
        : undefined;
      await runOp(
        'mesh.policy.rollback',
        await mergeBody(ifMatchHeader ? { ifMatch: ifMatchHeader } : {}),
      );
      return;
    }

    if (method === 'GET' && pathname === '/hub/api/v1/mesh/explain') {
      const sourceEnvId = parsedUrl.searchParams.get('sourceEnvId')?.trim() ?? '';
      const targetEnvId = parsedUrl.searchParams.get('targetEnvId')?.trim() ?? '';
      await runOp('mesh.explain', { sourceEnvId, targetEnvId });
      return;
    }

    if (method === 'POST' && pathname === '/hub/api/v1/mesh/policy') {
      const ifMatchHeader = typeof req.headers['if-match'] === 'string'
        ? req.headers['if-match'].trim().replace(/^W\//i, '').replace(/^"|"$/g, '')
        : undefined;
      await runOp(
        'mesh.policy.set',
        await mergeBody(ifMatchHeader ? { ifMatch: ifMatchHeader } : {}),
      );
      return;
    }

    if (method === 'POST' && pathname === '/hub/api/v1/mesh/reconcile') {
      await runOp('mesh.reconcile', await mergeBody());
      return;
    }

    if (method === 'POST' && pathname === '/hub/api/v1/mesh/unfreeze') {
      await runOp('mesh.unfreeze', await mergeBody());
      return;
    }

    const edgePatchMatch = /^\/hub\/api\/v1\/mesh\/edges\/([^/]+)\/([^/]+)$/.exec(pathname);
    if ((method === 'PATCH' || method === 'PUT') && edgePatchMatch?.[1] && edgePatchMatch[2]) {
      await runOp(
        'mesh.edge.set',
        await mergeBody({
          src: decodePathParam(edgePatchMatch[1]),
          dst: decodePathParam(edgePatchMatch[2]),
        }),
      );
      return;
    }

    // ---- Enroll-Once Sessions, Policy & Device Links Routes ----
    if (method === 'GET' && pathname === '/hub/api/v1/onboard/policy') {
      await runOp('onboard.policy.get');
      return;
    }

    if (method === 'PUT' && pathname === '/hub/api/v1/onboard/policy') {
      const ifMatchHeader = typeof req.headers['if-match'] === 'string'
        ? req.headers['if-match'].trim().replace(/^W\//i, '').replace(/^"|"$/g, '')
        : undefined;
      await runOp(
        'onboard.policy.set',
        await mergeBody(ifMatchHeader ? { ifMatch: ifMatchHeader } : {}),
      );
      return;
    }

    if (method === 'POST' && pathname === '/hub/api/v1/onboard/sessions') {
      res.setHeader('Referrer-Policy', 'no-referrer');
      res.setHeader('Cache-Control', 'no-store');
      await runOp('onboard.session.create', await mergeBody(), 201);
      return;
    }

    const onboardSessRevokeMatch = /^\/hub\/api\/v1\/onboard\/sessions\/([^/]+)\/revoke$/.exec(pathname);
    if (method === 'POST' && onboardSessRevokeMatch?.[1]) {
      res.setHeader('Referrer-Policy', 'no-referrer');
      res.setHeader('Cache-Control', 'no-store');
      await runOp(
        'onboard.session.revoke',
        await mergeBody({ id: decodePathParam(onboardSessRevokeMatch[1]) }),
      );
      return;
    }

    const onboardSessGetMatch = /^\/hub\/api\/v1\/onboard\/sessions\/([^/]+)$/.exec(pathname);
    if (method === 'GET' && onboardSessGetMatch?.[1]) {
      res.setHeader('Referrer-Policy', 'no-referrer');
      res.setHeader('Cache-Control', 'no-store');
      await runOp('onboard.session.get', { id: decodePathParam(onboardSessGetMatch[1]) });
      return;
    }

    // ---- Onboarding, Devices, Protected Sessions & Lockdown Routes ----
    if (method === 'POST' && pathname === '/hub/api/v1/onboard/mint') {
      await runOp('onboard.mint', await mergeBody());
      return;
    }

    if (method === 'POST' && pathname === '/hub/api/v1/onboard/revoke-batch') {
      await runOp('onboard.revoke_batch', await mergeBody());
      return;
    }

    if (method === 'GET' && pathname === '/hub/api/v1/devices') {
      await runOp('device.list');
      return;
    }

    if (method === 'GET' && pathname === '/hub/api/v1/devices/blast-radius') {
      const deviceParam = parsedUrl.searchParams.get('device')?.trim() || undefined;
      await runOp('device.blast_radius', deviceParam ? { device: deviceParam } : {});
      return;
    }

    if (method === 'POST' && pathname === '/hub/api/v1/devices/panic-revoke') {
      await runOp('device.panic_revoke', await mergeBody());
      return;
    }

    const devExplainMatch = /^\/hub\/api\/v1\/devices\/([^/]+)\/explain$/.exec(pathname);
    if (method === 'GET' && devExplainMatch?.[1]) {
      const envId = parsedUrl.searchParams.get('envId')?.trim() ?? '';
      await runOp('device.explain', {
        id: decodePathParam(devExplainMatch[1]),
        envId,
      });
      return;
    }

    const devPolicyMatch = /^\/hub\/api\/v1\/devices\/([^/]+)\/policy$/.exec(pathname);
    if (method === 'PUT' && devPolicyMatch?.[1]) {
      const ifMatchHeader = typeof req.headers['if-match'] === 'string'
        ? req.headers['if-match'].trim().replace(/^W\//i, '').replace(/^"|"$/g, '')
        : undefined;
      await runOp(
        'device.policy.set',
        await mergeBody({
          id: decodePathParam(devPolicyMatch[1]),
          ...(ifMatchHeader ? { ifMatch: ifMatchHeader } : {}),
        }),
      );
      return;
    }

    const devLinksMatch = /^\/hub\/api\/v1\/devices\/([^/]+)\/links$/.exec(pathname);
    if (method === 'GET' && devLinksMatch?.[1]) {
      await runOp('device.link.list', { id: decodePathParam(devLinksMatch[1]) });
      return;
    }

    const devLinkApproveMatch =
      /^\/hub\/api\/v1\/devices\/([^/]+)\/links\/([^/]+)\/approve$/.exec(pathname);
    if (method === 'POST' && devLinkApproveMatch?.[1] && devLinkApproveMatch[2]) {
      await runOp(
        'device.link.approve',
        await mergeBody({
          id: decodePathParam(devLinkApproveMatch[1]),
          envId: decodePathParam(devLinkApproveMatch[2]),
        }),
      );
      return;
    }

    const devRouteRevokeMatch =
      /^\/hub\/api\/v1\/devices\/([^/]+)\/links\/([^/]+)\/routes\/([^/]+)\/revoke$/.exec(pathname);
    if (
      method === 'POST' &&
      devRouteRevokeMatch?.[1] &&
      devRouteRevokeMatch[2] &&
      devRouteRevokeMatch[3]
    ) {
      await runOp(
        'device.route.revoke',
        await mergeBody({
          id: decodePathParam(devRouteRevokeMatch[1]),
          envId: decodePathParam(devRouteRevokeMatch[2]),
          endpointId: decodePathParam(devRouteRevokeMatch[3]),
        }),
      );
      return;
    }

    const devLinkDenyMatch =
      /^\/hub\/api\/v1\/devices\/([^/]+)\/links\/([^/]+)\/deny$/.exec(pathname);
    if (method === 'POST' && devLinkDenyMatch?.[1] && devLinkDenyMatch[2]) {
      await runOp(
        'device.link.deny',
        await mergeBody({
          id: decodePathParam(devLinkDenyMatch[1]),
          envId: decodePathParam(devLinkDenyMatch[2]),
        }),
      );
      return;
    }

    const devRevokeMatch = /^\/hub\/api\/v1\/devices\/([^/]+)\/revoke$/.exec(pathname);
    if (method === 'POST' && devRevokeMatch?.[1]) {
      await runOp('device.panic_revoke', await mergeBody({ id: decodePathParam(devRevokeMatch[1]) }));
      return;
    }

    const devDelMatch = /^\/hub\/api\/v1\/devices\/([^/]+)$/.exec(pathname);
    if (method === 'DELETE' && devDelMatch?.[1]) {
      await runOp('device.delete', await mergeBody({ id: decodePathParam(devDelMatch[1]) }));
      return;
    }

    if (
      method === 'POST' &&
      (pathname === '/hub/api/v1/lockdown' || pathname === '/hub/api/v1/devices/lockdown')
    ) {
      await runOp('session.lockdown', await mergeBody());
      return;
    }

    if (method === 'GET' && pathname === '/hub/api/v1/protected-sessions') {
      const envIdParam = parsedUrl.searchParams.get('envId') ?? undefined;
      await runOp('session.protected.list', envIdParam ? { envId: envIdParam } : {});
      return;
    }

    if (
      method === 'POST' &&
      (pathname === '/hub/api/v1/protected-sessions' || pathname === '/hub/api/v1/devices/protected')
    ) {
      await runOp('session.protected.add', await mergeBody(), 201);
      return;
    }

    if (method === 'DELETE' && pathname === '/hub/api/v1/protected-sessions') {
      await runOp('session.protected.remove', await mergeBody());
      return;
    }

    const protDelMatch = /^\/hub\/api\/v1\/protected-sessions\/([^/]+)\/([^/]+)$/.exec(pathname);
    if (method === 'DELETE' && protDelMatch?.[1] && protDelMatch[2]) {
      const decodedEnvId = decodePathParam(protDelMatch[1]);
      const decodedSessionId = decodePathParam(protDelMatch[2]);
      await runOp(
        'session.protected.remove',
        await mergeBody({ envId: decodedEnvId, sessionId: decodedSessionId }),
      );
      return;
    }

    // ---- Lane 2 Worker Token Management Routes ----
    if (method === 'GET' && pathname === '/hub/api/v1/workers/tokens') {
      await runOp('worker.token.list');
      return;
    }

    if (method === 'POST' && pathname === '/hub/api/v1/workers/tokens') {
      await runOp('worker.token.mint', await mergeBody(), 201);
      return;
    }

    const workerTokDelMatch = /^\/hub\/api\/v1\/workers\/tokens\/([^/]+)$/.exec(pathname);
    if (method === 'DELETE' && workerTokDelMatch?.[1]) {
      await runOp('worker.token.revoke', await mergeBody({ id: decodePathParam(workerTokDelMatch[1]) }));
      return;
    }

    // ---- v0.3 Declarative Workspace Recipes & Worker Pools Routes ----
    if (method === 'GET' && pathname === '/hub/api/v1/recipes') {
      await runOp('recipe.list');
      return;
    }

    if (method === 'POST' && pathname === '/hub/api/v1/recipes') {
      await runOp('recipe.create', await mergeBody(), 201);
      return;
    }

    const recipeDelMatch = /^\/hub\/api\/v1\/recipes\/([^/]+)$/.exec(pathname);
    if (method === 'DELETE' && recipeDelMatch?.[1]) {
      await runOp('recipe.delete', await mergeBody({ id: decodePathParam(recipeDelMatch[1]) }));
      return;
    }

    if (method === 'GET' && pathname === '/hub/api/v1/pools') {
      await runOp('pool.list');
      return;
    }

    if (method === 'POST' && pathname === '/hub/api/v1/pools') {
      await runOp('pool.create', await mergeBody(), 201);
      return;
    }

    const poolHeartbeatMatch = /^\/hub\/api\/v1\/pools\/([^/]+)\/heartbeat$/.exec(pathname);
    if (method === 'POST' && poolHeartbeatMatch?.[1]) {
      await runOp('pool.heartbeat', await mergeBody({ id: decodePathParam(poolHeartbeatMatch[1]) }));
      return;
    }

    const poolItemMatch = /^\/hub\/api\/v1\/pools\/([^/]+)$/.exec(pathname);
    if (poolItemMatch?.[1]) {
      const poolId = decodePathParam(poolItemMatch[1]);
      if (method === 'PATCH') {
        await runOp('pool.scale', await mergeBody({ id: poolId }));
        return;
      }
      if (method === 'DELETE') {
        await runOp('pool.delete', await mergeBody({ id: poolId }));
        return;
      }
    }

    // ---- Path 1 Agent API Token Management Routes ----
    if (method === 'GET' && pathname === '/hub/api/v1/tokens') {
      const incRaw = parsedUrl.searchParams.get('includeRevoked');
      const includeRevoked = incRaw === null ? true : incRaw !== 'false' && incRaw !== '0';
      await runOp('token.list', { includeRevoked });
      return;
    }

    if (method === 'POST' && pathname === '/hub/api/v1/tokens') {
      await runOp('token.mint', await mergeBody(), 201);
      return;
    }

    const agentTokDelMatch = /^\/hub\/api\/v1\/tokens\/([^/]+)$/.exec(pathname);
    if (method === 'DELETE' && agentTokDelMatch?.[1]) {
      await runOp('token.revoke', await mergeBody({ id: decodePathParam(agentTokDelMatch[1]) }));
      return;
    }

    // ---- Doctor, Metrics & Encrypted Backup Routes ----
    if (method === 'GET' && pathname === '/hub/api/v1/doctor') {
      const envIdParam = parsedUrl.searchParams.get('envId')?.trim() || undefined;
      await runOp('hub.doctor', envIdParam ? { envId: envIdParam } : {});
      return;
    }

    if (method === 'GET' && pathname === '/hub/api/v1/metrics') {
      const { data } = await this.core.executeWithMeta<{
        contentType: string;
        metrics: string;
      }>('hub.metrics', actor, {});
      this.sendText(res, 200, data.metrics, data.contentType || PROMETHEUS_CONTENT_TYPE);
      return;
    }

    if (method === 'POST' && pathname === '/hub/api/v1/canary/run') {
      await runOp('canary.run', await mergeBody());
      return;
    }

    if (method === 'POST' && pathname === '/hub/api/v1/backup/create') {
      await runOp('backup.create', await mergeBody());
      return;
    }

    // ---- Audit Routes ----
    if (method === 'GET' && pathname === '/hub/api/v1/audit/stream') {
      this.handleAuditStream(req, res, parsedUrl, actor);
      return;
    }

    if (method === 'GET' && pathname === '/hub/api/v1/audit') {
      const limitParam = parsedUrl.searchParams.get('limit');
      const beforeParam = parsedUrl.searchParams.get('beforeId');
      const limit = limitParam ? Number.parseInt(limitParam, 10) : 50;
      const beforeId = beforeParam ? Number.parseInt(beforeParam, 10) : undefined;
      const input: Record<string, unknown> = {
        limit: Number.isFinite(limit) ? Math.max(1, Math.min(limit, 200)) : 50,
      };
      if (beforeId !== undefined && Number.isFinite(beforeId) && beforeId >= 1) {
        input['beforeId'] = beforeId;
      }
      await runOp('audit.list', input);
      return;
    }

    this.sendJson(res, 404, { error: 'not_found' });
  }

  private handleRouteError(
    res: http.ServerResponse,
    actor: string,
    method: string,
    pathname: string,
    err: unknown,
    actorObj?: Actor,
  ): void {
    const actorDetail =
      actorObj?.kind === 'agent-token'
        ? {
            actor: {
              kind: 'agent-token',
              label: actorObj.label ?? null,
              tokenId: actorObj.tokenId ?? null,
              nodeName: actorObj.nodeName ?? null,
              scopes: actorObj.scopes ?? [],
            },
          }
        : {};

    if (err instanceof UrlGuardError) {
      this.audit.record({
        actor,
        action: `url_guard.${method.toLowerCase()}`,
        target: pathname,
        outcome: 'denied',
        detail: { code: err.code, message: err.message, ...actorDetail },
      });
      this.sendJson(res, 400, { error: err.code, coreCode: 'VALIDATION', message: err.message });
      return;
    }
    if (err instanceof CoreError) {
      this.audit.record({
        actor,
        action: `api.${method.toLowerCase()}`,
        target: pathname,
        outcome: err.statusCode === 403 || err.statusCode === 401 ? 'denied' : 'error',
        detail: { code: err.code, coreCode: err.coreCode, message: err.message, ...actorDetail },
      });
      if (err.retryAfterSeconds !== undefined) {
        res.setHeader('Retry-After', String(err.retryAfterSeconds));
      }
      this.sendJson(res, err.statusCode, {
        error: err.code,
        coreCode: err.coreCode,
        message: err.message,
        ...(err.details ?? {}),
      });
      return;
    }
    if (err instanceof RedactedError) {
      this.audit.record({
        actor,
        action: `api.${method.toLowerCase()}`,
        target: pathname,
        outcome: err.statusCode === 403 || err.statusCode === 401 ? 'denied' : 'error',
        detail: { code: err.code, message: err.message, ...actorDetail },
      });
      if (err.statusCode === 413) {
        res.setHeader('Connection', 'close');
        res.once('finish', () => {
          res.req?.destroy();
        });
      }
      this.sendJson(res, err.statusCode, { error: err.code, message: err.message });
      return;
    }
    const safeMsg = sanitizeErrorMessage(err);
    this.audit.record({
      actor,
      action: `api.${method.toLowerCase()}`,
      target: pathname,
      outcome: 'error',
      detail: { message: safeMsg, ...actorDetail },
    });
    this.sendJson(res, 500, { error: 'internal_error', coreCode: 'UPSTREAM_ERROR', message: safeMsg });
  }

  private applySecurityHeaders(res: http.ServerResponse): void {
    for (const [k, v] of Object.entries(STRICT_SECURITY_HEADERS)) {
      res.setHeader(k, v);
    }
  }

  private handleAuditStream(
    req: http.IncomingMessage,
    res: http.ServerResponse,
    parsedUrl: URL,
    actor: Actor,
  ): void {
    // Enforce standard read scope (identical to audit.list / overview.get)
    if (actor.kind === 'agent-token' && !(actor.scopes ?? []).includes('read')) {
      throw new CoreError('FORBIDDEN', 'insufficient_scope', 'Audit stream requires scope "read"', 403);
    }

    if (this.activeSseClients.size >= MAX_SSE_CLIENTS) {
      res.setHeader('Retry-After', '5');
      this.sendJson(res, 429, {
        error: 'sse_client_limit_reached',
        coreCode: 'UPSTREAM_ERROR',
        message: `Maximum concurrent audit stream clients (${MAX_SSE_CLIENTS}) reached`,
      });
      return;
    }

    const sinceRaw =
      parsedUrl.searchParams.get('sinceId') ??
      (typeof req.headers['last-event-id'] === 'string' ? req.headers['last-event-id'] : null);
    let sinceId: number | null = null;
    if (sinceRaw !== null && sinceRaw.trim() !== '') {
      const parsed = Number.parseInt(sinceRaw.trim(), 10);
      if (!Number.isFinite(parsed) || parsed < 0) {
        throw new CoreError('VALIDATION', 'invalid_since_id', 'sinceId must be a non-negative integer', 400);
      }
      sinceId = parsed;
    }

    req.setTimeout(0);
    res.setTimeout(0);
    req.socket?.setTimeout(0);

    res.statusCode = 200;
    res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
    res.setHeader('Cache-Control', 'no-cache, no-store, no-transform');
    res.setHeader('Connection', 'keep-alive');
    res.setHeader('X-Accel-Buffering', 'no');
    res.flushHeaders();

    let closed = false;
    let replaying = true;
    let lastSentId = sinceId ?? 0;
    const buffered: AuditLogRecord[] = [];
    const clientSessionId = actor.kind === 'passkey' ? (actor.sessionId ?? null) : null;
    const clientTokenId = actor.kind === 'agent-token' ? (actor.tokenId ?? null) : null;

    // P1-4: Re-verify credential validity (unrevoked + unexpired) before every write & heartbeat
    const verifyCredentialActive = (): boolean => {
      if (actor.kind === 'local-admin') return true;
      if (actor.kind === 'passkey') {
        if (!clientSessionId) return false;
        return this.webauthn.isSessionActiveById(clientSessionId);
      }
      if (actor.kind === 'agent-token') {
        if (!clientTokenId) return false;
        const row = this.db.getAgentTokenById(clientTokenId);
        if (!row || row.revoked_at !== null) return false;
        if (row.parent_token_id !== null && this.db.hasRevokedAncestorAgentToken(row.id)) {
          return false;
        }
        if (row.expires_at !== null && Date.parse(row.expires_at) <= this.webauthn.nowMs()) {
          return false;
        }
        return true;
      }
      return false;
    };

    let clientEntry!: {
      res: http.ServerResponse;
      kind: Actor['kind'];
      sessionId: string | null;
      tokenId: string | null;
      cleanup: (closingServer?: boolean) => void;
      verifyCredentialActive: () => boolean;
    };

    const writeAuditEvent = (entry: AuditLogRecord) => {
      if (closed || res.writableEnded || res.destroyed) return;
      if (!verifyCredentialActive()) {
        clientEntry.cleanup(false);
        return;
      }
      if (entry.id <= lastSentId) return;
      lastSentId = entry.id;
      res.write(`id: ${entry.id}\nevent: audit\ndata: ${JSON.stringify(entry)}\n\n`);
    };

    const unsubscribe = this.core.subscribeAudit((entry) => {
      if (closed) return;
      if (replaying) {
        buffered.push(entry);
        return;
      }
      writeAuditEvent(entry);
    });

    const heartbeat = setInterval(() => {
      if (closed || res.writableEnded || res.destroyed) return;
      if (!verifyCredentialActive()) {
        clientEntry.cleanup(false);
        return;
      }
      res.write(': keepalive\n\n');
    }, SSE_HEARTBEAT_INTERVAL_MS);
    heartbeat.unref();

    clientEntry = {
      res,
      kind: actor.kind,
      sessionId: clientSessionId,
      tokenId: clientTokenId,
      verifyCredentialActive,
      cleanup: (closingServer = false) => {
        if (closed) return;
        closed = true;
        clearInterval(heartbeat);
        unsubscribe();
        this.activeSseClients.delete(clientEntry);
        if (!res.writableEnded && !res.destroyed) {
          res.end();
        }
        if (closingServer) {
          res.socket?.end();
        }
      },
    };
    this.activeSseClients.add(clientEntry);

    req.on('close', () => clientEntry.cleanup(false));
    res.on('close', () => clientEntry.cleanup(false));
    res.on('error', () => clientEntry.cleanup(false));

    // Replay up to 200 recent rows when sinceId / Last-Event-ID is specified
    if (sinceId !== null) {
      const backlog = this.core.listAuditSince(sinceId, 200);
      for (const entry of backlog) {
        writeAuditEvent(entry);
      }
    } else {
      // Flush an initial SSE comment so connected clients immediately see stream readiness
      if (!closed && !res.writableEnded && !res.destroyed) {
        res.write(': connected\n\n');
      }
    }

    replaying = false;
    for (const entry of buffered) {
      writeAuditEvent(entry);
    }
    buffered.length = 0;
  }

  private sendText(
    res: http.ServerResponse,
    statusCode: number,
    body: string,
    contentType: string,
  ): void {
    res.statusCode = statusCode;
    res.setHeader('Content-Type', contentType);
    res.setHeader('Content-Length', Buffer.byteLength(body, 'utf8'));
    res.end(body);
  }

  private sendJson(res: http.ServerResponse, statusCode: number, payload: unknown): void {
    const body = JSON.stringify(payload);
    res.statusCode = statusCode;
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Content-Length', Buffer.byteLength(body, 'utf8'));
    res.end(body);
  }

  private readJsonBody(req: http.IncomingMessage): Promise<Record<string, unknown>> {
    return new Promise((resolve, reject) => {
      const chunks: Buffer[] = [];
      let total = 0;
      let aborted = false;

      req.on('data', (chunk: Buffer) => {
        if (aborted) return;
        total += chunk.byteLength;
        if (total > MAX_BODY_BYTES) {
          aborted = true;
          // H-27: Pause immediately (stop reading) and destroy request after sending 413
          req.pause();
          reject(new RedactedError('payload_too_large', 'Request body exceeds 64KB limit', 413));
          return;
        }
        chunks.push(chunk);
      });

      req.on('end', () => {
        if (aborted) return;
        if (total === 0) {
          resolve({});
          return;
        }
        try {
          const parsed: unknown = JSON.parse(Buffer.concat(chunks).toString('utf8'));
          if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
            reject(new RedactedError('invalid_json', 'Request body must be a JSON object', 400));
            return;
          }
          resolve(parsed as Record<string, unknown>);
        } catch {
          reject(new RedactedError('invalid_json', 'Malformed JSON request body', 400));
        }
      });

      req.on('error', (err) => {
        if (aborted) return;
        aborted = true;
        reject(new RedactedError('read_error', sanitizeErrorMessage(err), 400));
      });
    });
  }
}
