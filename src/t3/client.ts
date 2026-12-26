import net from 'node:net';
import WebSocket from 'ws';
import { sha256Base64Url } from '../crypto.ts';
import { RedactedError, redactString, sanitizeErrorMessage } from '../redact.ts';
import {
  createPinnedLookup,
  guardedFetch,
  validateEnvironmentUrl,
  type DnsLookupFn,
  type UrlGuardOptions,
  type ValidatedEnvironmentUrl,
} from '../auth/url-guard.ts';
import {
  ORCHESTRATION_PROTOCOL_VERSION,
  RENEWABLE_SESSION_WINDOW_MS,
  buildBootstrapExchangeForm,
  buildRenewalExchangeForm,
  decodeT3TokenPayload,
  signDpopProof,
  type DpopKeyPair,
  type T3TokenClaims,
} from './dpop.ts';

export interface ExecutionEnvironmentDescriptor {
  environmentId: string;
  label: string;
  platform?: {
    os?: string;
    arch?: string;
    [key: string]: unknown;
  };
  serverVersion?: string;
  orchestrationProtocolVersion?: number;
  databaseMigration?: number;
  alwaysOn?: boolean;
  capabilities?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface TokenExchangeResult {
  accessToken: string;
  tokenType: string;
  expiresIn: number;
  sessionId: string | null;
  claims: T3TokenClaims | null;
  tokenExpiresAt: string;
  renewalWindowExpiresAt: string;
}

export interface AuthSessionInfo {
  authenticated: boolean;
  auth?: unknown;
  scopes?: string[];
  permissions?: string[];
  sessionMethod?: string;
  sessionId?: string;
  expiresAt?: string;
  [key: string]: unknown;
}

export interface CreatePairingTokenInput {
  label?: string;
  scopes?: string[];
  purpose?: 'peer-link';
  access?: 'read-only' | 'approval-required' | 'auto-accept-edits' | 'auto' | 'full-access';
}

export interface PairingTokenResult {
  id: string;
  credential: string;
  label?: string;
  expiresAt: string;
  purpose?: string;
  access?: string;
}

export interface DpopAuthContext {
  keyPair: Pick<DpopKeyPair, 'privateKey' | 'publicJwk'>;
  accessToken: string;
}

export interface PeerLinkSummary {
  environmentId: string;
  label: string;
  urls: string[];
  access: string;
  linkedAt: string;
  expiresAt?: string;
  lastReachedAt?: string | null;
  lastError?: string | null;
  status?: string;
  [key: string]: unknown;
}

export interface AuthAccessSnapshot {
  pairingLinks: Array<Record<string, unknown>>;
  clientSessions: Array<Record<string, unknown>>;
  connectDevices: Array<Record<string, unknown>>;
}

export interface T3ClientOptions {
  tailnetDomain: string;
  allowLoopbackForTests?: boolean;
  allowedPublicHosts?: readonly string[];
  allowedLanCidrs?: readonly string[];
  denyCidrs?: readonly string[];
  localIps?: readonly string[];
  dnsLookup?: DnsLookupFn;
  fetchFn?: typeof fetch;
  defaultTimeoutMs?: number;
}

interface EffectRpcExitFrame {
  _tag: 'Exit';
  requestId: string;
  exit:
    | { _tag: 'Success'; value: unknown }
    | { _tag: 'Failure'; cause: unknown };
}

interface EffectRpcChunkFrame {
  _tag: 'Chunk';
  requestId: string;
  values: unknown[];
}

type EffectRpcIncoming = EffectRpcExitFrame | EffectRpcChunkFrame | { _tag: string; [k: string]: unknown };

class EffectRpcSocket {
  private readonly ws: WebSocket;
  private nextId = 1;
  private readonly pending = new Map<
    string,
    { resolve: (value: unknown) => void; reject: (err: Error) => void }
  >();
  private readonly streams = new Map<
    string,
    { onChunk: (values: unknown[]) => void; onExit: (err: Error) => void }
  >();
  private closed = false;

  constructor(ws: WebSocket) {
    this.ws = ws;

    ws.on('message', (data) => {
      const raw = typeof data === 'string' ? data : Buffer.from(data as Buffer).toString('utf8');
      let parsed: unknown;
      try {
        parsed = JSON.parse(raw);
      } catch {
        return;
      }
      const frames = (Array.isArray(parsed) ? parsed : [parsed]) as EffectRpcIncoming[];
      for (const frame of frames) {
        if (frame._tag === 'Exit') {
          const exitFrame = frame as EffectRpcExitFrame;
          const id = String(exitFrame.requestId);
          const pending = this.pending.get(id);
          if (pending) {
            this.pending.delete(id);
            if (exitFrame.exit._tag === 'Success') {
              pending.resolve(exitFrame.exit.value);
            } else {
              pending.reject(
                new RedactedError(
                  'rpc_failure',
                  `RPC call failed: ${JSON.stringify(exitFrame.exit.cause)}`,
                  502,
                ),
              );
            }
          }
          const stream = this.streams.get(id);
          if (stream) {
            this.streams.delete(id);
            stream.onExit(
              new RedactedError(
                'rpc_stream_exit',
                `RPC stream exited: ${JSON.stringify(exitFrame.exit)}`,
                502,
              ),
            );
          }
        } else if (frame._tag === 'Chunk') {
          const chunkFrame = frame as EffectRpcChunkFrame;
          const id = String(chunkFrame.requestId);
          const stream = this.streams.get(id);
          if (stream) {
            stream.onChunk(chunkFrame.values ?? []);
          }
        }
      }
    });

    ws.on('close', () => {
      this.closed = true;
      const err = new RedactedError('ws_closed', 'WebSocket closed before RPC completed', 502);
      for (const [, p] of this.pending) p.reject(err);
      this.pending.clear();
      for (const [, s] of this.streams) s.onExit(err);
      this.streams.clear();
    });

    ws.on('error', (err) => {
      const safeErr = new RedactedError('ws_error', sanitizeErrorMessage(err), 502);
      for (const [, p] of this.pending) p.reject(safeErr);
      this.pending.clear();
      for (const [, s] of this.streams) s.onExit(safeErr);
      this.streams.clear();
    });
  }

  public call<T = unknown>(tag: string, payload: Record<string, unknown> = {}, timeoutMs = 15_000): Promise<T> {
    if (this.closed) {
      return Promise.reject(new RedactedError('ws_closed', 'WebSocket is closed', 502));
    }
    const id = String(this.nextId++);
    const reqFrame = JSON.stringify({ _tag: 'Request', id, tag, payload, headers: [] });

    return new Promise<T>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new RedactedError('rpc_timeout', `RPC timeout for ${tag}`, 504));
      }, timeoutMs);

      this.pending.set(id, {
        resolve: (val) => {
          clearTimeout(timer);
          resolve(val as T);
        },
        reject: (err) => {
          clearTimeout(timer);
          reject(err);
        },
      });

      this.ws.send(reqFrame);
    });
  }

  public async readFirstStreamValue<T = unknown>(
    tag: string,
    payload: Record<string, unknown> = {},
    timeoutMs = 15_000,
  ): Promise<T> {
    if (this.closed) {
      throw new RedactedError('ws_closed', 'WebSocket is closed', 502);
    }
    const id = String(this.nextId++);
    const reqFrame = JSON.stringify({ _tag: 'Request', id, tag, payload, headers: [] });

    return new Promise<T>((resolve, reject) => {
      let settled = false;
      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        this.streams.delete(id);
        this.sendInterrupt(id);
        reject(new RedactedError('rpc_stream_timeout', `RPC stream timeout for ${tag}`, 504));
      }, timeoutMs);

      this.streams.set(id, {
        onChunk: (values) => {
          if (settled) return;
          if (values.length > 0) {
            settled = true;
            clearTimeout(timer);
            this.streams.delete(id);
            this.sendInterrupt(id);
            resolve(values[0] as T);
          } else {
            this.sendAck(id);
          }
        },
        onExit: (err) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          this.streams.delete(id);
          reject(err);
        },
      });

      this.ws.send(reqFrame);
    });
  }

  public close(): void {
    if (this.closed) return;
    this.closed = true;
    try {
      this.ws.close(1000, 'done');
    } catch {
      // ignore
    }
  }

  private sendAck(requestId: string): void {
    if (!this.closed && this.ws.readyState === WebSocket.OPEN) {
      this.ws.send(JSON.stringify({ _tag: 'Ack', requestId }));
    }
  }

  private sendInterrupt(requestId: string): void {
    if (!this.closed && this.ws.readyState === WebSocket.OPEN) {
      this.ws.send(JSON.stringify({ _tag: 'Interrupt', requestId }));
    }
  }
}

export class T3RpcSession {
  public readonly transportMode: 'direct-dpop' | 'ticket-header';
  private readonly rpc: EffectRpcSocket;

  constructor(rpc: EffectRpcSocket, transportMode: 'direct-dpop' | 'ticket-header') {
    this.rpc = rpc;
    this.transportMode = transportMode;
  }

  public serverProbe(timeoutMs?: number): Promise<{ serverTime: string; [k: string]: unknown }> {
    return this.rpc.call('server.probe', {}, timeoutMs);
  }

  public getSettings(timeoutMs?: number): Promise<Record<string, unknown>> {
    return this.rpc.call('server.getSettings', {}, timeoutMs);
  }

  public updateSettings(
    patch: Record<string, unknown>,
    timeoutMs?: number,
  ): Promise<Record<string, unknown>> {
    return this.rpc.call('server.updateSettings', { patch }, timeoutMs);
  }

  public listPeerLinks(timeoutMs?: number): Promise<{ links: PeerLinkSummary[] }> {
    return this.rpc.call('peerLinks.list', {}, timeoutMs);
  }

  public linkPeer(
    params: {
      url: string;
      alternateUrls?: string[];
      pairingCode: string;
      access: 'read-only' | 'approval-required' | 'auto-accept-edits' | 'auto' | 'full-access';
      expectedEnvironmentId?: string;
      expectedLabel?: string;
    },
    timeoutMs?: number,
  ): Promise<Record<string, unknown>> {
    return this.rpc.call('peerLinks.link', params, timeoutMs);
  }

  public unlinkPeer(
    environmentId: string,
    timeoutMs?: number,
  ): Promise<{ removed: boolean; endedThere?: boolean }> {
    return this.rpc.call('peerLinks.unlink', { environmentId }, timeoutMs);
  }

  public async getAuthAccessSnapshot(timeoutMs?: number): Promise<AuthAccessSnapshot> {
    const first = await this.rpc.readFirstStreamValue<{
      type?: string;
      payload?: AuthAccessSnapshot;
    }>('subscribeAuthAccess', {}, timeoutMs);
    if (!first || !first.payload) {
      throw new RedactedError(
        'invalid_auth_snapshot',
        'subscribeAuthAccess returned empty or malformed snapshot',
        502,
      );
    }
    return {
      pairingLinks: Array.isArray(first.payload.pairingLinks) ? first.payload.pairingLinks : [],
      clientSessions: Array.isArray(first.payload.clientSessions) ? first.payload.clientSessions : [],
      connectDevices: Array.isArray(first.payload.connectDevices) ? first.payload.connectDevices : [],
    };
  }

  public close(): void {
    this.rpc.close();
  }
}

export class T3Client {
  private readonly guardOpts: UrlGuardOptions;
  private readonly fetchFn?: typeof fetch;
  private readonly defaultTimeoutMs: number;

  constructor(opts: T3ClientOptions) {
    this.guardOpts = {
      tailnetDomain: opts.tailnetDomain,
      allowLoopbackForTests: opts.allowLoopbackForTests ?? false,
      allowedPublicHosts: opts.allowedPublicHosts,
      allowedLanCidrs: opts.allowedLanCidrs,
      denyCidrs: opts.denyCidrs,
      localIps: opts.localIps,
      dnsLookup: opts.dnsLookup,
    };
    this.fetchFn = opts.fetchFn;
    this.defaultTimeoutMs = opts.defaultTimeoutMs ?? 10_000;
  }

  public async probeWellKnown(baseUrl: string): Promise<ExecutionEnvironmentDescriptor> {
    const validated = await validateEnvironmentUrl(baseUrl, this.guardOpts);
    const res = await guardedFetch(`${validated.origin}/.well-known/t3/environment`, {
      ...this.guardOpts,
      method: 'GET',
      headers: {
        Accept: 'application/json',
        'Cache-Control': 'no-store',
        'x-t3-orchestration-protocol': String(ORCHESTRATION_PROTOCOL_VERSION),
      },
      timeoutMs: Math.min(this.defaultTimeoutMs, 5_000),
      maxBytes: 64 * 1024,
      fetchFn: this.fetchFn,
    });

    if (res.status !== 200 || !res.json || typeof res.json !== 'object') {
      throw new RedactedError(
        'probe_failed',
        `Well-known probe failed with HTTP ${res.status}`,
        502,
        res.status,
      );
    }
    const desc = res.json as ExecutionEnvironmentDescriptor;
    if (typeof desc.environmentId !== 'string' || !desc.environmentId) {
      throw new RedactedError('invalid_descriptor', 'Environment descriptor missing environmentId', 502);
    }
    return desc;
  }

  public async exchangeBootstrap(
    baseUrl: string,
    params: {
      pairingCode: string;
      keyPair: Pick<DpopKeyPair, 'privateKey' | 'publicJwk'>;
      clientLabel?: string;
      clientDeviceType?: string;
      clientOs?: string;
    },
  ): Promise<TokenExchangeResult> {
    const validated = await validateEnvironmentUrl(baseUrl, this.guardOpts);
    const tokenUrl = `${validated.origin}/oauth/token`;
    const form = buildBootstrapExchangeForm({
      pairingCode: params.pairingCode,
      clientLabel: params.clientLabel ?? 't3-hub',
      clientDeviceType: params.clientDeviceType,
      clientOs: params.clientOs,
    });

    const sendOnce = async (nonce?: string) => {
      const proof = await signDpopProof(params.keyPair, {
        htm: 'POST',
        htu: tokenUrl,
        ...(nonce ? { nonce } : {}),
      });
      return guardedFetch(tokenUrl, {
        ...this.guardOpts,
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          DPoP: proof.jwt,
          'x-t3-orchestration-protocol': String(ORCHESTRATION_PROTOCOL_VERSION),
        },
        body: form.toString(),
        timeoutMs: this.defaultTimeoutMs,
        maxBytes: 64 * 1024,
        fetchFn: this.fetchFn,
      });
    };

    let res = await sendOnce();
    const retryNonce = this.extractUseDpopNonce(res.status, res.json, res.headers);
    if (retryNonce) {
      res = await sendOnce(retryNonce);
    }

    return this.parseTokenExchangeResponse('bootstrap_failed', res.status, res.json, res.text);
  }

  public async renewAccessToken(
    baseUrl: string,
    auth: DpopAuthContext,
  ): Promise<TokenExchangeResult> {
    const validated = await validateEnvironmentUrl(baseUrl, this.guardOpts);
    const tokenUrl = `${validated.origin}/oauth/token`;
    const form = buildRenewalExchangeForm(auth.accessToken);

    const sendOnce = async (nonce?: string) => {
      // Always mint a brand-new jti per renewal attempt (single-shot replay protection)
      const proof = await signDpopProof(auth.keyPair, {
        htm: 'POST',
        htu: tokenUrl,
        ...(nonce ? { nonce } : {}),
      });
      return guardedFetch(tokenUrl, {
        ...this.guardOpts,
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          DPoP: proof.jwt,
          'x-t3-orchestration-protocol': String(ORCHESTRATION_PROTOCOL_VERSION),
        },
        body: form.toString(),
        timeoutMs: this.defaultTimeoutMs,
        maxBytes: 64 * 1024,
        fetchFn: this.fetchFn,
      });
    };

    let res = await sendOnce();
    // H-41: Support one-shot use_dpop_nonce retry using DPoP-Nonce response header
    const retryNonce = this.extractUseDpopNonce(res.status, res.json, res.headers);
    if (retryNonce) {
      res = await sendOnce(retryNonce);
    }

    return this.parseTokenExchangeResponse('renewal_failed', res.status, res.json, res.text);
  }

  public async getAuthSession(baseUrl: string, auth: DpopAuthContext): Promise<AuthSessionInfo> {
    const res = await this.dpopHttpRequest(baseUrl, '/api/auth/session', auth, { method: 'GET' });
    if (res.status !== 200 || !res.json || typeof res.json !== 'object') {
      throw new RedactedError(
        'auth_session_failed',
        `GET /api/auth/session failed with HTTP ${res.status}`,
        502,
        res.status,
      );
    }
    return res.json as AuthSessionInfo;
  }

  public async createPairingToken(
    baseUrl: string,
    auth: DpopAuthContext,
    body: CreatePairingTokenInput,
  ): Promise<PairingTokenResult> {
    const res = await this.dpopHttpRequest(baseUrl, '/api/auth/pairing-token', auth, {
      method: 'POST',
      jsonBody: body,
    });
    if (res.status !== 200 || !res.json || typeof res.json !== 'object') {
      throw new RedactedError(
        'pairing_create_failed',
        `POST /api/auth/pairing-token failed with HTTP ${res.status}`,
        502,
        res.status,
      );
    }
    const parsed = res.json as PairingTokenResult;
    if (!parsed.id || !parsed.credential) {
      throw new RedactedError('pairing_create_invalid', 'Missing id or credential in pairing response', 502);
    }
    return parsed;
  }

  public async revokePairingLink(
    baseUrl: string,
    auth: DpopAuthContext,
    id: string,
  ): Promise<{ revoked: boolean }> {
    const res = await this.dpopHttpRequest(baseUrl, '/api/auth/pairing-links/revoke', auth, {
      method: 'POST',
      jsonBody: { id },
    });
    if (res.status !== 200 || !res.json || typeof res.json !== 'object') {
      throw new RedactedError(
        'pairing_revoke_failed',
        `POST /api/auth/pairing-links/revoke failed with HTTP ${res.status}`,
        502,
        res.status,
      );
    }
    return res.json as { revoked: boolean };
  }

  public async revokeClientSession(
    baseUrl: string,
    auth: DpopAuthContext,
    sessionId: string,
  ): Promise<{ revoked: boolean }> {
    const res = await this.dpopHttpRequest(baseUrl, '/api/auth/clients/revoke', auth, {
      method: 'POST',
      jsonBody: { sessionId },
    });
    if (res.status !== 200 || !res.json || typeof res.json !== 'object') {
      throw new RedactedError(
        'client_revoke_failed',
        `POST /api/auth/clients/revoke failed with HTTP ${res.status}`,
        502,
        res.status,
      );
    }
    return res.json as { revoked: boolean };
  }

  public async createWebSocketTicket(
    baseUrl: string,
    auth: DpopAuthContext,
    use: 'rpc' | 'media' = 'rpc',
  ): Promise<{ ticket: string; expiresAt: string }> {
    const res = await this.dpopHttpRequest(baseUrl, `/api/auth/websocket-ticket/${use}`, auth, {
      method: 'POST',
    });
    if (res.status !== 200 || !res.json || typeof res.json !== 'object') {
      throw new RedactedError(
        'ws_ticket_failed',
        `POST /api/auth/websocket-ticket/${use} failed with HTTP ${res.status}`,
        502,
        res.status,
      );
    }
    const parsed = res.json as { ticket?: string; expiresAt?: string };
    if (!parsed.ticket) {
      throw new RedactedError('ws_ticket_invalid', 'WebSocket ticket response missing ticket', 502);
    }
    return { ticket: parsed.ticket, expiresAt: parsed.expiresAt ?? '' };
  }

  /**
   * Opens a direct ticket-less WS Effect RPC connection with Authorization: DPoP + DPoP header.
   * Automatically falls back to ticket + DPoP header upgrade if direct auth is rejected (401/403).
   */
  public async openRpcSession(baseUrl: string, auth: DpopAuthContext): Promise<T3RpcSession> {
    const validated = await validateEnvironmentUrl(baseUrl, this.guardOpts);
    const wsBase = validated.origin.replace(/^https:/, 'wss:').replace(/^http:/, 'ws:');
    const wsHttpHtu = `${validated.origin}/ws`;

    // Preferred: direct ticket-less WS DPoP upgrade (zero credentials in URL query string)
    const directProof = await signDpopProof(auth.keyPair, {
      htm: 'GET',
      htu: wsHttpHtu,
      ath: sha256Base64Url(auth.accessToken),
    });

    const directUrl = `${wsBase}/ws?orchestrationProtocol=${ORCHESTRATION_PROTOCOL_VERSION}`;
    const directAttempt = await this.connectWebSocket(
      directUrl,
      {
        Authorization: `DPoP ${auth.accessToken}`,
        DPoP: directProof.jwt,
      },
      validated,
    );

    if (directAttempt.ok) {
      return new T3RpcSession(new EffectRpcSocket(directAttempt.ws), 'direct-dpop');
    }

    // Automatic fallback to ticket + DPoP header if server requires wsTicket
    if (directAttempt.statusCode === 401 || directAttempt.statusCode === 403) {
      const { ticket } = await this.createWebSocketTicket(validated.origin, auth, 'rpc');
      const ticketProof = await signDpopProof(auth.keyPair, {
        htm: 'GET',
        htu: wsHttpHtu,
        ath: sha256Base64Url(ticket),
      });
      const fallbackUrl = `${wsBase}/ws?orchestrationProtocol=${ORCHESTRATION_PROTOCOL_VERSION}&wsTicket=${encodeURIComponent(ticket)}`;
      const fallbackAttempt = await this.connectWebSocket(
        fallbackUrl,
        {
          DPoP: ticketProof.jwt,
        },
        validated,
      );
      if (fallbackAttempt.ok) {
        return new T3RpcSession(new EffectRpcSocket(fallbackAttempt.ws), 'ticket-header');
      }
      throw new RedactedError(
        'ws_upgrade_failed',
        `WebSocket fallback upgrade failed (status ${fallbackAttempt.statusCode ?? 'network'})${fallbackAttempt.timedOut ? ' (timed out)' : ''}`,
        502,
        fallbackAttempt.statusCode,
      );
    }

    throw new RedactedError(
      'ws_upgrade_failed',
      `WebSocket direct upgrade failed (status ${directAttempt.statusCode ?? 'network'})${directAttempt.timedOut ? ' (timed out)' : ''}`,
      502,
      directAttempt.statusCode,
    );
  }

  /**
   * Convenience single-shot helper: opens WS, fetches first subscribeAuthAccess snapshot,
   * sends Interrupt, and closes the WebSocket cleanly in finally.
   */
  public async getAuthAccessSnapshot(
    baseUrl: string,
    auth: DpopAuthContext,
  ): Promise<AuthAccessSnapshot> {
    const session = await this.openRpcSession(baseUrl, auth);
    try {
      return await session.getAuthAccessSnapshot(this.defaultTimeoutMs);
    } finally {
      session.close();
    }
  }

  private extractUseDpopNonce(
    status: number,
    json: unknown,
    headers: Record<string, string>,
  ): string | null {
    if (status !== 400 && status !== 401) return null;
    let nonce: string | null = null;
    let wwwAuth = '';
    for (const [k, v] of Object.entries(headers)) {
      const lower = k.toLowerCase();
      if (lower === 'dpop-nonce' && typeof v === 'string' && v.trim()) {
        nonce = v.trim();
      } else if (lower === 'www-authenticate' && typeof v === 'string') {
        wwwAuth = v;
      }
    }
    if (!nonce) return null;
    const jsonErr =
      json && typeof json === 'object' && typeof (json as Record<string, unknown>)['error'] === 'string'
        ? String((json as Record<string, unknown>)['error'])
        : '';
    if (jsonErr === 'use_dpop_nonce' || /\buse_dpop_nonce\b/i.test(wwwAuth)) {
      return nonce;
    }
    return null;
  }

  private async dpopHttpRequest(
    baseUrl: string,
    pathStr: string,
    auth: DpopAuthContext,
    opts: { method: string; jsonBody?: unknown },
  ) {
    const validated = await validateEnvironmentUrl(baseUrl, this.guardOpts);
    const fullUrl = `${validated.origin}${pathStr}`;
    let body: string | undefined;
    if (opts.jsonBody !== undefined) {
      body = JSON.stringify(opts.jsonBody);
    }

    const sendOnce = async (nonce?: string) => {
      const proof = await signDpopProof(auth.keyPair, {
        htm: opts.method,
        htu: fullUrl,
        ath: sha256Base64Url(auth.accessToken),
        ...(nonce ? { nonce } : {}),
      });
      const headers: Record<string, string> = {
        Authorization: `DPoP ${auth.accessToken}`,
        DPoP: proof.jwt,
        'x-t3-orchestration-protocol': String(ORCHESTRATION_PROTOCOL_VERSION),
      };
      if (body !== undefined) {
        headers['Content-Type'] = 'application/json';
      }
      return guardedFetch(fullUrl, {
        ...this.guardOpts,
        method: opts.method,
        headers,
        body,
        timeoutMs: this.defaultTimeoutMs,
        maxBytes: 512 * 1024,
        fetchFn: this.fetchFn,
      });
    };

    let res = await sendOnce();
    const retryNonce = this.extractUseDpopNonce(res.status, res.json, res.headers);
    if (retryNonce) {
      res = await sendOnce(retryNonce);
    }
    return res;
  }

  private parseTokenExchangeResponse(
    errCode: string,
    status: number,
    json: unknown,
    _rawText: string,
  ): TokenExchangeResult {
    if (status !== 200 || !json || typeof json !== 'object') {
      const oauthError =
        json &&
        typeof json === 'object' &&
        typeof (json as Record<string, unknown>)['error'] === 'string'
          ? String((json as Record<string, unknown>)['error']).trim()
          : undefined;
      throw new RedactedError(
        errCode,
        oauthError
          ? `OAuth token exchange failed with HTTP ${status}: ${oauthError}`
          : `OAuth token exchange failed with HTTP ${status}`,
        502,
        status,
        oauthError,
      );
    }
    const obj = json as Record<string, unknown>;
    const accessToken = obj['access_token'];
    if (typeof accessToken !== 'string' || !accessToken) {
      throw new RedactedError(errCode, 'OAuth token response missing access_token', 502);
    }
    const expiresIn = typeof obj['expires_in'] === 'number' ? obj['expires_in'] : 3600;
    const tokenType = typeof obj['token_type'] === 'string' ? obj['token_type'] : 'DPoP';
    const claims = decodeT3TokenPayload(accessToken);
    const now = Date.now();
    const tokenExpiresAt = new Date(now + expiresIn * 1000).toISOString();
    // H-41: Honor claims.rnw when it carries a Unix epoch timestamp (seconds > 1e9 or ms >= 1e12);
    // ignore small flag values like rnw=1 used by T3 v0.1.15.
    let renewalWindowExpiresAt = new Date(now + RENEWABLE_SESSION_WINDOW_MS).toISOString();
    if (typeof claims?.rnw === 'number' && Number.isFinite(claims.rnw) && claims.rnw > 1_000_000_000) {
      const rnwMs = claims.rnw >= 1e12 ? claims.rnw : claims.rnw * 1000;
      renewalWindowExpiresAt = new Date(rnwMs).toISOString();
    }

    return {
      accessToken,
      tokenType,
      expiresIn,
      sessionId: typeof claims?.sid === 'string' ? claims.sid : null,
      claims,
      tokenExpiresAt,
      renewalWindowExpiresAt,
    };
  }

  private connectWebSocket(
    wsUrl: string,
    headers: Record<string, string>,
    validated: ValidatedEnvironmentUrl,
  ): Promise<{ ok: true; ws: WebSocket } | { ok: false; statusCode?: number; message: string; timedOut?: boolean }> {
    const MAX_UNEXPECTED_BODY_BYTES = 8 * 1024; // 8 KiB cap (P2-6)
    const isSecure = wsUrl.startsWith('wss:');
    return new Promise((resolve) => {
      let settled = false;
      const ws = new WebSocket(wsUrl, {
        headers,
        lookup: createPinnedLookup(validated.pinnedAddress),
        ...(isSecure && net.isIP(validated.hostname) === 0
          ? { servername: validated.hostname, rejectUnauthorized: true }
          : {}),
        followRedirects: false,
        handshakeTimeout: this.defaultTimeoutMs,
        maxPayload: 1 << 20, // 1 MiB frame payload cap (P2-6)
      });

      ws.once('open', () => {
        if (settled) return;
        settled = true;
        resolve({ ok: true, ws });
      });

      ws.once('unexpected-response', (req, res) => {
        if (settled) {
          res.destroy();
          req.destroy();
          return;
        }
        const chunks: Buffer[] = [];
        let totalBytes = 0;
        let finished = false;

        const finish = (timedOut = false) => {
          if (finished) return;
          finished = true;
          clearTimeout(timer);
          if (settled) return;
          settled = true;
          if (timedOut) {
            resolve({
              ok: false,
              statusCode: res.statusCode,
              timedOut: true,
              message: 'WebSocket unexpected-response body read timed out',
            });
            return;
          }
          const body = redactString(Buffer.concat(chunks).toString('utf8'));
          resolve({
            ok: false,
            statusCode: res.statusCode,
            message: body || res.statusMessage || 'Unexpected HTTP response',
          });
        };

        const timer = setTimeout(() => {
          res.destroy();
          req.destroy();
          finish(true);
        }, this.defaultTimeoutMs);
        timer.unref();

        res.on('data', (c: Buffer) => {
          if (finished) return;
          const remaining = MAX_UNEXPECTED_BODY_BYTES - totalBytes;
          if (c.byteLength >= remaining) {
            if (remaining > 0) {
              chunks.push(c.subarray(0, remaining));
              totalBytes += remaining;
            }
            res.destroy();
            req.destroy();
            finish(false);
            return;
          }
          chunks.push(c);
          totalBytes += c.byteLength;
        });

        res.once('end', () => finish(false));
        res.once('close', () => finish(false));
        res.once('error', () => finish(false));
      });

      ws.on('error', (err) => {
        if (settled) return;
        settled = true;
        const message = sanitizeErrorMessage(err);
        resolve({
          ok: false,
          timedOut: /timed?\s*out/i.test(message),
          message,
        });
      });
    });
  }
}
