import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import type { HubConfig } from '../config.ts';
import { RedactedError, sanitizeErrorMessage } from '../redact.ts';

export interface WhoIsResult {
  peerIp: string;
  nodeStableId: string;
  nodeName: string;
  nodeTags: string[];
  userLogin: string | null;
  capMap: Record<string, unknown[]>;
}

export interface WhoIsProvider {
  lookup(peerIp: string): Promise<WhoIsResult | null>;
}

export interface OwnerAuthzDecision {
  authorized: boolean;
  actor: string | null;
  reason?: string;
}

export interface WorkerAuthzDecision {
  authorized: boolean;
  nodeStableId?: string;
  nodeName?: string;
  reason?: string;
}

function normalizeCandidateIp(rawToken: string): string | null {
  let token = rawToken.trim();
  if (!token) return null;

  // Handle bracketed IPv6 with optional port: [fd7a:115c:a1e0::1]:12345
  if (token.startsWith('[')) {
    const closeIdx = token.indexOf(']');
    if (closeIdx === -1) return null;
    token = token.slice(1, closeIdx);
  } else if (token.includes('.') && token.includes(':')) {
    // Handle IPv4:port
    const colonIdx = token.lastIndexOf(':');
    const hostPart = token.slice(0, colonIdx);
    const portPart = token.slice(colonIdx + 1);
    if (/^\d+$/.test(portPart) && net.isIPv4(hostPart)) {
      token = hostPart;
    }
  }

  return net.isIP(token) !== 0 ? token : null;
}

/**
 * Extracts the peer IP from X-Forwarded-For by taking ONLY the rightmost entry
 * appended by the trusted local reverse proxy (tailscale serve).
 * Never trusts client-spoofed leftmost entries.
 */
export function extractRightmostForwardedIp(
  headerValue: string | string[] | undefined,
): string | null {
  if (!headerValue) return null;
  const combined = Array.isArray(headerValue) ? headerValue.join(',') : headerValue;
  const parts = combined.split(',');
  if (parts.length === 0) return null;
  const rightmost = parts[parts.length - 1];
  if (!rightmost) return null;
  return normalizeCandidateIp(rightmost);
}

export function formatWhoIsAddrParam(peerIp: string): string {
  const family = net.isIP(peerIp);
  if (family === 4) return `${peerIp}:1`;
  if (family === 6) return `[${peerIp}]:1`;
  throw new RedactedError('invalid_peer_ip', 'Invalid peer IP address for WhoIs lookup', 400);
}

interface RawTailscaleWhoIs {
  Node?: {
    StableID?: string;
    Name?: string;
    Tags?: string[] | null;
  };
  UserProfile?: {
    LoginName?: string;
  };
  CapMap?: Record<string, unknown[]> | null;
}

export class TailscaleLocalApiWhoIs implements WhoIsProvider {
  private readonly socketPath: string;
  private readonly timeoutMs: number;

  constructor(socketPath = '/var/run/tailscale/tailscaled.sock', timeoutMs = 3000) {
    this.socketPath = socketPath;
    this.timeoutMs = timeoutMs;
  }

  public lookup(peerIp: string): Promise<WhoIsResult | null> {
    const addrParam = formatWhoIsAddrParam(peerIp);
    const reqPath = `/localapi/v0/whois?addr=${encodeURIComponent(addrParam)}`;

    return new Promise<WhoIsResult | null>((resolve, reject) => {
      const req = http.request(
        {
          socketPath: this.socketPath,
          path: reqPath,
          method: 'GET',
          headers: {
            Host: 'local-tailscaled.sock',
            Accept: 'application/json',
          },
          timeout: this.timeoutMs,
        },
        (res) => {
          const chunks: Buffer[] = [];
          let totalBytes = 0;
          res.on('data', (chunk: Buffer) => {
            totalBytes += chunk.byteLength;
            if (totalBytes > 256 * 1024) {
              req.destroy(new Error('WhoIs response exceeded 256KB'));
              return;
            }
            chunks.push(chunk);
          });
          res.on('end', () => {
            if (res.statusCode === 404) {
              resolve(null);
              return;
            }
            if (res.statusCode !== 200) {
              reject(
                new RedactedError(
                  'whois_http_error',
                  `Tailscale LocalAPI WhoIs returned HTTP ${res.statusCode}`,
                  502,
                ),
              );
              return;
            }
            try {
              const raw = JSON.parse(Buffer.concat(chunks).toString('utf8')) as RawTailscaleWhoIs;
              const nodeName = (raw.Node?.Name ?? '').trim().toLowerCase().replace(/\.$/, '');
              const nodeStableId = (raw.Node?.StableID ?? '').trim();
              const nodeTags = Array.isArray(raw.Node?.Tags)
                ? raw.Node.Tags.filter((t): t is string => typeof t === 'string')
                : [];
              const userLogin = raw.UserProfile?.LoginName
                ? raw.UserProfile.LoginName.trim().toLowerCase()
                : null;
              const capMap =
                raw.CapMap && typeof raw.CapMap === 'object'
                  ? raw.CapMap
                  : {};
              resolve({
                peerIp,
                nodeStableId,
                nodeName,
                nodeTags,
                userLogin,
                capMap,
              });
            } catch (err) {
              reject(
                new RedactedError(
                  'whois_parse_error',
                  `Failed to parse Tailscale WhoIs JSON: ${sanitizeErrorMessage(err)}`,
                  502,
                ),
              );
            }
          });
        },
      );

      req.on('timeout', () => {
        req.destroy(new Error('Tailscale LocalAPI WhoIs timed out'));
      });
      req.on('error', (err) => {
        reject(
          new RedactedError(
            'whois_socket_error',
            `Tailscale LocalAPI WhoIs error: ${sanitizeErrorMessage(err)}`,
            502,
          ),
        );
      });
      req.end();
    });
  }
}

export function authorizeOwnerWhoIs(
  whois: WhoIsResult | null,
  config: Pick<HubConfig, 'ownerLogin' | 'adminCapability'>,
): OwnerAuthzDecision {
  if (!whois) {
    return { authorized: false, actor: null, reason: 'whois_not_found' };
  }
  // Tagged devices (including tag:t3-worker and tag:server) MUST NOT access owner routes
  if (whois.nodeTags.length > 0) {
    return {
      authorized: false,
      actor: whois.nodeName || whois.peerIp,
      reason: 'tagged_node_forbidden',
    };
  }
  if (!whois.userLogin || whois.userLogin.toLowerCase() !== config.ownerLogin.toLowerCase()) {
    return {
      authorized: false,
      actor: whois.userLogin ?? whois.peerIp,
      reason: 'owner_login_mismatch',
    };
  }
  if (config.adminCapability) {
    const capValues = whois.capMap[config.adminCapability];
    if (!Array.isArray(capValues) || capValues.length === 0) {
      return {
        authorized: false,
        actor: whois.userLogin,
        reason: 'missing_admin_capability',
      };
    }
  }
  return { authorized: true, actor: whois.userLogin };
}

export function authorizeWorkerWhoIs(
  whois: WhoIsResult | null,
  requiredTag = 'tag:t3-worker',
): WorkerAuthzDecision {
  if (!whois) {
    return { authorized: false, reason: 'whois_not_found' };
  }
  if (!whois.nodeTags.includes(requiredTag)) {
    return { authorized: false, reason: 'missing_required_worker_tag' };
  }
  if (!whois.nodeStableId || !whois.nodeName) {
    return { authorized: false, reason: 'incomplete_worker_identity' };
  }
  return {
    authorized: true,
    nodeStableId: whois.nodeStableId,
    nodeName: whois.nodeName,
  };
}

/**
 * Queries tailscaled LocalAPI /localapi/v0/status to check BackendState (P2-5 partition guard).
 * Returns null if the socket path does not exist (unavailable in non-Tailscale/test setups).
 */
export function queryTailscaledBackendState(
  socketPath = '/var/run/tailscale/tailscaled.sock',
  timeoutMs = 2000,
): Promise<string | null> {
  if (!fs.existsSync(socketPath)) {
    return Promise.resolve(null);
  }
  return new Promise<string | null>((resolve) => {
    let settled = false;
    const finish = (val: string | null) => {
      if (settled) return;
      settled = true;
      resolve(val);
    };

    const req = http.request(
      {
        socketPath,
        path: '/localapi/v0/status',
        method: 'GET',
        headers: {
          Host: 'local-tailscaled.sock',
          Accept: 'application/json',
        },
        timeout: timeoutMs,
      },
      (res) => {
        const chunks: Buffer[] = [];
        let total = 0;
        res.on('data', (chunk: Buffer) => {
          total += chunk.byteLength;
          if (total > 256 * 1024) {
            req.destroy();
            finish('Unavailable');
            return;
          }
          chunks.push(chunk);
        });
        res.on('end', () => {
          if (res.statusCode !== 200) {
            finish('Unavailable');
            return;
          }
          try {
            const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8')) as {
              BackendState?: unknown;
            };
            finish(typeof parsed.BackendState === 'string' ? parsed.BackendState : 'Unknown');
          } catch {
            finish('Unavailable');
          }
        });
      },
    );

    req.on('timeout', () => {
      req.destroy();
      finish('Unavailable');
    });
    req.on('error', () => {
      finish('Unavailable');
    });
    req.end();
  });
}
