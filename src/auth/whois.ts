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
    // Handle IPv4:port (but preserve IPv4-mapped IPv6 like ::ffff:100.64.10.1)
    if (net.isIPv6(token)) {
      return canonicalizePeerIp(token);
    }
    const colonIdx = token.lastIndexOf(':');
    const hostPart = token.slice(0, colonIdx);
    const portPart = token.slice(colonIdx + 1);
    if (/^\d+$/.test(portPart) && net.isIPv4(hostPart)) {
      token = hostPart;
    }
  }

  return canonicalizePeerIp(token);
}

/**
 * Formats 8 IPv6 16-bit words into canonical RFC 5952 compressed lowercase form.
 */
function formatCanonicalIpv6(words: readonly number[]): string {
  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;

  for (let i = 0; i < words.length; i++) {
    if (words[i] === 0) {
      if (curStart === -1) {
        curStart = i;
        curLen = 1;
      } else {
        curLen += 1;
      }
      if (curLen > bestLen) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }

  if (bestLen < 2) {
    return words.map((w) => w.toString(16)).join(':');
  }

  const left = words
    .slice(0, bestStart)
    .map((w) => w.toString(16))
    .join(':');
  const right = words
    .slice(bestStart + bestLen)
    .map((w) => w.toString(16))
    .join(':');
  return `${left}::${right}`;
}

/**
 * Canonicalizes an IP address string for WhoIs and rate-limit keying:
 * - Unmaps IPv4-mapped IPv6 (e.g. ::ffff:100.64.10.1, 0::ffff:100.64.10.1, ::ffff:6440:0a01)
 *   to canonical dotted-quad IPv4 ("100.64.10.1").
 * - Compresses and lowercases pure IPv6 addresses to RFC 5952 form.
 * Returns null if the input is not a valid IP literal.
 */
export function canonicalizePeerIp(rawIp: string): string | null {
  const canonical = canonicalizeIp(rawIp, true);
  return canonical ? canonical.addrForWhoIs : null;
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

interface CanonicalIp {
  family: 4 | 6;
  key: string;
  addrForWhoIs: string;
}

function parseIpv6ToWords(ip: string): number[] | null {
  if (!net.isIPv6(ip)) return null;
  let work = ip.toLowerCase();

  // Convert embedded IPv4 tail (e.g. ::ffff:100.64.0.1, 64:ff9b::100.64.0.1) to two 16-bit hex groups
  if (work.includes('.')) {
    const lastColon = work.lastIndexOf(':');
    if (lastColon === -1) return null;
    const ipv4Part = work.slice(lastColon + 1);
    if (!net.isIPv4(ipv4Part)) return null;
    const octets = ipv4Part.split('.').map(Number);
    if (octets.length !== 4 || octets.some((o) => !Number.isInteger(o) || o < 0 || o > 255)) {
      return null;
    }
    const hi = ((octets[0]! << 8) | octets[1]!).toString(16);
    const lo = ((octets[2]! << 8) | octets[3]!).toString(16);
    work = `${work.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const doubleColonParts = work.split('::');
  if (doubleColonParts.length > 2) return null;

  const parseGroups = (segment: string): number[] | null => {
    if (segment === '') return [];
    const parts = segment.split(':');
    const out: number[] = [];
    for (const part of parts) {
      if (!/^[0-9a-f]{1,4}$/.test(part)) return null;
      out.push(Number.parseInt(part, 16));
    }
    return out;
  };

  let words: number[];
  if (doubleColonParts.length === 2) {
    const left = parseGroups(doubleColonParts[0]!);
    const right = parseGroups(doubleColonParts[1]!);
    if (!left || !right) return null;
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    words = [...left, ...new Array<number>(missing).fill(0), ...right];
  } else {
    const all = parseGroups(doubleColonParts[0]!);
    if (!all || all.length !== 8) return null;
    words = all;
  }

  return words.length === 8 ? words : null;
}

function canonicalizeIp(rawIp: string, allowBrackets = true): CanonicalIp | null {
  let token = rawIp.trim();
  if (!token) return null;

  if (allowBrackets && token.startsWith('[') && token.endsWith(']')) {
    const inner = token.slice(1, -1);
    if (!net.isIPv6(inner)) return null;
    token = inner;
  }

  const family = net.isIP(token);
  if (family === 4) {
    const octets = token.split('.').map(Number);
    if (octets.length !== 4 || octets.some((o) => !Number.isInteger(o) || o < 0 || o > 255)) {
      return null;
    }
    const ipv4 = octets.join('.');
    return { family: 4, key: `4:${ipv4}`, addrForWhoIs: ipv4 };
  }

  if (family === 6) {
    const words = parseIpv6ToWords(token);
    if (!words) return null;
    // Unmap IPv4-mapped IPv6 (::ffff:0:0/96) to canonical IPv4
    const isIpv4Mapped =
      words[0] === 0 &&
      words[1] === 0 &&
      words[2] === 0 &&
      words[3] === 0 &&
      words[4] === 0 &&
      words[5] === 0xffff;
    if (isIpv4Mapped) {
      const a = (words[6]! >> 8) & 0xff;
      const b = words[6]! & 0xff;
      const c = (words[7]! >> 8) & 0xff;
      const d = words[7]! & 0xff;
      const ipv4 = `${a}.${b}.${c}.${d}`;
      return { family: 4, key: `4:${ipv4}`, addrForWhoIs: ipv4 };
    }
    const expanded = words.map((w) => w.toString(16).padStart(4, '0')).join(':');
    return { family: 6, key: `6:${expanded}`, addrForWhoIs: formatCanonicalIpv6(words) };
  }

  return null;
}

/**
 * Parses an AllowedIPs entry ONLY if it is an exact host prefix (/32 for IPv4, /128 for IPv6).
 * Rejects all broader CIDR prefixes (e.g. /0, /10, /24, /64) and non-CIDR tokens.
 */
function parseExactHostPrefix(cidr: string): CanonicalIp | null {
  const trimmed = cidr.trim();
  const slashIdx = trimmed.indexOf('/');
  if (slashIdx <= 0 || trimmed.lastIndexOf('/') !== slashIdx) return null;

  const ipPart = trimmed.slice(0, slashIdx);
  const prefixLen = trimmed.slice(slashIdx + 1);
  if (!/^\d+$/.test(prefixLen)) return null;

  const rawFamily = net.isIP(ipPart);
  if (rawFamily === 4 && prefixLen !== '32') return null;
  if (rawFamily === 6 && prefixLen !== '128') return null;
  if (rawFamily !== 4 && rawFamily !== 6) return null;

  return canonicalizeIp(ipPart, false);
}

export function formatWhoIsAddrParam(peerIp: string): string {
  const canonical = canonicalizeIp(peerIp, true);
  if (!canonical) {
    throw new RedactedError('invalid_peer_ip', 'Invalid peer IP address for WhoIs lookup', 400);
  }
  if (canonical.family === 4) return `${canonical.addrForWhoIs}:1`;
  return `[${canonical.addrForWhoIs}]:1`;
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

interface RawTailscaleStatusNode {
  ID?: string;
  DNSName?: string;
  HostName?: string;
  UserID?: number | string;
  Tags?: string[] | null;
  AllowedIPs?: string[] | null;
}

interface RawTailscaleStatusUser {
  LoginName?: string;
  DisplayName?: string;
}

interface RawTailscaleStatus {
  Self?: RawTailscaleStatusNode | null;
  Peer?: Record<string, RawTailscaleStatusNode | null> | null;
  User?: Record<string, RawTailscaleStatusUser | null> | null;
}

const WHOIS_MAX_BYTES = 256 * 1024;
const STATUS_MAX_BYTES = 4 * 1024 * 1024;

function normalizeNodeName(rawName: unknown): string {
  if (typeof rawName !== 'string') return '';
  return rawName.trim().toLowerCase().replace(/\.$/, '');
}

function nodeHasExactHostPrefix(node: RawTailscaleStatusNode, targetKey: string): boolean {
  if (!Array.isArray(node.AllowedIPs)) return false;
  for (const entry of node.AllowedIPs) {
    if (typeof entry !== 'string') continue;
    const parsed = parseExactHostPrefix(entry);
    if (parsed && parsed.key === targetKey) {
      return true;
    }
  }
  return false;
}

/**
 * Resolves a Tailscale Service (svc:*) VIP from /localapi/v0/status by matching ONLY
 * exact host prefixes (/32 IPv4, /128 IPv6) in Self.AllowedIPs / Peer[].AllowedIPs.
 * Fails closed (returns null) if zero or >1 distinct node IDs match, or if a matching
 * node lacks a valid StableID. Always returns an empty capMap so status fallback can
 * never grant inbound admin capabilities.
 */
function resolveFromTailscaleStatus(
  status: RawTailscaleStatus,
  peerIp: string,
  target: CanonicalIp,
): WhoIsResult | null {
  if (!status || typeof status !== 'object' || Array.isArray(status)) {
    return null;
  }

  const candidates: RawTailscaleStatusNode[] = [];
  if (status.Self && typeof status.Self === 'object' && !Array.isArray(status.Self)) {
    candidates.push(status.Self);
  }
  if (status.Peer && typeof status.Peer === 'object' && !Array.isArray(status.Peer)) {
    for (const peer of Object.values(status.Peer)) {
      if (peer && typeof peer === 'object' && !Array.isArray(peer)) {
        candidates.push(peer);
      }
    }
  }

  const matchedById = new Map<string, RawTailscaleStatusNode>();
  for (const node of candidates) {
    if (!nodeHasExactHostPrefix(node, target.key)) continue;
    const nodeId = typeof node.ID === 'string' ? node.ID.trim() : '';
    if (!nodeId) {
      // Unidentifiable node advertises this host prefix -> fail closed
      return null;
    }
    if (!matchedById.has(nodeId)) {
      matchedById.set(nodeId, node);
      if (matchedById.size > 1) {
        // Ambiguous / HA multi-node match -> fail closed
        return null;
      }
    }
  }

  if (matchedById.size !== 1) {
    return null;
  }

  const first = matchedById.entries().next();
  if (first.done) {
    return null;
  }
  const [nodeStableId, matchedNode] = first.value;
  const nodeName = normalizeNodeName(matchedNode.DNSName || matchedNode.HostName);
  const nodeTags = Array.isArray(matchedNode.Tags)
    ? matchedNode.Tags.filter((t): t is string => typeof t === 'string')
    : [];

  let userLogin: string | null = null;
  if (
    status.User &&
    typeof status.User === 'object' &&
    !Array.isArray(status.User) &&
    matchedNode.UserID !== undefined &&
    matchedNode.UserID !== null
  ) {
    const userEntry = status.User[String(matchedNode.UserID)];
    if (userEntry && typeof userEntry.LoginName === 'string' && userEntry.LoginName.trim()) {
      userLogin = userEntry.LoginName.trim().toLowerCase();
    }
  }

  return {
    peerIp,
    nodeStableId,
    nodeName,
    nodeTags,
    userLogin,
    capMap: {},
  };
}

export class TailscaleLocalApiWhoIs implements WhoIsProvider {
  private readonly socketPath: string;
  private readonly timeoutMs: number;

  constructor(socketPath = '/var/run/tailscale/tailscaled.sock', timeoutMs = 3000) {
    this.socketPath = socketPath;
    this.timeoutMs = timeoutMs;
  }

  private requestLocalApi(
    reqPath: string,
    maxBytes: number,
    label: string,
  ): Promise<{ statusCode: number; body: string }> {
    return new Promise<{ statusCode: number; body: string }>((resolve, reject) => {
      let settled = false;
      const doneResolve = (val: { statusCode: number; body: string }) => {
        if (settled) return;
        settled = true;
        resolve(val);
      };
      const doneReject = (err: Error) => {
        if (settled) return;
        settled = true;
        reject(err);
      };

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
            if (totalBytes > maxBytes) {
              req.destroy(new Error(`${label} response exceeded ${maxBytes} bytes`));
              return;
            }
            chunks.push(chunk);
          });
          res.on('error', (err) => {
            doneReject(err);
          });
          res.on('end', () => {
            doneResolve({
              statusCode: res.statusCode ?? 0,
              body: Buffer.concat(chunks).toString('utf8'),
            });
          });
        },
      );

      req.on('timeout', () => {
        req.destroy(new Error(`Tailscale LocalAPI ${label} timed out`));
      });
      req.on('error', (err) => {
        doneReject(err);
      });
      req.end();
    });
  }

  private async lookupServiceVipFromStatus(
    peerIp: string,
    target: CanonicalIp,
  ): Promise<WhoIsResult | null> {
    try {
      const res = await this.requestLocalApi('/localapi/v0/status', STATUS_MAX_BYTES, 'Status');
      if (res.statusCode !== 200) {
        return null;
      }
      const parsed = JSON.parse(res.body) as RawTailscaleStatus;
      return resolveFromTailscaleStatus(parsed, peerIp, target);
    } catch {
      return null;
    }
  }

  public lookup(peerIp: string): Promise<WhoIsResult | null> {
    const target = canonicalizeIp(peerIp, true);
    if (!target) {
      throw new RedactedError('invalid_peer_ip', 'Invalid peer IP address for WhoIs lookup', 400);
    }
    const addrParam =
      target.family === 4 ? `${target.addrForWhoIs}:1` : `[${target.addrForWhoIs}]:1`;
    const reqPath = `/localapi/v0/whois?addr=${encodeURIComponent(addrParam)}`;

    return (async (): Promise<WhoIsResult | null> => {
      let res: { statusCode: number; body: string };
      try {
        res = await this.requestLocalApi(reqPath, WHOIS_MAX_BYTES, 'WhoIs');
      } catch (err) {
        throw new RedactedError(
          'whois_socket_error',
          `Tailscale LocalAPI WhoIs error: ${sanitizeErrorMessage(err)}`,
          502,
        );
      }

      if (res.statusCode === 404) {
        return this.lookupServiceVipFromStatus(peerIp, target);
      }

      if (res.statusCode !== 200) {
        throw new RedactedError(
          'whois_http_error',
          `Tailscale LocalAPI WhoIs returned HTTP ${res.statusCode}`,
          502,
        );
      }

      try {
        const raw = JSON.parse(res.body) as RawTailscaleWhoIs;
        const nodeName = normalizeNodeName(raw.Node?.Name);
        const nodeStableId = (raw.Node?.StableID ?? '').trim();
        const nodeTags = Array.isArray(raw.Node?.Tags)
          ? raw.Node.Tags.filter((t): t is string => typeof t === 'string')
          : [];
        const userLogin = raw.UserProfile?.LoginName
          ? raw.UserProfile.LoginName.trim().toLowerCase()
          : null;
        const capMap = raw.CapMap && typeof raw.CapMap === 'object' ? raw.CapMap : {};
        return {
          peerIp,
          nodeStableId,
          nodeName,
          nodeTags,
          userLogin,
          capMap,
        };
      } catch (err) {
        throw new RedactedError(
          'whois_parse_error',
          `Failed to parse Tailscale WhoIs JSON: ${sanitizeErrorMessage(err)}`,
          502,
        );
      }
    })();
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
