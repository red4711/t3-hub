import dns from 'node:dns/promises';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import { redactString } from '../redact.ts';

export type TransportClass =
  | 'tailnet'
  | 't3-relay'
  | 'public-https'
  | 'lan-https'
  | 'loopback-test';

export type EgressZone = 'tailnet' | 'internet' | 'lan';

export interface DnsAddress {
  address: string;
  family: number;
}

export interface PinnedAddress {
  address: string;
  family: 4 | 6;
}

export type DnsLookupFn = (hostname: string) => Promise<DnsAddress[]>;

export interface UrlGuardOptions {
  tailnetDomain: string;
  allowLoopbackForTests?: boolean;
  allowedPublicHosts?: readonly string[];
  allowedLanCidrs?: readonly string[];
  denyCidrs?: readonly string[];
  localIps?: readonly string[];
  dnsLookup?: DnsLookupFn;
}

export class UrlGuardError extends Error {
  public readonly code: string;

  constructor(code: string, message: string) {
    super(redactString(message));
    this.name = 'UrlGuardError';
    this.code = code;
  }
}

const ALLOWED_TAILNET_PORTS = new Set(['', '443', '7443']);
const ALLOWED_PUBLIC_PORTS = new Set(['', '443', '7443']);
const ALLOWED_RELAY_PORTS = new Set(['', '443']);
const DANGEROUS_LAN_PORTS = new Set([
  22, 23, 25, 53, 111, 135, 137, 138, 139, 445, 2375, 2376, 3306, 5432, 6379, 8006, 9100, 11211,
]);
const LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const T3_RELAY_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.t3coderelay\.com$/;
const DENIED_HOSTNAMES = new Set([
  'localhost',
  'metadata',
  'metadata.google.internal',
  'instance-data',
]);

function parseIpv4ToUint32(ip: string): number | null {
  if (net.isIP(ip) !== 4) return null;
  const parts = ip.split('.').map((p) => Number.parseInt(p, 10));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return null;
  }
  return (((parts[0]! << 24) | (parts[1]! << 16) | (parts[2]! << 8) | parts[3]!) >>> 0);
}

/**
 * Expands an IPv6 address (including dotted IPv4-mapped forms like `::ffff:127.0.0.1`)
 * into 8 16-bit unsigned integer groups.
 */
function expandIpv6AllForms(ip: string): number[] | null {
  let clean = ip.toLowerCase().trim().split('%')[0] ?? '';
  if (!clean) return null;

  // Handle dotted embedded IPv4 suffix (e.g. ::ffff:127.0.0.1 or 64:ff9b::169.254.169.254)
  if (clean.includes('.')) {
    const lastColon = clean.lastIndexOf(':');
    if (lastColon === -1) return null;
    const ipv4Part = clean.slice(lastColon + 1);
    const ipv4Num = parseIpv4ToUint32(ipv4Part);
    if (ipv4Num === null) return null;
    const hi = ((ipv4Num >>> 16) & 0xffff).toString(16);
    const lo = (ipv4Num & 0xffff).toString(16);
    clean = `${clean.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const halves = clean.split('::');
  if (halves.length > 2) return null;

  const parsePart = (part: string): number[] | null => {
    if (!part) return [];
    const groups = part.split(':');
    const nums: number[] = [];
    for (const g of groups) {
      if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
      nums.push(Number.parseInt(g, 16));
    }
    return nums;
  };

  if (halves.length === 1) {
    const groups = parsePart(halves[0] ?? '');
    return groups && groups.length === 8 ? groups : null;
  }

  const left = parsePart(halves[0] ?? '');
  const right = parsePart(halves[1] ?? '');
  if (!left || !right) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;
  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

function ipv6GroupsToBigInt(groups: readonly number[]): bigint {
  let val = 0n;
  for (const g of groups) {
    val = (val << 16n) | BigInt(g & 0xffff);
  }
  return val;
}

/**
 * Unwraps IPv4-mapped IPv6 (`::ffff:0:0/96`) or NAT64 (`64:ff9b::/96`) to its embedded IPv4 string.
 */
export function unwrapEmbeddedIpv4(ip: string): { kind: 'ipv4-mapped' | 'nat64'; ipv4: string } | null {
  if (net.isIP(ip) !== 6) return null;
  const g = expandIpv6AllForms(ip);
  if (!g) return null;
  const isMapped =
    g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0xffff;
  const isNat64 =
    g[0] === 0x0064 && g[1] === 0xff9b && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0;
  if (!isMapped && !isNat64) return null;
  const hi = g[6]!;
  const lo = g[7]!;
  const ipv4 = `${(hi >>> 8) & 0xff}.${hi & 0xff}.${(lo >>> 8) & 0xff}.${lo & 0xff}`;
  return { kind: isMapped ? 'ipv4-mapped' : 'nat64', ipv4 };
}

function matchesIpv4Cidr(ipNum: number, baseNum: number, prefixLen: number): boolean {
  if (prefixLen === 0) return true;
  const mask = (~0 << (32 - prefixLen)) >>> 0;
  return ((ipNum & mask) >>> 0) === ((baseNum & mask) >>> 0);
}

function matchesIpv6Cidr(ipBig: bigint, baseBig: bigint, prefixLen: number): boolean {
  if (prefixLen === 0) return true;
  const shift = BigInt(128 - prefixLen);
  return (ipBig >> shift) === (baseBig >> shift);
}

export function isValidCidr(cidrRaw: string): boolean {
  const trimmed = cidrRaw.trim();
  if (!trimmed) return false;
  const slashIdx = trimmed.indexOf('/');
  const baseStr = slashIdx === -1 ? trimmed : trimmed.slice(0, slashIdx);
  const baseVer = net.isIP(baseStr);
  if (baseVer === 0) return false;
  if (slashIdx === -1) return true;
  const prefixRaw = trimmed.slice(slashIdx + 1);
  if (!/^\d+$/.test(prefixRaw)) return false;
  const prefixLen = Number.parseInt(prefixRaw, 10);
  const maxPrefix = baseVer === 4 ? 32 : 128;
  return Number.isInteger(prefixLen) && prefixLen >= 0 && prefixLen <= maxPrefix;
}

export function assertValidCidrList(cidrs: readonly string[], envVarName: string): void {
  for (const cidr of cidrs) {
    if (!isValidCidr(cidr)) {
      throw new Error(
        `Invalid CIDR entry "${cidr}" in ${envVarName} (expected valid IPv4/IPv6 CIDR like 192.168.100.0/24 or 192.168.100.1/32)`,
      );
    }
  }
}

export function matchesCidr(ip: string, cidrRaw: string): boolean {
  if (!isValidCidr(cidrRaw)) return false;
  const trimmed = cidrRaw.trim();
  const slashIdx = trimmed.indexOf('/');
  const baseStr = slashIdx === -1 ? trimmed : trimmed.slice(0, slashIdx);
  const baseVer = net.isIP(baseStr);
  const prefixLen =
    slashIdx === -1 ? (baseVer === 4 ? 32 : 128) : Number.parseInt(trimmed.slice(slashIdx + 1), 10);

  // Unwrap IPv4-mapped IPv6 if matching against an IPv4 CIDR
  const embedded = unwrapEmbeddedIpv4(ip);
  if (embedded && baseVer === 4) {
    const ipNum = parseIpv4ToUint32(embedded.ipv4);
    const baseNum = parseIpv4ToUint32(baseStr);
    if (ipNum !== null && baseNum !== null) {
      return matchesIpv4Cidr(ipNum, baseNum, prefixLen);
    }
  }

  const ipVer = net.isIP(ip);
  if (ipVer !== baseVer) return false;
  if (ipVer === 4) {
    const ipNum = parseIpv4ToUint32(ip);
    const baseNum = parseIpv4ToUint32(baseStr);
    if (ipNum === null || baseNum === null) return false;
    return matchesIpv4Cidr(ipNum, baseNum, prefixLen);
  }
  const ipGroups = expandIpv6AllForms(ip);
  const baseGroups = expandIpv6AllForms(baseStr);
  if (!ipGroups || !baseGroups) return false;
  return matchesIpv6Cidr(ipv6GroupsToBigInt(ipGroups), ipv6GroupsToBigInt(baseGroups), prefixLen);
}

export function matchesAnyCidr(ip: string, cidrs: readonly string[] | undefined): boolean {
  if (!cidrs || cidrs.length === 0) return false;
  for (const cidr of cidrs) {
    if (matchesCidr(ip, cidr)) return true;
  }
  return false;
}

let warnedNetworkInterfacesFailure = false;

export function resetNetworkInterfacesWarningForTests(): void {
  warnedNetworkInterfacesFailure = false;
}

/**
 * Returns the hub's own non-loopback local interface IPs to prevent self-SSRF.
 * Falls back to an empty list with a one-time warning if `os.networkInterfaces()`
 * fails (e.g., EAFNOSUPPORT / errno 97 or EPERM when AF_NETLINK is restricted).
 */
export function getHubLocalInterfaceIps(): string[] {
  const out: string[] = [];
  let ifaces: NodeJS.Dict<os.NetworkInterfaceInfo[]>;
  try {
    ifaces = os.networkInterfaces();
  } catch (err) {
    if (!warnedNetworkInterfacesFailure) {
      warnedNetworkInterfacesFailure = true;
      const detail = err instanceof Error ? redactString(err.message) : redactString(String(err));
      console.warn(
        `[t3-hub] url-guard: os.networkInterfaces() failed (${detail}); skipping local interface self-SSRF check`,
      );
    }
    return out;
  }
  for (const entries of Object.values(ifaces)) {
    if (!entries) continue;
    for (const entry of entries) {
      if (entry.internal) continue;
      if (entry.address) out.push(entry.address.toLowerCase().split('%')[0]!);
    }
  }
  return out;
}

const HARD_DENIED_CIDRS: readonly string[] = [
  // IPv4 unspecified, loopback, link-local/IMDS, Tailscale metadata/MagicDNS, multicast, broadcast/reserved
  '0.0.0.0/8',
  '127.0.0.0/8',
  '169.254.0.0/16',
  '100.100.100.200/32',
  '100.100.100.100/32',
  '224.0.0.0/4',
  '240.0.0.0/4',
  // IPv6 unspecified, loopback, link-local, multicast, IPv4-compatible, IPv4-mapped, IPv4-translated, NAT64, AWS IMDS
  '::/96',
  '::/128',
  '::1/128',
  'fe80::/10',
  'ff00::/8',
  '::ffff:0:0/96',
  '::ffff:0:0:0/96',
  '64:ff9b::/96',
  '64:ff9b:1::/48',
  'fd00:ec2::254/128',
];

const NON_PUBLIC_CIDRS: readonly string[] = [
  // RFC1918 private, CGNAT, IETF protocol/doc/benchmark, 6to4 relay anycast (H-30)
  '10.0.0.0/8',
  '172.16.0.0/12',
  '192.168.0.0/16',
  '100.64.0.0/10',
  '192.0.0.0/24',
  '192.0.2.0/24',
  '192.88.99.0/24',
  '198.18.0.0/15',
  '198.51.100.0/24',
  '203.0.113.0/24',
  // IPv6 ULA, deprecated site-local, discard, benchmarking, ORCHID, doc (RFC3849 + RFC9637), 6to4, Teredo (H-30)
  'fc00::/7',
  'fec0::/10',
  '100::/64',
  '2001:2::/48',
  '2001:10::/28',
  '2001:db8::/32',
  '3fff::/20',
  '2002::/16',
  '2001::/32',
];

/**
 * Non-overridable hard IP deny-list checked across all non-test transport profiles.
 * Unwraps IPv4-mapped IPv6 (`::ffff:0:0/96`) and blocks loopback, IMDS, Tailscale metadata,
 * multicast/broadcast/unspecified, NAT64, and the hub's own local interface IPs.
 */
export function isHardDeniedIp(ip: string, localIps?: readonly string[]): boolean {
  const clean = ip.toLowerCase().trim().split('%')[0] ?? '';
  if (net.isIP(clean) === 0) return true;

  // Unwrap IPv4-mapped IPv6 or NAT64 and block unconditionally
  const embedded = unwrapEmbeddedIpv4(clean);
  if (embedded) return true;

  if (matchesAnyCidr(clean, HARD_DENIED_CIDRS)) return true;

  const selfIps = localIps ?? getHubLocalInterfaceIps();
  for (const selfIp of selfIps) {
    const cleanSelf = selfIp.toLowerCase().trim().split('%')[0] ?? '';
    if (cleanSelf && clean === cleanSelf) return true;
  }

  return false;
}

/**
 * Checks whether an IP address is a globally routable public unicast IP (excludes all
 * hard-denied, private RFC1918, CGNAT, ULA, documentation, and special ranges).
 */
export function isPublicUnicastIp(ip: string, localIps?: readonly string[]): boolean {
  if (isHardDeniedIp(ip, localIps)) return false;
  if (matchesAnyCidr(ip, NON_PUBLIC_CIDRS)) return false;
  return true;
}

/**
 * Checks whether an IP address lies strictly inside Tailscale's CGNAT (100.64.0.0/10,
 * excluding metadata/MagicDNS 100.100.100.200 & 100.100.100.100) or Tailscale's IPv6
 * ULA prefix (fd7a:115c:a1e0::/48).
 */
export function isTailscaleIp(ip: string): boolean {
  const clean = ip.toLowerCase().trim().split('%')[0] ?? '';
  const ipVersion = net.isIP(clean);
  if (ipVersion === 4) {
    if (clean === '100.100.100.200' || clean === '100.100.100.100') return false;
    const octets = clean.split('.').map((p) => Number.parseInt(p, 10));
    if (octets.length !== 4 || octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
      return false;
    }
    const [a, b] = octets;
    return a === 100 && b !== undefined && b >= 64 && b <= 127;
  }
  if (ipVersion === 6) {
    if (clean.includes('.')) return false;
    const groups = expandIpv6AllForms(clean);
    if (!groups) return false;
    if (unwrapEmbeddedIpv4(clean)) return false;
    return groups[0] === 0xfd7a && groups[1] === 0x115c && groups[2] === 0xa1e0;
  }
  return false;
}

function matchesPublicHostPattern(hostname: string, patterns: readonly string[] | undefined): boolean {
  if (!patterns || patterns.length === 0) return false;
  for (const raw of patterns) {
    const p = raw.trim().toLowerCase().replace(/\.$/, '');
    if (!p) continue;
    if (p.startsWith('*.')) {
      const suffix = p.slice(1); // ".example.com"
      if (hostname.endsWith(suffix) && hostname.length > suffix.length) {
        const prefix = hostname.slice(0, -suffix.length);
        const labels = prefix.split('.');
        if (labels.length > 0 && labels.every((lbl) => LABEL_RE.test(lbl))) {
          return true;
        }
      }
    } else if (hostname === p) {
      return true;
    }
  }
  return false;
}

export async function defaultDnsLookup(hostname: string): Promise<DnsAddress[]> {
  const results = await dns.lookup(hostname, { all: true, verbatim: true });
  return results.map((r) => ({ address: r.address, family: r.family }));
}

export interface ValidatedEnvironmentUrl {
  origin: string;
  hostname: string;
  port: number;
  transportClass: TransportClass;
  zone: EgressZone;
  isLoopbackTest: boolean;
  pinnedAddress: PinnedAddress;
  resolvedAddresses: string[];
}

export function defaultEgressZonesForTransport(transportClass: TransportClass): EgressZone[] {
  switch (transportClass) {
    case 'tailnet':
    case 'loopback-test':
      return ['tailnet', 'internet'];
    case 't3-relay':
    case 'public-https':
      return ['internet'];
    case 'lan-https':
      return ['lan'];
  }
}

export function zoneForTransportClass(transportClass: TransportClass): EgressZone {
  switch (transportClass) {
    case 'tailnet':
    case 'loopback-test':
      return 'tailnet';
    case 't3-relay':
    case 'public-https':
      return 'internet';
    case 'lan-https':
      return 'lan';
  }
}

/**
 * Creates a Node `net.LookupFunction` pinned to the exact validated IP from `url-guard`,
 * eliminating DNS-rebinding TOCTOU across both `http`/`https` and `ws` connections.
 */
export function createPinnedLookup(pinned: PinnedAddress): net.LookupFunction {
  return ((
    _hostname: string,
    options: unknown,
    callback?: unknown,
  ) => {
    const cb = (typeof options === 'function' ? options : callback) as (
      err: NodeJS.ErrnoException | null,
      address: string | Array<{ address: string; family: number }>,
      family?: number,
    ) => void;
    const wantsAll =
      typeof options === 'object' &&
      options !== null &&
      (options as { all?: boolean }).all === true;

    if (wantsAll) {
      cb(null, [{ address: pinned.address, family: pinned.family }]);
    } else {
      cb(null, pinned.address, pinned.family);
    }
  }) as unknown as net.LookupFunction;
}

/**
 * Syntactically classifies an environment URL's transport class with ZERO DNS lookups
 * and ZERO CIDR/allowlist disclosure (closes the P2-2 DNS/CIDR oracle when checked
 * before `validateEnvironmentUrl` for agent-token callers).
 */
export function classifyEnvironmentUrlTransport(
  rawUrl: string,
  opts: Pick<UrlGuardOptions, 'tailnetDomain' | 'allowLoopbackForTests'>,
  { allowPath = false }: { allowPath?: boolean } = {},
): {
  origin: string;
  hostname: string;
  transportClass: TransportClass;
} {
  let u: URL;
  try {
    u = new URL(rawUrl.trim());
  } catch {
    throw new UrlGuardError('invalid_url', 'Malformed URL');
  }

  if (u.username || u.password) {
    throw new UrlGuardError('credentials_in_url', 'URL must not contain embedded credentials');
  }

  if (!allowPath && ((u.pathname !== '' && u.pathname !== '/') || u.search !== '' || u.hash !== '')) {
    throw new UrlGuardError(
      'non_origin_url',
      'Environment URL must be a bare origin without path, query, or fragment',
    );
  }

  const hostname = u.hostname.toLowerCase().replace(/\.$/, '');
  const allowLoopback = opts.allowLoopbackForTests === true;

  if (allowLoopback && u.protocol === 'http:' && hostname === '127.0.0.1') {
    const portNum = Number.parseInt(u.port, 10);
    if (!u.port || !Number.isInteger(portNum) || portNum < 1024 || portNum > 65535) {
      throw new UrlGuardError(
        'invalid_loopback_port',
        'Test loopback URL requires an explicit port >= 1024',
      );
    }
    return {
      origin: `http://127.0.0.1:${portNum}`,
      hostname: '127.0.0.1',
      transportClass: 'loopback-test',
    };
  }

  if (u.protocol !== 'https:') {
    throw new UrlGuardError('scheme_not_allowed', `Only https:// URLs are allowed (got ${u.protocol})`);
  }

  const unbracketed = hostname.replace(/^\[|\]$/g, '');
  const isIpLiteral =
    net.isIP(unbracketed) !== 0 ||
    /^[0-9]+$/.test(unbracketed) ||
    /^0x[0-9a-f]+$/i.test(unbracketed);

  const origin = u.port ? `https://${hostname}:${u.port}` : `https://${hostname}`;

  if (isIpLiteral) {
    return { origin, hostname: unbracketed, transportClass: 'lan-https' };
  }

  const tailnetSuffix = opts.tailnetDomain.trim().toLowerCase().replace(/^\.+|\.+$/g, '');
  const dotTailnetSuffix = `.${tailnetSuffix}`;
  if (hostname.endsWith(dotTailnetSuffix)) {
    return { origin, hostname, transportClass: 'tailnet' };
  }
  if (T3_RELAY_RE.test(hostname)) {
    return { origin, hostname, transportClass: 't3-relay' };
  }
  return { origin, hostname, transportClass: 'public-https' };
}

export async function validateEnvironmentUrl(
  rawUrl: string,
  opts: UrlGuardOptions,
  { allowPath = false }: { allowPath?: boolean } = {},
): Promise<ValidatedEnvironmentUrl> {
  let u: URL;
  try {
    u = new URL(rawUrl.trim());
  } catch {
    throw new UrlGuardError('invalid_url', 'Malformed URL');
  }

  if (u.username || u.password) {
    throw new UrlGuardError('credentials_in_url', 'URL must not contain embedded credentials');
  }

  if (!allowPath && ((u.pathname !== '' && u.pathname !== '/') || u.search !== '' || u.hash !== '')) {
    throw new UrlGuardError(
      'non_origin_url',
      'Environment URL must be a bare origin without path, query, or fragment',
    );
  }

  const hostname = u.hostname.toLowerCase().replace(/\.$/, '');
  const allowLoopback = opts.allowLoopbackForTests === true;

  // Test-only explicit loopback bypass: strictly http://127.0.0.1:<port >= 1024>
  if (allowLoopback && u.protocol === 'http:' && hostname === '127.0.0.1') {
    const portNum = Number.parseInt(u.port, 10);
    if (!u.port || !Number.isInteger(portNum) || portNum < 1024 || portNum > 65535) {
      throw new UrlGuardError('invalid_loopback_port', 'Test loopback URL requires an explicit port >= 1024');
    }
    return {
      origin: `http://127.0.0.1:${portNum}`,
      hostname: '127.0.0.1',
      port: portNum,
      transportClass: 'loopback-test',
      zone: 'tailnet',
      isLoopbackTest: true,
      pinnedAddress: { address: '127.0.0.1', family: 4 },
      resolvedAddresses: ['127.0.0.1'],
    };
  }

  // Option B: HTTPS-only everywhere in production!
  if (u.protocol !== 'https:') {
    throw new UrlGuardError('scheme_not_allowed', `Only https:// URLs are allowed (got ${u.protocol})`);
  }

  const unbracketed = hostname.replace(/^\[|\]$/g, '');
  const isIpLiteral =
    net.isIP(unbracketed) !== 0 ||
    /^[0-9]+$/.test(unbracketed) ||
    /^0x[0-9a-f]+$/i.test(unbracketed);

  // Profile 4: lan-https (IP literal matching operator-configured T3_HUB_ALLOWED_LAN_CIDRS minus deny-list)
  if (isIpLiteral) {
    const allowedLanCidrs = opts.allowedLanCidrs ?? [];
    if (allowedLanCidrs.length === 0) {
      throw new UrlGuardError(
        'ip_literal_not_allowed',
        'IP literal hosts are forbidden unless matched by T3_HUB_ALLOWED_LAN_CIDRS',
      );
    }

    const ipFamily = net.isIP(unbracketed);
    if (ipFamily !== 4 && ipFamily !== 6) {
      throw new UrlGuardError('ip_literal_not_allowed', 'Malformed IP literal');
    }

    if (isHardDeniedIp(unbracketed, opts.localIps)) {
      throw new UrlGuardError(
        'ip_hard_denied',
        `IP address ${unbracketed} is blocked by the non-overridable deny-list`,
      );
    }

    if (matchesAnyCidr(unbracketed, opts.denyCidrs)) {
      throw new UrlGuardError(
        'ip_operator_denied',
        `IP address ${unbracketed} is blocked by T3_HUB_DENY_CIDRS`,
      );
    }

    if (!matchesAnyCidr(unbracketed, allowedLanCidrs)) {
      throw new UrlGuardError(
        'lan_cidr_not_allowed',
        `IP address ${unbracketed} is outside T3_HUB_ALLOWED_LAN_CIDRS`,
      );
    }

    const portNum = u.port ? Number.parseInt(u.port, 10) : 443;
    if (
      !Number.isInteger(portNum) ||
      portNum < 1 ||
      portNum > 65535 ||
      (portNum !== 443 && portNum < 1024) ||
      DANGEROUS_LAN_PORTS.has(portNum)
    ) {
      throw new UrlGuardError('port_not_allowed', `Port ${portNum} is not allowed for lan-https`);
    }

    const formattedHost = ipFamily === 6 ? `[${unbracketed}]` : unbracketed;
    const origin = portNum === 443 ? `https://${formattedHost}` : `https://${formattedHost}:${portNum}`;
    return {
      origin,
      hostname: unbracketed,
      port: portNum,
      transportClass: 'lan-https',
      zone: 'lan',
      isLoopbackTest: false,
      pinnedAddress: { address: unbracketed, family: ipFamily },
      resolvedAddresses: [unbracketed],
    };
  }

  // Reject local/metadata hostnames across all DNS profiles
  if (
    DENIED_HOSTNAMES.has(hostname) ||
    hostname.endsWith('.localhost') ||
    hostname.endsWith('.local') ||
    hostname.endsWith('.lan') ||
    hostname.endsWith('.home.arpa') ||
    !hostname.includes('.')
  ) {
    throw new UrlGuardError('hostname_not_allowed', 'Localhost, .local, .lan, and metadata hostnames are forbidden');
  }

  const tailnetSuffix = opts.tailnetDomain.trim().toLowerCase().replace(/^\.+|\.+$/g, '');
  const dotTailnetSuffix = `.${tailnetSuffix}`;
  const isTailnetHost = hostname.endsWith(dotTailnetSuffix);
  const isRelayHost = !isTailnetHost && T3_RELAY_RE.test(hostname);
  const isPublicHost =
    !isTailnetHost && !isRelayHost && matchesPublicHostPattern(hostname, opts.allowedPublicHosts);

  if (!isTailnetHost && !isRelayHost && !isPublicHost) {
    throw new UrlGuardError(
      'domain_not_allowed',
      `Hostname ${hostname} does not match tailnet (.${tailnetSuffix}), t3-relay (*.t3coderelay.com), or T3_HUB_ALLOWED_PUBLIC_HOSTS`,
    );
  }

  // Validate DNS labels and port per profile
  let transportClass: TransportClass;
  if (isTailnetHost) {
    if (!ALLOWED_TAILNET_PORTS.has(u.port)) {
      throw new UrlGuardError('port_not_allowed', `Only ports 443 and 7443 are allowed (got ${u.port})`);
    }
    const prefix = hostname.slice(0, -dotTailnetSuffix.length);
    const prefixLabels = prefix.split('.');
    if (prefixLabels.length === 0 || prefixLabels.some((lbl) => !LABEL_RE.test(lbl))) {
      throw new UrlGuardError('invalid_subdomain', 'Hostname contains invalid DNS labels');
    }
    transportClass = 'tailnet';
  } else if (isRelayHost) {
    if (!ALLOWED_RELAY_PORTS.has(u.port)) {
      throw new UrlGuardError('port_not_allowed', `Only port 443 is allowed for t3-relay (got ${u.port})`);
    }
    transportClass = 't3-relay';
  } else {
    if (!ALLOWED_PUBLIC_PORTS.has(u.port)) {
      throw new UrlGuardError(
        'port_not_allowed',
        `Only ports 443 and 7443 are allowed for public-https (got ${u.port})`,
      );
    }
    const labels = hostname.split('.');
    if (labels.some((lbl) => !LABEL_RE.test(lbl))) {
      throw new UrlGuardError('invalid_subdomain', 'Hostname contains invalid DNS labels');
    }
    transportClass = 'public-https';
  }

  // Resolve DNS once and validate EVERY returned address
  const lookupFn = opts.dnsLookup ?? defaultDnsLookup;
  let records: DnsAddress[];
  try {
    records = await lookupFn(hostname);
  } catch {
    throw new UrlGuardError('dns_lookup_failed', `Failed to resolve hostname ${hostname}`);
  }

  if (!records || records.length === 0) {
    throw new UrlGuardError('dns_empty', `DNS resolution returned no addresses for ${hostname}`);
  }

  for (const rec of records) {
    if (transportClass === 'tailnet') {
      if (!isTailscaleIp(rec.address)) {
        throw new UrlGuardError(
          'non_tailnet_ip',
          `Resolved IP ${rec.address} for ${hostname} is outside Tailscale CGNAT/ULA ranges`,
        );
      }
      if (isHardDeniedIp(rec.address, opts.localIps)) {
        throw new UrlGuardError(
          'ip_hard_denied',
          `Resolved IP ${rec.address} for ${hostname} is blocked by hard deny-list`,
        );
      }
      if (matchesAnyCidr(rec.address, opts.denyCidrs)) {
        throw new UrlGuardError(
          'ip_operator_denied',
          `Resolved IP ${rec.address} for ${hostname} is blocked by T3_HUB_DENY_CIDRS`,
        );
      }
    } else {
      // t3-relay & public-https: public unicast IPs ONLY (never private/loopback/IMDS/CGNAT/ULA)
      if (isHardDeniedIp(rec.address, opts.localIps)) {
        throw new UrlGuardError(
          'ip_hard_denied',
          `Resolved IP ${rec.address} for ${hostname} is blocked by hard deny-list`,
        );
      }
      if (matchesAnyCidr(rec.address, opts.denyCidrs)) {
        throw new UrlGuardError(
          'ip_operator_denied',
          `Resolved IP ${rec.address} for ${hostname} is blocked by T3_HUB_DENY_CIDRS`,
        );
      }
      if (!isPublicUnicastIp(rec.address, opts.localIps)) {
        throw new UrlGuardError(
          'non_public_ip',
          `Resolved IP ${rec.address} for ${hostname} is not a public unicast IP`,
        );
      }
    }
  }

  const first = records[0]!;
  const family: 4 | 6 = first.family === 6 || net.isIP(first.address) === 6 ? 6 : 4;
  const portNum = u.port === '7443' ? 7443 : 443;
  const origin = portNum === 443 ? `https://${hostname}` : `https://${hostname}:7443`;

  return {
    origin,
    hostname,
    port: portNum,
    transportClass,
    zone: zoneForTransportClass(transportClass),
    isLoopbackTest: false,
    pinnedAddress: { address: first.address, family },
    resolvedAddresses: records.map((r) => r.address),
  };
}

export interface GuardedFetchOptions extends UrlGuardOptions {
  method?: string;
  headers?: Record<string, string>;
  body?: string;
  timeoutMs?: number;
  maxBytes?: number;
  fetchFn?: typeof fetch;
}

export interface GuardedFetchResult {
  status: number;
  statusText: string;
  headers: Record<string, string>;
  text: string;
  json: unknown;
}

/**
 * Executes a single-use DNS-pinned HTTP/HTTPS request using `node:http` / `node:https`
 * with a pinned `Agent` lookup callback so NO second DNS lookup ever occurs (closes TOCTOU).
 */
export async function pinnedHttpRequest(
  targetUrl: string,
  validated: ValidatedEnvironmentUrl,
  opts: {
    method: string;
    headers?: Record<string, string>;
    body?: string;
    timeoutMs: number;
    maxBytes: number;
  },
): Promise<GuardedFetchResult> {
  const u = new URL(targetUrl);
  const isHttps = u.protocol === 'https:';
  const lookup = createPinnedLookup(validated.pinnedAddress);

  const agent = isHttps
    ? new https.Agent({
        keepAlive: false,
        lookup,
        rejectUnauthorized: true,
        servername: net.isIP(validated.hostname) === 0 ? validated.hostname : undefined,
      })
    : new http.Agent({
        keepAlive: false,
        lookup,
      });

  const headers: Record<string, string> = { ...(opts.headers ?? {}) };
  if (opts.body !== undefined && !Object.keys(headers).some((k) => k.toLowerCase() === 'content-length')) {
    headers['Content-Length'] = String(Buffer.byteLength(opts.body, 'utf8'));
  }

  return new Promise<GuardedFetchResult>((resolve, reject) => {
    let settled = false;
    const finishResolve = (res: GuardedFetchResult) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      agent.destroy();
      resolve(res);
    };
    const finishReject = (err: Error) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      agent.destroy();
      reject(err);
    };

    const reqOpts: https.RequestOptions = {
      protocol: u.protocol,
      hostname: u.hostname,
      port: validated.port,
      path: `${u.pathname}${u.search}`,
      method: opts.method,
      headers,
      agent,
      lookup,
      ...(isHttps
        ? {
            rejectUnauthorized: true,
            servername: net.isIP(validated.hostname) === 0 ? validated.hostname : undefined,
          }
        : {}),
    };

    const req = (isHttps ? https.request : http.request)(reqOpts, (res) => {
      const status = res.statusCode ?? 0;
      if (status >= 300 && status < 400) {
        res.destroy();
        req.destroy();
        finishReject(
          new UrlGuardError(
            'redirect_blocked',
            `HTTP redirects are forbidden for T3 host requests (status ${status})`,
          ),
        );
        return;
      }

      const chunks: Buffer[] = [];
      let totalBytes = 0;

      res.on('data', (chunk: Buffer) => {
        if (settled) return;
        totalBytes += chunk.byteLength;
        if (totalBytes > opts.maxBytes) {
          res.destroy();
          req.destroy();
          finishReject(
            new UrlGuardError(
              'response_too_large',
              `Response exceeded maximum size of ${opts.maxBytes} bytes`,
            ),
          );
          return;
        }
        chunks.push(chunk);
      });

      res.on('end', () => {
        if (settled) return;
        const text = Buffer.concat(chunks).toString('utf8');
        let json: unknown = null;
        if (text.length > 0) {
          try {
            json = JSON.parse(text);
          } catch {
            // plain text response
          }
        }
        const outHeaders: Record<string, string> = {};
        for (const [k, v] of Object.entries(res.headers)) {
          if (v === undefined) continue;
          outHeaders[k.toLowerCase()] = Array.isArray(v) ? v.join(', ') : v;
        }
        finishResolve({
          status,
          statusText: res.statusMessage ?? '',
          headers: outHeaders,
          text,
          json,
        });
      });

      res.on('error', (err) => finishReject(err));
    });

    const timer = setTimeout(() => {
      req.destroy();
      const timeoutErr = new Error('Request timed out');
      timeoutErr.name = 'TimeoutError';
      finishReject(timeoutErr);
    }, opts.timeoutMs);
    timer.unref();

    req.on('error', (err) => finishReject(err));
    if (opts.body !== undefined) {
      req.write(opts.body);
    }
    req.end();
  });
}

export async function guardedFetch(
  targetUrl: string,
  opts: GuardedFetchOptions,
): Promise<GuardedFetchResult> {
  const validated = await validateEnvironmentUrl(targetUrl, opts, { allowPath: true });

  const timeoutMs = opts.timeoutMs ?? 10_000;
  const maxBytes = opts.maxBytes ?? 64 * 1024;

  // Production / real network path: strictly DNS-pinned node:https/http (ZERO second DNS resolution!)
  if (!opts.fetchFn) {
    return pinnedHttpRequest(targetUrl, validated, {
      method: opts.method ?? 'GET',
      headers: opts.headers,
      body: opts.body,
      timeoutMs,
      maxBytes,
    });
  }

  // Test-injected fetchFn path (keeps mock-fetch unit tests working identically)
  const res = await opts.fetchFn(targetUrl, {
    method: opts.method ?? 'GET',
    headers: opts.headers,
    body: opts.body,
    redirect: 'manual',
    signal: AbortSignal.timeout(timeoutMs),
  });

  if (res.status >= 300 && res.status < 400) {
    try {
      await res.body?.cancel();
    } catch {
      // ignore
    }
    throw new UrlGuardError(
      'redirect_blocked',
      `HTTP redirects are forbidden for T3 host requests (status ${res.status})`,
    );
  }

  const chunks: Uint8Array[] = [];
  let totalBytes = 0;
  if (res.body) {
    const reader = res.body.getReader();
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        totalBytes += value.byteLength;
        if (totalBytes > maxBytes) {
          await reader.cancel();
          throw new UrlGuardError(
            'response_too_large',
            `Response exceeded maximum size of ${maxBytes} bytes`,
          );
        }
        chunks.push(value);
      }
    } finally {
      reader.releaseLock();
    }
  }

  const text = Buffer.concat(chunks).toString('utf8');
  let json: unknown = null;
  if (text.length > 0) {
    try {
      json = JSON.parse(text);
    } catch {
      // plain text response
    }
  }

  return {
    status: res.status,
    statusText: res.statusText,
    headers: Object.fromEntries(res.headers.entries()),
    text,
    json,
  };
}
