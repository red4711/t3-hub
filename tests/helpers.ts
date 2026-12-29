import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import type {
  AuthenticationResponseJSON,
  RegistrationResponseJSON,
} from '@simplewebauthn/server';
import type { HubConfig } from '../src/config.ts';
import type { WhoIsProvider, WhoIsResult } from '../src/auth/whois.ts';

export function resolveT3Bin(): string {
  const fromEnv = process.env['T3_BIN']?.trim();
  if (fromEnv) return fromEnv;
  try {
    const resolved = execFileSync('which', ['t3'], { encoding: 'utf8' }).trim();
    if (resolved) return resolved;
  } catch {
    // fall back to PATH lookup
  }
  return 't3';
}

export function buildPortableTestPath(t3Bin?: string): string {
  const parts: string[] = [];
  if (t3Bin && t3Bin.includes(path.sep)) {
    parts.push(path.dirname(t3Bin));
  }
  if (process.env['PATH']) {
    parts.push(process.env['PATH']);
  } else {
    parts.push('/usr/local/bin:/usr/bin:/bin');
  }
  return parts.join(path.delimiter);
}

export function makeTempDir(prefix = 't3-hub-test-'): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

export function makeTestConfig(
  tmpDir: string,
  overrides: Partial<HubConfig> = {},
): HubConfig {
  const tailnetDomain = overrides.tailnetDomain ?? 'example.ts.net';
  const rpId = overrides.rpId ?? `t3-hub.${tailnetDomain}`;
  const origin = overrides.origin ?? `https://${rpId}`;
  return {
    socketPath: path.join(tmpDir, 'hub.sock'),
    dbPath: path.join(tmpDir, 'hub.db'),
    masterKey: crypto.randomBytes(32),
    tailnetDomain,
    rpId,
    origin,
    ownerLogin: 'owner@example.com',
    adminCapability: `${rpId}/cap/admin`,
    tailscaleSockPath: path.join(tmpDir, 'tailscaled.sock'),
    allowedT3Versions: ['0.1.15', '0.1.16', '0.1.17'],
    bootstrapToken: 'bootstrap-secret-token-for-unit-tests-only',
    sessionTtlSeconds: 600,
    auditWebhookUrl: null,
    allowLoopbackForTests: false,
    probeCooldownMs: 0,
    canaryCooldownMs: 0,
    minReconcileSpacingMs: 0,
    ...overrides,
  };
}

export function makeMockWhoIs(records: Record<string, WhoIsResult | null>): WhoIsProvider {
  return {
    async lookup(peerIp: string): Promise<WhoIsResult | null> {
      return records[peerIp] ?? null;
    },
  };
}

export interface UnixResponse {
  status: number;
  headers: http.IncomingHttpHeaders;
  text: string;
  json: Record<string, unknown> | null;
}

export function unixRequest(
  socketPath: string,
  opts: {
    method?: string;
    path: string;
    headers?: Record<string, string>;
    body?: unknown;
  },
): Promise<UnixResponse> {
  return new Promise((resolve, reject) => {
    const bodyStr = opts.body !== undefined ? JSON.stringify(opts.body) : undefined;
    const headers: Record<string, string> = {
      ...(bodyStr !== undefined
        ? {
            'Content-Type': 'application/json',
            'Content-Length': String(Buffer.byteLength(bodyStr, 'utf8')),
          }
        : {}),
      ...(opts.headers ?? {}),
    };

    const req = http.request(
      {
        socketPath,
        path: opts.path,
        method: opts.method ?? 'GET',
        headers,
        agent: false,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let json: Record<string, unknown> | null = null;
          try {
            json = JSON.parse(text) as Record<string, unknown>;
          } catch {
            // plain text
          }
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            text,
            json,
          });
        });
      },
    );
    req.on('error', reject);
    if (bodyStr !== undefined) req.write(bodyStr);
    req.end();
  });
}

// ---- Minimal CBOR encoder for genuine P-256 WebAuthn virtual authenticator ----

function cborEncodeUint(major: number, n: number): Buffer {
  const high = major << 5;
  if (n < 24) return Buffer.from([high | n]);
  if (n < 0x100) return Buffer.from([high | 24, n]);
  if (n < 0x10000) {
    const b = Buffer.alloc(3);
    b[0] = high | 25;
    b.writeUInt16BE(n, 1);
    return b;
  }
  const b = Buffer.alloc(5);
  b[0] = high | 26;
  b.writeUInt32BE(n, 1);
  return b;
}

function cborEncodeInt(n: number): Buffer {
  if (n >= 0) return cborEncodeUint(0, n);
  return cborEncodeUint(1, -1 - n);
}

function cborEncodeBytes(buf: Buffer): Buffer {
  return Buffer.concat([cborEncodeUint(2, buf.length), buf]);
}

function cborEncodeText(str: string): Buffer {
  const buf = Buffer.from(str, 'utf8');
  return Buffer.concat([cborEncodeUint(3, buf.length), buf]);
}

function cborEncodeMap(entries: Array<[Buffer, Buffer]>): Buffer {
  const parts: Buffer[] = [cborEncodeUint(5, entries.length)];
  for (const [k, v] of entries) {
    parts.push(k, v);
  }
  return Buffer.concat(parts);
}

/**
 * Real cryptographic ES256 WebAuthn virtual passkey for testing @simplewebauthn/server
 * without mocking any verification logic.
 */
export class VirtualPasskey {
  public readonly credentialIdBuf: Buffer;
  public readonly credentialId: string;
  private readonly privateKey: crypto.KeyObject;
  private readonly cosePublicKey: Buffer;
  private counter = 0;

  constructor() {
    this.credentialIdBuf = crypto.randomBytes(32);
    this.credentialId = this.credentialIdBuf.toString('base64url');
    const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', {
      namedCurve: 'P-256',
    });
    this.privateKey = privateKey;
    const jwk = publicKey.export({ format: 'jwk' }) as { x: string; y: string };
    const xBuf = Buffer.from(jwk.x, 'base64url');
    const yBuf = Buffer.from(jwk.y, 'base64url');

    // COSE_Key map for EC2 ES256: {1: 2, 3: -7, -1: 1, -2: x, -3: y}
    this.cosePublicKey = cborEncodeMap([
      [cborEncodeInt(1), cborEncodeInt(2)],
      [cborEncodeInt(3), cborEncodeInt(-7)],
      [cborEncodeInt(-1), cborEncodeInt(1)],
      [cborEncodeInt(-2), cborEncodeBytes(xBuf)],
      [cborEncodeInt(-3), cborEncodeBytes(yBuf)],
    ]);
  }

  public createRegistrationResponse(params: {
    challenge: string;
    origin: string;
    rpId: string;
    userVerified?: boolean;
  }): RegistrationResponseJSON {
    const clientDataJSON = Buffer.from(
      JSON.stringify({
        type: 'webauthn.create',
        challenge: params.challenge,
        origin: params.origin,
        crossOrigin: false,
      }),
      'utf8',
    );

    const rpIdHash = crypto.createHash('sha256').update(params.rpId, 'utf8').digest();
    const uvFlag = params.userVerified === false ? 0x00 : 0x04;
    const flags = Buffer.from([0x01 | uvFlag | 0x40]); // UP | UV | AT
    const signCount = Buffer.alloc(4);
    signCount.writeUInt32BE(this.counter, 0);

    const aaguid = Buffer.alloc(16, 0);
    const credIdLen = Buffer.alloc(2);
    credIdLen.writeUInt16BE(this.credentialIdBuf.length, 0);

    const authData = Buffer.concat([
      rpIdHash,
      flags,
      signCount,
      aaguid,
      credIdLen,
      this.credentialIdBuf,
      this.cosePublicKey,
    ]);

    const attestationObject = cborEncodeMap([
      [cborEncodeText('fmt'), cborEncodeText('none')],
      [cborEncodeText('attStmt'), cborEncodeMap([])],
      [cborEncodeText('authData'), cborEncodeBytes(authData)],
    ]);

    return {
      id: this.credentialId,
      rawId: this.credentialId,
      type: 'public-key',
      clientExtensionResults: {},
      response: {
        clientDataJSON: clientDataJSON.toString('base64url'),
        attestationObject: attestationObject.toString('base64url'),
        transports: ['internal'],
      },
    };
  }

  public createAuthenticationResponse(params: {
    challenge: string;
    origin: string;
    rpId: string;
    userVerified?: boolean;
  }): AuthenticationResponseJSON {
    this.counter += 1;
    const clientDataJSON = Buffer.from(
      JSON.stringify({
        type: 'webauthn.get',
        challenge: params.challenge,
        origin: params.origin,
        crossOrigin: false,
      }),
      'utf8',
    );

    const rpIdHash = crypto.createHash('sha256').update(params.rpId, 'utf8').digest();
    const uvFlag = params.userVerified === false ? 0x00 : 0x04;
    const flags = Buffer.from([0x01 | uvFlag]); // UP | UV
    const signCount = Buffer.alloc(4);
    signCount.writeUInt32BE(this.counter, 0);

    const authenticatorData = Buffer.concat([rpIdHash, flags, signCount]);
    const clientDataHash = crypto.createHash('sha256').update(clientDataJSON).digest();
    const signedData = Buffer.concat([authenticatorData, clientDataHash]);
    // WebAuthn ES256 assertion signatures use ASN.1 DER encoding (Node default for crypto.sign)
    const signature = crypto.sign('sha256', signedData, this.privateKey);

    return {
      id: this.credentialId,
      rawId: this.credentialId,
      type: 'public-key',
      clientExtensionResults: {},
      response: {
        clientDataJSON: clientDataJSON.toString('base64url'),
        authenticatorData: authenticatorData.toString('base64url'),
        signature: signature.toString('base64url'),
      },
    };
  }
}

export function extractCookiePair(setCookieHeader: string | string[] | undefined): string {
  const raw = Array.isArray(setCookieHeader) ? setCookieHeader[0] : setCookieHeader;
  if (!raw) throw new Error('Missing Set-Cookie header');
  const firstPart = raw.split(';')[0];
  if (!firstPart) throw new Error('Malformed Set-Cookie header');
  return firstPart.trim();
}
