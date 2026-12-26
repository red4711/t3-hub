import crypto, { type webcrypto } from 'node:crypto';
import { sha256Base64Url } from '../crypto.ts';

export const GRANT_TYPE_TOKEN_EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
export const TOKEN_TYPE_ENV_BOOTSTRAP = 'urn:t3:params:oauth:token-type:environment-bootstrap';
// Exact RFC 8693 IETF URN verified against T3 v0.1.15 in Spike 1
export const TOKEN_TYPE_ACCESS_TOKEN = 'urn:ietf:params:oauth:token-type:access_token';
export const ORCHESTRATION_PROTOCOL_VERSION = 2;
export const RENEWABLE_SESSION_WINDOW_MS = 30 * 24 * 60 * 60 * 1000;

export interface EcPublicJwk {
  kty: 'EC';
  crv: 'P-256';
  x: string;
  y: string;
}

export interface EcPrivateJwk extends EcPublicJwk {
  d: string;
}

export interface DpopKeyPair {
  privateKey: webcrypto.CryptoKey;
  publicKey: webcrypto.CryptoKey;
  publicJwk: EcPublicJwk;
  privateJwk: EcPrivateJwk;
  jkt: string;
}

export interface DpopProofOptions {
  htm: string;
  htu: string;
  ath?: string;
  nonce?: string;
  jti?: string;
  iat?: number;
}

export interface SignedDpopProof {
  jwt: string;
  jti: string;
  iat: number;
  htu: string;
}

export interface T3TokenClaims {
  sid?: string;
  sub?: string;
  jkt?: string;
  rnw?: number;
  plk?: number;
  exp?: number;
  iat?: number;
  aud?: string;
  [key: string]: unknown;
}

function b64urlJson(obj: unknown): string {
  return Buffer.from(JSON.stringify(obj), 'utf8').toString('base64url');
}

export function computeEcJwkThumbprint(publicJwk: EcPublicJwk): string {
  // RFC 7638 canonical JSON order for EC keys: crv, kty, x, y
  const canonical = JSON.stringify({
    crv: publicJwk.crv,
    kty: publicJwk.kty,
    x: publicJwk.x,
    y: publicJwk.y,
  });
  return sha256Base64Url(canonical);
}

export function normalizeDpopHtu(urlStr: string): string {
  const u = new URL(urlStr);
  return `${u.origin}${u.pathname}`;
}

export async function generateDpopKeyPair(): Promise<DpopKeyPair> {
  const kp = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify'],
  );
  const exportedPriv = await crypto.subtle.exportKey('jwk', kp.privateKey);
  if (
    exportedPriv.kty !== 'EC' ||
    exportedPriv.crv !== 'P-256' ||
    !exportedPriv.x ||
    !exportedPriv.y ||
    !exportedPriv.d
  ) {
    throw new Error('Generated ES256 JWK missing required EC P-256 parameters');
  }
  const publicJwk: EcPublicJwk = {
    kty: 'EC',
    crv: 'P-256',
    x: exportedPriv.x,
    y: exportedPriv.y,
  };
  const privateJwk: EcPrivateJwk = {
    ...publicJwk,
    d: exportedPriv.d,
  };
  const jkt = computeEcJwkThumbprint(publicJwk);
  return {
    privateKey: kp.privateKey,
    publicKey: kp.publicKey,
    publicJwk,
    privateJwk,
    jkt,
  };
}

export async function importDpopKeyPair(jwkInput: Record<string, unknown>): Promise<DpopKeyPair> {
  if (
    jwkInput['kty'] !== 'EC' ||
    jwkInput['crv'] !== 'P-256' ||
    typeof jwkInput['x'] !== 'string' ||
    typeof jwkInput['y'] !== 'string' ||
    typeof jwkInput['d'] !== 'string'
  ) {
    throw new Error('Invalid ES256 private JWK');
  }
  const publicJwk: EcPublicJwk = {
    kty: 'EC',
    crv: 'P-256',
    x: jwkInput['x'],
    y: jwkInput['y'],
  };
  const privateJwk: EcPrivateJwk = {
    ...publicJwk,
    d: jwkInput['d'],
  };

  const privateKey = await crypto.subtle.importKey(
    'jwk',
    privateJwk,
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign'],
  );
  const publicKey = await crypto.subtle.importKey(
    'jwk',
    publicJwk,
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['verify'],
  );
  const jkt = computeEcJwkThumbprint(publicJwk);
  return {
    privateKey,
    publicKey,
    publicJwk,
    privateJwk,
    jkt,
  };
}

export async function signDpopProof(
  keyPair: Pick<DpopKeyPair, 'privateKey' | 'publicJwk'>,
  opts: DpopProofOptions,
): Promise<SignedDpopProof> {
  const header = {
    typ: 'dpop+jwt',
    alg: 'ES256',
    jwk: {
      kty: keyPair.publicJwk.kty,
      crv: keyPair.publicJwk.crv,
      x: keyPair.publicJwk.x,
      y: keyPair.publicJwk.y,
    },
  };
  const htu = normalizeDpopHtu(opts.htu);
  const jti = opts.jti ?? crypto.randomUUID();
  const iat = opts.iat ?? Math.floor(Date.now() / 1000);
  const payload: Record<string, unknown> = {
    htm: opts.htm.toUpperCase(),
    htu,
    jti,
    iat,
  };
  if (opts.ath) {
    payload['ath'] = opts.ath;
  }
  if (opts.nonce) {
    payload['nonce'] = opts.nonce;
  }

  const signingInput = `${b64urlJson(header)}.${b64urlJson(payload)}`;
  const sigBuf = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    keyPair.privateKey,
    Buffer.from(signingInput, 'utf8'),
  );

  // WebCrypto ECDSA returns IEEE P1363 raw 64-byte (r || s), matching ES256 JWS
  const sigB64 = Buffer.from(sigBuf).toString('base64url');
  return {
    jwt: `${signingInput}.${sigB64}`,
    jti,
    iat,
    htu,
  };
}

export function decodeT3TokenPayload(token: string): T3TokenClaims | null {
  const parts = token.split('.');
  // T3 access tokens & WS tickets are 2-part (<b64url-json>.<sig>); JWTs are 3-part
  const payloadPart = parts.length === 2 ? parts[0] : parts.length === 3 ? parts[1] : null;
  if (!payloadPart) return null;
  try {
    return JSON.parse(Buffer.from(payloadPart, 'base64url').toString('utf8')) as T3TokenClaims;
  } catch {
    return null;
  }
}

export function buildBootstrapExchangeForm(params: {
  pairingCode: string;
  clientLabel?: string;
  clientDeviceType?: string;
  clientOs?: string;
}): URLSearchParams {
  const form = new URLSearchParams({
    grant_type: GRANT_TYPE_TOKEN_EXCHANGE,
    subject_token: params.pairingCode,
    subject_token_type: TOKEN_TYPE_ENV_BOOTSTRAP,
    requested_token_type: TOKEN_TYPE_ACCESS_TOKEN,
  });
  if (params.clientLabel) form.set('client_label', params.clientLabel);
  if (params.clientDeviceType) form.set('client_device_type', params.clientDeviceType);
  if (params.clientOs) form.set('client_os', params.clientOs);
  return form;
}

/**
 * Builds the exact RFC 8693 token renewal form body.
 * CRITICAL (Spike 1): MUST use urn:ietf:params:oauth:token-type:access_token and MUST OMIT scope.
 */
export function buildRenewalExchangeForm(accessToken: string): URLSearchParams {
  return new URLSearchParams({
    grant_type: GRANT_TYPE_TOKEN_EXCHANGE,
    subject_token: accessToken,
    subject_token_type: TOKEN_TYPE_ACCESS_TOKEN,
    requested_token_type: TOKEN_TYPE_ACCESS_TOKEN,
  });
}
