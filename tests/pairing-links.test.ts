import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { buildPairingLinks } from '../src/routes/pairing-links.ts';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

/**
 * Mirrors upstream T3 Mobile `parsePairingUrl` (`apps/mobile/src/features/connection/pairing.ts`)
 * so tests verify exact lossless round-tripping for paste-into-Address and deep-link prefill.
 */
function simulateUpstreamMobileParsePairingUrl(rawUrl: string): { host: string; code: string } {
  const parsed = new URL(rawUrl.trim());
  const hashToken = new URLSearchParams(parsed.hash.slice(1)).get('token');
  const queryToken = parsed.searchParams.get('token');
  const code = hashToken || queryToken || '';
  parsed.hash = '';
  parsed.search = '';
  parsed.pathname = '/';
  return { host: parsed.toString().replace(/\/$/, ''), code };
}

/**
 * Mirrors upstream T3 Desktop `readPairingAppLink` (`packages/shared/src/remote.ts`).
 */
function simulateUpstreamDesktopReadPairingAppLink(rawLink: string): string | null {
  const parsed = new URL(rawLink);
  if (!/^t3code(?:-[a-z]+)?:$/.test(parsed.protocol) || parsed.host !== 'pair') return null;
  if (parsed.pathname !== '' && parsed.pathname !== '/') return null;
  return parsed.searchParams.get('pairingUrl')?.trim() || null;
}

/**
 * Mirrors upstream T3 Desktop/Web `parsePairingUrlFields`
 * (`apps/web/src/components/settings/ConnectionsSettings.logic.ts`) used by the
 * Settings → Environments → Routes → Add route dialog to auto-fill Host + Pairing code.
 */
function simulateUpstreamDesktopParsePairingUrlFields(
  input: string,
): { host: string; pairingCode: string } | null {
  const trimmed = input.trim();
  if (!trimmed) return null;
  try {
    const urlLike =
      /^[a-zA-Z][a-zA-Z\d+.-]*:\/\//u.test(trimmed) || trimmed.startsWith('//')
        ? trimmed
        : `https://${trimmed}`;
    const url = new URL(urlLike);
    const hashParams = new URLSearchParams(url.hash.startsWith('#') ? url.hash.slice(1) : url.hash);
    const pairingCode = hashParams.get('token')?.trim() || url.searchParams.get('token')?.trim() || '';
    if (!pairingCode) return null;
    return { host: url.origin, pairingCode };
  } catch {
    return null;
  }
}

describe('pairing-links: golden deeplink formats, encoding edge cases, and launchpad UX', () => {
  it('pins exact golden strings for browser /pair, Desktop t3code://pair, and Mobile t3code://connections/new', () => {
    const built = buildPairingLinks('https://alpha.example.ts.net', 't3p_sample_token_0123456789');

    assert.equal(built.hostUrl, 'https://alpha.example.ts.net');
    assert.equal(
      built.pairUrl,
      'https://alpha.example.ts.net/pair#token=t3p_sample_token_0123456789',
    );
    assert.equal(
      built.desktopDeepLink,
      't3code://pair?pairingUrl=https%3A%2F%2Falpha.example.ts.net%2Fpair%23token%3Dt3p_sample_token_0123456789',
    );
    assert.equal(
      built.mobileDeepLink,
      't3code://connections/new?pairingUrl=https%3A%2F%2Falpha.example.ts.net%2Fpair%23token%3Dt3p_sample_token_0123456789&mode=direct',
    );

    // Verify exact upstream Desktop + Mobile URL parser compatibility
    assert.equal(
      simulateUpstreamDesktopReadPairingAppLink(built.desktopDeepLink),
      built.pairUrl,
    );
    const mobileParsed = new URL(built.mobileDeepLink);
    assert.equal(mobileParsed.protocol, 't3code:');
    assert.equal(mobileParsed.host, 'connections');
    assert.equal(mobileParsed.pathname, '/new');
    assert.equal(mobileParsed.searchParams.get('mode'), 'direct');
    assert.equal(mobileParsed.searchParams.get('pairingUrl'), built.pairUrl);
    assert.deepEqual(simulateUpstreamMobileParsePairingUrl(built.pairUrl), {
      host: 'https://alpha.example.ts.net',
      code: 't3p_sample_token_0123456789',
    });

    // Verify exact upstream Desktop Settings -> Add route single-paste compatibility:
    // pairUrl auto-fills BOTH Host and Pairing code; bare hostUrl and t3code://pair do NOT.
    assert.deepEqual(simulateUpstreamDesktopParsePairingUrlFields(built.pairUrl), {
      host: 'https://alpha.example.ts.net',
      pairingCode: 't3p_sample_token_0123456789',
    });
    assert.equal(simulateUpstreamDesktopParsePairingUrlFields(built.hostUrl), null);
    assert.equal(simulateUpstreamDesktopParsePairingUrlFields(built.desktopDeepLink), null);
  });

  it('handles special token characters with exact single-encoding and lossless round-trip', () => {
    const trickyToken = 'tok+a/b=c&d#e?f%20g';
    const built = buildPairingLinks('https://beta.example.ts.net:7443', trickyToken);

    assert.equal(
      built.pairUrl,
      'https://beta.example.ts.net:7443/pair#token=tok%2Ba%2Fb%3Dc%26d%23e%3Ff%2520g',
    );
    // Fragment `#` inside pairingUrl MUST be percent-encoded (%23) inside the deep link query,
    // never left raw where it would truncate query parameters like &mode=direct.
    assert.equal(built.desktopDeepLink.includes('#'), false);
    assert.equal(built.mobileDeepLink.includes('#'), false);
    assert.equal(
      built.mobileDeepLink,
      `t3code://connections/new?pairingUrl=${encodeURIComponent(built.pairUrl)}&mode=direct`,
    );

    // Round-trip through Desktop + Mobile parsers recovers exact host and exact raw token
    const unwrappedDesktop = simulateUpstreamDesktopReadPairingAppLink(built.desktopDeepLink);
    assert.equal(unwrappedDesktop, built.pairUrl);
    assert.deepEqual(simulateUpstreamMobileParsePairingUrl(unwrappedDesktop!), {
      host: 'https://beta.example.ts.net:7443',
      code: trickyToken,
    });

    const mobileUrl = new URL(built.mobileDeepLink);
    assert.equal(mobileUrl.searchParams.get('mode'), 'direct');
    const unwrappedMobile = mobileUrl.searchParams.get('pairingUrl');
    assert.equal(unwrappedMobile, built.pairUrl);
    assert.deepEqual(simulateUpstreamMobileParsePairingUrl(unwrappedMobile!), {
      host: 'https://beta.example.ts.net:7443',
      code: trickyToken,
    });
  });

  it('normalizes trailing slashes, default ports, stray query/fragments, and preserves IPv6/non-default ports', () => {
    const trailing = buildPairingLinks('  https://gamma.example.ts.net///?old=1#frag  ', 'cred_1');
    assert.equal(trailing.hostUrl, 'https://gamma.example.ts.net');
    assert.equal(trailing.pairUrl, 'https://gamma.example.ts.net/pair#token=cred_1');
    assert.equal(trailing.pairUrl.includes('//pair'), false);

    const defaultPort = buildPairingLinks('https://gamma.example.ts.net:443/', 'cred_2');
    assert.equal(defaultPort.hostUrl, 'https://gamma.example.ts.net');
    assert.equal(defaultPort.pairUrl, 'https://gamma.example.ts.net/pair#token=cred_2');

    const ipv6Port = buildPairingLinks('https://[fd7a:115c:a1e0::1]:7443/', 'cred_3');
    assert.equal(ipv6Port.hostUrl, 'https://[fd7a:115c:a1e0::1]:7443');
    assert.equal(ipv6Port.pairUrl, 'https://[fd7a:115c:a1e0::1]:7443/pair#token=cred_3');
    assert.deepEqual(simulateUpstreamMobileParsePairingUrl(ipv6Port.pairUrl), {
      host: 'https://[fd7a:115c:a1e0::1]:7443',
      code: 'cred_3',
    });
  });

  it('rejects empty inputs, invalid URLs, and non-HTTP(S) schemes', () => {
    assert.throws(() => buildPairingLinks('', 'tok'), /Endpoint URL is required/);
    assert.throws(() => buildPairingLinks('not-a-url', 'tok'), /Invalid endpoint URL/);
    assert.throws(
      () => buildPairingLinks('javascript:alert(1)', 'tok'),
      /Unsupported endpoint protocol/,
    );
    assert.throws(
      () => buildPairingLinks('t3code://pair', 'tok'),
      /Unsupported endpoint protocol/,
    );
    assert.throws(
      () => buildPairingLinks('https://alpha.example.ts.net', '   '),
      /Pairing credential is required/,
    );
  });

  it('pins launchpad mobile copy-and-open UX, fallback copy buttons, and strict CSP safety', () => {
    const enrollJs = fs.readFileSync(path.join(REPO_ROOT, 'src', 'ui', 'enroll.js'), 'utf8');
    const enrollCss = fs.readFileSync(path.join(REPO_ROOT, 'src', 'ui', 'enroll.css'), 'utf8');
    const appJs = fs.readFileSync(path.join(REPO_ROOT, 'src', 'ui', 'app.js'), 'utf8');

    assert.match(enrollJs, /Copy Link & Open T3/, 'mobile primary button must clarify copy+open');
    assert.match(
      enrollJs,
      /copyTextWithFallback\(activeRoute\.pairUrl\)/,
      'mobile launchpad must copy pairUrl for single-paste auto-split in stock T3 Mobile',
    );
    assert.match(
      enrollJs,
      /launchSafeExternalHref\(rawPrimaryHref, true\)/,
      'mobile launchpad must open deeplink through scheme-validated launcher',
    );
    assert.match(enrollJs, /Copy Pairing Link/, 'launchpad must provide explicit Copy Pairing Link fallback');
    assert.match(enrollJs, /Copy Address/, 'launchpad must provide explicit Copy Address fallback');
    assert.match(enrollJs, /Copy Code/, 'launchpad must provide explicit Copy Code fallback');
    assert.match(enrollJs, /Open in Browser/, 'launchpad must keep HTTPS /pair browser fallback');
    assert.match(
      enrollJs,
      /mobile-pair-callout/,
      'launchpad must explain stock T3 Mobile deep-link prefill restriction and one-paste flow',
    );
    assert.equal(/\binnerHTML\b/.test(enrollJs), false, 'enroll.js must never use innerHTML');
    assert.match(enrollCss, /\.mobile-pair-callout\s*\{/);

    assert.match(appJs, /mobileDeepLink/, 'app.js must consume canonical mobileDeepLink field');
    assert.match(
      appJs,
      /Scan inside T3 Mobile/,
      'legacy QR card must clarify in-app scanner / paste-into-Address workflow',
    );
  });
});
