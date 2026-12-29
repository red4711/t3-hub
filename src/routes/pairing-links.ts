export interface BuiltPairingLinks {
  /** Normalized host base URL without trailing slash (e.g. `https://host.example.ts.net`). */
  readonly hostUrl: string;
  /** Direct HTTPS browser/paste pairing URL (`https://host.example.ts.net/pair#token=<encoded>`). */
  readonly pairUrl: string;
  /** T3 Desktop deep link (`t3code://pair?pairingUrl=<encoded pairUrl>`). */
  readonly desktopDeepLink: string;
  /**
   * T3 Mobile deep link (`t3code://connections/new?pairingUrl=<encoded pairUrl>&mode=direct`).
   *
   * - `mode=direct` opens stock T3 Mobile (`apps/mobile`) directly on the full-height Add
   *   Environment sheet, bypassing the T3 Connect sign-in wall.
   * - `pairingUrl` prefills Add Environment in dev/probe builds and Nitro builds.
   * - Stock Play Store / App Store builds of `apps/mobile` intentionally ignore `pairingUrl`
   *   in deep links (`pairingLinksAllowed() === false`), so mobile launchpads should also copy
   *   `pairUrl` to clipboard for single-paste auto-split into Address + Code.
   */
  readonly mobileDeepLink: string;
}

/**
 * Normalizes an endpoint base URL and builds canonical, single-encoded T3 pairing links
 * across web (`/pair#token=`), Desktop (`t3code://pair`), and Mobile (`t3code://connections/new`).
 */
export function buildPairingLinks(endpointUrl: string, credential: string): BuiltPairingLinks {
  const rawEndpoint = endpointUrl.trim();
  if (!rawEndpoint) {
    throw new Error('Endpoint URL is required to build pairing links');
  }

  let parsed: URL;
  try {
    parsed = new URL(rawEndpoint);
  } catch {
    throw new Error(`Invalid endpoint URL for pairing link: ${rawEndpoint}`);
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error(`Unsupported endpoint protocol for pairing link: ${parsed.protocol}`);
  }

  const rawCredential = credential.trim();
  if (!rawCredential) {
    throw new Error('Pairing credential is required to build pairing links');
  }

  // Strip trailing slashes, query, and fragment so `/pair#token=` never produces `//pair`
  // or leaks extra query parameters into the pairing URL.
  const normalizedPath = parsed.pathname.replace(/\/+$/, '');
  const hostUrl = `${parsed.origin}${normalizedPath}`;
  const pairUrl = `${hostUrl}/pair#token=${encodeURIComponent(rawCredential)}`;
  const encodedPairUrl = encodeURIComponent(pairUrl);
  const desktopDeepLink = `t3code://pair?pairingUrl=${encodedPairUrl}`;
  const mobileDeepLink = `t3code://connections/new?pairingUrl=${encodedPairUrl}&mode=direct`;

  return {
    hostUrl,
    pairUrl,
    desktopDeepLink,
    mobileDeepLink,
  };
}
