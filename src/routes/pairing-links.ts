export interface BuiltPairingLinks {
  /** Normalized host base URL without trailing slash (e.g. `https://host.example.ts.net`). */
  readonly hostUrl: string;
  /**
   * Direct HTTPS browser/paste pairing URL (`https://host.example.ts.net/pair#token=<encoded>`).
   *
   * Also the canonical single-paste value for T3's `Settings → Environments → <env> → Routes → Add route`
   * form on Desktop, Web, and Mobile, where pasting it into Host/Address auto-fills both Address and Code.
   */
  readonly pairUrl: string;
  /**
   * T3 Desktop new-environment deep link (`t3code://pair?pairingUrl=<encoded pairUrl>`).
   *
   * Upstream T3 Desktop invokes `connectPairing` without `expectedEnvironmentId` (`knownAddressOnly: true`),
   * so this link MUST only be used for New Environment pairing, not Add Route on an already-saved host.
   */
  readonly desktopDeepLink: string;
  /**
   * T3 Mobile new-environment deep link (`t3code://connections/new?pairingUrl=<encoded pairUrl>&mode=direct`).
   *
   * - `mode=direct` opens stock T3 Mobile (`apps/mobile`) directly on the full-height Add
   *   Environment sheet, bypassing the T3 Connect sign-in wall.
   * - Upstream T3 Mobile intentionally strips `routeFor` from all incoming deep links
   *   (`withoutPairingTarget`), so this link MUST only be used for New Environment pairing.
   * - Stock Play Store / App Store builds of `apps/mobile` also ignore `pairingUrl`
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
