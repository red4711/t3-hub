import assert from 'node:assert/strict';
import os from 'node:os';
import { describe, it, mock } from 'node:test';
import {
  UrlGuardError,
  getHubLocalInterfaceIps,
  guardedFetch,
  isTailscaleIp,
  resetNetworkInterfacesWarningForTests,
  validateEnvironmentUrl,
  type DnsLookupFn,
} from '../src/auth/url-guard.ts';

describe('url-guard: SSRF & Tailscale MagicDNS allowlist', () => {
  const tailnetDomain = 'example.ts.net';

  const makeDns = (map: Record<string, string[]>): DnsLookupFn => {
    return async (hostname: string) => {
      const ips = map[hostname];
      if (!ips) throw new Error(`ENOTFOUND ${hostname}`);
      return ips.map((address) => ({ address, family: address.includes(':') ? 6 : 4 }));
    };
  };

  it('validates Tailscale CGNAT (100.64.0.0/10) and ULA (fd7a:115c:a1e0::/48) ranges', () => {
    assert.equal(isTailscaleIp('100.64.0.1'), true);
    assert.equal(isTailscaleIp('100.127.255.254'), true);
    assert.equal(isTailscaleIp('fd7a:115c:a1e0::1'), true);
    assert.equal(isTailscaleIp('fd7a:115c:a1e0:ab12::42'), true);

    assert.equal(isTailscaleIp('100.63.255.255'), false);
    assert.equal(isTailscaleIp('100.128.0.1'), false);
    assert.equal(isTailscaleIp('127.0.0.1'), false);
    assert.equal(isTailscaleIp('169.254.169.254'), false);
    assert.equal(isTailscaleIp('10.0.0.1'), false);
    assert.equal(isTailscaleIp('192.168.1.5'), false);
    assert.equal(isTailscaleIp('::1'), false);
    assert.equal(isTailscaleIp('fd7a:115c:a1e1::1'), false);
    assert.equal(isTailscaleIp('::ffff:100.64.0.1'), false);
  });

  it('allows valid https://<host>.<tailnet> on port 443 and 7443 resolving to tailnet IPs', async () => {
    const dnsLookup = makeDns({
      'host1.example.ts.net': ['100.88.10.4', 'fd7a:115c:a1e0::104'],
      'macbook.example.ts.net': ['100.90.1.2'],
    });

    const r1 = await validateEnvironmentUrl('https://host1.example.ts.net', {
      tailnetDomain,
      dnsLookup,
    });
    assert.equal(r1.origin, 'https://host1.example.ts.net');
    assert.equal(r1.port, 443);

    const r2 = await validateEnvironmentUrl('https://macbook.example.ts.net:7443', {
      tailnetDomain,
      dnsLookup,
    });
    assert.equal(r2.origin, 'https://macbook.example.ts.net:7443');
    assert.equal(r2.port, 7443);
  });

  it('rejects http://, IP literals, loopback, metadata IP, non-tailnet domains, and bad ports', async () => {
    const dnsLookup = makeDns({
      'host1.example.ts.net': ['100.88.10.4'],
      'rebind.example.ts.net': ['100.88.10.4', '169.254.169.254'],
      'local.example.ts.net': ['127.0.0.1'],
      'rfc1918.example.ts.net': ['192.168.1.10'],
    });

    const badCases: Array<[string, string]> = [
      ['http://host1.example.ts.net', 'scheme_not_allowed'],
      ['http://127.0.0.1:3773', 'scheme_not_allowed'],
      ['https://127.0.0.1', 'ip_literal_not_allowed'],
      ['https://169.254.169.254', 'ip_literal_not_allowed'],
      ['https://100.64.0.5', 'ip_literal_not_allowed'],
      ['https://[::1]', 'ip_literal_not_allowed'],
      ['https://localhost', 'hostname_not_allowed'],
      ['https://evil.com', 'domain_not_allowed'],
      ['https://evilexample.ts.net', 'domain_not_allowed'],
      ['https://host1.example.ts.net:8443', 'port_not_allowed'],
      ['https://host1.example.ts.net:3773', 'port_not_allowed'],
      ['https://user:pass@host1.example.ts.net', 'credentials_in_url'],
      ['https://host1.example.ts.net/extra/path', 'non_origin_url'],
      ['https://rebind.example.ts.net', 'non_tailnet_ip'],
      ['https://local.example.ts.net', 'non_tailnet_ip'],
      ['https://rfc1918.example.ts.net', 'non_tailnet_ip'],
    ];

    for (const [url, expectedCode] of badCases) {
      await assert.rejects(
        () => validateEnvironmentUrl(url, { tailnetDomain, dnsLookup }),
        (err: unknown) => {
          assert.ok(err instanceof UrlGuardError, `Expected UrlGuardError for ${url}`);
          assert.equal(err.code, expectedCode, `Wrong error code for ${url}`);
          return true;
        },
      );
    }
  });

  it('blocks HTTP redirects and oversized responses in guardedFetch', async () => {
    const dnsLookup = makeDns({ 'host1.example.ts.net': ['100.88.10.4'] });

    // Redirect rejection
    await assert.rejects(
      () =>
        guardedFetch('https://host1.example.ts.net/.well-known/t3/environment', {
          tailnetDomain,
          dnsLookup,
          fetchFn: async () =>
            new Response(null, { status: 302, headers: { Location: 'http://169.254.169.254/latest' } }),
        }),
      (err: unknown) => err instanceof UrlGuardError && err.code === 'redirect_blocked',
    );

    // Oversized body rejection
    await assert.rejects(
      () =>
        guardedFetch('https://host1.example.ts.net/.well-known/t3/environment', {
          tailnetDomain,
          dnsLookup,
          maxBytes: 128,
          fetchFn: async () => new Response('x'.repeat(256), { status: 200 }),
        }),
      (err: unknown) => err instanceof UrlGuardError && err.code === 'response_too_large',
    );
  });

  it('permits loopback ONLY when allowLoopbackForTests is true while keeping other SSRF blocks', async () => {
    const r = await validateEnvironmentUrl('http://127.0.0.1:41234', {
      tailnetDomain,
      allowLoopbackForTests: true,
    });
    assert.equal(r.origin, 'http://127.0.0.1:41234');
    assert.equal(r.isLoopbackTest, true);

    await assert.rejects(
      () =>
        validateEnvironmentUrl('http://169.254.169.254:80', {
          tailnetDomain,
          allowLoopbackForTests: true,
        }),
      (err: unknown) => err instanceof UrlGuardError && err.code === 'scheme_not_allowed',
    );
  });

  it('does not throw in validateEnvironmentUrl when os.networkInterfaces() fails with EAFNOSUPPORT / errno 97 or EPERM and warns only once', async () => {
    const dnsLookup = makeDns({
      'prod-0123456789abcdef.t3coderelay.com': ['104.21.44.10'],
      'host1.example.ts.net': ['100.88.10.4'],
      'imds.example.ts.net': ['169.254.169.254'],
    });

    resetNetworkInterfacesWarningForTests();
    const warnMock = mock.method(console, 'warn', () => {});
    const ifaceMock = mock.method(os, 'networkInterfaces', () => {
      const err = new Error('A system error occurred: uv_interface_addresses returned Unknown system error 97') as NodeJS.ErrnoException;
      err.code = 'EAFNOSUPPORT';
      err.errno = -97;
      throw err;
    });

    try {
      assert.deepEqual(getHubLocalInterfaceIps(), []);

      const relay = await validateEnvironmentUrl('https://prod-0123456789abcdef.t3coderelay.com', {
        tailnetDomain,
        dnsLookup,
      });
      assert.equal(relay.transportClass, 't3-relay');
      assert.equal(relay.pinnedAddress.address, '104.21.44.10');

      const tailnet = await validateEnvironmentUrl('https://host1.example.ts.net', {
        tailnetDomain,
        dnsLookup,
      });
      assert.equal(tailnet.transportClass, 'tailnet');

      // Hard-denied ranges (e.g. IMDS) MUST still be rejected even when local interface enumeration fails
      await assert.rejects(
        () => validateEnvironmentUrl('https://imds.example.ts.net', { tailnetDomain, dnsLookup }),
        (err: unknown) => err instanceof UrlGuardError && err.code === 'non_tailnet_ip',
      );

      // One-time warning across repeated calls
      assert.equal(warnMock.mock.callCount(), 1);
    } finally {
      ifaceMock.mock.restore();
      warnMock.mock.restore();
      resetNetworkInterfacesWarningForTests();
    }

    // Also verify EPERM error handling
    const warnMock2 = mock.method(console, 'warn', () => {});
    const epermMock = mock.method(os, 'networkInterfaces', () => {
      const err = new Error('uv_interface_addresses returned EPERM') as NodeJS.ErrnoException;
      err.code = 'EPERM';
      throw err;
    });
    try {
      const relay = await validateEnvironmentUrl('https://prod-0123456789abcdef.t3coderelay.com', {
        tailnetDomain,
        dnsLookup,
      });
      assert.equal(relay.transportClass, 't3-relay');
      assert.equal(warnMock2.mock.callCount(), 1);
    } finally {
      epermMock.mock.restore();
      warnMock2.mock.restore();
      resetNetworkInterfacesWarningForTests();
    }
  });
});
