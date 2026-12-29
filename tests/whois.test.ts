import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  TailscaleLocalApiWhoIs,
  authorizeOwnerWhoIs,
  authorizeWorkerWhoIs,
  canonicalizePeerIp,
  extractRightmostForwardedIp,
} from '../src/auth/whois.ts';
import { makeTempDir } from './helpers.ts';

describe('whois: X-Forwarded-For spoofing defense & Tailscale LocalAPI', () => {
  it('extracts ONLY the rightmost X-Forwarded-For IP (defeating client-spoofed left entries)', () => {
    assert.equal(extractRightmostForwardedIp('100.64.0.1, 100.99.88.77'), '100.99.88.77');
    assert.equal(
      extractRightmostForwardedIp(['100.64.0.1', '10.0.0.5, 100.88.0.2']),
      '100.88.0.2',
    );
    assert.equal(
      extractRightmostForwardedIp('127.0.0.1, [fd7a:115c:a1e0::42]:54321'),
      'fd7a:115c:a1e0::42',
    );
    assert.equal(extractRightmostForwardedIp('100.64.0.9:12345'), '100.64.0.9');
    assert.equal(extractRightmostForwardedIp(undefined), null);
    assert.equal(extractRightmostForwardedIp('100.64.0.1, not-an-ip'), null);

    // P0-3: IPv4-mapped IPv6 (dotted, uppercase, expanded, hex) and IPv6 expanded/compressed canonicalize identically
    for (const alias of [
      '100.64.95.10',
      '::ffff:100.64.95.10',
      '::FFFF:100.64.95.10',
      '0:0:0:0:0:ffff:100.64.95.10',
      '::ffff:6440:5f0a',
      '[::ffff:100.64.95.10]:44321',
    ]) {
      assert.equal(
        extractRightmostForwardedIp(`198.51.100.1, ${alias}`),
        '100.64.95.10',
        `Expected ${alias} to canonicalize to 100.64.95.10`,
      );
      assert.equal(
        canonicalizePeerIp(alias.replace(/^\[|\]:\d+$/g, '')),
        '100.64.95.10',
      );
    }
    assert.equal(
      extractRightmostForwardedIp('fd7a:115c:a1e0::1'),
      'fd7a:115c:a1e0::1',
    );
    assert.equal(
      extractRightmostForwardedIp('fd7a:115c:a1e0:0:0:0:0:1'),
      'fd7a:115c:a1e0::1',
    );
    assert.equal(
      extractRightmostForwardedIp('FD7A:115C:A1E0:0000:0000:0000:0000:0001'),
      'fd7a:115c:a1e0::1',
    );
  });

  it('enforces owner vs tagged-node authorization rules', () => {
    const cfg = {
      ownerLogin: 'owner@example.com',
      adminCapability: 't3-hub.example.ts.net/cap/admin',
    };

    const validOwner = authorizeOwnerWhoIs(
      {
        peerIp: '100.64.0.10',
        nodeStableId: 'node-owner-1',
        nodeName: 'laptop.example.ts.net',
        nodeTags: [],
        userLogin: 'OWNER@example.com',
        capMap: { 't3-hub.example.ts.net/cap/admin': [{}] },
      },
      cfg,
    );
    assert.equal(validOwner.authorized, true);
    assert.equal(validOwner.actor, 'OWNER@example.com');

    // Tagged worker node MUST be rejected on owner routes
    const taggedWorker = authorizeOwnerWhoIs(
      {
        peerIp: '100.64.0.20',
        nodeStableId: 'node-worker-1',
        nodeName: 'worker-1.example.ts.net',
        nodeTags: ['tag:t3-worker'],
        userLogin: 'owner@example.com',
        capMap: { 't3-hub.example.ts.net/cap/admin': [{}] },
      },
      cfg,
    );
    assert.equal(taggedWorker.authorized, false);
    assert.equal(taggedWorker.reason, 'tagged_node_forbidden');

    // Missing admin capability rejected
    const missingCap = authorizeOwnerWhoIs(
      {
        peerIp: '100.64.0.11',
        nodeStableId: 'node-owner-2',
        nodeName: 'phone.example.ts.net',
        nodeTags: [],
        userLogin: 'owner@example.com',
        capMap: {},
      },
      cfg,
    );
    assert.equal(missingCap.authorized, false);
    assert.equal(missingCap.reason, 'missing_admin_capability');

    // Worker authorization helper
    const workerOk = authorizeWorkerWhoIs({
      peerIp: '100.64.0.20',
      nodeStableId: 'node-worker-1',
      nodeName: 'worker-1.example.ts.net',
      nodeTags: ['tag:t3-worker'],
      userLogin: null,
      capMap: {},
    });
    assert.equal(workerOk.authorized, true);
    assert.equal(workerOk.nodeName, 'worker-1.example.ts.net');
  });

  it('queries Tailscale LocalAPI /localapi/v0/whois over a Unix domain socket and never calls /status on 200', async () => {
    const tmpDir = makeTempDir('t3-hub-whois-');
    const sockPath = path.join(tmpDir, 'tailscaled.sock');
    const seenUrls: string[] = [];

    const mockServer = http.createServer((req, res) => {
      const url = req.url ?? '';
      seenUrls.push(url);
      if (url.startsWith('/localapi/v0/status')) {
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify({ Self: null, Peer: {}, User: {} }));
        return;
      }
      if (url.includes('100.64.0.99')) {
        res.statusCode = 404;
        res.end('not found');
        return;
      }
      res.setHeader('Content-Type', 'application/json');
      res.end(
        JSON.stringify({
          Node: {
            StableID: 'stable-abc-123',
            Name: 'macbook.example.ts.net.',
            Tags: null,
          },
          UserProfile: {
            LoginName: 'Owner@Example.com',
          },
          CapMap: {
            't3-hub.example.ts.net/cap/admin': [{}],
          },
        }),
      );
    });

    await new Promise<void>((resolve) => mockServer.listen(sockPath, resolve));
    try {
      const client = new TailscaleLocalApiWhoIs(sockPath);
      const result = await client.lookup('100.64.0.15');
      assert.ok(result);
      assert.deepEqual(seenUrls, ['/localapi/v0/whois?addr=100.64.0.15%3A1']);
      assert.equal(result.nodeStableId, 'stable-abc-123');
      assert.equal(result.nodeName, 'macbook.example.ts.net');
      assert.equal(result.userLogin, 'owner@example.com');
      assert.deepEqual(result.nodeTags, []);
      assert.deepEqual(result.capMap, { 't3-hub.example.ts.net/cap/admin': [{}] });

      const notFound = await client.lookup('100.64.0.99');
      assert.equal(notFound, null);
      assert.deepEqual(seenUrls, [
        '/localapi/v0/whois?addr=100.64.0.15%3A1',
        '/localapi/v0/whois?addr=100.64.0.99%3A1',
        '/localapi/v0/status',
      ]);
    } finally {
      await new Promise<void>((resolve) => mockServer.close(() => resolve()));
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

async function withMockLocalApi(
  handler: http.RequestListener,
  fn: (sockPath: string) => Promise<void>,
): Promise<void> {
  const tmpDir = makeTempDir('t3-hub-whois-svc-');
  const sockPath = path.join(tmpDir, 'tailscaled.sock');
  const server = http.createServer(handler);
  await new Promise<void>((resolve) => server.listen(sockPath, resolve));
  try {
    await fn(sockPath);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

describe('whois: Tailscale Service (svc:*) VIP fallback via /localapi/v0/status', () => {
  it('resolves exact /32 IPv4 VIP from Peer[].AllowedIPs on whois 404 (including IPv4-mapped IPv6)', async () => {
    const requests: string[] = [];
    const statusPayload = {
      Self: {
        ID: 'node-hub-self',
        DNSName: 'hub.example.ts.net.',
        HostName: 'hub',
        UserID: 1001,
        Tags: ['tag:t3-hub'],
        AllowedIPs: ['100.64.0.1/32', 'fd7a:115c:a1e0::1/128'],
      },
      Peer: {
        'nodekey:peer-svc': {
          ID: 'node-svc-peer-1',
          DNSName: 'svc-host.example.ts.net.',
          HostName: 'svc-host',
          UserID: 2002,
          Tags: ['tag:t3-worker'],
          AllowedIPs: [
            '100.64.0.20/32',
            '100.64.200.10/32',
            'fd7a:115c:a1e0::20/128',
          ],
        },
      },
      User: {
        '1001': { ID: 1001, LoginName: 'tagged-devices' },
        '2002': { ID: 2002, LoginName: 'ServiceOwner@Example.com' },
      },
    };

    await withMockLocalApi(
      (req, res) => {
        const url = req.url ?? '';
        requests.push(url);
        if (url.startsWith('/localapi/v0/whois')) {
          res.statusCode = 404;
          res.end('not found');
          return;
        }
        if (url === '/localapi/v0/status') {
          res.setHeader('Content-Type', 'application/json');
          res.end(JSON.stringify(statusPayload));
          return;
        }
        res.statusCode = 404;
        res.end();
      },
      async (sockPath) => {
        const client = new TailscaleLocalApiWhoIs(sockPath);
        const hit = await client.lookup('100.64.200.10');
        assert.deepEqual(hit, {
          peerIp: '100.64.200.10',
          nodeStableId: 'node-svc-peer-1',
          nodeName: 'svc-host.example.ts.net',
          nodeTags: ['tag:t3-worker'],
          userLogin: 'serviceowner@example.com',
          capMap: {},
        });

        // IPv4-mapped IPv6 form should match the same /32 host prefix
        const mappedHit = await client.lookup('::ffff:100.64.200.10');
        assert.ok(mappedHit);
        assert.equal(mappedHit.nodeStableId, 'node-svc-peer-1');
        assert.equal(mappedHit.nodeName, 'svc-host.example.ts.net');
        assert.deepEqual(mappedHit.capMap, {});

        assert.deepEqual(requests, [
          '/localapi/v0/whois?addr=100.64.200.10%3A1',
          '/localapi/v0/status',
          '/localapi/v0/whois?addr=100.64.200.10%3A1',
          '/localapi/v0/status',
        ]);
      },
    );
  });

  it('resolves exact /128 IPv6 VIP from Peer[].AllowedIPs across compressed, expanded, uppercase, and bracketed forms', async () => {
    const statusPayload = {
      Self: {
        ID: 'node-hub-self',
        DNSName: 'hub.example.ts.net.',
        AllowedIPs: ['fd7a:115c:a1e0::1/128'],
      },
      Peer: {
        'nodekey:peer-v6': {
          ID: 'node-svc-v6-1',
          DNSName: 'v6-host.example.ts.net.',
          HostName: 'v6-host',
          UserID: 3003,
          Tags: [],
          AllowedIPs: ['fd7a:115c:a1e0:0000:0000:0000:0000:005a/128'],
        },
      },
      User: {
        '3003': { ID: 3003, LoginName: 'owner@example.com' },
      },
    };

    await withMockLocalApi(
      (req, res) => {
        if ((req.url ?? '').startsWith('/localapi/v0/whois')) {
          res.statusCode = 404;
          res.end('not found');
          return;
        }
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify(statusPayload));
      },
      async (sockPath) => {
        const client = new TailscaleLocalApiWhoIs(sockPath);
        for (const queryIp of [
          'fd7a:115c:a1e0::5a',
          'FD7A:115C:A1E0:0:0:0:0:5A',
          '[fd7a:115c:a1e0::005a]',
        ]) {
          const hit = await client.lookup(queryIp);
          assert.ok(hit, `expected match for ${queryIp}`);
          assert.equal(hit.nodeStableId, 'node-svc-v6-1');
          assert.equal(hit.nodeName, 'v6-host.example.ts.net');
          assert.equal(hit.userLogin, 'owner@example.com');
          assert.deepEqual(hit.nodeTags, []);
          assert.deepEqual(hit.capMap, {});
        }
      },
    );
  });

  it('resolves exact host prefix from Self.AllowedIPs without double-counting duplicate Self ID and without copying Self.CapMap', async () => {
    const statusPayload = {
      Self: {
        ID: 'node-self-vip',
        DNSName: 'hub-self.example.ts.net.',
        HostName: 'hub-self',
        UserID: 4004,
        Tags: ['tag:t3-hub'],
        AllowedIPs: ['100.64.0.1/32', '100.64.210.5/32'],
        CapMap: { 't3-hub.example.ts.net/cap/admin': [{}] },
      },
      Peer: {
        // Even if the same StableID somehow appeared in Peer, it MUST NOT be double-counted as ambiguous
        'nodekey:self-dup': {
          ID: 'node-self-vip',
          DNSName: 'hub-self.example.ts.net.',
          AllowedIPs: ['100.64.210.5/32'],
        },
      },
      User: {
        '4004': { ID: 4004, LoginName: 'admin@example.com' },
      },
    };

    await withMockLocalApi(
      (req, res) => {
        if ((req.url ?? '').startsWith('/localapi/v0/whois')) {
          res.statusCode = 404;
          res.end('not found');
          return;
        }
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify(statusPayload));
      },
      async (sockPath) => {
        const client = new TailscaleLocalApiWhoIs(sockPath);
        const hit = await client.lookup('100.64.210.5');
        assert.deepEqual(hit, {
          peerIp: '100.64.210.5',
          nodeStableId: 'node-self-vip',
          nodeName: 'hub-self.example.ts.net',
          nodeTags: ['tag:t3-hub'],
          userLogin: 'admin@example.com',
          capMap: {},
        });
      },
    );
  });

  it('NEVER matches broader CIDR prefixes or bare IPs in AllowedIPs', async () => {
    const statusPayload = {
      Self: {
        ID: 'node-exit-self',
        DNSName: 'hub.example.ts.net.',
        AllowedIPs: ['0.0.0.0/0', '::/0', '100.64.0.0/10'],
      },
      Peer: {
        'nodekey:subnet-router': {
          ID: 'node-subnet-router',
          DNSName: 'router.example.ts.net.',
          AllowedIPs: [
            '100.64.50.0/24',
            '100.64.50.10/31',
            '100.64.50.10',
            'fd7a:115c:a1e0::/64',
            'fd7a:115c:a1e0::10/127',
            'fd7a:115c:a1e0::10/32',
            'fd7a:115c:a1e0::10',
          ],
        },
      },
      User: {},
    };

    await withMockLocalApi(
      (req, res) => {
        if ((req.url ?? '').startsWith('/localapi/v0/whois')) {
          res.statusCode = 404;
          res.end('not found');
          return;
        }
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify(statusPayload));
      },
      async (sockPath) => {
        const client = new TailscaleLocalApiWhoIs(sockPath);
        assert.equal(await client.lookup('100.64.50.10'), null);
        assert.equal(await client.lookup('100.64.50.99'), null);
        assert.equal(await client.lookup('100.64.1.1'), null);
        assert.equal(await client.lookup('fd7a:115c:a1e0::10'), null);
        assert.equal(await client.lookup('fd7a:115c:a1e0::99'), null);
      },
    );
  });

  it('fails closed (returns null) when multiple distinct nodes advertise the same VIP or a matching node has no ID', async () => {
    const statusPayload = {
      Self: {
        ID: 'node-self-ha',
        DNSName: 'hub.example.ts.net.',
        AllowedIPs: ['100.64.220.2/32'],
      },
      Peer: {
        'nodekey:ha-1': {
          ID: 'node-ha-1',
          DNSName: 'ha-1.example.ts.net.',
          AllowedIPs: ['100.64.220.1/32', '100.64.220.2/32'],
        },
        'nodekey:ha-2': {
          ID: 'node-ha-2',
          DNSName: 'ha-2.example.ts.net.',
          AllowedIPs: ['100.64.220.1/32'],
        },
        'nodekey:no-id': {
          ID: '',
          DNSName: 'ghost.example.ts.net.',
          AllowedIPs: ['100.64.220.3/32'],
        },
      },
      User: {},
    };

    await withMockLocalApi(
      (req, res) => {
        if ((req.url ?? '').startsWith('/localapi/v0/whois')) {
          res.statusCode = 404;
          res.end('not found');
          return;
        }
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify(statusPayload));
      },
      async (sockPath) => {
        const client = new TailscaleLocalApiWhoIs(sockPath);
        // Two distinct peers advertise 100.64.220.1/32
        assert.equal(await client.lookup('100.64.220.1'), null);
        // Self + distinct peer advertise 100.64.220.2/32
        assert.equal(await client.lookup('100.64.220.2'), null);
        // Matching peer lacks a valid ID
        assert.equal(await client.lookup('100.64.220.3'), null);
      },
    );
  });

  it('does NOT fall back to /localapi/v0/status on whois 500, 401, 403, or timeout', async () => {
    let statusCalls = 0;
    let mode: '500' | '401' | '403' | 'timeout' = '500';
    const pendingRes: http.ServerResponse[] = [];

    await withMockLocalApi(
      (req, res) => {
        const url = req.url ?? '';
        if (url.startsWith('/localapi/v0/status')) {
          statusCalls += 1;
          res.setHeader('Content-Type', 'application/json');
          res.end(JSON.stringify({ Self: null, Peer: {} }));
          return;
        }
        if (mode === 'timeout') {
          pendingRes.push(res);
          return;
        }
        res.statusCode = Number(mode);
        res.end('error');
      },
      async (sockPath) => {
        const client = new TailscaleLocalApiWhoIs(sockPath, 100);

        for (const errMode of ['500', '401', '403'] as const) {
          mode = errMode;
          await assert.rejects(
            () => client.lookup('100.64.200.10'),
            (err: unknown) =>
              err instanceof Error && err.message.includes(`returned HTTP ${errMode}`),
          );
        }

        mode = 'timeout';
        await assert.rejects(
          () => client.lookup('100.64.200.10'),
          (err: unknown) => err instanceof Error && err.message.includes('timed out'),
        );

        assert.equal(statusCalls, 0);
        for (const r of pendingRes) {
          r.destroy();
        }
      },
    );
  });

  it('fails closed (returns null) when whois returns 404 and /localapi/v0/status returns 500 or malformed JSON', async () => {
    let statusMode: '500' | 'malformed' | 'non-object' = '500';

    await withMockLocalApi(
      (req, res) => {
        const url = req.url ?? '';
        if (url.startsWith('/localapi/v0/whois')) {
          res.statusCode = 404;
          res.end('not found');
          return;
        }
        if (statusMode === '500') {
          res.statusCode = 500;
          res.end('internal error');
          return;
        }
        if (statusMode === 'malformed') {
          res.statusCode = 200;
          res.end('{not valid json');
          return;
        }
        res.statusCode = 200;
        res.end('null');
      },
      async (sockPath) => {
        const client = new TailscaleLocalApiWhoIs(sockPath);

        statusMode = '500';
        assert.equal(await client.lookup('100.64.200.10'), null);

        statusMode = 'malformed';
        assert.equal(await client.lookup('100.64.200.10'), null);

        statusMode = 'non-object';
        assert.equal(await client.lookup('100.64.200.10'), null);
      },
    );
  });
});
