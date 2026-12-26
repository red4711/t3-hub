import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  TailscaleLocalApiWhoIs,
  authorizeOwnerWhoIs,
  authorizeWorkerWhoIs,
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

  it('queries Tailscale LocalAPI /localapi/v0/whois over a Unix domain socket', async () => {
    const tmpDir = makeTempDir('t3-hub-whois-');
    const sockPath = path.join(tmpDir, 'tailscaled.sock');
    let seenUrl = '';

    const mockServer = http.createServer((req, res) => {
      seenUrl = req.url ?? '';
      if (seenUrl.includes('100.64.0.99')) {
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
      assert.equal(seenUrl, '/localapi/v0/whois?addr=100.64.0.15%3A1');
      assert.equal(result.nodeStableId, 'stable-abc-123');
      assert.equal(result.nodeName, 'macbook.example.ts.net');
      assert.equal(result.userLogin, 'owner@example.com');
      assert.deepEqual(result.nodeTags, []);

      const notFound = await client.lookup('100.64.0.99');
      assert.equal(notFound, null);
    } finally {
      await new Promise<void>((resolve) => mockServer.close(() => resolve()));
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
