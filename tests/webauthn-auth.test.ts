import assert from 'node:assert/strict';
import fs from 'node:fs';
import { describe, it } from 'node:test';
import {
  SESSION_COOKIE_NAME,
  WebAuthnService,
  verifyCsrfAndOrigin,
} from '../src/auth/webauthn.ts';
import { HubDatabase } from '../src/db.ts';
import { VirtualPasskey, makeTempDir, makeTestConfig } from './helpers.ts';

describe('webauthn: passkey registration, UV-required login, <=10m session TTL, and CSRF checks', () => {
  it('completes real @simplewebauthn/server registration & login, enforces UV=true and 10m TTL', async () => {
    const tmpDir = makeTempDir('t3-hub-webauthn-');
    let nowMs = Date.parse('2026-12-25T00:00:00.000Z');
    const config = makeTestConfig(tmpDir, { sessionTtlSeconds: 600 });
    const db = new HubDatabase(config.dbPath, config.masterKey);
    const webauthn = new WebAuthnService(db, config, () => nowMs);
    const passkey = new VirtualPasskey();

    try {
      // First-run registration without valid bootstrap token MUST fail
      await assert.rejects(
        () =>
          webauthn.startRegistration({
            ownerLogin: config.ownerLogin,
            bootstrapToken: 'wrong-token',
            activeSession: null,
          }),
        /bootstrap token/i,
      );

      // Start registration with valid bootstrap token
      const regStart = await webauthn.startRegistration({
        ownerLogin: config.ownerLogin,
        label: 'Owner YubiKey',
        bootstrapToken: config.bootstrapToken ?? undefined,
        activeSession: null,
      });

      // Registration with UV=false MUST be rejected
      const badUvRegResp = passkey.createRegistrationResponse({
        challenge: regStart.options.challenge,
        origin: config.origin,
        rpId: config.rpId,
        userVerified: false,
      });
      await assert.rejects(() =>
        webauthn.finishRegistration({
          ownerLogin: config.ownerLogin,
          challengeId: regStart.challengeId,
          response: badUvRegResp,
        }),
      );

      // Re-issue challenge (previous challenge was single-use consumed) and complete with UV=true
      const regStart2 = await webauthn.startRegistration({
        ownerLogin: config.ownerLogin,
        label: 'Owner YubiKey',
        bootstrapToken: config.bootstrapToken ?? undefined,
        activeSession: null,
      });
      const goodRegResp = passkey.createRegistrationResponse({
        challenge: regStart2.options.challenge,
        origin: config.origin,
        rpId: config.rpId,
        userVerified: true,
      });
      const regDone = await webauthn.finishRegistration({
        ownerLogin: config.ownerLogin,
        challengeId: regStart2.challengeId,
        response: goodRegResp,
        context: { nodeStableId: 'owner-node-test' },
      });

      assert.equal(regDone.credentialId, passkey.credentialId);
      assert.ok(regDone.session.setCookie.startsWith(`${SESSION_COOKIE_NAME}=`));
      assert.ok(regDone.session.setCookie.includes('HttpOnly'));
      assert.ok(regDone.session.setCookie.includes('Secure'));
      assert.ok(regDone.session.setCookie.includes('SameSite=Strict'));
      assert.ok(regDone.session.setCookie.includes('Max-Age=600'));

      // Once a passkey exists, bootstrap token alone MUST NOT allow registering a second passkey
      await assert.rejects(
        () =>
          webauthn.startRegistration({
            ownerLogin: config.ownerLogin,
            bootstrapToken: config.bootstrapToken ?? undefined,
            activeSession: null,
          }),
        /Active WebAuthn session required/i,
      );

      // Login flow: reject UV=false, accept UV=true
      const authStart1 = await webauthn.startAuthentication(config.ownerLogin);
      const badUvAuth = passkey.createAuthenticationResponse({
        challenge: authStart1.options.challenge,
        origin: config.origin,
        rpId: config.rpId,
        userVerified: false,
      });
      await assert.rejects(() =>
        webauthn.finishAuthentication({
          ownerLogin: config.ownerLogin,
          challengeId: authStart1.challengeId,
          response: badUvAuth,
        }),
      );

      const authStart2 = await webauthn.startAuthentication(config.ownerLogin);
      const goodAuth = passkey.createAuthenticationResponse({
        challenge: authStart2.options.challenge,
        origin: config.origin,
        rpId: config.rpId,
        userVerified: true,
      });
      const authDone = await webauthn.finishAuthentication({
        ownerLogin: config.ownerLogin,
        challengeId: authStart2.challengeId,
        response: goodAuth,
        context: { nodeStableId: 'owner-node-test' },
      });

      assert.equal(authDone.credentialId, passkey.credentialId);
      assert.ok(
        webauthn.validateSessionToken(authDone.session.rawToken, config.ownerLogin, {
          nodeStableId: 'owner-node-test',
        }),
      );

      // Advance clock 599s -> still valid
      nowMs += 599_000;
      assert.ok(
        webauthn.validateSessionToken(authDone.session.rawToken, config.ownerLogin, {
          nodeStableId: 'owner-node-test',
        }),
      );

      // Advance clock past hard 600s ceiling -> expired & rejected!
      nowMs += 2_000;
      assert.equal(
        webauthn.validateSessionToken(authDone.session.rawToken, config.ownerLogin, {
          nodeStableId: 'owner-node-test',
        }),
        null,
      );
    } finally {
      db.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('enforces Origin, Sec-Fetch-Site=same-origin, and X-T3-Hub-CSRF=1', () => {
    const origin = 'https://t3-hub.example.ts.net';

    assert.equal(
      verifyCsrfAndOrigin(
        {
          headers: {
            origin,
            'sec-fetch-site': 'same-origin',
            'x-t3-hub-csrf': '1',
          },
        },
        origin,
      ).ok,
      true,
    );

    assert.equal(
      verifyCsrfAndOrigin(
        {
          headers: {
            origin: 'https://evil.example.com',
            'sec-fetch-site': 'same-origin',
            'x-t3-hub-csrf': '1',
          },
        },
        origin,
      ).ok,
      false,
    );

    assert.equal(
      verifyCsrfAndOrigin(
        {
          headers: {
            origin,
            'sec-fetch-site': 'cross-site',
            'x-t3-hub-csrf': '1',
          },
        },
        origin,
      ).ok,
      false,
    );

    assert.equal(
      verifyCsrfAndOrigin(
        {
          headers: {
            origin,
            'sec-fetch-site': 'same-origin',
          },
        },
        origin,
      ).ok,
      false,
    );
  });
});
