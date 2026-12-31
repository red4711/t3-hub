#!/usr/bin/env node
/**
 * Stdout/stderr credential scrubber for t3-worker containers.
 *
 * Strips startup pairing tokens, pairing URLs, deep links, ASCII/Unicode QR blocks,
 * worker join tokens, and bearer/DPoP credentials from `t3 serve` logs so `docker logs`
 * never exposes live credentials (SPEC v2 Section 5.2 / Gate D3).
 */

import readline from 'node:readline';

// Unicode Block Elements (U+2580..U+259F) used by `t3 serve` terminal QR output
const QR_BLOCK_RE = /[\u2580-\u259F]/;
const TOKEN_LINE_RE = /^\s*Token:\s+/i;
const PAIRING_URL_LINE_RE = /^\s*Pairing URL:\s+/i;
const APP_LINK_LINE_RE = /^\s*App link:\s+/i;
const DEEP_LINK_RE = /t3code:\/\/(?:pair|connections\/new)[^\s"']*/gi;
const PAIR_FRAGMENT_RE = /\/pair#token=[^\s"'&]+/gi;
const ENCODED_TOKEN_RE = /(?:%23|#|\?|&)token(?:%3D|=)[A-Za-z0-9._~%-]+/gi;
const WORKER_LEAVE_TOKEN_RE = /t3wl_[A-Za-z0-9_-]{8,}/g;
const WORKER_JOIN_TOKEN_RE = /t3w_[A-Za-z0-9_-]{8,}/g;
const AUTH_HEADER_RE =
  /(^|[\s"':=]|(?:\x1B\[[0-9;]*[A-Za-z]))(Bearer|DPoP)\s+[A-Za-z0-9._~+/=-]{16,}/gi;

let inQrBlock = false;
let emittedQrNotice = false;

function scrubLine(rawLine) {
  // Strip ANSI escape codes when checking structural patterns
  const plain = rawLine.replace(/\x1B\[[0-9;]*[A-Za-z]/g, '');

  // Suppress Unicode QR block lines completely
  if (QR_BLOCK_RE.test(plain)) {
    inQrBlock = true;
    if (!emittedQrNotice) {
      emittedQrNotice = true;
      return '[t3-worker] [redacted startup QR block]';
    }
    return null;
  }

  // Suppress blank/whitespace-only padding lines immediately surrounding a QR block
  if (inQrBlock) {
    if (plain.trim() === '') {
      return null;
    }
    inQrBlock = false;
  }

  if (TOKEN_LINE_RE.test(plain)) {
    return '[t3-worker] Token: [REDACTED]';
  }
  if (PAIRING_URL_LINE_RE.test(plain)) {
    return '[t3-worker] Pairing URL: [REDACTED]';
  }
  if (APP_LINK_LINE_RE.test(plain)) {
    return '[t3-worker] App link: [REDACTED]';
  }

  let line = rawLine;
  line = line.replace(DEEP_LINK_RE, '[REDACTED_APP_LINK]');
  line = line.replace(PAIR_FRAGMENT_RE, '/pair#token=[REDACTED]');
  line = line.replace(ENCODED_TOKEN_RE, '#token=[REDACTED]');
  line = line.replace(WORKER_LEAVE_TOKEN_RE, 't3wl_[REDACTED]');
  line = line.replace(WORKER_JOIN_TOKEN_RE, 't3w_[REDACTED]');
  line = line.replace(AUTH_HEADER_RE, '$1$2 [REDACTED]');
  return line;
}

const rl = readline.createInterface({
  input: process.stdin,
  crlfDelay: Infinity,
});

rl.on('line', (line) => {
  const scrubbed = scrubLine(line);
  if (scrubbed !== null) {
    process.stdout.write(`${scrubbed}\n`);
  }
});

rl.on('close', () => {
  process.exit(0);
});
