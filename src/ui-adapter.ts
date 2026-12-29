import fs from 'node:fs';
import type http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const UI_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), 'ui');

export const UI_PATHS = new Set<string>([
  '/hub',
  '/hub/',
  '/hub/assets/app.js',
  '/hub/assets/app.css',
  '/hub/enroll',
  '/hub/enroll/',
  '/hub/assets/enroll.js',
  '/hub/assets/enroll.css',
]);

/**
 * Layer 2 — Optional Static Web UI Adapter.
 * Loaded and mounted ONLY when `config.serveUi === true` (`T3_HUB_SERVE_UI=1`).
 * Never imported by `src/core/`, `src/ops/`, or pure headless deployments (`T3_HUB_SERVE_UI=0`).
 */
export class UiAdapter {
  private readonly indexHtml: Buffer;
  private readonly appJs: Buffer;
  private readonly appCss: Buffer;
  private readonly enrollHtml: Buffer;
  private readonly enrollJs: Buffer;
  private readonly enrollCss: Buffer;

  constructor(uiDir = UI_DIR) {
    this.indexHtml = fs.readFileSync(path.join(uiDir, 'index.html'));
    this.appJs = fs.readFileSync(path.join(uiDir, 'app.js'));
    this.appCss = fs.readFileSync(path.join(uiDir, 'app.css'));
    this.enrollHtml = fs.readFileSync(path.join(uiDir, 'enroll.html'));
    this.enrollJs = fs.readFileSync(path.join(uiDir, 'enroll.js'));
    this.enrollCss = fs.readFileSync(path.join(uiDir, 'enroll.css'));
  }

  public isUiRoute(method: string, pathname: string): boolean {
    return method === 'GET' && UI_PATHS.has(pathname);
  }

  public serve(pathname: string, res: http.ServerResponse): boolean {
    if (pathname === '/hub' || pathname === '/hub/') {
      this.sendBuffer(res, 200, 'text/html; charset=utf-8', this.indexHtml);
      return true;
    }
    if (pathname === '/hub/assets/app.js') {
      this.sendBuffer(res, 200, 'application/javascript; charset=utf-8', this.appJs);
      return true;
    }
    if (pathname === '/hub/assets/app.css') {
      this.sendBuffer(res, 200, 'text/css; charset=utf-8', this.appCss);
      return true;
    }
    if (pathname === '/hub/enroll' || pathname === '/hub/enroll/') {
      res.setHeader(
        'Content-Security-Policy',
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
      );
      res.setHeader('Referrer-Policy', 'no-referrer');
      res.setHeader('Cache-Control', 'no-store');
      this.sendBuffer(res, 200, 'text/html; charset=utf-8', this.enrollHtml);
      return true;
    }
    if (pathname === '/hub/assets/enroll.js') {
      res.setHeader('Referrer-Policy', 'no-referrer');
      res.setHeader('Cache-Control', 'no-store');
      this.sendBuffer(res, 200, 'application/javascript; charset=utf-8', this.enrollJs);
      return true;
    }
    if (pathname === '/hub/assets/enroll.css') {
      res.setHeader('Referrer-Policy', 'no-referrer');
      res.setHeader('Cache-Control', 'no-store');
      this.sendBuffer(res, 200, 'text/css; charset=utf-8', this.enrollCss);
      return true;
    }
    return false;
  }

  private sendBuffer(
    res: http.ServerResponse,
    statusCode: number,
    contentType: string,
    buf: Buffer,
  ): void {
    res.statusCode = statusCode;
    res.setHeader('Content-Type', contentType);
    res.setHeader('Content-Length', buf.byteLength);
    res.end(buf);
  }
}

export function createUiAdapter(uiDir = UI_DIR): UiAdapter {
  return new UiAdapter(uiDir);
}
