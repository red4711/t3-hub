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

  constructor(uiDir = UI_DIR) {
    this.indexHtml = fs.readFileSync(path.join(uiDir, 'index.html'));
    this.appJs = fs.readFileSync(path.join(uiDir, 'app.js'));
    this.appCss = fs.readFileSync(path.join(uiDir, 'app.css'));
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
