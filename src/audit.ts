import type { AuditLogRecord, HubDatabase } from './db.ts';
import { redactString, redactValue } from './redact.ts';
import { HUB_VERSION } from './version.ts';

export interface AuditEventInput {
  actor: string;
  action: string;
  target?: string | null;
  outcome: 'ok' | 'denied' | 'error';
  detail?: Record<string, unknown>;
}

export type WebhookFetchFn = (
  url: string,
  init: { method: string; headers: Record<string, string>; body: string; signal: AbortSignal },
) => Promise<{ ok: boolean; status: number }>;

export interface AuditLoggerOptions {
  webhookUrl?: string | null;
  webhookTimeoutMs?: number;
  fetchFn?: WebhookFetchFn;
}

export type AuditSubscriber = (entry: AuditLogRecord) => void;

export class AuditLogger {
  private readonly db: HubDatabase;
  private readonly webhookUrl: string | null;
  private readonly webhookTimeoutMs: number;
  private readonly fetchFn: WebhookFetchFn;
  private readonly pendingDeliveries = new Set<Promise<void>>();
  private readonly subscribers = new Set<AuditSubscriber>();

  constructor(db: HubDatabase, opts: AuditLoggerOptions = {}) {
    this.db = db;
    this.webhookUrl = opts.webhookUrl ?? null;
    this.webhookTimeoutMs = opts.webhookTimeoutMs ?? 3000;
    this.fetchFn = opts.fetchFn ?? ((url, init) => fetch(url, init));
  }

  public record(input: AuditEventInput): AuditLogRecord {
    const safeDetail = redactValue(input.detail ?? {}) as Record<string, unknown>;
    const detailJson = JSON.stringify(safeDetail);
    const row = this.db.appendAuditLog({
      actor: redactString(input.actor),
      action: input.action,
      target: input.target ? redactString(input.target) : null,
      outcome: input.outcome,
      detailJson,
    });

    if (this.webhookUrl) {
      const delivery = this.emitOffbox(row, safeDetail);
      this.pendingDeliveries.add(delivery);
      delivery.finally(() => {
        this.pendingDeliveries.delete(delivery);
      });
    }

    for (const listener of [...this.subscribers]) {
      try {
        listener(row);
      } catch {
        // Real-time subscriber failures must never disrupt request handling
      }
    }

    return row;
  }

  public subscribe(listener: AuditSubscriber): () => void {
    this.subscribers.add(listener);
    let active = true;
    return () => {
      if (!active) return;
      active = false;
      this.subscribers.delete(listener);
    };
  }

  public list(opts?: { limit?: number; beforeId?: number }): AuditLogRecord[] {
    return this.db.listAuditLog(opts);
  }

  public listSince(sinceId: number, limit = 200): AuditLogRecord[] {
    return this.db.listAuditLogSince(sinceId, limit);
  }

  public async flushPending(): Promise<void> {
    await Promise.allSettled([...this.pendingDeliveries]);
  }

  private async emitOffbox(
    row: AuditLogRecord,
    safeDetail: Record<string, unknown>,
  ): Promise<void> {
    if (!this.webhookUrl) return;
    try {
      await this.fetchFn(this.webhookUrl, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'User-Agent': `t3-hub-audit/${HUB_VERSION}`,
        },
        body: JSON.stringify({
          id: row.id,
          ts: row.ts,
          actor: row.actor,
          action: row.action,
          target: row.target,
          outcome: row.outcome,
          detail: safeDetail,
        }),
        signal: AbortSignal.timeout(this.webhookTimeoutMs),
      });
    } catch {
      // Best-effort off-box delivery must never disrupt request handling
    }
  }
}
