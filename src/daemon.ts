import { HubCore, type HubCoreDependencies } from './core/hub-core.ts';

/**
 * Pure durable headless daemon wrapper over `HubCore`.
 * Runs autonomous background reconciliation, DPoP renewals, offline revocation draining,
 * ephemeral worker auto-reaping, healthchecks.io pings, and audit streaming with ZERO
 * UI or HTTP adapter attached.
 */
export class HubDaemon {
  public readonly core: HubCore;
  private started = false;

  constructor(deps: HubCoreDependencies) {
    this.core = new HubCore(deps);
  }

  public start(): void {
    if (this.started) return;
    this.started = true;
    this.core.start();
  }

  public async stop(): Promise<void> {
    this.started = false;
    await this.core.close();
  }
}

export function createHubDaemon(deps: HubCoreDependencies): HubDaemon {
  return new HubDaemon(deps);
}
