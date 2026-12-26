import { loadConfig } from './config.ts';
import { createHubDaemon } from './daemon.ts';
import { sanitizeErrorMessage } from './redact.ts';
import { HubServer } from './server.ts';

const SHUTDOWN_DEADLINE_MS = 10_000;

// H-39: Process-level error hygiene — log ONLY sanitized error message (never raw stacks/secrets)
process.on('unhandledRejection', (err) => {
  process.stderr.write(`t3-hub unhandled rejection: ${sanitizeErrorMessage(err)}\n`);
  process.exit(1);
});

process.on('uncaughtException', (err) => {
  process.stderr.write(`t3-hub uncaught exception: ${sanitizeErrorMessage(err)}\n`);
  process.exit(1);
});

async function main(): Promise<void> {
  const config = loadConfig();
  const daemon = createHubDaemon({ config });
  const server = new HubServer({ config, core: daemon.core });
  const sock = await server.listenUnix(config.socketPath);
  const adminSock = config.adminSocketPath
    ? await server.listenAdminUnix(config.adminSocketPath)
    : null;
  daemon.start();
  process.stdout.write(
    `t3-hub listening on unix:${sock}${adminSock ? ` admin=unix:${adminSock}` : ''} (serveUi=${config.serveUi !== false ? '1' : '0'})\n`,
  );

  let shuttingDown = false;
  const shutdown = async (signal: string) => {
    // H-07: Force immediate exit on a second SIGTERM/SIGINT
    if (shuttingDown) {
      process.stderr.write(`t3-hub received second ${signal}, forcing immediate exit\n`);
      process.exit(1);
    }
    shuttingDown = true;
    process.stdout.write(`t3-hub received ${signal}, shutting down...\n`);

    let deadlineTimer: NodeJS.Timeout | null = null;
    try {
      // H-07: Run server.close() and daemon.stop() in parallel under a bounded 10s deadline
      const deadlinePromise = new Promise<'timeout'>((resolve) => {
        deadlineTimer = setTimeout(() => resolve('timeout'), SHUTDOWN_DEADLINE_MS);
        deadlineTimer.unref();
      });

      const outcome = await Promise.race([
        Promise.allSettled([server.close(), daemon.stop()]).then(() => 'done' as const),
        deadlinePromise,
      ]);

      if (outcome === 'timeout') {
        process.stderr.write(
          `t3-hub shutdown reached ${SHUTDOWN_DEADLINE_MS}ms deadline; closing connections and DB\n`,
        );
      }

      server.closeAllConnections();
      await Promise.race([
        daemon.core.audit.flushPending().catch(() => {}),
        new Promise<void>((resolve) => {
          const t = setTimeout(resolve, 1_000);
          t.unref();
        }),
      ]);
      daemon.core.db.close();
      process.exit(0);
    } catch (err) {
      process.stderr.write(`t3-hub shutdown error: ${sanitizeErrorMessage(err)}\n`);
      try {
        server.closeAllConnections();
        daemon.core.db.close();
      } catch {
        // ignore cleanup errors on fatal shutdown
      }
      process.exit(1);
    } finally {
      if (deadlineTimer) clearTimeout(deadlineTimer);
    }
  };

  process.on('SIGTERM', () => void shutdown('SIGTERM'));
  process.on('SIGINT', () => void shutdown('SIGINT'));
}

main().catch((err) => {
  process.stderr.write(`t3-hub fatal startup error: ${sanitizeErrorMessage(err)}\n`);
  process.exit(1);
});
