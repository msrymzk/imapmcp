import http from 'node:http';
import { loadConfig } from './config.js';
import { createLogger } from './logger.js';
import { OAuthStore } from './db/store.js';
import { AccountRegistry } from './imap/registry.js';
import { MailService } from './imap/service.js';
import { AttachmentCache } from './files/cache.js';
import { createApp } from './app.js';

function main() {
  const config = loadConfig(process.env);
  const logger = createLogger(config.logLevel);

  const store = new OAuthStore(config.sqliteDbPath);
  const registry = new AccountRegistry(config.imapAccounts, config.defaultAccountId);
  const mailService = new MailService({ registry, logger });
  const attachmentCache = new AttachmentCache({
    cacheDir: config.attachmentCacheDir,
    maxFileBytes: config.attachmentMaxBytes,
    maxTotalBytes: config.attachmentCacheMaxBytes,
    ttlSeconds: config.fileTokenTtlSeconds,
    maxDownloads: config.fileTokenMaxDownloads,
  });

  attachmentCache.startSweeper(60_000);

  const oauthCleanupTimer = setInterval(() => {
    try {
      store.cleanupExpired();
    } catch (err) {
      logger.error({ err: err instanceof Error ? err.message : 'unknown' }, 'OAuth cleanup failed');
    }
  }, 15 * 60 * 1000);
  oauthCleanupTimer.unref();

  const { app } = createApp({
    config,
    logger,
    store,
    mailService,
    attachmentCache,
  });

  const server = http.createServer(app);
  server.listen(config.port, config.bindHost, () => {
    logger.info(
      {
        bindHost: config.bindHost,
        port: config.port,
        publicBaseUrl: config.publicBaseUrl,
        accounts: registry.listPublicAccounts().map((a) => a.id),
        defaultAccount: registry.defaultAccountId,
      },
      'Read-only IMAP MCP server started'
    );
  });

  const shutdown = (signal: string) => {
    logger.info({ signal }, 'Shutting down server...');
    clearInterval(oauthCleanupTimer);
    server.close(() => {
      attachmentCache.dispose();
      store.close();
      logger.info('Shutdown complete');
      process.exit(0);
    });
  };

  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));
}

main();
