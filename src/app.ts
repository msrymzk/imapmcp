import express, { type Express, type Request, type Response, type NextFunction } from 'express';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import type { AppConfig } from './config.js';
import type { Logger } from './logger.js';
import type { OAuthStore } from './db/store.js';
import { JwtService } from './auth/jwt.js';
import { createOAuthRouter } from './auth/oauthRouter.js';
import { createBearerAuthMiddleware } from './auth/bearerMiddleware.js';
import type { MailService } from './imap/service.js';
import type { AttachmentCache } from './files/cache.js';
import { createFilesRouter } from './files/filesRouter.js';
import { createImapMcpServer } from './mcp/server.js';

const ALLOWED_HTTP_METHODS = new Set(['GET', 'POST', 'DELETE', 'OPTIONS', 'HEAD']);

export interface AppDependencies {
  config: AppConfig;
  logger: Logger;
  store: OAuthStore;
  mailService: MailService;
  attachmentCache: AttachmentCache;
}

export function createApp(deps: AppDependencies): { app: Express; jwtService: JwtService } {
  const { config, logger, store, mailService, attachmentCache } = deps;
  const app = express();

  app.disable('x-powered-by');
  // Trust only local/private proxy hops (Cloudflare Tunnel inside Docker bridge network)
  app.set('trust proxy', 'loopback, linklocal, uniquelocal');

  // Strict HTTP method allow-list
  app.use((req: Request, res: Response, next: NextFunction) => {
    if (!ALLOWED_HTTP_METHODS.has(req.method)) {
      res.setHeader('Allow', Array.from(ALLOWED_HTTP_METHODS).join(', '));
      res.status(405).json({ error: 'method_not_allowed' });
      return;
    }
    next();
  });

  // Default security headers
  app.use(
    helmet({
      contentSecurityPolicy: {
        directives: {
          defaultSrc: ["'none'"],
          frameAncestors: ["'none'"],
          baseUri: ["'none'"],
        },
      },
      frameguard: { action: 'deny' },
      noSniff: true,
      referrerPolicy: { policy: 'no-referrer' },
    })
  );

  app.use((_req: Request, res: Response, next: NextFunction) => {
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    next();
  });

  // Strict CORS (never wildcard *)
  if (config.allowedCorsOrigins.length > 0) {
    const allowedSet = new Set(config.allowedCorsOrigins);
    app.use((req: Request, res: Response, next: NextFunction) => {
      const origin = req.headers.origin;
      if (origin && allowedSet.has(origin)) {
        res.setHeader('Access-Control-Allow-Origin', origin);
        res.setHeader('Vary', 'Origin');
        res.setHeader('Access-Control-Allow-Methods', 'GET, POST, DELETE, OPTIONS');
        res.setHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type, Accept, Mcp-Session-Id');
        res.setHeader('Access-Control-Expose-Headers', 'Mcp-Session-Id, WWW-Authenticate');
        if (req.method === 'OPTIONS') {
          res.status(204).end();
          return;
        }
      }
      next();
    });
  } else {
    app.use((req: Request, res: Response, next: NextFunction) => {
      if (req.method === 'OPTIONS') {
        res.status(204).end();
        return;
      }
      next();
    });
  }

  app.use(express.json({ limit: '1mb' }));

  // Minimal unauthenticated health check for Docker HEALTHCHECK
  app.get('/healthz', (_req: Request, res: Response) => {
    res.setHeader('Cache-Control', 'no-store');
    res.status(200).json({ status: 'ok' });
  });

  const jwtService = new JwtService({
    secret: config.jwtSecret,
    issuer: config.publicBaseUrl,
    expectedAudience: config.mcpResourceUri,
  });

  // OAuth 2.1 Authorization & Discovery routes
  app.use(createOAuthRouter({ config, store, jwtService, logger }));

  // Short-lived attachment download API
  app.use(createFilesRouter(attachmentCache));

  // Protected MCP Streamable HTTP endpoint
  const mcpLimiter = rateLimit({
    windowMs: 60 * 1000,
    limit: 60,
    standardHeaders: true,
    legacyHeaders: false,
    message: {
      jsonrpc: '2.0',
      error: { code: -32029, message: 'Rate limit exceeded' },
      id: null,
    },
  });

  const requireBearer = createBearerAuthMiddleware({
    jwtService,
    publicBaseUrl: config.publicBaseUrl,
    requiredScope: 'mail:read',
  });

  app.post('/mcp', mcpLimiter, requireBearer, async (req: Request, res: Response) => {
    res.setHeader('Cache-Control', 'no-store');
    const mcpServer = createImapMcpServer({ config, mailService, attachmentCache, logger });
    const transport = new StreamableHTTPServerTransport({
      sessionIdGenerator: undefined,
    });

    res.on('close', () => {
      void transport.close().catch(() => undefined);
      void mcpServer.close().catch(() => undefined);
    });

    try {
      await mcpServer.connect(transport);
      await transport.handleRequest(req, res, req.body);
    } catch (err) {
      logger.error({ err: err instanceof Error ? err.message : 'unknown' }, 'Error handling MCP POST request');
      if (!res.headersSent) {
        res.status(500).json({
          jsonrpc: '2.0',
          error: { code: -32603, message: 'Internal server error' },
          id: null,
        });
      }
    }
  });

  // Stateless mode does not maintain server-initiated SSE streams or sessions
  app.get('/mcp', mcpLimiter, requireBearer, (_req: Request, res: Response) => {
    res.setHeader('Allow', 'POST');
    res.status(405).json({
      jsonrpc: '2.0',
      error: { code: -32000, message: 'Method not allowed on stateless MCP endpoint' },
      id: null,
    });
  });

  app.delete('/mcp', mcpLimiter, requireBearer, (_req: Request, res: Response) => {
    res.setHeader('Allow', 'POST');
    res.status(405).json({
      jsonrpc: '2.0',
      error: { code: -32000, message: 'Method not allowed on stateless MCP endpoint' },
      id: null,
    });
  });

  // 404 fallback
  app.use((_req: Request, res: Response) => {
    res.status(404).json({ error: 'not_found' });
  });

  // Generic error handler (never expose internal stack traces)
  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    logger.error({ err: err instanceof Error ? err.message : 'unknown' }, 'Unhandled Express error');
    if (!res.headersSent) {
      res.status(500).json({ error: 'internal_server_error' });
    }
  });

  return { app, jwtService };
}
