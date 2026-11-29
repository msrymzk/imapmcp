import crypto from 'node:crypto';
import express, { type Router, type Request, type Response } from 'express';
import rateLimit from 'express-rate-limit';
import { z } from 'zod';
import type { AppConfig } from '../config.js';
import type { Logger } from '../logger.js';
import type { OAuthStore } from '../db/store.js';
import type { JwtService } from './jwt.js';
import { CsrfManager } from './csrf.js';
import { verifyPassword } from './password.js';

const SUPPORTED_SCOPE = 'mail:read';

function escapeHtml(value: string): string {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function normalizeUri(raw: string): string {
  return raw.replace(/\/+$/, '');
}

function computePkceS256(codeVerifier: string): string {
  return crypto.createHash('sha256').update(codeVerifier, 'ascii').digest('base64url');
}

function isValidRedirectUri(rawUri: string, config: AppConfig): boolean {
  let parsed: URL;
  try {
    parsed = new URL(rawUri);
  } catch {
    return false;
  }

  if (parsed.hash) {
    return false;
  }

  const isLocalhost =
    parsed.protocol === 'http:' && (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1');

  if (parsed.protocol !== 'https:' && !(config.nodeEnv !== 'production' && isLocalhost)) {
    return false;
  }

  if (config.allowedRedirectHosts.length > 0 && !isLocalhost) {
    if (!config.allowedRedirectHosts.includes(parsed.hostname.toLowerCase())) {
      return false;
    }
  }

  return true;
}

const registerSchema = z.object({
  client_name: z.string().trim().min(1).max(120).optional().default('MCP Client'),
  redirect_uris: z.array(z.string().min(1).max(2048)).min(1).max(10),
  token_endpoint_auth_method: z.enum(['none', 'client_secret_post']).optional().default('none'),
  grant_types: z.array(z.string()).optional(),
  response_types: z.array(z.string()).optional(),
});

const authorizeParamsSchema = z.object({
  response_type: z.literal('code'),
  client_id: z.string().min(1).max(128),
  redirect_uri: z.string().min(1).max(2048),
  code_challenge: z.string().regex(/^[A-Za-z0-9_-]{43,128}$/, 'Invalid PKCE code_challenge'),
  code_challenge_method: z.literal('S256'),
  state: z.string().max(512).optional().default(''),
  scope: z.string().max(128).optional().default(SUPPORTED_SCOPE),
  resource: z.string().max(2048).optional(),
});

function renderAuthorizePage(params: {
  nonce: string;
  csrfToken: string;
  clientName: string;
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  state: string;
  scope: string;
  resource: string;
  errorMessage?: string;
}): string {
  const errorBlock = params.errorMessage
    ? `<p class="error" role="alert">${escapeHtml(params.errorMessage)}</p>`
    : '';

  return `<!DOCTYPE html>
<html lang="ja">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Authorize IMAP MCP Access</title>
  <style nonce="${escapeHtml(params.nonce)}">
    body { font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #f8fafc; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; padding: 16px; }
    .card { background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 24px; max-width: 440px; width: 100%; box-shadow: 0 12px 30px rgba(0,0,0,0.35); }
    h1 { font-size: 1.25rem; margin: 0 0 12px; }
    p { color: #cbd5e1; font-size: 0.92rem; line-height: 1.5; }
    .meta { background: #0f172a; border-radius: 8px; padding: 12px; margin: 14px 0; font-size: 0.85rem; word-break: break-all; }
    .meta div { margin-bottom: 6px; }
    .meta strong { color: #93c5fd; }
    label { display: block; margin-top: 14px; font-size: 0.9rem; font-weight: 600; }
    input[type="password"] { width: 100%; box-sizing: border-box; margin-top: 6px; padding: 10px 12px; border-radius: 8px; border: 1px solid #475569; background: #0f172a; color: #f8fafc; font-size: 1rem; }
    .actions { display: flex; gap: 10px; margin-top: 18px; }
    button { flex: 1; padding: 10px 14px; border-radius: 8px; border: none; font-size: 0.95rem; font-weight: 600; cursor: pointer; }
    .approve { background: #2563eb; color: #ffffff; }
    .deny { background: #334155; color: #e2e8f0; }
    .error { background: #7f1d1d; border: 1px solid #ef4444; color: #fecaca; padding: 10px 12px; border-radius: 8px; font-size: 0.88rem; }
  </style>
</head>
<body>
  <main class="card">
    <h1>IMAP MCP アクセス認可（読み取り専用）</h1>
    <p>以下の AI クライアントからメール参照アクセスが要求されています。</p>
    <div class="meta">
      <div><strong>クライアント:</strong> ${escapeHtml(params.clientName)}</div>
      <div><strong>権限スコープ:</strong> ${escapeHtml(params.scope)}（参照専用・送信/削除不可）</div>
      <div><strong>対象リソース:</strong> ${escapeHtml(params.resource)}</div>
    </div>
    ${errorBlock}
    <form method="post" action="/authorize" autocomplete="off">
      <input type="hidden" name="_csrf" value="${escapeHtml(params.csrfToken)}">
      <input type="hidden" name="response_type" value="code">
      <input type="hidden" name="client_id" value="${escapeHtml(params.clientId)}">
      <input type="hidden" name="redirect_uri" value="${escapeHtml(params.redirectUri)}">
      <input type="hidden" name="code_challenge" value="${escapeHtml(params.codeChallenge)}">
      <input type="hidden" name="code_challenge_method" value="S256">
      <input type="hidden" name="state" value="${escapeHtml(params.state)}">
      <input type="hidden" name="scope" value="${escapeHtml(params.scope)}">
      <input type="hidden" name="resource" value="${escapeHtml(params.resource)}">
      <label for="password">管理者パスワード</label>
      <input id="password" name="password" type="password" required autofocus autocomplete="current-password">
      <div class="actions">
        <button class="deny" type="submit" name="decision" value="deny" formnovalidate>拒否</button>
        <button class="approve" type="submit" name="decision" value="approve">許可する</button>
      </div>
    </form>
  </main>
</body>
</html>`;
}

export function createOAuthRouter(options: {
  config: AppConfig;
  store: OAuthStore;
  jwtService: JwtService;
  logger: Logger;
}): Router {
  const { config, store, jwtService, logger } = options;
  const router = express.Router();
  const isSecureContext = config.publicBaseUrl.startsWith('https://');
  const csrf = new CsrfManager(config.jwtSecret, isSecureContext);

  const registerLimiter = rateLimit({
    windowMs: 60 * 60 * 1000,
    limit: 20,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'too_many_requests', error_description: 'Registration rate limit exceeded' },
  });

  const authorizePostLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 10,
    standardHeaders: true,
    legacyHeaders: false,
    message: 'Too many authorization attempts. Please try again later.',
  });

  const tokenLimiter = rateLimit({
    windowMs: 60 * 1000,
    limit: 30,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'too_many_requests', error_description: 'Token endpoint rate limit exceeded' },
  });

  // RFC 9728: Protected Resource Metadata (root and resource-path suffixed)
  const protectedResourceMetadata = {
    resource: config.mcpResourceUri,
    authorization_servers: [config.publicBaseUrl],
    bearer_methods_supported: ['header'],
    scopes_supported: [SUPPORTED_SCOPE],
  };

  router.get('/.well-known/oauth-protected-resource', (_req: Request, res: Response) => {
    res.setHeader('Cache-Control', 'no-store');
    res.json(protectedResourceMetadata);
  });

  router.get('/.well-known/oauth-protected-resource/mcp', (_req: Request, res: Response) => {
    res.setHeader('Cache-Control', 'no-store');
    res.json(protectedResourceMetadata);
  });

  // RFC 8414: Authorization Server Metadata
  router.get('/.well-known/oauth-authorization-server', (_req: Request, res: Response) => {
    res.setHeader('Cache-Control', 'no-store');
    res.json({
      issuer: config.publicBaseUrl,
      authorization_endpoint: `${config.publicBaseUrl}/authorize`,
      token_endpoint: `${config.publicBaseUrl}/token`,
      registration_endpoint: `${config.publicBaseUrl}/register`,
      revocation_endpoint: `${config.publicBaseUrl}/revoke`,
      response_types_supported: ['code'],
      grant_types_supported: ['authorization_code', 'refresh_token'],
      token_endpoint_auth_methods_supported: ['none', 'client_secret_post'],
      code_challenge_methods_supported: ['S256'],
      scopes_supported: [SUPPORTED_SCOPE],
    });
  });

  // RFC 7591: Dynamic Client Registration
  router.post('/register', registerLimiter, (req: Request, res: Response) => {
    const parsed = registerSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({
        error: 'invalid_client_metadata',
        error_description: 'Invalid client registration payload',
      });
      return;
    }

    const { client_name, redirect_uris, token_endpoint_auth_method } = parsed.data;
    for (const uri of redirect_uris) {
      if (!isValidRedirectUri(uri, config)) {
        res.status(400).json({
          error: 'invalid_redirect_uri',
          error_description: 'One or more redirect_uris are not allowed',
        });
        return;
      }
    }

    const { client, clientSecret } = store.registerClient({
      clientName: client_name,
      redirectUris: redirect_uris,
      tokenEndpointAuthMethod: token_endpoint_auth_method,
    });

    logger.info({ clientId: client.clientId, clientName: client.clientName }, 'OAuth client registered');

    res.setHeader('Cache-Control', 'no-store');
    res.status(201).json({
      client_id: client.clientId,
      ...(clientSecret ? { client_secret: clientSecret } : {}),
      client_name: client.clientName,
      redirect_uris: client.redirectUris,
      token_endpoint_auth_method: client.tokenEndpointAuthMethod,
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      client_id_issued_at: Math.floor(client.createdAt / 1000),
    });
  });

  function validateAuthorizeInput(rawInput: Record<string, unknown>) {
    const parsed = authorizeParamsSchema.safeParse(rawInput);
    if (!parsed.success) {
      return { ok: false as const, error: 'Invalid authorization request parameters (PKCE S256 required)' };
    }

    const data = parsed.data;
    const client = store.getClient(data.client_id);
    if (!client) {
      return { ok: false as const, error: 'Unknown OAuth client_id' };
    }
    if (!client.redirectUris.includes(data.redirect_uri)) {
      return { ok: false as const, error: 'redirect_uri does not match registered client' };
    }

    const requestedResource = data.resource ? normalizeUri(data.resource) : config.mcpResourceUri;
    if (requestedResource !== normalizeUri(config.mcpResourceUri)) {
      return { ok: false as const, error: 'Invalid resource indicator' };
    }

    const requestedScopes = data.scope.split(/\s+/).filter(Boolean);
    const effectiveScope = requestedScopes.length === 0 ? SUPPORTED_SCOPE : requestedScopes.join(' ');
    if (!requestedScopes.every((s) => s === SUPPORTED_SCOPE)) {
      return { ok: false as const, error: `Unsupported scope. Only "${SUPPORTED_SCOPE}" is allowed` };
    }

    return {
      ok: true as const,
      client,
      params: {
        ...data,
        resource: config.mcpResourceUri,
        scope: effectiveScope,
      },
    };
  }

  function sendAuthorizeHtml(
    res: Response,
    statusCode: number,
    html: string,
    nonce: string,
    redirectOrigin: string
  ) {
    // Include the validated redirect_uri origin and https: in form-action so browsers allow multi-hop HTTPS OAuth callback redirects
    res.setHeader(
      'Content-Security-Policy',
      `default-src 'none'; style-src 'nonce-${nonce}'; form-action 'self' ${redirectOrigin} https:; frame-ancestors 'none'; base-uri 'none'`
    );
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Cache-Control', 'no-store');
    res.status(statusCode).type('html').send(html);
  }

  // OAuth 2.1 Authorization Endpoint (GET: render consent/login page)
  router.get('/authorize', (req: Request, res: Response) => {
    const validated = validateAuthorizeInput(req.query as Record<string, unknown>);
    if (!validated.ok) {
      res.setHeader('Cache-Control', 'no-store');
      res.status(400).json({ error: 'invalid_request', error_description: validated.error });
      return;
    }

    const nonce = crypto.randomBytes(16).toString('base64');
    const csrfToken = csrf.issueToken(req, res);
    const redirectOrigin = new URL(validated.params.redirect_uri).origin;

    const html = renderAuthorizePage({
      nonce,
      csrfToken,
      clientName: validated.client.clientName,
      clientId: validated.params.client_id,
      redirectUri: validated.params.redirect_uri,
      codeChallenge: validated.params.code_challenge,
      state: validated.params.state,
      scope: validated.params.scope,
      resource: validated.params.resource,
    });

    sendAuthorizeHtml(res, 200, html, nonce, redirectOrigin);
  });

  // OAuth 2.1 Authorization Endpoint (POST: verify CSRF + admin password, issue code)
  router.post(
    '/authorize',
    authorizePostLimiter,
    express.urlencoded({ extended: false, limit: '16kb' }),
    async (req: Request, res: Response) => {
      const body = (req.body ?? {}) as Record<string, unknown>;

      const csrfResult = csrf.verifyRequest(req, body._csrf);
      if (!csrfResult.ok) {
        logger.warn({ reason: csrfResult.reason }, 'OAuth authorize CSRF validation failed');
        res.setHeader('Cache-Control', 'no-store');
        res.status(403).json({ error: 'invalid_request', error_description: 'CSRF validation failed' });
        return;
      }

      const validated = validateAuthorizeInput(body);
      if (!validated.ok) {
        res.setHeader('Cache-Control', 'no-store');
        res.status(400).json({ error: 'invalid_request', error_description: validated.error });
        return;
      }

      const redirectTarget = new URL(validated.params.redirect_uri);
      const decision = typeof body.decision === 'string' ? body.decision : 'deny';

      if (decision !== 'approve') {
        csrf.clearCookie(res);
        redirectTarget.searchParams.set('error', 'access_denied');
        if (validated.params.state) {
          redirectTarget.searchParams.set('state', validated.params.state);
        }
        res.redirect(302, redirectTarget.toString());
        return;
      }

      const password = typeof body.password === 'string' ? body.password : '';
      const isValidPassword = await verifyPassword(password, config.oauthAdminPasswordHash);

      if (!isValidPassword) {
        logger.warn({ clientId: validated.client.clientId }, 'Failed OAuth admin authentication attempt');
        const nonce = crypto.randomBytes(16).toString('base64');
        const nextCsrf = csrf.issueToken(req, res);
        const html = renderAuthorizePage({
          nonce,
          csrfToken: nextCsrf,
          clientName: validated.client.clientName,
          clientId: validated.params.client_id,
          redirectUri: validated.params.redirect_uri,
          codeChallenge: validated.params.code_challenge,
          state: validated.params.state,
          scope: validated.params.scope,
          resource: validated.params.resource,
          errorMessage: 'パスワードが正しくありません。',
        });
        sendAuthorizeHtml(res, 401, html, nonce, redirectTarget.origin);
        return;
      }

      csrf.clearCookie(res);
      store.touchClient(validated.client.clientId);
      const code = store.createAuthCode({
        clientId: validated.client.clientId,
        redirectUri: validated.params.redirect_uri,
        codeChallenge: validated.params.code_challenge,
        resource: validated.params.resource,
        scope: validated.params.scope,
        ttlSeconds: 60,
      });

      redirectTarget.searchParams.set('code', code);
      if (validated.params.state) {
        redirectTarget.searchParams.set('state', validated.params.state);
      }

      logger.info({ clientId: validated.client.clientId }, 'OAuth authorization code issued');
      res.setHeader('Cache-Control', 'no-store');
      res.redirect(302, redirectTarget.toString());
    }
  );

  // OAuth 2.1 Token Endpoint
  router.post(
    '/token',
    tokenLimiter,
    express.urlencoded({ extended: false, limit: '16kb' }),
    async (req: Request, res: Response) => {
      res.setHeader('Cache-Control', 'no-store');
      res.setHeader('Pragma', 'no-cache');

      const body = (req.body ?? {}) as Record<string, unknown>;
      const grantType = typeof body.grant_type === 'string' ? body.grant_type : '';
      const clientId = typeof body.client_id === 'string' ? body.client_id : '';
      const clientSecret = typeof body.client_secret === 'string' ? body.client_secret : undefined;

      const client = clientId ? store.getClient(clientId) : null;
      if (!client || !store.verifyClientSecret(client, clientSecret)) {
        res.status(401).json({ error: 'invalid_client', error_description: 'Client authentication failed' });
        return;
      }

      if (grantType === 'authorization_code') {
        const code = typeof body.code === 'string' ? body.code : '';
        const redirectUri = typeof body.redirect_uri === 'string' ? body.redirect_uri : '';
        const codeVerifier = typeof body.code_verifier === 'string' ? body.code_verifier : '';
        const resource = typeof body.resource === 'string' ? normalizeUri(body.resource) : undefined;

        if (!code || !redirectUri || !codeVerifier) {
          res.status(400).json({ error: 'invalid_request', error_description: 'Missing required parameters' });
          return;
        }

        const record = store.getAuthCode(code);
        if (!record) {
          res.status(400).json({ error: 'invalid_grant', error_description: 'Invalid authorization code' });
          return;
        }

        if (record.usedAt !== null) {
          // Authorization code replay detected -> revoke entire token family
          store.revokeFamily(record.familyId);
          logger.warn({ clientId: client.clientId }, 'Authorization code reuse detected; token family revoked');
          res.status(400).json({ error: 'invalid_grant', error_description: 'Authorization code already used' });
          return;
        }

        if (Date.now() > record.expiresAt) {
          res.status(400).json({ error: 'invalid_grant', error_description: 'Authorization code expired' });
          return;
        }

        if (record.clientId !== client.clientId || record.redirectUri !== redirectUri) {
          res.status(400).json({ error: 'invalid_grant', error_description: 'Client or redirect_uri mismatch' });
          return;
        }

        if (resource && resource !== normalizeUri(record.resource)) {
          res.status(400).json({ error: 'invalid_target', error_description: 'Resource indicator mismatch' });
          return;
        }

        const expectedChallenge = computePkceS256(codeVerifier);
        const challengeBuf = Buffer.from(record.codeChallenge, 'utf8');
        const computedBuf = Buffer.from(expectedChallenge, 'utf8');
        if (challengeBuf.length !== computedBuf.length || !crypto.timingSafeEqual(challengeBuf, computedBuf)) {
          res.status(400).json({ error: 'invalid_grant', error_description: 'PKCE verification failed' });
          return;
        }

        if (!store.markAuthCodeUsed(record.codeHash)) {
          store.revokeFamily(record.familyId);
          res.status(400).json({ error: 'invalid_grant', error_description: 'Authorization code already used' });
          return;
        }

        const { token: accessToken, expiresIn } = await jwtService.issueAccessToken({
          clientId: client.clientId,
          scope: record.scope,
          resource: record.resource,
        });

        const refreshToken = store.createRefreshToken({
          familyId: record.familyId,
          clientId: client.clientId,
          resource: record.resource,
          scope: record.scope,
        });

        store.touchClient(client.clientId);
        logger.info({ clientId: client.clientId, grantType: 'authorization_code' }, 'OAuth tokens issued');
        res.json({
          access_token: accessToken,
          token_type: 'Bearer',
          expires_in: expiresIn,
          refresh_token: refreshToken,
          scope: record.scope,
        });
        return;
      }

      if (grantType === 'refresh_token') {
        const rawRefreshToken = typeof body.refresh_token === 'string' ? body.refresh_token : '';
        const resource = typeof body.resource === 'string' ? normalizeUri(body.resource) : undefined;
        if (!rawRefreshToken) {
          res.status(400).json({ error: 'invalid_request', error_description: 'Missing refresh_token' });
          return;
        }

        const record = store.getRefreshToken(rawRefreshToken);
        if (!record || record.clientId !== client.clientId) {
          res.status(400).json({ error: 'invalid_grant', error_description: 'Invalid refresh token' });
          return;
        }

        if (record.revokedAt !== null) {
          res.status(400).json({ error: 'invalid_grant', error_description: 'Refresh token revoked' });
          return;
        }

        if (record.usedAt !== null) {
          // Refresh token replay detected -> revoke entire family
          store.revokeFamily(record.familyId);
          logger.warn({ clientId: client.clientId }, 'Refresh token reuse detected; token family revoked');
          res.status(400).json({ error: 'invalid_grant', error_description: 'Refresh token already rotated' });
          return;
        }

        if (Date.now() > record.expiresAt) {
          res.status(400).json({ error: 'invalid_grant', error_description: 'Refresh token expired' });
          return;
        }

        if (resource && resource !== normalizeUri(record.resource)) {
          res.status(400).json({ error: 'invalid_target', error_description: 'Resource indicator mismatch' });
          return;
        }

        if (!store.markRefreshTokenUsed(record.tokenHash)) {
          store.revokeFamily(record.familyId);
          res.status(400).json({ error: 'invalid_grant', error_description: 'Refresh token already rotated' });
          return;
        }

        const { token: accessToken, expiresIn } = await jwtService.issueAccessToken({
          clientId: client.clientId,
          scope: record.scope,
          resource: record.resource,
        });

        const nextRefreshToken = store.createRefreshToken({
          familyId: record.familyId,
          clientId: client.clientId,
          resource: record.resource,
          scope: record.scope,
        });

        store.touchClient(client.clientId);
        res.json({
          access_token: accessToken,
          token_type: 'Bearer',
          expires_in: expiresIn,
          refresh_token: nextRefreshToken,
          scope: record.scope,
        });
        return;
      }

      res.status(400).json({ error: 'unsupported_grant_type', error_description: 'Unsupported grant_type' });
    }
  );

  // RFC 7009: Token Revocation
  router.post(
    '/revoke',
    tokenLimiter,
    express.urlencoded({ extended: false, limit: '16kb' }),
    (req: Request, res: Response) => {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const rawToken = typeof body.token === 'string' ? body.token : '';
      if (rawToken) {
        const record = store.getRefreshToken(rawToken);
        if (record) {
          store.revokeFamily(record.familyId);
          logger.info({ clientId: record.clientId }, 'OAuth refresh token family revoked');
        }
      }
      res.setHeader('Cache-Control', 'no-store');
      res.status(200).json({ revoked: true });
    }
  );

  return router;
}
