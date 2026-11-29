import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import request from 'supertest';
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { createApp } from '../src/app.js';
import type { AppConfig } from '../src/config.js';
import { createLogger } from '../src/logger.js';
import { OAuthStore } from '../src/db/store.js';
import { hashPassword } from '../src/auth/password.js';
import { AccountRegistry } from '../src/imap/registry.js';
import { MailService } from '../src/imap/service.js';
import { AttachmentCache } from '../src/files/cache.js';

function createPkcePair() {
  const verifier = crypto.randomBytes(32).toString('base64url');
  const challenge = crypto.createHash('sha256').update(verifier, 'ascii').digest('base64url');
  return { verifier, challenge };
}

function extractCsrfFromHtml(html: string): string {
  const match = html.match(/name="_csrf"\s+value="([^"]+)"/);
  if (!match?.[1]) {
    throw new Error('CSRF token not found in HTML');
  }
  return match[1];
}

describe('OAuth 2.1 Authorization & Security', () => {
  const adminPassword = 'super-secure-owner-password-123';
  let tmpDir: string;
  let store: OAuthStore;
  let cache: AttachmentCache;
  let config: AppConfig;
  let app: ReturnType<typeof createApp>['app'];

  beforeEach(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'imap-mcp-auth-test-'));
    const passwordHash = await hashPassword(adminPassword);
    config = {
      nodeEnv: 'test',
      publicBaseUrl: 'https://mcp-mail.example.com',
      mcpResourceUri: 'https://mcp-mail.example.com/mcp',
      port: 3000,
      bindHost: '127.0.0.1',
      logLevel: 'silent',
      oauthAdminPasswordHash: passwordHash,
      jwtSecret: crypto.randomBytes(32).toString('hex'),
      allowedRedirectHosts: [],
      allowedCorsOrigins: [],
      sqliteDbPath: ':memory:',
      attachmentCacheDir: path.join(tmpDir, 'attachments'),
      attachmentMaxBytes: 1024 * 1024,
      attachmentCacheMaxBytes: 10 * 1024 * 1024,
      fileTokenTtlSeconds: 600,
      fileTokenMaxDownloads: 3,
      defaultAccountId: 'icloud',
      imapAccounts: [
        {
          id: 'icloud',
          label: 'iCloud',
          host: 'imap.mail.me.com',
          port: 993,
          tlsMode: 'implicit',
          user: 'owner@icloud.com',
          password: 'app-password',
        },
      ],
    };

    const logger = createLogger('silent');
    store = new OAuthStore(':memory:');
    cache = new AttachmentCache({
      cacheDir: config.attachmentCacheDir,
      maxFileBytes: config.attachmentMaxBytes,
      maxTotalBytes: config.attachmentCacheMaxBytes,
      ttlSeconds: config.fileTokenTtlSeconds,
      maxDownloads: config.fileTokenMaxDownloads,
    });
    const registry = new AccountRegistry(config.imapAccounts, config.defaultAccountId);
    const mailService = new MailService({ registry, logger });

    ({ app } = createApp({ config, logger, store, mailService, attachmentCache: cache }));
  });

  afterEach(() => {
    cache.dispose();
    store.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('serves RFC 9728 and RFC 8414 metadata documents', async () => {
    const pr = await request(app).get('/.well-known/oauth-protected-resource');
    expect(pr.status).toBe(200);
    expect(pr.body.resource).toBe('https://mcp-mail.example.com/mcp');
    expect(pr.body.authorization_servers).toEqual(['https://mcp-mail.example.com']);

    const prSub = await request(app).get('/.well-known/oauth-protected-resource/mcp');
    expect(prSub.status).toBe(200);
    expect(prSub.body.resource).toBe('https://mcp-mail.example.com/mcp');

    const asMeta = await request(app).get('/.well-known/oauth-authorization-server');
    expect(asMeta.status).toBe(200);
    expect(asMeta.body.code_challenge_methods_supported).toEqual(['S256']);
    expect(asMeta.body.registration_endpoint).toBe('https://mcp-mail.example.com/register');
  });

  it('returns 401 with WWW-Authenticate on unauthenticated /mcp access', async () => {
    const res = await request(app).post('/mcp').send({ jsonrpc: '2.0', id: 1, method: 'tools/list' });
    expect(res.status).toBe(401);
    expect(res.headers['www-authenticate']).toContain(
      'resource_metadata="https://mcp-mail.example.com/.well-known/oauth-protected-resource"'
    );
  });

  it('rejects bearer token passed in query parameters and alg:none JWTs', async () => {
    const queryRes = await request(app).post('/mcp?access_token=abc').send({});
    expect(queryRes.status).toBe(401);

    // Crafted unsigned JWT with alg: "none"
    const header = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url');
    const payload = Buffer.from(
      JSON.stringify({
        iss: config.publicBaseUrl,
        aud: config.mcpResourceUri,
        sub: 'owner',
        scope: 'mail:read',
        client_id: 'fake',
        exp: Math.floor(Date.now() / 1000) + 3600,
        iat: Math.floor(Date.now() / 1000),
        jti: '1',
      })
    ).toString('base64url');
    const unsignedJwt = `${header}.${payload}.`;

    const res = await request(app)
      .post('/mcp')
      .set('Authorization', `Bearer ${unsignedJwt}`)
      .send({});
    expect(res.status).toBe(401);
  });

  it('completes DCR -> PKCE S256 authorize -> token -> refresh rotation -> replay revocation', async () => {
    // 1. Dynamic Client Registration (also tests XSS escaping of client_name)
    const maliciousClientName = 'Muse <script>alert(1)</script>';
    const regRes = await request(app)
      .post('/register')
      .send({
        client_name: maliciousClientName,
        redirect_uris: ['https://muse.example.com/oauth/callback'],
        token_endpoint_auth_method: 'none',
      });
    expect(regRes.status).toBe(201);
    const clientId = regRes.body.client_id as string;
    expect(clientId).toBeTruthy();

    // Reject javascript: redirect_uri
    const badReg = await request(app)
      .post('/register')
      .send({ redirect_uris: ['javascript:alert(1)'] });
    expect(badReg.status).toBe(400);

    const { verifier, challenge } = createPkcePair();

    // 2. Reject plain PKCE
    const plainRes = await request(app).get('/authorize').query({
      response_type: 'code',
      client_id: clientId,
      redirect_uri: 'https://muse.example.com/oauth/callback',
      code_challenge: challenge,
      code_challenge_method: 'plain',
      resource: config.mcpResourceUri,
    });
    expect(plainRes.status).toBe(400);

    // 3. GET /authorize renders escaped consent page + CSRF cookie + strict CSP
    const authGet = await request(app).get('/authorize').query({
      response_type: 'code',
      client_id: clientId,
      redirect_uri: 'https://muse.example.com/oauth/callback',
      code_challenge: challenge,
      code_challenge_method: 'S256',
      state: 'xyz-state',
      scope: 'mail:read',
      resource: config.mcpResourceUri,
    });
    expect(authGet.status).toBe(200);
    expect(authGet.text).not.toContain('<script>alert(1)</script>');
    expect(authGet.text).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
    expect(authGet.headers['x-frame-options']).toBe('DENY');
    expect(authGet.headers['content-security-policy']).toContain("frame-ancestors 'none'");
    expect(authGet.headers['content-security-policy']).toContain("form-action 'self' https://muse.example.com");

    const csrfToken = extractCsrfFromHtml(authGet.text);
    const cookies = authGet.headers['set-cookie'];
    expect(cookies).toBeDefined();

    // 4. POST /authorize without CSRF fails with 403
    const noCsrfRes = await request(app)
      .post('/authorize')
      .type('form')
      .send({
        response_type: 'code',
        client_id: clientId,
        redirect_uri: 'https://muse.example.com/oauth/callback',
        code_challenge: challenge,
        code_challenge_method: 'S256',
        state: 'xyz-state',
        scope: 'mail:read',
        resource: config.mcpResourceUri,
        password: adminPassword,
        decision: 'approve',
      });
    expect(noCsrfRes.status).toBe(403);

    // 5. POST /authorize with wrong password returns 401
    const wrongPwRes = await request(app)
      .post('/authorize')
      .set('Cookie', cookies)
      .type('form')
      .send({
        _csrf: csrfToken,
        response_type: 'code',
        client_id: clientId,
        redirect_uri: 'https://muse.example.com/oauth/callback',
        code_challenge: challenge,
        code_challenge_method: 'S256',
        state: 'xyz-state',
        scope: 'mail:read',
        resource: config.mcpResourceUri,
        password: 'wrong-password',
        decision: 'approve',
      });
    expect(wrongPwRes.status).toBe(401);

    // Extract refreshed CSRF token and cookie
    const nextCsrf = extractCsrfFromHtml(wrongPwRes.text);
    const nextCookies = wrongPwRes.headers['set-cookie'];

    // 6. POST /authorize with valid password issues authorization code
    const approveRes = await request(app)
      .post('/authorize')
      .set('Cookie', nextCookies)
      .type('form')
      .send({
        _csrf: nextCsrf,
        response_type: 'code',
        client_id: clientId,
        redirect_uri: 'https://muse.example.com/oauth/callback',
        code_challenge: challenge,
        code_challenge_method: 'S256',
        state: 'xyz-state',
        scope: 'mail:read',
        resource: config.mcpResourceUri,
        password: adminPassword,
        decision: 'approve',
      });
    expect(approveRes.status).toBe(302);
    const redirectLocation = new URL(approveRes.headers.location as string);
    expect(redirectLocation.searchParams.get('state')).toBe('xyz-state');
    const code = redirectLocation.searchParams.get('code');
    expect(code).toBeTruthy();

    // 7. Exchange code with wrong PKCE verifier fails
    const badPkce = await request(app).post('/token').type('form').send({
      grant_type: 'authorization_code',
      code,
      client_id: clientId,
      redirect_uri: 'https://muse.example.com/oauth/callback',
      code_verifier: 'wrong-verifier-value',
      resource: config.mcpResourceUri,
    });
    expect(badPkce.status).toBe(400);

    // 8. Exchange code with valid PKCE verifier succeeds
    const tokenRes = await request(app).post('/token').type('form').send({
      grant_type: 'authorization_code',
      code,
      client_id: clientId,
      redirect_uri: 'https://muse.example.com/oauth/callback',
      code_verifier: verifier,
      resource: config.mcpResourceUri,
    });
    expect(tokenRes.status).toBe(200);
    expect(tokenRes.body.token_type).toBe('Bearer');
    expect(tokenRes.body.access_token).toBeTruthy();
    const refresh1 = tokenRes.body.refresh_token as string;
    expect(refresh1).toBeTruthy();

    // 9. Refresh token rotation works
    const rotRes = await request(app).post('/token').type('form').send({
      grant_type: 'refresh_token',
      refresh_token: refresh1,
      client_id: clientId,
      resource: config.mcpResourceUri,
    });
    expect(rotRes.status).toBe(200);
    const refresh2 = rotRes.body.refresh_token as string;
    expect(refresh2).not.toBe(refresh1);

    // 10. Reusing old refresh1 revokes the entire family (including refresh2)
    const replayRes = await request(app).post('/token').type('form').send({
      grant_type: 'refresh_token',
      refresh_token: refresh1,
      client_id: clientId,
    });
    expect(replayRes.status).toBe(400);

    const afterRevokeRes = await request(app).post('/token').type('form').send({
      grant_type: 'refresh_token',
      refresh_token: refresh2,
      client_id: clientId,
    });
    expect(afterRevokeRes.status).toBe(400);
  });
});
