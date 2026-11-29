import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';

export interface OAuthClientRecord {
  clientId: string;
  clientName: string;
  redirectUris: string[];
  tokenEndpointAuthMethod: 'none' | 'client_secret_post';
  clientSecretHash: string | null;
  createdAt: number;
  lastUsedAt: number;
}

export interface AuthCodeRecord {
  codeHash: string;
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  resource: string;
  scope: string;
  familyId: string;
  expiresAt: number;
  usedAt: number | null;
}

export interface RefreshTokenRecord {
  tokenHash: string;
  familyId: string;
  clientId: string;
  resource: string;
  scope: string;
  expiresAt: number;
  usedAt: number | null;
  revokedAt: number | null;
  createdAt: number;
}

export function sha256Hex(value: string): string {
  return crypto.createHash('sha256').update(value, 'utf8').digest('hex');
}

const MAX_REGISTERED_CLIENTS = 50;

export class OAuthStore {
  private readonly db: DatabaseSync;

  constructor(dbPath: string) {
    if (dbPath !== ':memory:') {
      const dir = path.dirname(dbPath);
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    }

    this.db = new DatabaseSync(dbPath);
    this.db.exec('PRAGMA journal_mode = WAL;');
    this.db.exec('PRAGMA foreign_keys = ON;');
    this.initSchema();

    if (dbPath !== ':memory:' && fs.existsSync(dbPath)) {
      try {
        fs.chmodSync(dbPath, 0o600);
      } catch {
        // Ignore chmod errors on filesystems that do not support POSIX permissions
      }
    }
  }

  private initSchema(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS oauth_clients (
        client_id TEXT PRIMARY KEY,
        client_name TEXT NOT NULL,
        redirect_uris TEXT NOT NULL,
        token_endpoint_auth_method TEXT NOT NULL,
        client_secret_hash TEXT,
        created_at INTEGER NOT NULL,
        last_used_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS oauth_auth_codes (
        code_hash TEXT PRIMARY KEY,
        client_id TEXT NOT NULL,
        redirect_uri TEXT NOT NULL,
        code_challenge TEXT NOT NULL,
        resource TEXT NOT NULL,
        scope TEXT NOT NULL,
        family_id TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        used_at INTEGER,
        FOREIGN KEY (client_id) REFERENCES oauth_clients(client_id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS oauth_refresh_tokens (
        token_hash TEXT PRIMARY KEY,
        family_id TEXT NOT NULL,
        client_id TEXT NOT NULL,
        resource TEXT NOT NULL,
        scope TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        used_at INTEGER,
        revoked_at INTEGER,
        created_at INTEGER NOT NULL,
        FOREIGN KEY (client_id) REFERENCES oauth_clients(client_id) ON DELETE CASCADE
      );

      CREATE INDEX IF NOT EXISTS idx_refresh_family ON oauth_refresh_tokens(family_id);
      CREATE INDEX IF NOT EXISTS idx_refresh_expires ON oauth_refresh_tokens(expires_at);
      CREATE INDEX IF NOT EXISTS idx_auth_codes_expires ON oauth_auth_codes(expires_at);
    `);
  }

  public registerClient(input: {
    clientName: string;
    redirectUris: string[];
    tokenEndpointAuthMethod: 'none' | 'client_secret_post';
  }): { client: OAuthClientRecord; clientSecret?: string } {
    const now = Date.now();

    const countRow = this.db.prepare('SELECT COUNT(*) as cnt FROM oauth_clients').get() as { cnt: number };
    if (countRow.cnt >= MAX_REGISTERED_CLIENTS) {
      // Evict the oldest least-recently-used client to avoid unbounded growth
      this.db
        .prepare(
          'DELETE FROM oauth_clients WHERE client_id IN (SELECT client_id FROM oauth_clients ORDER BY last_used_at ASC LIMIT 1)'
        )
        .run();
    }

    const clientId = `mcp_${crypto.randomBytes(16).toString('base64url')}`;
    let clientSecret: string | undefined;
    let clientSecretHash: string | null = null;

    if (input.tokenEndpointAuthMethod === 'client_secret_post') {
      clientSecret = crypto.randomBytes(32).toString('base64url');
      clientSecretHash = sha256Hex(clientSecret);
    }

    this.db
      .prepare(
        `INSERT INTO oauth_clients
         (client_id, client_name, redirect_uris, token_endpoint_auth_method, client_secret_hash, created_at, last_used_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        clientId,
        input.clientName,
        JSON.stringify(input.redirectUris),
        input.tokenEndpointAuthMethod,
        clientSecretHash,
        now,
        now
      );

    const client: OAuthClientRecord = {
      clientId,
      clientName: input.clientName,
      redirectUris: input.redirectUris,
      tokenEndpointAuthMethod: input.tokenEndpointAuthMethod,
      clientSecretHash,
      createdAt: now,
      lastUsedAt: now,
    };

    return clientSecret ? { client, clientSecret } : { client };
  }

  public getClient(clientId: string): OAuthClientRecord | null {
    const row = this.db
      .prepare(
        `SELECT client_id, client_name, redirect_uris, token_endpoint_auth_method, client_secret_hash, created_at, last_used_at
         FROM oauth_clients WHERE client_id = ?`
      )
      .get(clientId) as
      | {
          client_id: string;
          client_name: string;
          redirect_uris: string;
          token_endpoint_auth_method: 'none' | 'client_secret_post';
          client_secret_hash: string | null;
          created_at: number;
          last_used_at: number;
        }
      | undefined;

    if (!row) return null;
    return {
      clientId: row.client_id,
      clientName: row.client_name,
      redirectUris: JSON.parse(row.redirect_uris) as string[],
      tokenEndpointAuthMethod: row.token_endpoint_auth_method,
      clientSecretHash: row.client_secret_hash,
      createdAt: row.created_at,
      lastUsedAt: row.last_used_at,
    };
  }

  public touchClient(clientId: string): void {
    this.db.prepare('UPDATE oauth_clients SET last_used_at = ? WHERE client_id = ?').run(Date.now(), clientId);
  }

  public verifyClientSecret(client: OAuthClientRecord, presentedSecret: string | undefined): boolean {
    if (client.tokenEndpointAuthMethod === 'none') {
      return true;
    }
    if (!presentedSecret || !client.clientSecretHash) {
      return false;
    }
    const presentedHash = Buffer.from(sha256Hex(presentedSecret), 'hex');
    const storedHash = Buffer.from(client.clientSecretHash, 'hex');
    if (presentedHash.length !== storedHash.length) return false;
    return crypto.timingSafeEqual(presentedHash, storedHash);
  }

  public createAuthCode(input: {
    clientId: string;
    redirectUri: string;
    codeChallenge: string;
    resource: string;
    scope: string;
    ttlSeconds?: number;
  }): string {
    const rawCode = crypto.randomBytes(32).toString('base64url');
    const codeHash = sha256Hex(rawCode);
    const familyId = crypto.randomUUID();
    const expiresAt = Date.now() + (input.ttlSeconds ?? 60) * 1000;

    this.db
      .prepare(
        `INSERT INTO oauth_auth_codes
         (code_hash, client_id, redirect_uri, code_challenge, resource, scope, family_id, expires_at, used_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)`
      )
      .run(
        codeHash,
        input.clientId,
        input.redirectUri,
        input.codeChallenge,
        input.resource,
        input.scope,
        familyId,
        expiresAt
      );

    return rawCode;
  }

  public getAuthCode(rawCode: string): AuthCodeRecord | null {
    const codeHash = sha256Hex(rawCode);
    const row = this.db
      .prepare(
        `SELECT code_hash, client_id, redirect_uri, code_challenge, resource, scope, family_id, expires_at, used_at
         FROM oauth_auth_codes WHERE code_hash = ?`
      )
      .get(codeHash) as
      | {
          code_hash: string;
          client_id: string;
          redirect_uri: string;
          code_challenge: string;
          resource: string;
          scope: string;
          family_id: string;
          expires_at: number;
          used_at: number | null;
        }
      | undefined;

    if (!row) return null;
    return {
      codeHash: row.code_hash,
      clientId: row.client_id,
      redirectUri: row.redirect_uri,
      codeChallenge: row.code_challenge,
      resource: row.resource,
      scope: row.scope,
      familyId: row.family_id,
      expiresAt: row.expires_at,
      usedAt: row.used_at,
    };
  }

  public markAuthCodeUsed(codeHash: string): boolean {
    const result = this.db
      .prepare('UPDATE oauth_auth_codes SET used_at = ? WHERE code_hash = ? AND used_at IS NULL')
      .run(Date.now(), codeHash);
    return Number(result.changes) === 1;
  }

  public createRefreshToken(input: {
    familyId: string;
    clientId: string;
    resource: string;
    scope: string;
    ttlSeconds?: number;
  }): string {
    const rawToken = crypto.randomBytes(32).toString('base64url');
    const tokenHash = sha256Hex(rawToken);
    const now = Date.now();
    const expiresAt = now + (input.ttlSeconds ?? 30 * 24 * 60 * 60) * 1000;

    this.db
      .prepare(
        `INSERT INTO oauth_refresh_tokens
         (token_hash, family_id, client_id, resource, scope, expires_at, used_at, revoked_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, ?)`
      )
      .run(tokenHash, input.familyId, input.clientId, input.resource, input.scope, expiresAt, now);

    return rawToken;
  }

  public getRefreshToken(rawToken: string): RefreshTokenRecord | null {
    const tokenHash = sha256Hex(rawToken);
    const row = this.db
      .prepare(
        `SELECT token_hash, family_id, client_id, resource, scope, expires_at, used_at, revoked_at, created_at
         FROM oauth_refresh_tokens WHERE token_hash = ?`
      )
      .get(tokenHash) as
      | {
          token_hash: string;
          family_id: string;
          client_id: string;
          resource: string;
          scope: string;
          expires_at: number;
          used_at: number | null;
          revoked_at: number | null;
          created_at: number;
        }
      | undefined;

    if (!row) return null;
    return {
      tokenHash: row.token_hash,
      familyId: row.family_id,
      clientId: row.client_id,
      resource: row.resource,
      scope: row.scope,
      expiresAt: row.expires_at,
      usedAt: row.used_at,
      revokedAt: row.revoked_at,
      createdAt: row.created_at,
    };
  }

  public markRefreshTokenUsed(tokenHash: string): boolean {
    const result = this.db
      .prepare(
        'UPDATE oauth_refresh_tokens SET used_at = ? WHERE token_hash = ? AND used_at IS NULL AND revoked_at IS NULL'
      )
      .run(Date.now(), tokenHash);
    return Number(result.changes) === 1;
  }

  public revokeFamily(familyId: string): void {
    this.db
      .prepare('UPDATE oauth_refresh_tokens SET revoked_at = COALESCE(revoked_at, ?) WHERE family_id = ?')
      .run(Date.now(), familyId);
  }

  public cleanupExpired(): void {
    const now = Date.now();
    // Keep used auth codes briefly for replay detection (10 minutes after expiry)
    this.db.prepare('DELETE FROM oauth_auth_codes WHERE expires_at < ?').run(now - 10 * 60 * 1000);
    this.db.prepare('DELETE FROM oauth_refresh_tokens WHERE expires_at < ?').run(now - 24 * 60 * 60 * 1000);
  }

  public close(): void {
    this.db.close();
  }
}
