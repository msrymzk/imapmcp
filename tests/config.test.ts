import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { loadConfig } from '../src/config.js';
import { hashPassword } from '../src/auth/password.js';

describe('loadConfig', () => {
  let validHash = '';
  let tmpDir = '';

  beforeAll(async () => {
    validHash = await hashPassword('correct-horse-battery-staple');
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'imap-mcp-config-test-'));
  });

  afterAll(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  function baseEnv(): NodeJS.ProcessEnv {
    return {
      NODE_ENV: 'test',
      PUBLIC_BASE_URL: 'https://mcp-mail.example.com',
      BIND_HOST: '127.0.0.1',
      OAUTH_ADMIN_PASSWORD_HASH: validHash,
      JWT_SECRET: 'a'.repeat(64),
      IMAP_HOST: 'imap.mail.me.com',
      IMAP_PORT: '993',
      IMAP_TLS_MODE: 'implicit',
      IMAP_USER: 'user@icloud.com',
      IMAP_PASSWORD: 'app-specific-password',
    };
  }

  it('loads single-account configuration from environment variables', () => {
    const cfg = loadConfig(baseEnv());
    expect(cfg.publicBaseUrl).toBe('https://mcp-mail.example.com');
    expect(cfg.mcpResourceUri).toBe('https://mcp-mail.example.com/mcp');
    expect(cfg.imapAccounts).toHaveLength(1);
    expect(cfg.defaultAccountId).toBe('default');
    expect(cfg.imapAccounts[0]?.host).toBe('imap.mail.me.com');

    // Also accepts legacy $-delimited scrypt hash
    const legacyHash = validHash.replaceAll(':', '$');
    const cfgLegacy = loadConfig({ ...baseEnv(), OAUTH_ADMIN_PASSWORD_HASH: legacyHash });
    expect(cfgLegacy.oauthAdminPasswordHash).toBe(legacyHash);
  });

  it('loads multiple accounts from IMAP_ACCOUNTS_FILE and resolves passwordEnv', () => {
    const accountsPath = path.join(tmpDir, 'accounts.json');
    fs.writeFileSync(
      accountsPath,
      JSON.stringify({
        defaultAccount: 'work',
        accounts: [
          {
            id: 'icloud',
            label: 'iCloud Mail',
            host: 'imap.mail.me.com',
            port: 993,
            tlsMode: 'implicit',
            user: 'user@icloud.com',
            passwordEnv: 'IMAP_PASS_ICLOUD',
          },
          {
            id: 'work',
            label: 'Work Mail',
            host: 'imap.work.example.com',
            port: 143,
            tlsMode: 'starttls',
            user: 'me@work.example.com',
            passwordEnv: 'IMAP_PASS_WORK',
          },
        ],
      })
    );

    const env: NodeJS.ProcessEnv = {
      ...baseEnv(),
      IMAP_ACCOUNTS_FILE: accountsPath,
      IMAP_PASS_ICLOUD: 'icloud-secret',
      IMAP_PASS_WORK: 'work-secret',
    };
    delete env.IMAP_HOST;
    delete env.IMAP_USER;
    delete env.IMAP_PASSWORD;

    const cfg = loadConfig(env);
    expect(cfg.imapAccounts).toHaveLength(2);
    expect(cfg.defaultAccountId).toBe('work');
    expect(cfg.imapAccounts[1]?.tlsMode).toBe('starttls');
    expect(cfg.imapAccounts[1]?.password).toBe('work-secret');
  });

  it('fails closed when passwordEnv variable is missing', () => {
    const accountsPath = path.join(tmpDir, 'accounts-missing-pw.json');
    fs.writeFileSync(
      accountsPath,
      JSON.stringify({
        accounts: [
          {
            id: 'icloud',
            label: 'iCloud',
            host: 'imap.mail.me.com',
            port: 993,
            tlsMode: 'implicit',
            user: 'user@icloud.com',
            passwordEnv: 'MISSING_PW_VAR',
          },
        ],
      })
    );

    expect(() =>
      loadConfig({
        ...baseEnv(),
        IMAP_ACCOUNTS_FILE: accountsPath,
      })
    ).toThrow(/MISSING_PW_VAR/);
  });

  it('fails closed when JWT_SECRET is too short or missing', () => {
    expect(() => loadConfig({ ...baseEnv(), JWT_SECRET: 'short' })).toThrow();
  });

  it('rejects 0.0.0.0 bind host in test environment', () => {
    expect(() => loadConfig({ ...baseEnv(), BIND_HOST: '0.0.0.0' })).toThrow(/0\.0\.0\.0/);
  });

  it('rejects non-HTTPS PUBLIC_BASE_URL in production', () => {
    expect(() =>
      loadConfig({
        ...baseEnv(),
        NODE_ENV: 'production',
        PUBLIC_BASE_URL: 'http://mcp-mail.example.com',
      })
    ).toThrow(/https:\/\//);
  });
});
