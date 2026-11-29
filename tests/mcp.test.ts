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
import type { ImapReadOnlyClient } from '../src/imap/client.js';
import { AttachmentCache } from '../src/files/cache.js';

const SAMPLE_RAW_EMAIL = Buffer.from(
  [
    'From: Alice <alice@example.com>',
    'To: Owner <owner@icloud.com>',
    'Subject: Project Update',
    'Date: Sat, 28 Nov 2026 12:00:00 +0900',
    'Message-ID: <msg-101@example.com>',
    'MIME-Version: 1.0',
    'Content-Type: multipart/mixed; boundary="B1"',
    '',
    '--B1',
    'Content-Type: text/plain; charset="utf-8"',
    '',
    'Hello from iCloud Mail!',
    '--B1',
    'Content-Type: text/plain; charset="utf-8"; name="notes.txt"',
    'Content-Disposition: attachment; filename="notes.txt"',
    '',
    'Attachment secret note content',
    '--B1--',
    '',
  ].join('\r\n'),
  'utf8'
);

function parseMcpResponseBody(res: request.Response): unknown {
  if (res.body && Object.keys(res.body).length > 0) {
    return res.body;
  }
  // Streamable HTTP may respond as text/event-stream with data: lines
  const lines = res.text.split('\n');
  for (const line of lines) {
    if (line.startsWith('data: ')) {
      return JSON.parse(line.slice('data: '.length));
    }
  }
  throw new Error(`Unable to parse MCP response: ${res.text}`);
}

describe('MCP Streamable HTTP Endpoint Integration', () => {
  let tmpDir: string;
  let store: OAuthStore;
  let cache: AttachmentCache;
  let accessToken: string;
  let app: ReturnType<typeof createApp>['app'];

  beforeEach(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'imap-mcp-e2e-test-'));
    const passwordHash = await hashPassword('owner-password-999');
    const config: AppConfig = {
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
          label: 'iCloud Mail',
          host: 'imap.mail.me.com',
          port: 993,
          tlsMode: 'implicit',
          user: 'owner@icloud.com',
          password: 'app-password',
        },
        {
          id: 'other',
          label: 'Other Server',
          host: 'imap.other.example.com',
          port: 993,
          tlsMode: 'implicit',
          user: 'owner@other.example.com',
          password: 'other-password',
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

    const mockClient: ImapReadOnlyClient = {
      listMailboxes: async () => [
        { path: 'INBOX', name: 'INBOX', specialUse: '\\Inbox', total: 1, unseen: 1 },
      ],
      listMessages: async () => ({
        total: 1,
        messages: [
          {
            uid: 101,
            messageId: '<msg-101@example.com>',
            subject: 'Project Update',
            from: ['Alice <alice@example.com>'],
            to: ['Owner <owner@icloud.com>'],
            date: '2026-11-28T03:00:00.000Z',
            seen: false,
            flagged: false,
            hasAttachments: true,
          },
        ],
      }),
      searchMessages: async () => ({
        searchMode: 'imap_search',
        matchedCount: 1,
        messages: [
          {
            uid: 101,
            messageId: '<msg-101@example.com>',
            subject: 'Project Update',
            from: ['Alice <alice@example.com>'],
            to: ['Owner <owner@icloud.com>'],
            date: '2026-11-28T03:00:00.000Z',
            seen: false,
            flagged: false,
            hasAttachments: true,
          },
        ],
      }),
      getMessageRaw: async (_mailbox, uid) =>
        uid === 101 ? { uid: 101, seen: false, flagged: false, raw: SAMPLE_RAW_EMAIL } : null,
    };

    const registry = new AccountRegistry(config.imapAccounts, config.defaultAccountId);
    const mailService = new MailService({
      registry,
      logger,
      clientFactory: () => mockClient,
    });

    const created = createApp({ config, logger, store, mailService, attachmentCache: cache });
    app = created.app;

    const issued = await created.jwtService.issueAccessToken({
      clientId: 'test-client',
      scope: 'mail:read',
      resource: config.mcpResourceUri,
    });
    accessToken = issued.token;
  });

  afterEach(() => {
    cache.dispose();
    store.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('rejects disallowed HTTP methods such as PUT with 405', async () => {
    const res = await request(app).put('/mcp').set('Authorization', `Bearer ${accessToken}`).send({});
    expect(res.status).toBe(405);
  });

  it('lists all 6 read-only tools and executes them end-to-end including /files/:token download', async () => {
    const headers = {
      Authorization: `Bearer ${accessToken}`,
      Accept: 'application/json, text/event-stream',
    };

    // tools/list
    const listRes = await request(app)
      .post('/mcp')
      .set(headers)
      .send({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} });
    expect(listRes.status).toBe(200);
    const listRpc = parseMcpResponseBody(listRes) as {
      result: { tools: Array<{ name: string; annotations?: { readOnlyHint?: boolean; destructiveHint?: boolean } }> };
    };
    const toolNames = listRpc.result.tools.map((t) => t.name).sort();
    expect(toolNames).toEqual([
      'get_attachment',
      'get_message',
      'list_accounts',
      'list_mailboxes',
      'list_messages',
      'search_messages',
    ]);
    for (const tool of listRpc.result.tools) {
      expect(tool.annotations?.readOnlyHint).toBe(true);
      expect(tool.annotations?.destructiveHint).toBe(false);
    }

    // list_accounts
    const accRes = await request(app)
      .post('/mcp')
      .set(headers)
      .send({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'list_accounts', arguments: {} } });
    expect(accRes.status).toBe(200);
    const accPayload = JSON.parse(
      (parseMcpResponseBody(accRes) as { result: { content: Array<{ text: string }> } }).result.content[0]!.text
    ) as { defaultAccount: string; accounts: Array<{ id: string }> };
    expect(accPayload.defaultAccount).toBe('icloud');
    expect(accPayload.accounts.map((a) => a.id)).toEqual(['icloud', 'other']);

    // get_message (verifies unseen flag remains false)
    const msgRes = await request(app)
      .post('/mcp')
      .set(headers)
      .send({
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: { name: 'get_message', arguments: { account: 'other', mailbox: 'INBOX', uid: 101 } },
      });
    expect(msgRes.status).toBe(200);
    const msgPayload = JSON.parse(
      (parseMcpResponseBody(msgRes) as { result: { content: Array<{ text: string }> } }).result.content[0]!.text
    ) as { account: string; textBody: string; seen: boolean; attachments: Array<{ attachmentId: string }> };
    expect(msgPayload.account).toBe('other');
    expect(msgPayload.seen).toBe(false);
    expect(msgPayload.textBody).toContain('Hello from iCloud Mail!');
    expect(msgPayload.attachments).toHaveLength(1);

    // get_attachment -> text extraction + temporary download URL
    const attRes = await request(app)
      .post('/mcp')
      .set(headers)
      .send({
        jsonrpc: '2.0',
        id: 4,
        method: 'tools/call',
        params: {
          name: 'get_attachment',
          arguments: { mailbox: 'INBOX', uid: 101, attachmentId: '0', mode: 'auto' },
        },
      });
    expect(attRes.status).toBe(200);
    const attPayload = JSON.parse(
      (parseMcpResponseBody(attRes) as { result: { content: Array<{ text: string }> } }).result.content[0]!.text
    ) as { textExtraction: { extracted: boolean; text: string }; downloadUrl: string };
    expect(attPayload.textExtraction.extracted).toBe(true);
    expect(attPayload.textExtraction.text).toContain('Attachment secret note content');

    const downloadPath = new URL(attPayload.downloadUrl).pathname;
    const dlRes = await request(app).get(downloadPath);
    expect(dlRes.status).toBe(200);
    expect(dlRes.text).toContain('Attachment secret note content');
    expect(dlRes.headers['content-disposition']).toMatch(/^attachment;/);
  });
});
