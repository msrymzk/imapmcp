import { describe, it, expect, vi } from 'vitest';
import { AccountRegistry } from '../src/imap/registry.js';
import { parseRawEmail } from '../src/imap/parser.js';
import { MailService } from '../src/imap/service.js';
import type { ImapReadOnlyClient } from '../src/imap/client.js';
import { createLogger } from '../src/logger.js';

describe('AccountRegistry & MailService', () => {
  const accounts = [
    {
      id: 'icloud',
      label: 'iCloud Mail',
      host: 'imap.mail.me.com',
      port: 993,
      tlsMode: 'implicit' as const,
      user: 'alice@icloud.com',
      password: 'super-secret-icloud-password',
    },
    {
      id: 'work',
      label: 'Work IMAP',
      host: 'imap.work.example.com',
      port: 993,
      tlsMode: 'implicit' as const,
      user: 'alice@work.example.com',
      password: 'super-secret-work-password',
    },
  ];

  it('lists public accounts without exposing passwords or usernames', () => {
    const registry = new AccountRegistry(accounts, 'icloud');
    const pub = registry.listPublicAccounts();
    expect(pub).toHaveLength(2);
    expect(JSON.stringify(pub)).not.toContain('super-secret');
    expect(JSON.stringify(pub)).not.toContain('alice@');
    expect(pub.find((a) => a.id === 'icloud')?.isDefault).toBe(true);
    expect(pub.find((a) => a.id === 'work')?.isDefault).toBe(false);
  });

  it('resolves default and explicit accounts and rejects unknown account ids', () => {
    const registry = new AccountRegistry(accounts, 'icloud');
    expect(registry.resolve().id).toBe('icloud');
    expect(registry.resolve('work').id).toBe('work');
    expect(() => registry.resolve('evil.com:993')).toThrow(/Unknown IMAP account/);
  });

  it('routes requests to the proper account client independently', async () => {
    const registry = new AccountRegistry(accounts, 'icloud');
    const logger = createLogger('silent');

    const mockClients: Record<string, ImapReadOnlyClient> = {
      icloud: {
        listMailboxes: vi.fn(async () => [{ path: 'INBOX', name: 'INBOX', specialUse: '\\Inbox', total: 5, unseen: 1 }]),
        listMessages: vi.fn(async () => ({ total: 0, messages: [] })),
        searchMessages: vi.fn(async () => ({ searchMode: 'imap_search', matchedCount: 0, messages: [] })),
        getMessageRaw: vi.fn(async () => null),
      },
      work: {
        listMailboxes: vi.fn(async () => [{ path: 'INBOX', name: 'INBOX', specialUse: '\\Inbox', total: 42, unseen: 7 }]),
        listMessages: vi.fn(async () => ({ total: 0, messages: [] })),
        searchMessages: vi.fn(async () => ({ searchMode: 'imap_search', matchedCount: 0, messages: [] })),
        getMessageRaw: vi.fn(async () => null),
      },
    };

    const service = new MailService({
      registry,
      logger,
      clientFactory: (acc) => mockClients[acc.id]!,
    });

    const icloudBoxes = await service.listMailboxes();
    expect(icloudBoxes.account).toBe('icloud');
    expect(icloudBoxes.mailboxes[0]?.total).toBe(5);

    const workBoxes = await service.listMailboxes('work');
    expect(workBoxes.account).toBe('work');
    expect(workBoxes.mailboxes[0]?.total).toBe(42);
  });

  it('parses HTML-only email safely by stripping scripts and extracts attachments', async () => {
    const rawEmail = [
      'From: Sender <sender@example.com>',
      'To: Receiver <receiver@icloud.com>',
      'Subject: =?UTF-8?B?44OG44K544OI5Lu25ZCN?=',
      'Date: Sat, 28 Nov 2026 10:00:00 +0900',
      'Message-ID: <test-1@example.com>',
      'MIME-Version: 1.0',
      'Content-Type: multipart/mixed; boundary="BOUNDARY"',
      '',
      '--BOUNDARY',
      'Content-Type: text/html; charset="utf-8"',
      '',
      '<html><body><script>alert("xss")</script><p>こんにちは、本文です。</p></body></html>',
      '--BOUNDARY',
      'Content-Type: text/plain; charset="utf-8"; name="memo.txt"',
      'Content-Disposition: attachment; filename="memo.txt"',
      '',
      '添付ファイルのテキスト内容',
      '--BOUNDARY--',
      '',
    ].join('\r\n');

    const parsed = await parseRawEmail(Buffer.from(rawEmail, 'utf8'));
    expect(parsed.subject).toBe('テスト件名');
    expect(parsed.textBody).toContain('こんにちは、本文です。');
    expect(parsed.textBody).not.toContain('alert("xss")');
    expect(parsed.attachments).toHaveLength(1);
    expect(parsed.attachments[0]?.filename).toBe('memo.txt');
    expect(parsed.attachments[0]?.canExtractText).toBe(true);
  });
});
