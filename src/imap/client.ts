import { ImapFlow, type FetchMessageObject, type MessageAddressObject, type SearchObject } from 'imapflow';
import type { ImapAccountConfig } from '../config.js';
import type { Logger } from '../logger.js';

export interface MailboxSummary {
  path: string;
  name: string;
  specialUse: string | null;
  total: number;
  unseen: number;
}

export interface MessageSummary {
  uid: number;
  messageId: string;
  subject: string;
  from: string[];
  to: string[];
  date: string | null;
  seen: boolean;
  flagged: boolean;
  hasAttachments: boolean;
}

export interface ListMessagesParams {
  mailbox: string;
  limit: number;
  offset: number;
  unseenOnly: boolean;
}

export interface ListMessagesResult {
  total: number;
  messages: MessageSummary[];
}

export interface SearchMessagesParams {
  mailbox: string;
  query?: string;
  from?: string;
  to?: string;
  subject?: string;
  since?: string;
  before?: string;
  unseenOnly?: boolean;
  limit: number;
}

export interface SearchMessagesResult {
  searchMode: 'imap_search' | 'fallback_recent_scan';
  matchedCount: number;
  messages: MessageSummary[];
}

export interface RawMessageResult {
  uid: number;
  seen: boolean;
  flagged: boolean;
  raw: Buffer;
}

export interface ImapReadOnlyClient {
  listMailboxes(): Promise<MailboxSummary[]>;
  listMessages(params: ListMessagesParams): Promise<ListMessagesResult>;
  searchMessages(params: SearchMessagesParams): Promise<SearchMessagesResult>;
  getMessageRaw(mailbox: string, uid: number): Promise<RawMessageResult | null>;
}

function formatAddresses(list?: MessageAddressObject[]): string[] {
  if (!list || list.length === 0) return [];
  return list
    .map((entry) => {
      if (entry.name && entry.address) return `${entry.name} <${entry.address}>`;
      return entry.address || entry.name || '';
    })
    .filter(Boolean);
}

function bodyStructureHasAttachment(node: unknown): boolean {
  if (!node || typeof node !== 'object') return false;
  const record = node as {
    disposition?: string;
    childNodes?: unknown[];
  };
  if (typeof record.disposition === 'string' && record.disposition.toLowerCase() === 'attachment') {
    return true;
  }
  if (Array.isArray(record.childNodes)) {
    return record.childNodes.some((child) => bodyStructureHasAttachment(child));
  }
  return false;
}

function mapFetchedSummary(msg: FetchMessageObject): MessageSummary {
  const flags = msg.flags ?? new Set<string>();
  const envelope = msg.envelope;
  return {
    uid: msg.uid,
    messageId: envelope?.messageId ?? '',
    subject: envelope?.subject ?? '(no subject)',
    from: formatAddresses(envelope?.from),
    to: formatAddresses(envelope?.to),
    date: envelope?.date ? new Date(envelope.date).toISOString() : null,
    seen: flags.has('\\Seen'),
    flagged: flags.has('\\Flagged'),
    hasAttachments: bodyStructureHasAttachment(msg.bodyStructure),
  };
}

function hasNonAscii(value: string | undefined): boolean {
  if (!value) return false;
  return /[^\x00-\x7F]/.test(value);
}

function parseIsoDate(dateStr: string): Date {
  const [y, m, d] = dateStr.split('-').map((n) => Number.parseInt(n, 10));
  return new Date(Date.UTC(y!, m! - 1, d!));
}

export class ImapFlowReadOnlyClient implements ImapReadOnlyClient {
  private readonly account: ImapAccountConfig;
  private readonly logger: Logger;
  private queue: Promise<unknown> = Promise.resolve();

  constructor(account: ImapAccountConfig, logger: Logger) {
    this.account = account;
    this.logger = logger;
  }

  private enqueue<T>(operation: () => Promise<T>): Promise<T> {
    const run = this.queue.then(operation, operation);
    this.queue = run.then(
      () => undefined,
      () => undefined
    );
    return run;
  }

  private async withConnection<T>(fn: (client: ImapFlow) => Promise<T>): Promise<T> {
    return this.enqueue(async () => {
      const client = new ImapFlow({
        host: this.account.host,
        port: this.account.port,
        secure: this.account.tlsMode === 'implicit',
        doSTARTTLS: this.account.tlsMode === 'starttls' ? true : undefined,
        tls: {
          minVersion: 'TLSv1.2',
          rejectUnauthorized: true,
        },
        auth: {
          user: this.account.user,
          pass: this.account.password,
        },
        logger: false,
        connectionTimeout: 10_000,
        greetingTimeout: 10_000,
        socketTimeout: 20_000,
      });

      await client.connect();
      try {
        return await fn(client);
      } finally {
        try {
          await client.logout();
        } catch {
          client.close();
        }
      }
    });
  }

  public async listMailboxes(): Promise<MailboxSummary[]> {
    return this.withConnection(async (client) => {
      const boxes = await client.list({ statusQuery: { messages: true, unseen: true } });
      return boxes.map((box) => ({
        path: box.path,
        name: box.name,
        specialUse: box.specialUse ?? null,
        total: box.status?.messages ?? 0,
        unseen: box.status?.unseen ?? 0,
      }));
    });
  }

  public async listMessages(params: ListMessagesParams): Promise<ListMessagesResult> {
    return this.withConnection(async (client) => {
      // Always acquire mailbox lock in strictly read-only mode (IMAP EXAMINE)
      const lock = await client.getMailboxLock(params.mailbox, { readOnly: true });
      try {
        const searchCriteria: SearchObject = params.unseenOnly ? { seen: false } : { all: true };
        const matchedUids = await client.search(searchCriteria, { uid: true });
        if (!Array.isArray(matchedUids) || matchedUids.length === 0) {
          return { total: 0, messages: [] };
        }

        // Newest UIDs first
        const descending = [...matchedUids].sort((a, b) => b - a);
        const pageUids = descending.slice(params.offset, params.offset + params.limit);
        if (pageUids.length === 0) {
          return { total: descending.length, messages: [] };
        }

        const fetched: MessageSummary[] = [];
        for await (const msg of client.fetch(
          pageUids,
          { uid: true, envelope: true, flags: true, bodyStructure: true },
          { uid: true }
        )) {
          fetched.push(mapFetchedSummary(msg));
        }

        fetched.sort((a, b) => b.uid - a.uid);
        return { total: descending.length, messages: fetched };
      } finally {
        lock.release();
      }
    });
  }

  public async searchMessages(params: SearchMessagesParams): Promise<SearchMessagesResult> {
    return this.withConnection(async (client) => {
      const lock = await client.getMailboxLock(params.mailbox, { readOnly: true });
      try {
        const criteria: SearchObject = {};
        if (params.from) criteria.from = params.from;
        if (params.to) criteria.to = params.to;
        if (params.subject) criteria.subject = params.subject;
        if (params.query) criteria.body = params.query;
        if (params.since) criteria.since = parseIsoDate(params.since);
        if (params.before) criteria.before = parseIsoDate(params.before);
        if (params.unseenOnly) criteria.seen = false;

        const hasCriteria = Object.keys(criteria).length > 0;
        const usesNonAscii =
          hasNonAscii(params.query) ||
          hasNonAscii(params.from) ||
          hasNonAscii(params.to) ||
          hasNonAscii(params.subject);

        try {
          const searchTarget: SearchObject = hasCriteria ? criteria : { all: true };
          const uids = await client.search(searchTarget, { uid: true });

          // If query was given and IMAP body search returned empty with non-ASCII text, fall back to recent scan
          if (Array.isArray(uids) && (uids.length > 0 || !usesNonAscii)) {
            const descending = [...uids].sort((a, b) => b - a);
            const selected = descending.slice(0, params.limit);
            const messages: MessageSummary[] = [];

            if (selected.length > 0) {
              for await (const msg of client.fetch(
                selected,
                { uid: true, envelope: true, flags: true, bodyStructure: true },
                { uid: true }
              )) {
                messages.push(mapFetchedSummary(msg));
              }
              messages.sort((a, b) => b.uid - a.uid);
            }

            return {
              searchMode: 'imap_search',
              matchedCount: descending.length,
              messages,
            };
          }
        } catch (err) {
          this.logger.warn(
            { accountId: this.account.id, mailbox: params.mailbox, err: err instanceof Error ? err.message : 'search error' },
            'IMAP SEARCH failed; falling back to recent message scan'
          );
        }

        // Fallback: scan up to 200 most recent messages in read-only mode
        const baseCriteria: SearchObject = {};
        if (params.since) baseCriteria.since = parseIsoDate(params.since);
        if (params.before) baseCriteria.before = parseIsoDate(params.before);
        if (params.unseenOnly) baseCriteria.seen = false;

        const allUids = await client.search(
          Object.keys(baseCriteria).length > 0 ? baseCriteria : { all: true },
          { uid: true }
        );
        if (!Array.isArray(allUids) || allUids.length === 0) {
          return { searchMode: 'fallback_recent_scan', matchedCount: 0, messages: [] };
        }

        const recentUids = [...allUids].sort((a, b) => b - a).slice(0, 200);
        const candidates: MessageSummary[] = [];

        for await (const msg of client.fetch(
          recentUids,
          { uid: true, envelope: true, flags: true, bodyStructure: true },
          { uid: true }
        )) {
          candidates.push(mapFetchedSummary(msg));
        }

        const q = params.query?.toLowerCase();
        const fromQ = params.from?.toLowerCase();
        const toQ = params.to?.toLowerCase();
        const subjectQ = params.subject?.toLowerCase();

        const filtered = candidates
          .filter((m) => {
            if (fromQ && !m.from.some((a) => a.toLowerCase().includes(fromQ))) return false;
            if (toQ && !m.to.some((a) => a.toLowerCase().includes(toQ))) return false;
            if (subjectQ && !m.subject.toLowerCase().includes(subjectQ)) return false;
            if (q) {
              const haystack = `${m.subject} ${m.from.join(' ')} ${m.to.join(' ')}`.toLowerCase();
              if (!haystack.includes(q)) return false;
            }
            return true;
          })
          .sort((a, b) => b.uid - a.uid);

        return {
          searchMode: 'fallback_recent_scan',
          matchedCount: filtered.length,
          messages: filtered.slice(0, params.limit),
        };
      } finally {
        lock.release();
      }
    });
  }

  public async getMessageRaw(mailbox: string, uid: number): Promise<RawMessageResult | null> {
    return this.withConnection(async (client) => {
      // Strictly read-only lock guarantees \Seen flag is never modified when reading source
      const lock = await client.getMailboxLock(mailbox, { readOnly: true });
      try {
        const fetched = await client.fetchOne(
          String(uid),
          { uid: true, flags: true, source: true },
          { uid: true }
        );

        if (!fetched || !fetched.source) {
          return null;
        }

        const flags = fetched.flags ?? new Set<string>();
        return {
          uid: fetched.uid,
          seen: flags.has('\\Seen'),
          flagged: flags.has('\\Flagged'),
          raw: Buffer.isBuffer(fetched.source) ? fetched.source : Buffer.from(fetched.source),
        };
      } finally {
        lock.release();
      }
    });
  }
}
