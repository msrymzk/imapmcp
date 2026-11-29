import type { ImapAccountConfig } from '../config.js';
import type { Logger } from '../logger.js';
import { AccountRegistry, type PublicAccountInfo } from './registry.js';
import {
  ImapFlowReadOnlyClient,
  type ImapReadOnlyClient,
  type MailboxSummary,
  type MessageSummary,
} from './client.js';
import { parseRawEmail, truncateText, type ParsedAttachment } from './parser.js';

export type ImapClientFactory = (account: ImapAccountConfig) => ImapReadOnlyClient;

export interface MessageDetailResult {
  account: string;
  mailbox: string;
  uid: number;
  messageId: string;
  subject: string;
  from: string[];
  to: string[];
  cc: string[];
  date: string | null;
  inReplyTo: string | null;
  seen: boolean;
  flagged: boolean;
  textBody: string;
  truncated: boolean;
  rawHtml?: string | null;
  attachments: Array<{
    attachmentId: string;
    filename: string;
    contentType: string;
    size: number;
    canExtractText: boolean;
  }>;
}

export class MailService {
  private readonly registry: AccountRegistry;
  private readonly clientFactory: ImapClientFactory;
  private readonly clients = new Map<string, ImapReadOnlyClient>();

  constructor(options: {
    registry: AccountRegistry;
    logger: Logger;
    clientFactory?: ImapClientFactory;
  }) {
    this.registry = options.registry;
    this.clientFactory =
      options.clientFactory ?? ((account) => new ImapFlowReadOnlyClient(account, options.logger));
  }

  private getClient(accountId?: string): { account: ImapAccountConfig; client: ImapReadOnlyClient } {
    const account = this.registry.resolve(accountId);
    let client = this.clients.get(account.id);
    if (!client) {
      client = this.clientFactory(account);
      this.clients.set(account.id, client);
    }
    return { account, client };
  }

  public listAccounts(): { defaultAccount: string; accounts: PublicAccountInfo[] } {
    return {
      defaultAccount: this.registry.defaultAccountId,
      accounts: this.registry.listPublicAccounts(),
    };
  }

  public async listMailboxes(accountId?: string): Promise<{ account: string; mailboxes: MailboxSummary[] }> {
    const { account, client } = this.getClient(accountId);
    const mailboxes = await client.listMailboxes();
    return { account: account.id, mailboxes };
  }

  public async listMessages(params: {
    account?: string;
    mailbox: string;
    limit: number;
    offset: number;
    unseenOnly: boolean;
  }): Promise<{
    account: string;
    mailbox: string;
    total: number;
    offset: number;
    limit: number;
    messages: MessageSummary[];
  }> {
    const { account, client } = this.getClient(params.account);
    const result = await client.listMessages({
      mailbox: params.mailbox,
      limit: params.limit,
      offset: params.offset,
      unseenOnly: params.unseenOnly,
    });
    return {
      account: account.id,
      mailbox: params.mailbox,
      total: result.total,
      offset: params.offset,
      limit: params.limit,
      messages: result.messages,
    };
  }

  public async searchMessages(params: {
    account?: string;
    mailbox: string;
    query?: string;
    from?: string;
    to?: string;
    subject?: string;
    since?: string;
    before?: string;
    unseenOnly?: boolean;
    limit: number;
  }): Promise<{
    account: string;
    mailbox: string;
    searchMode: 'imap_search' | 'fallback_recent_scan';
    matchedCount: number;
    messages: MessageSummary[];
  }> {
    const { account, client } = this.getClient(params.account);
    const result = await client.searchMessages({
      mailbox: params.mailbox,
      query: params.query,
      from: params.from,
      to: params.to,
      subject: params.subject,
      since: params.since,
      before: params.before,
      unseenOnly: params.unseenOnly,
      limit: params.limit,
    });
    return {
      account: account.id,
      mailbox: params.mailbox,
      searchMode: result.searchMode,
      matchedCount: result.matchedCount,
      messages: result.messages,
    };
  }

  public async getMessage(params: {
    account?: string;
    mailbox: string;
    uid: number;
    maxBodyChars: number;
    includeRawHtml: boolean;
  }): Promise<MessageDetailResult> {
    const { account, client } = this.getClient(params.account);
    const rawMsg = await client.getMessageRaw(params.mailbox, params.uid);
    if (!rawMsg) {
      throw new Error(`Message UID ${params.uid} not found in mailbox "${params.mailbox}"`);
    }

    const parsed = await parseRawEmail(rawMsg.raw);
    const body = truncateText(parsed.textBody, params.maxBodyChars);

    return {
      account: account.id,
      mailbox: params.mailbox,
      uid: rawMsg.uid,
      messageId: parsed.messageId,
      subject: parsed.subject,
      from: parsed.from,
      to: parsed.to,
      cc: parsed.cc,
      date: parsed.date,
      inReplyTo: parsed.inReplyTo,
      seen: rawMsg.seen,
      flagged: rawMsg.flagged,
      textBody: body.text,
      truncated: body.truncated,
      ...(params.includeRawHtml
        ? { rawHtml: parsed.htmlBody ? truncateText(parsed.htmlBody, params.maxBodyChars).text : null }
        : {}),
      attachments: parsed.attachments.map((att) => ({
        attachmentId: att.attachmentId,
        filename: att.filename,
        contentType: att.contentType,
        size: att.size,
        canExtractText: att.canExtractText,
      })),
    };
  }

  public async getAttachment(params: {
    account?: string;
    mailbox: string;
    uid: number;
    attachmentId: string;
  }): Promise<{ account: string; attachment: ParsedAttachment }> {
    const { account, client } = this.getClient(params.account);
    const rawMsg = await client.getMessageRaw(params.mailbox, params.uid);
    if (!rawMsg) {
      throw new Error(`Message UID ${params.uid} not found in mailbox "${params.mailbox}"`);
    }

    const parsed = await parseRawEmail(rawMsg.raw);
    const attachment = parsed.attachments.find((att) => att.attachmentId === params.attachmentId);
    if (!attachment) {
      throw new Error(`Attachment "${params.attachmentId}" not found on message UID ${params.uid}`);
    }

    return { account: account.id, attachment };
  }
}
