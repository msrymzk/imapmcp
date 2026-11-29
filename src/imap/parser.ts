import { simpleParser, type AddressObject } from 'mailparser';
import { convert as htmlToText } from 'html-to-text';

export interface ParsedAttachment {
  attachmentId: string;
  filename: string;
  contentType: string;
  size: number;
  content: Buffer;
  canExtractText: boolean;
}

export interface ParsedMessage {
  messageId: string;
  subject: string;
  from: string[];
  to: string[];
  cc: string[];
  date: string | null;
  inReplyTo: string | null;
  textBody: string;
  htmlBody: string | null;
  attachments: ParsedAttachment[];
}

const EXTRACTABLE_MIME_TYPES = new Set([
  'text/plain',
  'text/csv',
  'text/markdown',
  'text/tab-separated-values',
  'application/json',
  'application/pdf',
]);

export function canExtractTextFromMime(contentType: string): boolean {
  const normalized = contentType.split(';')[0]?.trim().toLowerCase() ?? '';
  return EXTRACTABLE_MIME_TYPES.has(normalized);
}

function extractAddressList(addr: AddressObject | AddressObject[] | undefined): string[] {
  if (!addr) return [];
  const items = Array.isArray(addr) ? addr : [addr];
  const result: string[] = [];
  for (const obj of items) {
    for (const entry of obj.value) {
      if (entry.name && entry.address) {
        result.push(`${entry.name} <${entry.address}>`);
      } else if (entry.address) {
        result.push(entry.address);
      } else if (entry.name) {
        result.push(entry.name);
      }
    }
  }
  return result;
}

export function truncateText(text: string, maxChars: number): { text: string; truncated: boolean } {
  if (text.length <= maxChars) {
    return { text, truncated: false };
  }
  return {
    text: `${text.slice(0, maxChars)}\n...[truncated]`,
    truncated: true,
  };
}

export async function parseRawEmail(raw: Buffer): Promise<ParsedMessage> {
  const parsed = await simpleParser(raw);

  const rawHtml = typeof parsed.html === 'string' ? parsed.html : null;
  let textBody = typeof parsed.text === 'string' ? parsed.text.trim() : '';

  if (!textBody && rawHtml) {
    textBody = htmlToText(rawHtml, {
      wordwrap: false,
      selectors: [
        { selector: 'script', format: 'skip' },
        { selector: 'style', format: 'skip' },
        { selector: 'img', format: 'skip' },
      ],
    }).trim();
  }

  const attachments: ParsedAttachment[] = (parsed.attachments ?? []).map((att, index) => {
    const contentType = att.contentType || 'application/octet-stream';
    const content = Buffer.isBuffer(att.content) ? att.content : Buffer.from(att.content);
    return {
      attachmentId: String(index),
      filename: att.filename || `attachment-${index}.bin`,
      contentType,
      size: att.size ?? content.length,
      content,
      canExtractText: canExtractTextFromMime(contentType),
    };
  });

  return {
    messageId: parsed.messageId ?? '',
    subject: parsed.subject ?? '(no subject)',
    from: extractAddressList(parsed.from),
    to: extractAddressList(parsed.to),
    cc: extractAddressList(parsed.cc),
    date: parsed.date ? parsed.date.toISOString() : null,
    inReplyTo: typeof parsed.inReplyTo === 'string' ? parsed.inReplyTo : null,
    textBody,
    htmlBody: rawHtml,
    attachments,
  };
}
