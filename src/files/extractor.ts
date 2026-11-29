import { extractText, getDocumentProxy } from 'unpdf';
import { truncateText } from '../imap/parser.js';

export interface ExtractionResult {
  extracted: boolean;
  text?: string;
  truncated?: boolean;
  reason?: string;
}

const PLAIN_TEXT_MIMES = new Set([
  'text/plain',
  'text/csv',
  'text/markdown',
  'text/tab-separated-values',
  'application/json',
]);

function isPdfBuffer(buf: Buffer): boolean {
  return buf.length >= 5 && buf.subarray(0, 5).toString('ascii') === '%PDF-';
}

export async function extractAttachmentText(options: {
  content: Buffer;
  contentType: string;
  maxChars: number;
}): Promise<ExtractionResult> {
  const mime = options.contentType.split(';')[0]?.trim().toLowerCase() ?? '';

  if (PLAIN_TEXT_MIMES.has(mime)) {
    const rawText = options.content.toString('utf8');
    const result = truncateText(rawText, options.maxChars);
    return {
      extracted: true,
      text: result.text,
      truncated: result.truncated,
    };
  }

  if (mime === 'application/pdf' || isPdfBuffer(options.content)) {
    try {
      const pdf = await getDocumentProxy(new Uint8Array(options.content));
      const { text } = await extractText(pdf, { mergePages: true });
      const trimmed = (text ?? '').trim();
      const result = truncateText(trimmed, options.maxChars);
      return {
        extracted: true,
        text: result.text,
        truncated: result.truncated,
      };
    } catch {
      return {
        extracted: false,
        reason: 'Failed to extract text from PDF document',
      };
    }
  }

  return {
    extracted: false,
    reason: `Text extraction is not supported for MIME type "${mime || 'unknown'}"`,
  };
}
