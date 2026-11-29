import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

export interface CachedFileMetadata {
  token: string;
  storageFilename: string;
  safeFilename: string;
  contentType: string;
  size: number;
  createdAt: number;
  expiresAt: number;
  downloadsUsed: number;
  maxDownloads: number;
}

export interface AttachmentCacheOptions {
  cacheDir: string;
  maxFileBytes: number;
  maxTotalBytes: number;
  ttlSeconds: number;
  maxDownloads: number;
}

const SAFE_DOWNLOAD_MIMES = new Set([
  'application/pdf',
  'image/png',
  'image/jpeg',
  'image/gif',
  'image/webp',
  'text/plain',
  'text/csv',
  'text/markdown',
  'application/json',
  'application/zip',
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  'application/vnd.openxmlformats-officedocument.presentationml.presentation',
]);

export function sanitizeDownloadFilename(rawFilename: string): string {
  // Strip any directory traversal components on POSIX and Windows separators
  const normalized = rawFilename.replaceAll('\\', '/');
  const base = path.posix.basename(normalized);
  const cleaned = base
    .replace(/[\x00-\x1F\x7F"<>|:*?]/g, '_')
    .replace(/^\.+/, '')
    .trim();

  if (!cleaned) {
    return 'attachment.bin';
  }
  return cleaned.slice(0, 180);
}

export function detectSafeContentType(content: Buffer, declaredMime: string): string {
  const mime = declaredMime.split(';')[0]?.trim().toLowerCase() ?? '';

  // Magic-byte verification for common binary formats
  if (content.length >= 5 && content.subarray(0, 5).toString('ascii') === '%PDF-') {
    return 'application/pdf';
  }
  if (
    content.length >= 8 &&
    content[0] === 0x89 &&
    content[1] === 0x50 &&
    content[2] === 0x4e &&
    content[3] === 0x47
  ) {
    return 'image/png';
  }
  if (content.length >= 3 && content[0] === 0xff && content[1] === 0xd8 && content[2] === 0xff) {
    return 'image/jpeg';
  }
  if (content.length >= 6 && (content.subarray(0, 6).toString('ascii') === 'GIF87a' || content.subarray(0, 6).toString('ascii') === 'GIF89a')) {
    return 'image/gif';
  }
  if (
    content.length >= 12 &&
    content.subarray(0, 4).toString('ascii') === 'RIFF' &&
    content.subarray(8, 12).toString('ascii') === 'WEBP'
  ) {
    return 'image/webp';
  }
  if (content.length >= 4 && content[0] === 0x50 && content[1] === 0x4b && content[2] === 0x03 && content[3] === 0x04) {
    // ZIP container (could be Office OpenXML or generic zip)
    if (mime.startsWith('application/vnd.openxmlformats-officedocument.')) {
      return SAFE_DOWNLOAD_MIMES.has(mime) ? mime : 'application/zip';
    }
    return 'application/zip';
  }

  // Never serve active web formats (HTML, SVG, JS) with executable MIME types
  if (mime === 'text/html' || mime === 'image/svg+xml' || mime === 'application/javascript' || mime === 'text/javascript') {
    return 'application/octet-stream';
  }

  // Allow plain text-family types only if content has no NUL bytes
  if ((mime === 'text/plain' || mime === 'text/csv' || mime === 'text/markdown' || mime === 'application/json') && !content.includes(0x00)) {
    return mime;
  }

  return 'application/octet-stream';
}

export class AttachmentCache {
  private readonly cacheDir: string;
  private readonly maxFileBytes: number;
  private readonly maxTotalBytes: number;
  private readonly ttlMs: number;
  private readonly maxDownloads: number;
  private readonly entries = new Map<string, CachedFileMetadata>();
  private totalBytes = 0;
  private sweeperTimer: NodeJS.Timeout | null = null;

  constructor(options: AttachmentCacheOptions) {
    this.cacheDir = path.resolve(options.cacheDir);
    this.maxFileBytes = options.maxFileBytes;
    this.maxTotalBytes = options.maxTotalBytes;
    this.ttlMs = options.ttlSeconds * 1000;
    this.maxDownloads = options.maxDownloads;

    fs.mkdirSync(this.cacheDir, { recursive: true, mode: 0o700 });
  }

  public startSweeper(intervalMs = 60_000): void {
    if (this.sweeperTimer) return;
    this.sweeperTimer = setInterval(() => {
      this.sweepExpired();
    }, intervalMs);
    this.sweeperTimer.unref();
  }

  public dispose(): void {
    if (this.sweeperTimer) {
      clearInterval(this.sweeperTimer);
      this.sweeperTimer = null;
    }
    for (const token of Array.from(this.entries.keys())) {
      this.removeEntry(token);
    }
  }

  private resolveSafePath(storageFilename: string): string {
    // storageFilename is strictly generated internally as <uuid>.bin
    const base = path.basename(storageFilename);
    const resolved = path.resolve(this.cacheDir, base);
    if (!resolved.startsWith(this.cacheDir + path.sep)) {
      throw new Error('Attachment storage path escaped cache directory');
    }
    return resolved;
  }

  public store(input: {
    content: Buffer;
    filename: string;
    declaredContentType: string;
  }): CachedFileMetadata {
    if (input.content.length > this.maxFileBytes) {
      throw new Error(`Attachment exceeds maximum allowed size of ${this.maxFileBytes} bytes`);
    }

    this.sweepExpired();

    // Evict oldest entries if total size would exceed maxTotalBytes
    while (this.totalBytes + input.content.length > this.maxTotalBytes && this.entries.size > 0) {
      const oldestKey = this.entries.keys().next().value;
      if (!oldestKey) break;
      this.removeEntry(oldestKey);
    }

    const token = crypto.randomBytes(32).toString('base64url');
    const storageFilename = `${crypto.randomUUID()}.bin`;
    const filePath = this.resolveSafePath(storageFilename);
    const safeFilename = sanitizeDownloadFilename(input.filename);
    const contentType = detectSafeContentType(input.content, input.declaredContentType);

    // TODO(security): Optional antivirus/CDR scanning can be integrated here via a sandboxed sidecar before saving.
    fs.writeFileSync(filePath, input.content, { mode: 0o600 });

    const now = Date.now();
    const metadata: CachedFileMetadata = {
      token,
      storageFilename,
      safeFilename,
      contentType,
      size: input.content.length,
      createdAt: now,
      expiresAt: now + this.ttlMs,
      downloadsUsed: 0,
      maxDownloads: this.maxDownloads,
    };

    this.entries.set(token, metadata);
    this.totalBytes += input.content.length;

    return metadata;
  }

  public consume(token: string): { metadata: CachedFileMetadata; content: Buffer } | null {
    const entry = this.entries.get(token);
    if (!entry) {
      return null;
    }

    if (Date.now() > entry.expiresAt || entry.downloadsUsed >= entry.maxDownloads) {
      this.removeEntry(token);
      return null;
    }

    const filePath = this.resolveSafePath(entry.storageFilename);
    if (!fs.existsSync(filePath)) {
      this.removeEntry(token);
      return null;
    }

    const content = fs.readFileSync(filePath);
    entry.downloadsUsed += 1;

    const snapshot: CachedFileMetadata = { ...entry };
    if (entry.downloadsUsed >= entry.maxDownloads) {
      this.removeEntry(token);
    }

    return { metadata: snapshot, content };
  }

  public sweepExpired(): void {
    const now = Date.now();
    for (const [token, entry] of this.entries.entries()) {
      if (now > entry.expiresAt || entry.downloadsUsed >= entry.maxDownloads) {
        this.removeEntry(token);
      }
    }
  }

  private removeEntry(token: string): void {
    const entry = this.entries.get(token);
    if (!entry) return;
    this.entries.delete(token);
    this.totalBytes = Math.max(0, this.totalBytes - entry.size);
    try {
      const filePath = this.resolveSafePath(entry.storageFilename);
      if (fs.existsSync(filePath)) {
        fs.unlinkSync(filePath);
      }
    } catch {
      // Ignore unlink errors
    }
  }
}
