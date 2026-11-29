import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import express from 'express';
import request from 'supertest';
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import {
  AttachmentCache,
  detectSafeContentType,
  sanitizeDownloadFilename,
} from '../src/files/cache.js';
import { createFilesRouter } from '../src/files/filesRouter.js';

describe('AttachmentCache & /files/:token', () => {
  let tmpDir: string;
  let cache: AttachmentCache;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'imap-mcp-files-test-'));
    cache = new AttachmentCache({
      cacheDir: tmpDir,
      maxFileBytes: 1024 * 1024,
      maxTotalBytes: 4 * 1024 * 1024,
      ttlSeconds: 60,
      maxDownloads: 2,
    });
  });

  afterEach(() => {
    cache.dispose();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('sanitizes path traversal and malicious filenames', () => {
    expect(sanitizeDownloadFilename('../../etc/passwd')).toBe('passwd');
    expect(sanitizeDownloadFilename('..\\..\\windows\\system32\\cmd.exe')).toBe('cmd.exe');
    expect(sanitizeDownloadFilename('"><script>alert(1)</script>.html')).not.toContain('<');
    expect(sanitizeDownloadFilename('...')).toBe('attachment.bin');
  });

  it('detects magic bytes and downgrades active HTML/SVG to application/octet-stream', () => {
    expect(detectSafeContentType(Buffer.from('%PDF-1.7 test'), 'application/octet-stream')).toBe('application/pdf');
    expect(detectSafeContentType(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), 'text/plain')).toBe(
      'image/png'
    );
    expect(detectSafeContentType(Buffer.from('<script>alert(1)</script>'), 'text/html')).toBe(
      'application/octet-stream'
    );
    expect(detectSafeContentType(Buffer.from('<svg onload=alert(1)>'), 'image/svg+xml')).toBe(
      'application/octet-stream'
    );
  });

  it('serves cached files with mandatory security headers and enforces max downloads', async () => {
    const app = express();
    app.use(createFilesRouter(cache));

    const meta = cache.store({
      content: Buffer.from('%PDF-1.4 sample payload'),
      filename: '../../invoice "2026".pdf',
      declaredContentType: 'application/pdf',
    });

    // Stored filename on disk must be random UUID, not user filename
    expect(meta.storageFilename).not.toContain('invoice');
    expect(fs.existsSync(path.join(tmpDir, meta.storageFilename))).toBe(true);

    // 1st download succeeds with hardened headers
    const res1 = await request(app).get(`/files/${meta.token}`);
    expect(res1.status).toBe(200);
    expect(res1.headers['content-type']).toContain('application/pdf');
    expect(res1.headers['content-disposition']).toMatch(/^attachment;/);
    expect(res1.headers['x-content-type-options']).toBe('nosniff');
    expect(res1.headers['x-frame-options']).toBe('DENY');
    expect(res1.headers['cache-control']).toBe('no-store');
    expect(res1.headers['content-security-policy']).toContain("default-src 'none'");

    // 2nd download succeeds (maxDownloads = 2) and deletes file afterwards
    const res2 = await request(app).get(`/files/${meta.token}`);
    expect(res2.status).toBe(200);
    expect(fs.existsSync(path.join(tmpDir, meta.storageFilename))).toBe(false);

    // 3rd download returns 404
    const res3 = await request(app).get(`/files/${meta.token}`);
    expect(res3.status).toBe(404);
  });

  it('rejects oversized attachments and invalid token formats', async () => {
    expect(() =>
      cache.store({
        content: Buffer.alloc(2 * 1024 * 1024),
        filename: 'huge.bin',
        declaredContentType: 'application/octet-stream',
      })
    ).toThrow(/exceeds maximum/);

    const app = express();
    app.use(createFilesRouter(cache));
    const badToken = await request(app).get('/files/..%2F..%2Fetc%2Fpasswd');
    expect(badToken.status).toBe(404);
  });
});
