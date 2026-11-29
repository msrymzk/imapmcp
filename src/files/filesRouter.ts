import express, { type Router, type Request, type Response } from 'express';
import rateLimit from 'express-rate-limit';
import type { AttachmentCache } from './cache.js';

const TOKEN_FORMAT_REGEX = /^[A-Za-z0-9_-]{32,128}$/;

function buildContentDisposition(filename: string): string {
  const asciiFallback = filename.replace(/[^\x20-\x7E]/g, '_').replace(/["\\]/g, '_');
  const utf8Encoded = encodeURIComponent(filename).replace(/['()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
  return `attachment; filename="${asciiFallback}"; filename*=UTF-8''${utf8Encoded}`;
}

export function createFilesRouter(cache: AttachmentCache): Router {
  const router = express.Router();

  const fileDownloadLimiter = rateLimit({
    windowMs: 60 * 1000,
    limit: 30,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'too_many_requests', error_description: 'File download rate limit exceeded' },
  });

  router.get('/files/:token', fileDownloadLimiter, (req: Request, res: Response) => {
    const token = typeof req.params.token === 'string' ? req.params.token : '';
    if (!TOKEN_FORMAT_REGEX.test(token)) {
      res.setHeader('Cache-Control', 'no-store');
      res.status(404).json({ error: 'not_found' });
      return;
    }

    const result = cache.consume(token);
    if (!result) {
      res.setHeader('Cache-Control', 'no-store');
      res.status(404).json({ error: 'not_found' });
      return;
    }

    const { metadata, content } = result;
    res.setHeader('Content-Type', metadata.contentType);
    res.setHeader('Content-Disposition', buildContentDisposition(metadata.safeFilename));
    res.setHeader('Content-Length', String(content.length));
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Content-Security-Policy', "default-src 'none'; sandbox");
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Cache-Control', 'no-store');
    res.status(200).send(content);
  });

  return router;
}
