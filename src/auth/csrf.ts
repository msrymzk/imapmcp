import crypto from 'node:crypto';
import type { Request, Response } from 'express';

const CSRF_TOKEN_TTL_MS = 15 * 60 * 1000; // 15 minutes
const CSRF_COOKIE_TTL_MS = 30 * 60 * 1000; // 30 minutes
const SID_REGEX = /^[A-Za-z0-9_-]{24,64}$/;

export type CsrfVerifyResult =
  | { ok: true }
  | { ok: false; reason: 'missing_field' | 'missing_cookie' | 'malformed' | 'invalid_signature' | 'expired' };

export class CsrfManager {
  private readonly secret: Buffer;
  private readonly isSecureContext: boolean;
  public readonly cookieName: string;

  constructor(secretSeed: string, isSecureContext: boolean) {
    this.secret = crypto.createHash('sha256').update(`csrf:${secretSeed}`, 'utf8').digest();
    this.isSecureContext = isSecureContext;
    this.cookieName = isSecureContext ? '__Host-oauth_csrf' : 'oauth_csrf';
  }

  public issueToken(req: Request, res: Response): string {
    // Reuse existing valid CSRF session cookie if present so parallel loads/tabs don't clobber each other
    const existingSid = this.parseCookie(req.headers.cookie, this.cookieName);
    const sid = existingSid && SID_REGEX.test(existingSid)
      ? existingSid
      : crypto.randomBytes(24).toString('base64url');

    res.cookie(this.cookieName, sid, {
      httpOnly: true,
      secure: this.isSecureContext,
      sameSite: 'lax',
      path: '/',
      maxAge: CSRF_COOKIE_TTL_MS,
    });

    const nonce = crypto.randomBytes(16).toString('base64url');
    const issuedAt = Date.now().toString(36);
    const sig = this.sign(`${sid}:${nonce}.${issuedAt}`);
    return `${nonce}.${issuedAt}.${sig}`;
  }

  public verifyRequest(req: Request, submittedToken: unknown): CsrfVerifyResult {
    if (typeof submittedToken !== 'string' || submittedToken.length === 0) {
      return { ok: false, reason: 'missing_field' };
    }

    const sid = this.parseCookie(req.headers.cookie, this.cookieName);
    if (!sid || !SID_REGEX.test(sid)) {
      return { ok: false, reason: 'missing_cookie' };
    }

    const parts = submittedToken.split('.');
    if (parts.length !== 3) {
      return { ok: false, reason: 'malformed' };
    }
    const [nonce, issuedAtStr, sig] = parts;
    if (!nonce || !issuedAtStr || !sig) {
      return { ok: false, reason: 'malformed' };
    }

    const expectedSig = this.sign(`${sid}:${nonce}.${issuedAtStr}`);
    const sigBuf = Buffer.from(sig, 'utf8');
    const expectedBuf = Buffer.from(expectedSig, 'utf8');
    if (sigBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(sigBuf, expectedBuf)) {
      return { ok: false, reason: 'invalid_signature' };
    }

    const issuedAt = Number.parseInt(issuedAtStr, 36);
    if (!Number.isFinite(issuedAt)) {
      return { ok: false, reason: 'malformed' };
    }
    const age = Date.now() - issuedAt;
    if (age < 0 || age > CSRF_TOKEN_TTL_MS) {
      return { ok: false, reason: 'expired' };
    }

    return { ok: true };
  }

  public clearCookie(res: Response): void {
    res.clearCookie(this.cookieName, {
      httpOnly: true,
      secure: this.isSecureContext,
      sameSite: 'lax',
      path: '/',
    });
  }

  private sign(data: string): string {
    return crypto.createHmac('sha256', this.secret).update(data, 'utf8').digest('base64url');
  }

  private parseCookie(cookieHeader: string | undefined, name: string): string | null {
    if (!cookieHeader) return null;
    const pairs = cookieHeader.split(';');
    for (const pair of pairs) {
      const idx = pair.indexOf('=');
      if (idx === -1) continue;
      const key = pair.slice(0, idx).trim();
      if (key === name) {
        try {
          return decodeURIComponent(pair.slice(idx + 1).trim());
        } catch {
          return null;
        }
      }
    }
    return null;
  }
}
