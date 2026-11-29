import type { Request, Response, NextFunction, RequestHandler } from 'express';
import type { AuthInfo } from '@modelcontextprotocol/sdk/server/auth/types.js';
import type { JwtService } from './jwt.js';

declare module 'express-serve-static-core' {
  interface Request {
    auth?: AuthInfo;
  }
}

export function createBearerAuthMiddleware(options: {
  jwtService: JwtService;
  publicBaseUrl: string;
  requiredScope?: string;
}): RequestHandler {
  const requiredScope = options.requiredScope ?? 'mail:read';
  const resourceMetadataUrl = `${options.publicBaseUrl}/.well-known/oauth-protected-resource`;

  const sendUnauthorized = (res: Response, errorCode: string, description: string) => {
    res.setHeader(
      'WWW-Authenticate',
      `Bearer resource_metadata="${resourceMetadataUrl}", scope="${requiredScope}", error="${errorCode}"`
    );
    res.setHeader('Cache-Control', 'no-store');
    res.status(401).json({
      error: errorCode,
      error_description: description,
    });
  };

  return async (req: Request, res: Response, next: NextFunction) => {
    // Reject credentials passed in query string
    if (typeof req.query.access_token === 'string' || typeof req.query.token === 'string') {
      sendUnauthorized(res, 'invalid_request', 'Bearer tokens must be sent in the Authorization header, not in URL parameters');
      return;
    }

    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      sendUnauthorized(res, 'invalid_token', 'Missing Bearer access token');
      return;
    }

    const token = authHeader.slice('Bearer '.length).trim();
    if (!token) {
      sendUnauthorized(res, 'invalid_token', 'Empty Bearer access token');
      return;
    }

    try {
      const payload = await options.jwtService.verifyAccessToken(token);
      if (!payload.scopes.includes(requiredScope)) {
        res.setHeader(
          'WWW-Authenticate',
          `Bearer resource_metadata="${resourceMetadataUrl}", scope="${requiredScope}", error="insufficient_scope"`
        );
        res.setHeader('Cache-Control', 'no-store');
        res.status(403).json({
          error: 'insufficient_scope',
          error_description: `Required scope: ${requiredScope}`,
        });
        return;
      }

      req.auth = {
        token,
        clientId: payload.clientId,
        scopes: payload.scopes,
        expiresAt: payload.expiresAt,
        resource: new URL(payload.resource),
      };

      next();
    } catch {
      sendUnauthorized(res, 'invalid_token', 'Access token is invalid or expired');
    }
  };
}
