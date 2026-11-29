import crypto from 'node:crypto';
import { SignJWT, jwtVerify } from 'jose';

export interface AccessTokenPayload {
  sub: string;
  clientId: string;
  scope: string;
  scopes: string[];
  resource: string;
  expiresAt: number;
  jti: string;
}

export class JwtService {
  private readonly secretKey: Uint8Array;
  private readonly issuer: string;
  private readonly expectedAudience: string;
  private readonly accessTokenTtlSeconds: number;

  constructor(options: {
    secret: string;
    issuer: string;
    expectedAudience: string;
    accessTokenTtlSeconds?: number;
  }) {
    if (!options.secret || options.secret.length < 32) {
      throw new Error('JWT secret must be at least 32 characters');
    }
    this.secretKey = new TextEncoder().encode(options.secret);
    this.issuer = options.issuer;
    this.expectedAudience = options.expectedAudience;
    this.accessTokenTtlSeconds = options.accessTokenTtlSeconds ?? 3600;
  }

  public async issueAccessToken(input: {
    clientId: string;
    scope: string;
    resource: string;
  }): Promise<{ token: string; expiresIn: number }> {
    const jti = crypto.randomUUID();
    const token = await new SignJWT({
      scope: input.scope,
      client_id: input.clientId,
    })
      .setProtectedHeader({ alg: 'HS256', typ: 'JWT' })
      .setIssuer(this.issuer)
      .setSubject('owner')
      .setAudience(input.resource)
      .setJti(jti)
      .setIssuedAt()
      .setExpirationTime(`${this.accessTokenTtlSeconds}s`)
      .sign(this.secretKey);

    return { token, expiresIn: this.accessTokenTtlSeconds };
  }

  public async verifyAccessToken(token: string): Promise<AccessTokenPayload> {
    // Hardcode allowed algorithm to HS256 (explicitly rejects alg: "none" and algorithm confusion)
    const { payload } = await jwtVerify(token, this.secretKey, {
      algorithms: ['HS256'],
      issuer: this.issuer,
      audience: this.expectedAudience,
      requiredClaims: ['sub', 'iss', 'aud', 'exp', 'iat', 'jti'],
    });

    const scope = typeof payload.scope === 'string' ? payload.scope : '';
    const clientId = typeof payload.client_id === 'string' ? payload.client_id : '';
    const aud = typeof payload.aud === 'string' ? payload.aud : Array.isArray(payload.aud) ? payload.aud[0] ?? '' : '';

    if (!clientId || !scope || typeof payload.exp !== 'number' || typeof payload.jti !== 'string') {
      throw new Error('Invalid access token claims');
    }

    return {
      sub: payload.sub ?? 'owner',
      clientId,
      scope,
      scopes: scope.split(/\s+/).filter(Boolean),
      resource: aud,
      expiresAt: payload.exp,
      jti: payload.jti,
    };
  }
}
