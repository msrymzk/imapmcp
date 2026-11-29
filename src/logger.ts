import pino from 'pino';

export function createLogger(level: string = process.env.LOG_LEVEL ?? 'info') {
  return pino({
    level,
    redact: {
      paths: [
        'req.headers.authorization',
        'req.headers.cookie',
        'res.headers["set-cookie"]',
        '*.password',
        '*.imapPassword',
        '*.client_secret',
        '*.clientSecret',
        '*.access_token',
        '*.accessToken',
        '*.refresh_token',
        '*.refreshToken',
        '*.code',
        '*.code_verifier',
        '*.token',
        '*.csrfToken',
        '*.jwtSecret',
      ],
      censor: '[REDACTED]',
    },
    formatters: {
      level(label) {
        return { level: label };
      },
    },
  });
}

export type Logger = ReturnType<typeof createLogger>;
