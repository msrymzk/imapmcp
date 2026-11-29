import crypto from 'node:crypto';
import readline from 'node:readline/promises';
import { stdin as input, stdout as output } from 'node:process';
import { hashPassword } from '../src/auth/password.js';

async function main() {
  const rl = readline.createInterface({ input, output });
  try {
    const password = await rl.question('Enter OAuth admin password (min 12 chars recommended): ');
    if (password.length < 8) {
      console.error('Error: Password must be at least 8 characters long.');
      process.exitCode = 1;
      return;
    }

    const passwordHash = await hashPassword(password);
    const jwtSecret = crypto.randomBytes(32).toString('hex');

    console.log('\nAdd the following lines to your .env file:\n');
    console.log(`OAUTH_ADMIN_PASSWORD_HASH=${passwordHash}`);
    console.log(`JWT_SECRET=${jwtSecret}`);
  } finally {
    rl.close();
  }
}

main().catch((err) => {
  console.error('Failed to generate credentials:', err instanceof Error ? err.message : String(err));
  process.exitCode = 1;
});
