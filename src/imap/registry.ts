import type { ImapAccountConfig } from '../config.js';

export interface PublicAccountInfo {
  id: string;
  label: string;
  host: string;
  isDefault: boolean;
}

export class AccountRegistry {
  private readonly accountsById = new Map<string, ImapAccountConfig>();
  public readonly defaultAccountId: string;

  constructor(accounts: ImapAccountConfig[], defaultAccountId: string) {
    if (accounts.length === 0) {
      throw new Error('At least one IMAP account must be registered');
    }
    for (const account of accounts) {
      if (this.accountsById.has(account.id)) {
        throw new Error(`Duplicate IMAP account id: ${account.id}`);
      }
      this.accountsById.set(account.id, account);
    }
    if (!this.accountsById.has(defaultAccountId)) {
      throw new Error(`Default IMAP account not found: ${defaultAccountId}`);
    }
    this.defaultAccountId = defaultAccountId;
  }

  public listPublicAccounts(): PublicAccountInfo[] {
    return Array.from(this.accountsById.values()).map((acc) => ({
      id: acc.id,
      label: acc.label,
      host: acc.host,
      isDefault: acc.id === this.defaultAccountId,
    }));
  }

  public resolve(accountId?: string): ImapAccountConfig {
    const targetId = accountId && accountId.trim().length > 0 ? accountId.trim() : this.defaultAccountId;
    const found = this.accountsById.get(targetId);
    if (!found) {
      const available = Array.from(this.accountsById.keys()).join(', ');
      throw new Error(`Unknown IMAP account "${targetId}". Available accounts: ${available}`);
    }
    return found;
  }
}
