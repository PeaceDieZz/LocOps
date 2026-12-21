import { describe, expect, it } from 'vitest';
import { MIN_BACKUP_PASSPHRASE_LEN, validateBackupPassphraseClient } from '../src/types/backup';

describe('LOC-0071 Backup & Restore client passphrase validation', () => {
  it('enforces non-empty, minimum passphrase length, and confirmation match rules', () => {
    expect(validateBackupPassphraseClient('', '')).toBe('empty');
    expect(validateBackupPassphraseClient('   ', '   ')).toBe('empty');
    expect(validateBackupPassphraseClient('short123', 'short123')).toBe('too_short');
    expect(
      validateBackupPassphraseClient(
        'a'.repeat(MIN_BACKUP_PASSPHRASE_LEN - 1),
        'a'.repeat(MIN_BACKUP_PASSPHRASE_LEN - 1)
      )
    ).toBe('too_short');
    expect(
      validateBackupPassphraseClient(
        'a'.repeat(MIN_BACKUP_PASSPHRASE_LEN),
        'b'.repeat(MIN_BACKUP_PASSPHRASE_LEN)
      )
    ).toBe('mismatch');
    expect(
      validateBackupPassphraseClient('strong-passphrase-1234', 'strong-passphrase-1234')
    ).toBeNull();
  });
});
