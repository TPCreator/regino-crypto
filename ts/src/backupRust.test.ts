/**
 * Backups of versions 1 and 2 are also written and read in Rust (`keys/src/backup.rs`). The vectors
 * `testvectors/regino/backup-words.json` were made by `encryptBackup` with a fixed salt and nonce; here TypeScript
 * makes the same bytes again and opens them, `keys/src/backup.rs` checks the same file.
 */
import { afterEach, describe, expect, it, vi } from 'vitest';
import wordlist from '../../testvectors/regino/wordlist-sk.json';
import v from '../../testvectors/regino/backup-words.json';
import { decryptBackup, encryptBackup } from './backup';
import { recoveryWordList } from './recovery';

const unhex = (h: string) => Uint8Array.from(h.match(/../g) ?? [], (x) => parseInt(x, 16));
const hex = (b64: string) => [...atob(b64)].map((c) => c.charCodeAt(0).toString(16).padStart(2, '0')).join('');

afterEach(() => vi.restoreAllMocks());

describe('backup vectors shared with Rust', () => {
  it.each(v.backups.map((c, i) => [i, c] as const))('vector %i: the same bytes, and it opens', async (_i, c) => {
    const random = [unhex(c.salt), unhex(c.nonce)];
    vi.spyOn(crypto, 'getRandomValues').mockImplementation((a) => {
      (a as unknown as Uint8Array).set(random.shift()!);
      return a;
    });
    const f = await encryptBackup(unhex(c.secret), JSON.parse(c.payload), c.createdAt, c.app, c.chunks);
    expect({ version: f.version, salt: hex(f.salt), nonce: hex(f.nonce), ciphertext: hex(f.ciphertext), chunks: f.chunks ?? [] }).toEqual({
      version: c.version,
      salt: c.salt,
      nonce: c.nonce,
      ciphertext: c.ciphertext,
      chunks: c.sorted,
    });
    expect(await decryptBackup(unhex(c.secret), f, c.app)).toMatchObject({ ok: true, payload: JSON.parse(c.payload) });
  });
});

it('the Slovak word list kept for Rust (keys/src/wordlist-sk.txt) is the same', async () => {
  const words = recoveryWordList('sk');
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`${words.join('\n')}\n`)));
  expect([words.length, [...digest].map((b) => b.toString(16).padStart(2, '0')).join('')]).toEqual([wordlist.words, wordlist.sha256]);
});
