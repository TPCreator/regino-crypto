/**
 * Encrypted channel over an ordered transport (since 0.24.0), e.g. a WebSocket in a local network, with the keys of
 * a confirmed exchange (`pake.ts`). AES-256-GCM (Web Crypto), one key per direction.
 *
 * Messages are numbered 0, 1, 2 … in each direction and the number is **not sent**: it is the nonce
 * (4 zero bytes ‖ 64-bit big endian), so a message that was repeated, left out, reordered or sent back to its
 * author does not open. A message that does not open ends the channel – every later call fails and the caller must
 * close the connection. The direction comes from the session itself and a session has one channel only, so no nonce
 * repeats. Needs Web Crypto, i.e. a secure context (not a plain `http://` page of another host).
 *
 * The transport may still end the connection at any time; if it matters whether a conversation was finished, say so
 * in a message. The length of a message is visible – pad where it tells something.
 */
import { channelKey, copyOf, type PakeRole, type PakeSession } from './pake';

/**
 * Limits of one direction: 2^22 messages of at most 64 KiB are 2^34 blocks, which keeps the advantage against
 * AES-GCM below 2^-60 (the margin TLS 1.3 aims for).
 */
export const CHANNEL_MAX_MESSAGES = 2 ** 22;
export const CHANNEL_MAX_PLAINTEXT = 65_536;
/** Bytes a sealed message has on top of the plaintext. */
export const CHANNEL_OVERHEAD = 16;

const enc = new TextEncoder();
const AAD = enc.encode('regino channel v1');
const used = new WeakSet<PakeSession>();

function nonce(n: number): Uint8Array {
  const b = new Uint8Array(12);
  new DataView(b.buffer).setBigUint64(4, BigInt(n));
  return b;
}

async function importKey(session: PakeSession, sender: PakeRole, use: 'encrypt' | 'decrypt'): Promise<CryptoKey> {
  const raw = channelKey(session, sender);
  const key = await crypto.subtle.importKey('raw', raw as BufferSource, 'AES-GCM', false, [use]);
  raw.fill(0);
  return key;
}

/** Internal, not exported from the package: a channel whose counters start at `count` (tests of the limits). */
export let openAt: (session: PakeSession, count: number) => Promise<SecureChannel>;

export class SecureChannel {
  readonly #out: CryptoKey;
  readonly #in: CryptoKey;
  #sent: number;
  #received: number;
  #sending: Promise<unknown> = Promise.resolve();
  #receiving: Promise<unknown> = Promise.resolve();
  #dead = false;

  private constructor(out: CryptoKey, inn: CryptoKey, count: number) {
    this.#out = out;
    this.#in = inn;
    this.#sent = count;
    this.#received = count;
  }

  /** One channel per session: a second one would repeat nonces, so it is refused. */
  static open(session: PakeSession): Promise<SecureChannel> {
    return openAt(session, 0);
  }

  static {
    openAt = async (session, count) => {
      if (used.has(session)) throw new Error('The session already has a channel.');
      used.add(session);
      const other = session.role === 'initiator' ? 'responder' : 'initiator';
      return new SecureChannel(await importKey(session, session.role, 'encrypt'), await importKey(session, other, 'decrypt'), count);
    };
  }

  /** Results come in the order of the calls – send them in that order. */
  seal(plain: Uint8Array): Promise<Uint8Array> {
    if (this.#dead) return Promise.reject(new Error('The channel has ended.'));
    if (!(plain instanceof Uint8Array) || plain.length > CHANNEL_MAX_PLAINTEXT) return Promise.reject(new Error(`A message must be at most ${CHANNEL_MAX_PLAINTEXT} bytes.`));
    if (this.#sent >= CHANNEL_MAX_MESSAGES) return Promise.reject(new Error('Too many messages in one channel.'));
    const data = copyOf(plain);
    const iv = nonce(this.#sent++);
    const box = this.#sending.then(async () => new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv as BufferSource, additionalData: AAD }, this.#out, data as BufferSource)));
    this.#sending = box;
    return box;
  }

  /** Call in the order the messages came; results come in that order too. Takes bytes – wrap an `ArrayBuffer` in `new Uint8Array(…)`. */
  open(box: Uint8Array): Promise<Uint8Array> {
    // anything else than bytes is a message that does not open
    const data = box instanceof Uint8Array ? copyOf(box) : new Uint8Array(0);
    const plain = this.#receiving.then(async () => {
      if (this.#dead || this.#received >= CHANNEL_MAX_MESSAGES) throw new Error('The channel has ended.');
      const iv = nonce(this.#received++);
      try {
        return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: iv as BufferSource, additionalData: AAD }, this.#in, data as BufferSource));
      } catch {
        this.#dead = true;
        throw new Error('The message does not belong here – the channel has ended.');
      }
    });
    this.#receiving = plain.catch(() => undefined);
    return plain;
  }
}
