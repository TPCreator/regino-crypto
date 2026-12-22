/**
 * Password-authenticated key exchange (since 0.24.0): two devices that share only a **short** secret – a code
 * read from a screen – agree on a strong key. Somebody who records the exchange cannot test guesses of the code
 * against it; somebody who takes part in it can test **one** guess per exchange against each side they talk to.
 *
 * This is **CPace**, `CPACE-RISTR255-SHA512`, initiator–responder, exactly as in draft-irtf-cfrg-cpace-21
 * (Sections 7.2, 8.1, 8.3), with the explicit key confirmation of Section 10.4 (HMAC-SHA512). The group is
 * ristretto255 (RFC 9496) from `@noble/curves`, the hash from `@noble/hashes`; nothing here is our own design.
 * The draft's test vectors are in `testvectors/cpace/`.
 *
 *     initiator                                   responder
 *     new PakeInitiator(s)      ── share ──▶      new PakeResponder(s, share)
 *     .confirm(share)           ◀── share ──
 *                               ── tag ────▶      .finish(tag)   → { tag, session }
 *     .finish(tag) → session    ◀── tag ───
 *
 * The initiator proves first. So the responder learns of every wrong guess made **against it**, and a caller that
 * leaves after the shares has learnt nothing about the code. A false responder makes its guess against the initiator
 * and the real responder never hears of it: the initiator must count an exchange in which it sent its tag and got no
 * valid one back as a guess, and stop after a few.
 *
 * What the caller must do:
 * - a fresh `sessionId` for every exchange with random bytes from both sides,
 * - a limit of guesses per code, counted **before** the responder answers (not after a failure – exchanges running at
 *   the same time would pass the limit together), and a new code often enough,
 * - the same bytes of the code and the names on both sides (upper case, Unicode NFC …),
 * - names that tell devices apart where it matters which of them answers; with names of roles only, an exchange may
 *   be relayed to another device with the same role and the same code.
 *
 * What it does not give: whoever knows the code is inside – it does not tell apart people who read the same code.
 * Not post-quantum.
 *
 * Every object is for one exchange. The session is released only after the other side's tag was checked. Tags are
 * compared without an early exit and scalar multiplication is a fixed sequence of operations, but this is JavaScript:
 * the map from the code to the group in `@noble/curves` has branches that depend on the code (draft 10.10 asks for
 * constant time) and BigInt is not constant-time either. A fresh `sessionId` gives an observer one sample per
 * generator; do not use it where an attacker can time code on the same device. Scalars, the generator and the
 * session key cannot be reliably wiped from memory.
 */
import { ristretto255, ristretto255_hasher } from '@noble/curves/ed25519.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { hmac } from '@noble/hashes/hmac.js';
import { sha512 } from '@noble/hashes/sha2.js';
import { equalBytes } from './bytes';

export const PAKE_SHARE_LEN = 32;
export const PAKE_TAG_LEN = 64;
export const PAKE_SESSION_ID_MIN = 16;
export const PAKE_SESSION_ID_MAX = 64;

/** `share`: not a usable group element; `tag`: the other side does not know the code (or something was changed on the way); `state`: wrong order of calls. */
export type PakeErrorCode = 'share' | 'tag' | 'state';

export class PakeError extends Error {
  constructor(readonly code: PakeErrorCode, message: string) {
    super(message);
    this.name = 'PakeError';
  }
}

export interface PakeSettings {
  /** The short secret (at least one byte), the same bytes on both sides. */
  password: Uint8Array;
  /** What the exchange is for (application, purpose, version of the protocol around it). */
  context: string;
  /** Names of the two roles or parties; they must differ. Not sent – both sides must have the same. */
  initiator: string;
  responder: string;
  /** 16–64 bytes, never used twice: random bytes of the initiator ‖ random bytes of the responder. */
  sessionId: Uint8Array;
}

const Point = ristretto255.Point;
type Element = InstanceType<typeof Point>;

const enc = new TextEncoder();
const dec = new TextDecoder('utf-8', { ignoreBOM: true });
const DSI = enc.encode('CPaceRistretto255');
const DSI_ISK = enc.encode('CPaceRistretto255_ISK');
/** Input block size of SHA-512 (`H.s_in_bytes`). */
const HASH_BLOCK = 128;

export function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

/** Draft A.1.1: the LEB128 length in front of the data. */
export function prependLen(data: Uint8Array): Uint8Array {
  const len: number[] = [];
  let n = data.length;
  do {
    len.push(n < 128 ? n : (n & 0x7f) + 0x80);
    n = Math.floor(n / 128);
  } while (n > 0);
  return concat(Uint8Array.from(len), data);
}

/** Draft A.1.3. */
export const lvCat = (...parts: Uint8Array[]): Uint8Array => concat(...parts.map(prependLen));

/** Draft A.2: DSI and password fill at least the first block of the hash, so its time does not depend on the password length. */
export function generatorString(password: Uint8Array, ci: Uint8Array, sid: Uint8Array): Uint8Array {
  const pad = Math.max(0, HASH_BLOCK - 1 - prependLen(password).length - prependLen(DSI).length);
  return lvCat(DSI, password, new Uint8Array(pad), ci, sid);
}

/** Draft 8.3 `calculate_generator`: SHA-512 of the generator string → the element derivation of RFC 9496. */
export const calculateGenerator = (password: Uint8Array, ci: Uint8Array, sid: Uint8Array): Element =>
  ristretto255_hasher.deriveToCurve!(sha512(generatorString(password, ci, sid))) as Element;

/** Draft 8.3 `sample_scalar`: 252 random bits, little endian. */
export function sampleScalar(random: (n: number) => Uint8Array = (n) => crypto.getRandomValues(new Uint8Array(n))): bigint {
  for (;;) {
    const b = random(32);
    b[31] = (b[31] as number) & 0x0f;
    const y = scalarFromBytes(b);
    b.fill(0);
    if (y !== 0n) return y;
  }
}

export function scalarFromBytes(b: Uint8Array): bigint {
  let y = 0n;
  for (let i = b.length - 1; i >= 0; i--) y = (y << 8n) | BigInt(b[i] as number);
  return y;
}

/** Draft 8.3 `scalar_mult_vfy`; instead of returning the neutral element it throws – the protocol must abort then. */
export function scalarMultVfy(y: bigint, share: Uint8Array): Uint8Array {
  let x: Element;
  try {
    x = Point.fromBytes(share);
  } catch {
    throw new PakeError('share', 'The share is not a valid group element.');
  }
  // y is never 0 and the group has prime order, so the result is neutral only for a neutral share
  if (x.is0()) throw new PakeError('share', 'The share is the neutral element.');
  return x.multiply(y).toBytes();
}

/** Draft 6.3 `transcript_ir`. */
export const transcript = (ya: Uint8Array, ada: Uint8Array, yb: Uint8Array, adb: Uint8Array): Uint8Array => concat(lvCat(ya, ada), lvCat(yb, adb));

/** Draft 7.2: the intermediate session key. */
export const sessionKey = (sid: Uint8Array, k: Uint8Array, tr: Uint8Array): Uint8Array => sha512(concat(lvCat(DSI_ISK, sid, k), tr));

/** Draft 10.6: a public id of the exchange, the same on both sides and different for every pair of shares. */
export const sidOutput = (tr: Uint8Array): Uint8Array => sha512(concat(enc.encode('CPaceSidOutput'), tr));

/** Draft 10.4: the key of the confirmation tags. */
export const macKey = (sid: Uint8Array, isk: Uint8Array): Uint8Array => sha512(concat(enc.encode('CPaceMac'), sid, isk));

/** Copy that a later change of the original does not touch (`slice` of a Node Buffer is only a view). */
export const copyOf = (b: Uint8Array): Uint8Array => Uint8Array.from(b);

function text(s: string, what: string): Uint8Array {
  if (typeof s !== 'string' || s === '') throw new Error(`The ${what} must not be empty.`);
  const b = enc.encode(s);
  if (dec.decode(b) !== s) throw new Error(`The ${what} must be valid text.`);
  return b;
}

interface Inputs {
  sid: Uint8Array;
  generator: Element;
  ada: Uint8Array;
  adb: Uint8Array;
}

function inputs(s: PakeSettings): Inputs {
  if (!(s.password instanceof Uint8Array) || s.password.length === 0) throw new Error('The password must not be empty.');
  if (!(s.sessionId instanceof Uint8Array) || s.sessionId.length < PAKE_SESSION_ID_MIN || s.sessionId.length > PAKE_SESSION_ID_MAX)
    throw new Error(`The session id must have ${PAKE_SESSION_ID_MIN} to ${PAKE_SESSION_ID_MAX} bytes.`);
  const context = text(s.context, 'context');
  const ada = text(s.initiator, 'initiator');
  const adb = text(s.responder, 'responder');
  if (s.initiator === s.responder) throw new Error('The initiator and the responder must differ.');
  const sid = copyOf(s.sessionId);
  // The identities are in CI (draft 10.1.1, initiator first) and also stand for ADa and ADb, so the two tags differ.
  return { sid, ada, adb, generator: calculateGenerator(s.password, lvCat(context, ada, adb), sid) };
}

/** Keys of one side after the shares; the session leaves it only after the other tag was checked. */
interface Agreed {
  tagA: Uint8Array;
  tagB: Uint8Array;
  session: PakeSession;
}

function agree(i: Inputs, k: Uint8Array, ya: Uint8Array, yb: Uint8Array, role: PakeRole): Agreed {
  const tr = transcript(ya, i.ada, yb, i.adb);
  const isk = sessionKey(i.sid, k, tr);
  k.fill(0);
  const mk = macKey(i.sid, isk);
  const tagA = hmac(sha512, mk, lvCat(ya, i.ada));
  const tagB = hmac(sha512, mk, lvCat(yb, i.adb));
  mk.fill(0);
  return { tagA, tagB, session: new PakeSession(isk, i.sid, sidOutput(tr).slice(0, 32), role) };
}

const isTag = (t: unknown): t is Uint8Array => t instanceof Uint8Array && t.length === PAKE_TAG_LEN;

export type PakeRole = 'initiator' | 'responder';

/** Labels of the keys of `SecureChannel`; `PakeSession.key` refuses them, so no key is used in two places. */
const CHANNEL_LABEL = 'channel ';
/** Key of the messages the given side sends through `SecureChannel` (internal, not exported from the package). */
export let channelKey: (session: PakeSession, sender: PakeRole) => Uint8Array;

/** The result of an exchange both sides confirmed. */
export class PakeSession {
  readonly #isk: Uint8Array;
  readonly #sid: Uint8Array;
  /**
   * 32 public bytes, the same on both sides and different in every exchange. Whoever sits in the middle – even with
   * the code – has a different one towards each side, so a signature over it cannot be passed on.
   */
  readonly id: Uint8Array;
  readonly #role: PakeRole;

  static {
    channelKey = (session, sender) => session.#derive(CHANNEL_LABEL + sender);
  }

  /** @internal */
  constructor(isk: Uint8Array, sid: Uint8Array, id: Uint8Array, role: PakeRole) {
    this.#role = role;
    this.#isk = isk;
    this.#sid = sid;
    this.id = id;
  }

  /** Which side of the exchange this is; it cannot be changed – the direction of the channel depends on it. */
  get role(): PakeRole {
    return this.#role;
  }

  /** A 32-byte key for one purpose: HKDF-SHA512 of the session key, salt = session id, info = `regino pake v1|<label>`. */
  key(label: string): Uint8Array {
    if (typeof label === 'string' && label.startsWith(CHANNEL_LABEL)) throw new Error('This label belongs to SecureChannel.');
    return this.#derive(label);
  }

  #derive(label: string): Uint8Array {
    return hkdf(sha512, this.#isk, this.#sid, concat(enc.encode('regino pake v1|'), text(label, 'label')), 32);
  }
}

/** The side that speaks first and proves first. */
export class PakeInitiator {
  readonly share: Uint8Array;
  readonly #in: Inputs;
  #y: bigint | null;
  #agreed: Agreed | null = null;

  constructor(settings: PakeSettings, /** @internal only for test vectors */ scalar: bigint = sampleScalar()) {
    this.#in = inputs(settings);
    this.#y = scalar;
    this.share = this.#in.generator.multiply(scalar).toBytes();
  }

  /** The responder's share → the tag to send. */
  confirm(responderShare: Uint8Array): Uint8Array {
    const y = this.#y;
    this.#y = null;
    if (y === null) throw new PakeError('state', 'The exchange was already used.');
    // our own share sent back to us is not another party
    if (responderShare instanceof Uint8Array && equalBytes(responderShare, this.share)) throw new PakeError('share', 'The share is our own.');
    this.#agreed = agree(this.#in, scalarMultVfy(y, responderShare), this.share, copyOf(responderShare), 'initiator');
    return this.#agreed.tagA;
  }

  /** The responder's tag → the session. */
  finish(responderTag: Uint8Array): PakeSession {
    const a = this.#agreed;
    this.#agreed = null;
    if (!a) throw new PakeError('state', 'There is nothing to finish.');
    if (!isTag(responderTag) || !equalBytes(a.tagB, responderTag)) throw new PakeError('tag', 'The other side did not prove it knows the code.');
    return a.session;
  }
}

/** The side that answers; it sends its tag only to who has already proved the code. */
export class PakeResponder {
  readonly share: Uint8Array;
  #agreed: Agreed | null;

  constructor(settings: PakeSettings, initiatorShare: Uint8Array, /** @internal only for test vectors */ scalar: bigint = sampleScalar()) {
    const i = inputs(settings);
    this.share = i.generator.multiply(scalar).toBytes();
    this.#agreed = agree(i, scalarMultVfy(scalar, initiatorShare), copyOf(initiatorShare), this.share, 'responder');
  }

  /** The initiator's tag → our tag to send and the session. */
  finish(initiatorTag: Uint8Array): { tag: Uint8Array; session: PakeSession } {
    const a = this.#agreed;
    this.#agreed = null;
    if (!a) throw new PakeError('state', 'The exchange was already used.');
    if (!isTag(initiatorTag) || !equalBytes(a.tagA, initiatorTag)) throw new PakeError('tag', 'The other side did not prove it knows the code.');
    return { tag: a.tagB, session: a.session };
  }
}
