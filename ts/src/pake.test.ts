import { ristretto255 } from '@noble/curves/ed25519.js';
import { hmac } from '@noble/hashes/hmac.js';
import { sha512 } from '@noble/hashes/sha2.js';
import { describe, expect, it, vi } from 'vitest';
import * as api from './index';
import {
  calculateGenerator, channelKey, generatorString, lvCat, macKey, PakeError, PakeInitiator, PakeResponder, prependLen, sampleScalar,
  scalarFromBytes, scalarMultVfy, sessionKey, sidOutput, transcript, type PakeSettings,
} from './pake';
import v from '../../testvectors/cpace/ristretto255-sha512-draft21.json';
import own from '../../testvectors/regino/pake-0.24.0.json';

const un = (h: string) => Uint8Array.from(h.match(/../g) ?? [], (x) => parseInt(x, 16));
const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const HEX = (b: Uint8Array) => hex(b).toUpperCase();
const utf8 = (s: string) => new TextEncoder().encode(s);

const settings = (o: Partial<PakeSettings> = {}): PakeSettings => ({
  password: utf8('K3QM'), context: 'test|room v1', initiator: 'pupil', responder: 'teacher', sessionId: crypto.getRandomValues(new Uint8Array(32)), ...o,
});
const code = (f: () => unknown) => {
  try {
    f();
  } catch (e) {
    return e instanceof PakeError ? e.code : String(e);
  }
  return 'ok';
};

describe('CPace – official vectors of draft-irtf-cfrg-cpace-21, ristretto255 + SHA-512', () => {
  it('A.1 prepend_len and lv_cat, A.3.5 transcript_ir', () => {
    const p = v['A.1.2 prepend_len'];
    const range = (n: number) => Uint8Array.from({ length: n }, (_, i) => i);
    expect(HEX(prependLen(new Uint8Array(0)))).toBe(p["prepend_len(b'')"]);
    expect(HEX(prependLen(utf8('1234')))).toBe(p["prepend_len(b'1234')"]);
    expect(HEX(prependLen(range(127)))).toBe(p['prepend_len(bytes(range(127)))']);
    expect(HEX(prependLen(range(128)))).toBe(p['prepend_len(bytes(range(128)))']);
    expect(HEX(lvCat(utf8('1234'), utf8('5'), new Uint8Array(0), utf8('678')))).toBe(v['A.1.4 lv_cat']["lv_cat(b'1234',b'5',b'',b'678')"]);
    const t = v['A.3.5 transcript_ir'];
    expect(HEX(transcript(utf8('123'), utf8('PartyA'), utf8('234'), utf8('PartyB')))).toBe(t["transcript_ir(b'123',b'PartyA',b'234',b'PartyB')"]);
    expect(HEX(transcript(utf8('3456'), utf8('PartyA'), utf8('2345'), utf8('PartyB')))).toBe(t["transcript_ir(b'3456',b'PartyA',b'2345',b'PartyB')"]);
  });

  it('B.3.1 generator', () => {
    const g = v['B.3.1 calculate_generator'];
    const [prs, ci, sid] = [un(g.PRS), un(g.CI), un(g.sid)];
    expect(HEX(generatorString(prs, ci, sid))).toBe(g['generator_string(G.DSI,PRS,CI,sid,H.s_in_bytes)']);
    expect(HEX(sha512(generatorString(prs, ci, sid)))).toBe(g['hash result']);
    expect(HEX(calculateGenerator(prs, ci, sid).toBytes())).toBe(g['encoded generator g']);
    // a password longer than a hash block: no padding, still works
    expect(generatorString(new Uint8Array(200), ci, sid).length).toBe(18 + 202 + 1 + 25 + 17);
  });

  it('B.3.2–B.3.9 shares, K, ISK and session id', () => {
    const t = v['B.3.9 protocol'];
    const [sid, ya, yb, ada, adb] = [un(t.sid), scalarFromBytes(un(t.ya)), scalarFromBytes(un(t.yb)), un(t.ADa), un(t.ADb)];
    const g = calculateGenerator(un(t.PRS), un(t.CI), sid);
    const Ya = g.multiply(ya).toBytes();
    const Yb = g.multiply(yb).toBytes();
    expect(HEX(Ya)).toBe(t.Ya);
    expect(HEX(Yb)).toBe(t.Yb);
    const k = scalarMultVfy(ya, Yb);
    expect(HEX(k)).toBe(t.K);
    expect(scalarMultVfy(yb, Ya)).toEqual(k);
    const tr = transcript(Ya, ada, Yb, adb);
    expect(HEX(sessionKey(sid, k, tr))).toBe(t.ISK_IR);
    expect(HEX(sidOutput(tr))).toBe(t.sid_output_ir);
  });

  it('B.3.10–B.3.11 scalar_mult_vfy: a valid point; invalid and neutral ones abort', () => {
    const t = v['B.3.11 scalar_mult_vfy'];
    const s = scalarFromBytes(un(t.Valid.s));
    expect(HEX(scalarMultVfy(s, un(t.Valid.X)))).toBe(t.Valid['G.scalar_mult_vfy(s,X)']);
    expect(code(() => scalarMultVfy(s, un(t['Invalid Y1'])))).toBe('share');
    expect(code(() => scalarMultVfy(s, un(t['Invalid Y2'])))).toBe('share');
  });
});

describe('exchange', () => {
  it('the same code gives the same session on both sides', () => {
    const s = settings();
    const a = new PakeInitiator(s);
    const b = new PakeResponder(s, a.share);
    const fromB = b.finish(a.confirm(b.share));
    const session = a.finish(fromB.tag);
    expect(session.id).toEqual(fromB.session.id);
    expect(session.id).toHaveLength(32);
    expect(session.key('x')).toEqual(fromB.session.key('x'));
    expect(session.key('x')).toHaveLength(32);
    expect(session.key('x')).not.toEqual(session.key('y'));
    expect(() => session.key('')).toThrow('label');
    expect(() => session.key(5 as unknown as string)).toThrow('label');
    expect(() => session.key('channel initiator')).toThrow('SecureChannel');
    expect([session.role, fromB.session.role]).toEqual(['initiator', 'responder']);
  });

  it('a wrong code, context, role name or session id is refused – by the responder first', () => {
    const s = settings();
    for (const other of [{ password: utf8('K3QN') }, { context: 'test|room v2' }, { initiator: 'x' }, { responder: 'x' }, { sessionId: new Uint8Array(32) }]) {
      const a = new PakeInitiator(s);
      const b = new PakeResponder({ ...s, ...other }, a.share);
      const tag = a.confirm(b.share);
      expect(code(() => b.finish(tag))).toBe('tag');
      expect(code(() => b.finish(tag))).toBe('state'); // one guess only
      expect(code(() => a.finish(new Uint8Array(64)))).toBe('tag');
      expect(code(() => a.finish(new Uint8Array(64)))).toBe('state');
    }
  });

  it('a share or a tag changed on the way, sent back or of a wrong shape is refused', () => {
    const s = settings();
    const other = new PakeInitiator(s);
    for (const bad of [new Uint8Array(32), new Uint8Array(32).fill(255), new Uint8Array(31), new Uint8Array(33), 'x' as unknown as Uint8Array]) {
      expect(code(() => new PakeInitiator(s).confirm(bad))).toBe('share');
      expect(code(() => new PakeResponder(s, bad))).toBe('share');
    }
    const a = new PakeInitiator(s);
    const b = new PakeResponder(s, a.share);
    // the middle gives each side its own share: valid group elements, but nobody accepts
    const tag = a.confirm(other.share);
    expect(code(() => b.finish(tag))).toBe('tag');
    // the initiator does not accept its own share or its own tag
    const c = new PakeInitiator(s);
    expect(code(() => c.confirm(c.share.slice()))).toBe('share');
    expect(code(() => c.confirm(b.share))).toBe('state');
    const d = new PakeInitiator(s);
    const e = new PakeResponder(s, d.share);
    const own = d.confirm(e.share);
    expect(code(() => d.finish(own))).toBe('tag');
    for (const bad of [new Uint8Array(63), 'x' as unknown as Uint8Array]) expect(code(() => new PakeResponder(s, d.share).finish(bad))).toBe('tag');
    expect(code(() => new PakeInitiator(s).finish(own))).toBe('state');
  });

  it('messages recorded in one exchange are useless in another', () => {
    const s = settings();
    const a = new PakeInitiator(s);
    const b = new PakeResponder(s, a.share);
    const tag = a.confirm(b.share);
    const again = new PakeResponder(s, a.share); // even with the same session id the responder's share is new
    expect(again.share).not.toEqual(b.share);
    expect(code(() => again.finish(tag))).toBe('tag');
  });

  it('in the middle with the code: a different id on each side', () => {
    const s = settings();
    const a = new PakeInitiator(s);
    const m1 = new PakeResponder(s, a.share);
    const m2 = new PakeInitiator(s);
    const b = new PakeResponder(s, m2.share);
    const atA = a.finish(m1.finish(a.confirm(m1.share)).tag);
    const atB = b.finish(m2.confirm(b.share)).session;
    expect(atA.id).not.toEqual(atB.id);
  });

  it('refuses empty or ambiguous settings', () => {
    const bad = (o: object) => () => new PakeInitiator(settings(o as Partial<PakeSettings>));
    expect(bad({ password: new Uint8Array(0) })).toThrow('password');
    expect(bad({ password: 'K3QM' })).toThrow('password');
    expect(bad({ sessionId: new Uint8Array(15) })).toThrow('session id');
    expect(bad({ sessionId: new Uint8Array(65) })).toThrow('session id');
    expect(bad({ sessionId: 'x' })).toThrow('session id');
    expect(bad({ context: '' })).toThrow('context');
    expect(bad({ context: 5 })).toThrow('context');
    expect(bad({ initiator: '\ud800' })).toThrow('initiator');
    expect(bad({ responder: '' })).toThrow('responder');
    expect(bad({ responder: 'pupil' })).toThrow('differ');
  });

  it('the settings and shares may be wiped or changed after the call – also a Buffer, whose slice is only a view', () => {
    const s = settings();
    class View extends Uint8Array { override slice(a?: number, b?: number) { return this.subarray(a, b) as never; } }
    const copy = { ...s, password: s.password.slice(), sessionId: new View(s.sessionId) as Uint8Array };
    const a = new PakeInitiator(copy);
    copy.password.fill(0);
    copy.sessionId.fill(0);
    const share = new View(a.share);
    const b = new PakeResponder(s, share);
    share.fill(0);
    const answer = new View(b.share);
    const tag = a.confirm(answer);
    answer.fill(0);
    expect(a.finish(b.finish(tag).tag).id).toHaveLength(32);
  });
});

describe('scalars', () => {
  it('252 bits, little endian, never zero', () => {
    const bytes = [new Uint8Array(32), new Uint8Array(32).fill(255)];
    const random = vi.fn(() => bytes.shift()!);
    expect(sampleScalar(random)).toBe(2n ** 252n - 1n);
    expect(random).toHaveBeenCalledTimes(2);
    expect(sampleScalar()).toBeLessThan(ristretto255.Point.Fn.ORDER);
  });
});

describe('our fixed vectors (pake-0.24.0.json) – later versions must give the same', () => {
  it('the whole exchange, keys and id', () => {
    const s: PakeSettings = { password: un(own.password), context: own.context, initiator: own.initiator, responder: own.responder, sessionId: un(own.sessionId) };
    const a = new PakeInitiator(s, scalarFromBytes(un(own.ya)));
    const b = new PakeResponder(s, a.share, scalarFromBytes(un(own.yb)));
    const tagA = a.confirm(b.share);
    const { tag, session } = b.finish(tagA);
    expect({ shareA: hex(a.share), shareB: hex(b.share), tagA: hex(tagA), tagB: hex(tag), id: hex(session.id), key: hex(channelKey(session, 'initiator')) }).toEqual({
      shareA: own.shareA, shareB: own.shareB, tagA: own.tagA, tagB: own.tagB, id: own.id, key: own.keyChannelInitiator,
    });
    // the tags are the ones of draft 10.4: MAC(H("CPaceMac" ‖ sid ‖ ISK), lv_cat(Y, AD)) with the role names as AD
    const [A, B] = [utf8(s.initiator), utf8(s.responder)];
    const ci = lvCat(utf8(s.context), A, B);
    const k = calculateGenerator(s.password, ci, s.sessionId).multiply(scalarFromBytes(un(own.ya))).multiply(scalarFromBytes(un(own.yb))).toBytes();
    const isk = sessionKey(s.sessionId, k, transcript(a.share, A, b.share, B));
    expect(hex(hmac(sha512, macKey(s.sessionId, isk), lvCat(a.share, A)))).toBe(own.tagA);
  });

  it('only the safe part is public', () => {
    expect(Object.keys(api).filter((k) => /pake|scalar|generator|sessionKey|macKey|sidOutput/i.test(k)).sort()).toEqual([
      'PAKE_SESSION_ID_MAX', 'PAKE_SESSION_ID_MIN', 'PAKE_SHARE_LEN', 'PAKE_TAG_LEN', 'PakeError', 'PakeInitiator', 'PakeResponder',
    ]);
  });
});
