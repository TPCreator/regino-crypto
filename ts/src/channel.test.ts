import { afterEach, describe, expect, it, vi } from 'vitest';
import { CHANNEL_MAX_MESSAGES, CHANNEL_MAX_PLAINTEXT, CHANNEL_OVERHEAD, openAt, SecureChannel } from './channel';
import { PakeInitiator, PakeResponder, scalarFromBytes, type PakeSession } from './pake';
import v from '../../testvectors/regino/pake-0.24.0.json';

const utf8 = (s: string) => new TextEncoder().encode(s);
const text = (b: Uint8Array) => new TextDecoder().decode(b);
const un = (h: string) => Uint8Array.from(h.match(/../g) ?? [], (x) => parseInt(x, 16));
const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

function sessions(): [PakeSession, PakeSession] {
  const s = { password: utf8('K3QM'), context: 'test', initiator: 'a', responder: 'b', sessionId: crypto.getRandomValues(new Uint8Array(16)) };
  const a = new PakeInitiator(s);
  const b = new PakeResponder(s, a.share);
  const r = b.finish(a.confirm(b.share));
  return [a.finish(r.tag), r.session];
}
async function pair() {
  const [x, y] = sessions();
  return [await SecureChannel.open(x), await SecureChannel.open(y)] as const;
}

afterEach(() => vi.restoreAllMocks());

describe('encrypted channel', () => {
  it('both directions, in the order of the calls', async () => {
    const [a, b] = await pair();
    const boxes = await Promise.all(['1', '2', '3'].map((t) => a.seal(utf8(t))));
    expect(boxes[0]).toHaveLength(1 + CHANNEL_OVERHEAD);
    expect((await Promise.all(boxes.map((x) => b.open(x)))).map(text)).toEqual(['1', '2', '3']);
    expect(text(await a.open(await b.seal(utf8('späť'))))).toBe('späť');
    // the same text looks different every time
    const [p, q] = [await a.seal(utf8('x')), await a.seal(utf8('x'))];
    expect(p).not.toEqual(q);
  });

  it('a repeated, left out, changed, reflected or foreign message ends the channel', async () => {
    const cases: ((a: SecureChannel, b: SecureChannel) => Promise<Uint8Array>)[] = [
      async (a, b) => { const m = await a.seal(utf8('1')); await b.open(m); return m; },
      async (a) => { await a.seal(utf8('1')); return a.seal(utf8('2')); },
      async (a) => { const m = await a.seal(utf8('1')); m[0] = m[0]! ^ 1; return m; },
      async (_a, b) => b.seal(utf8('1')),
      async () => (await pair())[0].seal(utf8('1')),
      async () => new Uint8Array(3),
    ];
    for (const make of cases) {
      const [a, b] = await pair();
      const bad = await make(a, b);
      await expect(b.open(bad)).rejects.toThrow('ended');
      await expect(b.open(await a.seal(utf8('next')))).rejects.toThrow('ended');
      await expect(b.seal(utf8('x'))).rejects.toThrow('ended');
    }
  });

  it('one channel per session and a limit of messages', async () => {
    const [x, y] = sessions();
    const a = await openAt(x, CHANNEL_MAX_MESSAGES - 1);
    await expect(SecureChannel.open(x)).rejects.toThrow('already');
    const b = await openAt(y, CHANNEL_MAX_MESSAGES - 1);
    const last = await a.seal(utf8('last'));
    expect(text(await b.open(last))).toBe('last');
    // the receiver's own limit: not even tried
    const decrypt = vi.spyOn(crypto.subtle, 'decrypt');
    await expect(b.open(last)).rejects.toThrow('ended');
    expect(decrypt).not.toHaveBeenCalled();
    expect(() => ((x as { role: string }).role = 'responder')).toThrow();
    await expect(a.seal(utf8('one more'))).rejects.toThrow('Too many');
  });

  it('bad input is refused without using up a number; the length has a limit', async () => {
    const [a, b] = await pair();
    for (const bad of [undefined, 'abc', new Uint8Array(CHANNEL_MAX_PLAINTEXT + 1)]) await expect(a.seal(bad as Uint8Array)).rejects.toThrow('at most');
    expect(text(await b.open(await a.seal(utf8('ok'))))).toBe('ok');
    expect(await b.open(await a.seal(new Uint8Array(CHANNEL_MAX_PLAINTEXT)))).toHaveLength(CHANNEL_MAX_PLAINTEXT);
    await expect(b.open('abc' as unknown as Uint8Array)).rejects.toThrow('ended');
  });

  it('the bytes may be changed right after the call – also in a Buffer, whose slice is only a view', async () => {
    class View extends Uint8Array { override slice(x?: number, y?: number) { return this.subarray(x, y) as never; } }
    const [a, b] = await pair();
    const plain = new View(utf8('hello'));
    const sealed = a.seal(plain);
    plain.fill(88);
    const box = new View(await sealed);
    const opened = b.open(box);
    box.fill(0);
    expect(text(await opened)).toBe('hello');
  });

  it('the order holds even when Web Crypto finishes in another order, and nothing after a bad message opens', async () => {
    const [a, b] = await pair();
    const { encrypt, decrypt } = crypto.subtle;
    const slowFirst = (f: typeof encrypt) => {
      let n = 0;
      return async (...x: Parameters<typeof encrypt>) => {
        await new Promise((r) => setTimeout(r, n++ === 0 ? 30 : 0));
        return f.apply(crypto.subtle, x);
      };
    };
    vi.spyOn(crypto.subtle, 'encrypt').mockImplementation(slowFirst(encrypt) as typeof encrypt);
    vi.spyOn(crypto.subtle, 'decrypt').mockImplementation(slowFirst(decrypt) as typeof decrypt);
    const order: string[] = [];
    const boxes = await Promise.all(['1', '2', '3', '4'].map((t) => a.seal(utf8(t)).then((x) => (order.push(`s${t}`), x))));
    boxes[2]![0]! ^= 1;
    const results = await Promise.allSettled(boxes.map((x, i) => b.open(x).then((p) => (order.push(`o${i + 1}`), text(p)))));
    expect(order).toEqual(['s1', 's2', 's3', 's4', 'o1', 'o2']);
    expect(results.map((r) => r.status)).toEqual(['fulfilled', 'fulfilled', 'rejected', 'rejected']);
  });

  it('fixed vector: later versions must give the same bytes', async () => {
    const s = { password: un(v.password), context: v.context, initiator: v.initiator, responder: v.responder, sessionId: un(v.sessionId) };
    const a = new PakeInitiator(s, scalarFromBytes(un(v.ya)));
    const b = new PakeResponder(s, a.share, scalarFromBytes(un(v.yb)));
    const r = b.finish(a.confirm(b.share));
    const [ca, cb] = [await SecureChannel.open(a.finish(r.tag)), await SecureChannel.open(r.session)];
    for (const m of v.messages) expect(hex(await (m.from === 'initiator' ? ca : cb).seal(utf8(m.text)))).toBe(m.box);
  });
});
