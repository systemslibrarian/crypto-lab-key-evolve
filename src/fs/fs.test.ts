import { createPublicKey, createPrivateKey, verify as nodeVerify, createHmac, hkdfSync, createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { x25519 } from '@noble/curves/ed25519.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { hmac } from '@noble/hashes/hmac.js';
import { sha256 } from '@noble/hashes/sha2.js';
import vectors from './rfc8032-vectors.json';
import { fromHex, hexOf, parseHex } from './bytes';
import { publicOf, sign, verify } from './ed25519';
import {
  aliveCoversOnlyFuture, certBytes, keyGen, leafLabel, msgBytes, retire, signNow, snapshot, TREE_REFUSAL, update,
  verifyBound, verifyUnbound, type Signature,
} from './tree';
import { Receiver, RECEIVER_REFUSAL } from './receiver';
import { decryptRun, ENC_NOTES } from './scenarios';
import { thiefSign } from './thief';
import { next, out, stateAt } from './fsprg';
import { decryptWith, encryptTo, publicKeys, secretsFrom } from './encrypt';
import { seededBytes } from '../testing/seeded';

const nodeKey = (pub: Uint8Array) => createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(pub)]), format: 'der', type: 'spki' });
const hello = new TextEncoder().encode('hello');

describe('Ed25519 known answers (RFC 8032 §7.1)', () => {
  it('the five RFC 8032 Ed25519 vectors, including the 1023-byte message: public key and signature match', () => {
    expect(vectors.vectors.map((v) => v.name)).toEqual(['TEST 1', 'TEST 2', 'TEST 3', 'TEST 1024', 'TEST SHA(abc)']);
    expect(vectors.vectors[3].message.length / 2).toBe(1023);
    for (const v of vectors.vectors) {
      expect(hexOf(publicOf(fromHex(v.secret))), v.name).toBe(v.public);
      const sig = sign(fromHex(v.secret), fromHex(v.message));
      expect(hexOf(sig), v.name).toBe(v.signature);
      expect(verify(fromHex(v.public), fromHex(v.message), sig)).toBe(true);
    }
  });
  it('rejects a flipped bit, a wrong key and malformed lengths; refuses a short secret', () => {
    const v = vectors.vectors[2];
    const [pub, msg, sig] = [fromHex(v.public), fromHex(v.message), fromHex(v.signature)];
    expect(verify(pub, Uint8Array.from(msg, (b, i) => (i === 0 ? b ^ 1 : b)), sig)).toBe(false);
    expect(verify(pub, msg, Uint8Array.from(sig, (b, i) => (i === 40 ? b ^ 1 : b)))).toBe(false);
    expect(verify(fromHex(vectors.vectors[1].public), msg, sig)).toBe(false);
    expect(verify(pub, msg, sig.subarray(0, 63))).toBe(false);
    expect(verify(pub.subarray(0, 31), msg, sig)).toBe(false);
    expect(() => sign(new Uint8Array(31), msg)).toThrow('32 bytes');
  });
});

describe('X25519, HMAC-SHA-256, HKDF-SHA-256 and SHA-256 known answers', () => {
  it('X25519, RFC 7748 §6.1: both public keys and the shared secret', () => {
    const a = fromHex('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a');
    const b = fromHex('5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb');
    expect(hexOf(x25519.getPublicKey(a))).toBe('8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a');
    expect(hexOf(x25519.getPublicKey(b))).toBe('de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f');
    expect(hexOf(x25519.getSharedSecret(a, x25519.getPublicKey(b)))).toBe('4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742');
  });
  it('HMAC-SHA-256, RFC 4231 test cases 6 and 7 (a 131-byte key, longer than one block)', () => {
    const key = new Uint8Array(131).fill(0xaa);
    const e = (s: string) => new TextEncoder().encode(s);
    expect(hexOf(hmac(sha256, key, e('Test Using Larger Than Block-Size Key - Hash Key First')))).toBe('60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54');
    expect(hexOf(hmac(sha256, key, e('This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.')))).toBe('9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2');
  });
  it('HKDF-SHA-256, RFC 5869 A.1 and A.2 (82 bytes of output, three blocks)', () => {
    const r = (a: number, n: number) => Uint8Array.from({ length: n }, (_, i) => a + i);
    expect(hexOf(hkdf(sha256, new Uint8Array(22).fill(11), r(0, 13), r(0xf0, 10), 42))).toBe('3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865');
    expect(hexOf(hkdf(sha256, r(0, 80), r(0x60, 80), r(0xb0, 80), 82))).toBe(
      'b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87',
    );
  });
  it('AES-256-GCM through WebCrypto, GCM specification test case 16 (60 bytes, four blocks, with AAD)', async () => {
    const ab = (h: string) => fromHex(h).slice().buffer as ArrayBuffer;
    const key = await crypto.subtle.importKey('raw', ab('feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308'), 'AES-GCM', false, ['encrypt']);
    const ct = new Uint8Array(await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: ab('cafebabefacedbaddecaf888'), additionalData: ab('feedfacedeadbeeffeedfacedeadbeefabaddad2') }, key,
      ab('d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39'),
    ));
    expect(hexOf(ct)).toBe('522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662' + '76fc6ece0f4e1768cddf8853bb2d551b');
  });
  it('the test randomness is SHA-256(label ‖ uint32be(i)), as the brief\'s Python computed it', () => {
    const r = seededBytes();
    const d0 = createHash('sha256').update(Buffer.concat([Buffer.from('key-evolve test rng'), Buffer.from([0, 0, 0, 0])])).digest();
    const d1 = createHash('sha256').update(Buffer.concat([Buffer.from('key-evolve test rng'), Buffer.from([0, 0, 0, 1])])).digest();
    expect(Buffer.from(r(32)).equals(d0)).toBe(true);
    expect(Buffer.from(r(16)).equals(d1.subarray(0, 16))).toBe(true);
    expect(Buffer.from(r(16)).equals(d1.subarray(16))).toBe(true);
  });
});

describe('The Bellare–Miner certification tree (brief acceptance values F–H, computed by a separate Python script)', () => {
  it('F: depth 3 from the test randomness: the root public key and the root certificate', () => {
    const st = keyGen(3, seededBytes());
    expect(hexOf(st.root)).toBe('d136e572d76a29c7f605a5992336d7190e94ce1b6e1a275750707bca6d00cf42');
    expect(hexOf(st.chain[0].cert)).toBe('d10c143ef69dc61d9001a6a0ba2b9edf296d438e8961bdc0e3aa4155bdd6b4e2a66f6321e4f670101887b3c394c638fa21b8993f0a929ff7c5824b11d257b60d');
  });
  it('G: after five updates the signer holds exactly the secrets of 101 and 11, and node 10\'s certificate is the brief\'s', () => {
    const rand = seededBytes();
    const st = keyGen(3, rand);
    for (let i = 0; i < 5; i++) update(st, rand);
    expect(st.period).toBe(5);
    expect([...st.alive.keys()].sort()).toEqual(['101', '11']);
    // A certificate below the root, where the node's name is not empty: node 10's on its children.
    expect(hexOf(st.chain[2].cert)).toBe('6c575137309790e71e393ff952044de1110e6de70bd8c89e324c26422551902989f19040c4091bda91476b4eb942d4652c0e69c38d084c8331ccf5361d48100b');
  });
  it('H: the period-5 signature on "hello" — leaf signature, verifies as period 5, refused as period 4, 452 bytes', () => {
    const rand = seededBytes();
    const st = keyGen(3, rand);
    for (let i = 0; i < 5; i++) update(st, rand);
    const sig = signNow(st, hello);
    expect(hexOf(sig.leafSig)).toBe('6af43d37d6d77f1d3d1b4b2c00304c68402898b6ee1fa75e91d088aa5a4cbf2ef7b52baf10dd081cc90cb97f5b7f1ebea75f384567a7c214062afee7db05aa08');
    expect(verifyBound(st.root, 3, sig, hello).ok).toBe(true);
    expect(verifyBound(st.root, 3, { ...sig, period: 4 }, hello).ok).toBe(false);
    expect(sig.kind === 'bound' && 4 + sig.links.reduce((n, l) => n + l.left.length + l.right.length + l.cert.length, 0) + sig.leafSig.length).toBe(452);
  });
  it('the encodings: cert and message bytes laid out byte for byte', () => {
    const l = new Uint8Array(32).fill(1);
    const r = new Uint8Array(32).fill(2);
    expect(Buffer.from(certBytes('10', l, r)).equals(Buffer.concat([Buffer.from('key-evolve/cert/v1'), Buffer.from([0, 2]), Buffer.from('10'), l, r]))).toBe(true);
    expect(Buffer.from(msgBytes(258, hello)).equals(Buffer.concat([Buffer.from('key-evolve/msg/v1'), Buffer.from([0, 0, 0, 1, 2]), Buffer.from('hello')]))).toBe(true);
    expect(leafLabel(5, 4)).toBe('0101');
  });
  it('every signature over 16 periods verifies, also under node:crypto, and the secrets held cover only the future', () => {
    const rand = seededBytes('walk');
    const st = keyGen(4, rand);
    for (let j = 0; j < 16; j++) {
      expect(aliveCoversOnlyFuture(st)).toBe(true);
      expect(st.alive.size).toBeLessThanOrEqual(5); // the leaf and at most one right child per level
      const sig = signNow(st, hello);
      expect(verifyBound(st.root, 4, sig, hello).ok).toBe(true);
      if (sig.kind === 'bound') {
        // Independent check of the leaf signature with node:crypto.
        const leafPk = [...sig.links.map((x, l) => (leafLabel(j, 4)[l] === '0' ? x.left : x.right))].at(-1)!;
        expect(nodeVerify(null, Buffer.from(msgBytes(j, hello)), nodeKey(leafPk), Buffer.from(sig.leafSig))).toBe(true);
      }
      if (j < 15) update(st, rand);
    }
    expect(() => update(st, rand)).toThrow('used up');
  });
  it('fails closed with named checks: out-of-range period, wrong chain length, a swapped child, another message', () => {
    const rand = seededBytes('fail');
    const st = keyGen(3, rand);
    update(st, rand);
    const sig = signNow(st, hello) as Extract<Signature, { kind: 'bound' }>;
    const failed = (s: Signature, m = hello) => verifyBound(st.root, 3, s, m).checks.filter((c) => !c.ok).map((c) => c.key);
    expect(failed({ ...sig, period: 8 })).toEqual(['range']);
    expect(failed({ ...sig, period: -1 })).toEqual(['range']);
    expect(failed({ ...sig, period: 1.5 })).toEqual(['range']);
    expect(failed({ ...sig, links: sig.links.slice(1) })).toEqual(['links']);
    const swapped = sig.links.map((l, i) => (i === 2 ? { ...l, left: l.right, right: l.left } : l));
    expect(failed({ ...sig, links: swapped })).toEqual(['cert-2', 'leaf']);
    expect(failed(sig, new TextEncoder().encode('hellO'))).toEqual(['leaf']);
    expect(failed({ ...sig, links: sig.links.map((l, i) => (i === 0 ? { ...l, left: l.left.subarray(0, 31) } : l)) })).toContain('cert-0');
  });
});

describe('The thief', () => {
  it('honest tree, break-in at 6 of 16: derives valid signatures for 6…15 and every attempt at 0…5 is refused', () => {
    const rand = seededBytes('thief');
    const st = keyGen(4, rand);
    for (let i = 0; i < 6; i++) update(st, rand);
    const stolen = snapshot(st);
    for (let t = 0; t < 16; t++) {
      const a = thiefSign([stolen], t, hello, seededBytes(`t${t}`));
      expect(a.move, `period ${t}`).toBe(t >= 6 ? 'derive' : 'relabel');
      expect(verifyBound(st.root, 4, a.sig, hello).ok, `period ${t}`).toBe(t >= 6);
    }
  });
  it('a swap copy from period 2 lets the thief sign for 2…5 too; 0 and 1 stay refused', () => {
    const rand = seededBytes('swap');
    const st = keyGen(4, rand);
    update(st, rand);
    update(st, rand);
    const old = snapshot(st);
    for (let i = 0; i < 4; i++) update(st, rand);
    const ok = [...Array(16).keys()].map((t) => verifyBound(st.root, 4, thiefSign([snapshot(st), old], t, hello, rand).sig, hello).ok);
    expect(ok).toEqual([false, false, ...new Array(14).fill(true)]);
  });
  it('the kept seed rebuilds the owner\'s own path for every period: the signature equals the owner\'s, byte for byte', () => {
    const rand = seededBytes('seed');
    const st = keyGen(4, rand, 'kept-seed');
    const sigs: Signature[] = [];
    for (let j = 0; j < 10; j++) {
      sigs.push(signNow(st, hello));
      update(st, rand);
    }
    expect(aliveCoversOnlyFuture(st)).toBe(true);
    for (let t = 0; t < 10; t++) {
      const a = thiefSign([snapshot(st)], t, hello, rand);
      expect(a.move).toBe('seed');
      expect(verifyBound(st.root, 4, a.sig, hello).ok).toBe(true);
      expect(JSON.stringify(a.sig, (_k, v) => (v instanceof Uint8Array ? hexOf(v) : v))).toBe(JSON.stringify(sigs[t], (_k, v) => (v instanceof Uint8Array ? hexOf(v) : v)));
    }
  });
  it('unbound certificates: the relabelled signature passes the deployment\'s verifier and fails a bound one', () => {
    const rand = seededBytes('unbound');
    const st = keyGen(4, rand, 'unbound');
    const sigs: Signature[] = [];
    for (let j = 0; j < 9; j++) {
      sigs.push(signNow(st, hello));
      expect(verifyUnbound(st.root, 4, sigs[j], hello).ok).toBe(true);
      update(st, rand);
    }
    expect(aliveCoversOnlyFuture(st)).toBe(true);
    const a = thiefSign([snapshot(st)], 3, hello, rand);
    expect(a.move).toBe('relabel');
    const v = verifyUnbound(st.root, 4, a.sig, hello);
    expect(v.ok).toBe(true);
    expect(v.checks.find((c) => c.key === 'position')).toMatchObject({ enforced: false });
    expect(verifyBound(st.root, 4, a.sig, hello).ok).toBe(false);
    for (let t = 9; t < 16; t++) expect(verifyUnbound(st.root, 4, thiefSign([snapshot(st)], t, hello, rand).sig, hello).ok).toBe(true);
  });
});

describe('Forward-secure generator and decryption (acceptance value I)', () => {
  const seed = createHash('sha256').update('key-evolve enc seed').digest();
  it('I: FsGen with HMAC-SHA-256 — Out_0, Out_7, pk_0, pk_7 and State_3 as the brief\'s Python computed them', () => {
    const s0 = new Uint8Array(seed);
    expect(hexOf(s0)).toBe('bf4ae76b3ccc0f6db2bac92348eeb58a1b72db772e150e6a99df5061c6d4cc5b');
    expect(hexOf(out(s0))).toBe('8366feb7f8784af06d26978933f297af3fe685b7c266c5150e61e9797c63cad6');
    expect(hexOf(out(stateAt(s0, 0, 7)))).toBe('4476b3a719bd904d1cf60ae5b5981da8a41c389787ef78035ffdc1e62a39f34a');
    const pks = publicKeys(s0);
    expect(hexOf(pks[0])).toBe('ae6b53ab83c43348292858b3aa1c65f73b00aa884ba4113c44ba1ab9b14f1a7d');
    expect(hexOf(pks[7])).toBe('e98266f8c8a92164bd8f92016bc3e2a7f4368b88a434791532280a157b3e984a');
    expect(hexOf(stateAt(s0, 0, 3))).toBe('01ffe749195900ccd50461bb829826e69932a26b5087b5a40b06d006eb2d7d9b');
    // A second route: node:crypto's HMAC.
    expect(Buffer.from(next(s0)).equals(createHmac('sha256', seed).update(Buffer.from([0])).digest())).toBe(true);
    expect(() => stateAt(s0, 3, 2)).toThrow('cannot be stepped back');
  });
  it('a break-in at period 3 opens periods 3…7 and none of 0…2; the period is bound by the KDF and the AAD', async () => {
    const s0 = new Uint8Array(seed);
    const pks = publicKeys(s0);
    const rand = seededBytes('enc');
    const cts = await Promise.all(pks.map((_, i) => encryptTo(pks, i, new TextEncoder().encode(`note ${i}`), rand)));
    const thief = secretsFrom(stateAt(s0, 0, 3), 3);
    for (let i = 0; i < 8; i++) {
      const pt = await decryptWith(thief[i], pks[i], cts[i]);
      expect(pt === null ? null : new TextDecoder().decode(pt)).toBe(i >= 3 ? `note ${i}` : null);
    }
    // Every other period's secret fails on period 5's ciphertext; so does a relabelled period.
    for (let i = 0; i < 8; i++) if (i !== 5) expect(await decryptWith(thief[i] ?? out(stateAt(s0, 0, i)), pks[5], cts[5])).toBeNull();
    expect(await decryptWith(thief[5], pks[5], { ...cts[5], period: 6 })).toBeNull();
    const tampered = { ...cts[5], ct: Uint8Array.from(cts[5].ct, (b, k) => (k === 0 ? b ^ 1 : b)) };
    expect(await decryptWith(thief[5], pks[5], tampered)).toBeNull();
    // HKDF: the page's derivation agrees with node:crypto's HKDF for period 5.
    const z = x25519.getSharedSecret(thief[5]!, cts[5].epk);
    const okm = Buffer.from(hkdfSync('sha256', z, Buffer.concat([cts[5].epk, pks[5]]), Buffer.concat([Buffer.from('key-evolve/enc/v1'), Buffer.from([0, 0, 0, 5])]), 44));
    const k = await crypto.subtle.importKey('raw', okm.subarray(0, 32), 'AES-GCM', false, ['decrypt']);
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: okm.subarray(32), additionalData: Buffer.from([0, 0, 0, 5]) }, k, cts[5].ct.slice().buffer as ArrayBuffer);
    expect(new TextDecoder().decode(pt)).toBe('note 5');
  });
  it('parses hex strictly', () => {
    expect(parseHex('0aFF')).toEqual(Uint8Array.of(10, 255));
    for (const bad of ['0', 'zz', 'a b', 5, null]) expect(parseHex(bad)).toBeNull();
  });
});

describe('The sequential receiver (review KE1): one state at a time', () => {
  // The instructor's oracle, kept here in the test: the seeded source's first draw is State_0 =
  // SHA-256(label ‖ 00000000), and node:crypto's HMAC walks the chain. The receiver never shows State_0.
  const label = 'key-evolve receiver';
  const s0 = createHash('sha256').update(Buffer.concat([Buffer.from(label), Buffer.from([0, 0, 0, 0])])).digest();
  const chain: Buffer[] = [s0];
  for (let i = 1; i < 8; i++) chain.push(createHmac('sha256', chain[i - 1]).update(Buffer.from([0])).digest());
  const X_PKCS8 = Buffer.from('302e020100300506032b656e04220420', 'hex');
  const xPub = (state: Buffer): string => {
    const outI = createHmac('sha256', state).update(Buffer.from([1])).digest();
    return createPublicKey(createPrivateKey({ key: Buffer.concat([X_PKCS8, outI]), format: 'der', type: 'pkcs8' })).export({ format: 'der', type: 'spki' }).subarray(12).toString('hex');
  };
  it('the state boundary: in every period the receiver holds exactly one 32-byte state — node:crypto’s State_i — and never an earlier one', () => {
    const r = Receiver.create(seededBytes(label));
    expect(r.publicKeys.map((p) => hexOf(p))).toEqual(chain.map(xPub));
    for (let i = 0; i < 8; i++) {
      expect(r.period).toBe(i);
      const held = r.held();
      expect(held).toHaveLength(1);
      expect(held[0].length).toBe(32);
      expect(hexOf(held[0])).toBe(chain[i].toString('hex'));
      for (let j = 0; j < i; j++) expect(hexOf(held[0])).not.toBe(chain[j].toString('hex'));
      // What a break-in copies is a copy: changing it changes nothing the receiver holds.
      const stolen = r.expose();
      stolen.fill(0);
      expect(hexOf(r.held()[0])).toBe(chain[i].toString('hex'));
      if (i < 7) r.update();
    }
  });
  it('FAIL-CLOSED: the receiver refuses mail from a later period, cannot open earlier mail with any of the keys its state produces, and cannot move past the last period', async () => {
    const r = Receiver.create(seededBytes(label));
    const rand = seededBytes('receiver mail');
    const cts = [];
    for (let i = 0; i < 8; i++) cts.push(await encryptTo(r.publicKeys, i, new TextEncoder().encode(ENC_NOTES[i]), rand));
    expect(new TextDecoder().decode((await r.open(cts[0])).plaintext!)).toBe(ENC_NOTES[0]);
    for (let i = 0; i < 3; i++) r.update();
    const early = await r.open(cts[5]);
    expect(early).toEqual({ plaintext: null, refusal: RECEIVER_REFUSAL.notYet(5, 3), keysTried: 0 });
    const past = await r.open(cts[1]);
    // From State_3 the receiver can make the keys of periods 3 … 7: five keys, none of which opens period 1.
    expect(past).toEqual({ plaintext: null, refusal: RECEIVER_REFUSAL.past(1, 3, 5), keysTried: 5 });
    expect(new TextDecoder().decode((await r.open(cts[3])).plaintext!)).toBe(ENC_NOTES[3]);
    for (let i = 3; i < 7; i++) r.update();
    expect(() => r.update()).toThrow(RECEIVER_REFUSAL.usedUp(7));
    expect(r.period).toBe(7);
  });
  it('exhibit 03 is built from the receiver: each note read in its own period, one state held throughout; at a break-in at 3 the receiver opens only note 3 of those sent, and the thief notes 3 to 7', async () => {
    const d = await decryptRun(3, seededBytes(label));
    expect(d.heldPerPeriod).toEqual([1, 1, 1, 1, 1, 1, 1, 1]);
    expect(d.stolenState).toBe(chain[3].toString('hex'));
    expect(d.publicKeys).toEqual(chain.map(xPub));
    expect(d.rows.map((x) => x.receiverThen)).toEqual(ENC_NOTES);
    expect(d.rows.map((x) => x.sentByBreakIn)).toEqual([true, true, true, true, false, false, false, false]);
    expect(d.rows.map((x) => x.receiverAtBreakIn)).toEqual([null, null, null, ENC_NOTES[3], null, null, null, null]);
    expect(d.rows.slice(0, 3).map((x) => x.receiverAtBreakInRefusal)).toEqual([0, 1, 2].map((p) => RECEIVER_REFUSAL.past(p, 3, 5)));
    expect(d.rows.map((x) => x.thief)).toEqual([null, null, null, ...ENC_NOTES.slice(3)]);
  });
});

describe('The key’s last period and retirement (review KE3)', () => {
  it('the final period still signs, the key cannot move on, and retiring erases the final leaf', () => {
    const rand = seededBytes('retire');
    const st = keyGen(4, rand);
    for (let i = 0; i < 15; i++) update(st, rand);
    expect(st.period).toBe(15);
    expect([...st.alive.keys()]).toEqual(['1111']);
    const last = signNow(st, hello);
    expect(verifyBound(st.root, 4, last, hello).ok).toBe(true);
    expect(() => update(st, rand)).toThrow(TREE_REFUSAL.usedUp(15));
    expect(retire(st)).toEqual(['1111']);
    expect(st.alive.size).toBe(0);
    expect(st.retired).toBe(true);
    // Retiring erases secrets; it does not revoke: the period-15 signature still verifies.
    expect(verifyBound(st.root, 4, last, hello).ok).toBe(true);
  });
  it('FAIL-CLOSED: a retired key refuses to sign, to update and to retire again, and a thief who copies it holds nothing', () => {
    const rand = seededBytes('retire early');
    const st = keyGen(4, rand);
    for (let i = 0; i < 6; i++) update(st, rand);
    // At period 6 = 0110 the signer holds the leaf 0110, the right children 0111 and 1.
    expect(retire(st)).toEqual(['0110', '0111', '1']);
    expect(() => signNow(st, hello)).toThrow(TREE_REFUSAL.retired);
    expect(() => update(st, rand)).toThrow(TREE_REFUSAL.retired);
    expect(() => retire(st)).toThrow(TREE_REFUSAL.retired);
    expect(snapshot(st).alive.size).toBe(0);
  });
  it('rollback: a backup of period 3’s state, restored at period 10, signs for period 5 and the verifier accepts — a persistent, forward-only period counter is a deployment requirement', () => {
    const rand = seededBytes('rollback');
    const st = keyGen(4, rand);
    for (let i = 0; i < 3; i++) update(st, rand);
    const backup = snapshot(st);
    for (let i = 3; i < 10; i++) update(st, rand);
    // The live signer cannot sign for period 5; the restored backup can, and nothing in the signature tells them apart.
    expect(verifyBound(st.root, 4, thiefSign([snapshot(st)], 5, hello, rand).sig, hello).ok).toBe(false);
    for (let i = 3; i < 5; i++) update(backup, rand);
    const replayed = signNow(backup, hello);
    expect(replayed.period).toBe(5);
    expect(verifyBound(st.root, 4, replayed, hello).ok).toBe(true);
  });
});
