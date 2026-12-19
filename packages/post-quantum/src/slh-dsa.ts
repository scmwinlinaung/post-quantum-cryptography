/**
 * SLH-DSA: Stateless Hash-Based Digital Signature Standard (FIPS 205),
 * a.k.a. SPHINCS+ v3.1 — owned pure-TypeScript implementation, a
 * line-for-line twin of the Dart package's lib/src/slh_dsa.dart.
 *
 * ONE table-driven core (n, h, d, k, a + a shake/sha2 hash context) serves
 * all twelve parameter sets; the SHA2 instantiation needs SHA-256/SHA-512 +
 * HMAC, which are owned in src/sha2.ts (zero runtime dependencies).
 *
 * Ported from the audited MIT `paulmillr/noble-post-quantum` v0.7.1
 * (Copyright (c) 2024 Paul Miller) and byte-validated against the NIST ACVP
 * SLH-DSA keyGen/sigGen/sigVer vectors for every parameter set. Not
 * constant-time; see SECURITY.md at the repository root.
 *
 * WOTS+ signs with Winternitz chains; XMSS-style Merkle trees aggregate
 * one-time keys into FORS / hypertree structures so a single signature
 * reveals no reusable secret. `s` sets minimize signature size (tall trees),
 * `f` sets minimize signing time (wide, short trees).
 */

import { shake256 } from './hash.js';
import { hmac, sha256, sha512, Sha256, Sha512 } from './sha2.js';
import {
  abytes,
  bytesCoder,
  bytesEqual,
  cleanBytes,
  copyBytes,
  concatBytes,
  getMask,
  getMessage,
  randomBytes,
  splitCoder,
  validateSigOpts,
  validateVerOpts,
  vecCoder,
  type SigOpts,
  type VerOpts,
} from './utils.js';

// Internal option keys: `context` is consumed by the public wrapper when it
// formats M' and must not be forwarded (an accepted-but-unread key would be
// a silent downgrade); verification reads no options at all.
const INTERNAL_SIG_OPT_KEYS = /* @__PURE__ */ Object.freeze(['extraEntropy'] as const);
const INTERNAL_VER_OPT_KEYS = /* @__PURE__ */ Object.freeze([] as const);

/** FIPS 205 Table 2 core parameters shared by the SHA2/SHAKE pair of a row. */
export type SlhParams = {
  /** Security parameter in bytes. */
  n: number;
  /** Total hypertree height. */
  h: number;
  /** Number of hypertree layers. */
  d: number;
  /** Number of FORS trees. */
  k: number;
  /** Height of each FORS tree. */
  a: number;
  /** Target security level in bits (128/192/256). */
  securityLevel: number;
};

/** Table 2 rows (noble PARAMS numbering); w = 16 and lg_w = 4 everywhere. */
const PARAMS: Record<string, SlhParams> = /* @__PURE__ */ (() =>
  Object.freeze({
    '128s': Object.freeze({ n: 16, h: 63, d: 7, k: 14, a: 12, securityLevel: 128 }),
    '128f': Object.freeze({ n: 16, h: 66, d: 22, k: 33, a: 6, securityLevel: 128 }),
    '192s': Object.freeze({ n: 24, h: 63, d: 7, k: 17, a: 14, securityLevel: 192 }),
    '192f': Object.freeze({ n: 24, h: 66, d: 22, k: 33, a: 8, securityLevel: 192 }),
    '256s': Object.freeze({ n: 32, h: 64, d: 8, k: 22, a: 14, securityLevel: 256 }),
    '256f': Object.freeze({ n: 32, h: 68, d: 17, k: 35, a: 9, securityLevel: 256 }),
  } as const))();

// FIPS 205 ADRS.setTypeAndClear selectors.
const AddressType = {
  WOTS: 0,
  WOTSPK: 1,
  HASHTREE: 2,
  FORSTREE: 3,
  FORSPK: 4,
  WOTSPRF: 5,
  FORSPRF: 6,
} as const;

/**
 * Tweaked-hash context bound to one keypair: the five FIPS 205 hash
 * functions (F/H/T_l/H_msg/PRF/PRF_msg) over one hash instantiation.
 * SHAKE contexts return freshly allocated buffers; SHA2 contexts return
 * views into per-context scratch (one lane each), so callers must consume
 * or copy a result before the next call on the same lane.
 */
type SlhContext = {
  PRFaddr: (addr: Uint8Array) => Uint8Array;
  PRFmsg: (skPRF: Uint8Array, random: Uint8Array, msg: Uint8Array) => Uint8Array;
  Hmsg: (R: Uint8Array, pk: Uint8Array, m: Uint8Array, outLen: number) => Uint8Array;
  thash1: (input: Uint8Array, addr: Uint8Array) => Uint8Array;
  thashN: (blocks: number, input: Uint8Array, addr: Uint8Array) => Uint8Array;
  clean: () => void;
};

type GetContext = (
  opts: SlhParams
) => (pubSeed: Uint8Array, skSeed?: Uint8Array) => SlhContext;

/** FIPS 205 Algorithm 4 `base_2^b`: big-endian bit stream to base-2^b digits. */
function base2b(outLen: number, b: number): (bytes: Uint8Array) => Uint32Array {
  const mask = getMask(b);
  return (bytes: Uint8Array): Uint32Array => {
    const baseB = new Uint32Array(outLen);
    for (let out = 0, pos = 0, bits = 0, total = 0; out < outLen; out++) {
      while (bits < b) {
        total = (total << 8) | bytes[pos++]!;
        bits += 8;
      }
      bits -= b;
      baseB[out] = (total >>> bits) & mask;
    }
    return baseB;
  };
}

function bytesToNumberBE(bytes: Uint8Array): bigint {
  let out = 0n;
  for (const b of bytes) out = (out << 8n) | BigInt(b);
  return out;
}

function getMaskBig(bits: number): bigint {
  return (1n << BigInt(bits)) - 1n; // 4 -> 0b1111
}

function numberToBytesBE(n: number, len: number): Uint8Array {
  const out = new Uint8Array(len);
  let v = n;
  for (let i = len - 1; i >= 0; i--, v >>>= 8) out[i] = v & 0xff;
  return out;
}

/** SLH-DSA signer; the SHA2/SHAKE pair of a Table 2 row instantiates it. */
export type SlhDsa = {
  info: { type: 'slh-dsa' };
  securityLevel: number;
  lengths: {
    seed: number;
    publicKey: number;
    secretKey: number;
    signature: number;
    signRand: number;
  };
  keygen: (seed?: Uint8Array) => { publicKey: Uint8Array; secretKey: Uint8Array };
  getPublicKey: (secretKey: Uint8Array) => Uint8Array;
  sign: (msg: Uint8Array, secretKey: Uint8Array, opts?: SigOpts) => Uint8Array;
  verify: (sig: Uint8Array, msg: Uint8Array, publicKey: Uint8Array, opts?: VerOpts) => boolean;
  /**
   * FIPS 205 internal interface: sign/verify take the message bytes AS-IS
   * (no `0x00 || len(ctx) || ctx` prefix). `context` is not accepted here;
   * `extraEntropy` works as on `sign`.
   */
  internal: {
    info: { type: 'internal-slh-dsa' };
    lengths: SlhDsa['lengths'];
    keygen: SlhDsa['keygen'];
    getPublicKey: SlhDsa['getPublicKey'];
    sign: (msg: Uint8Array, secretKey: Uint8Array, opts?: { extraEntropy?: Uint8Array | false }) => Uint8Array;
    verify: (sig: Uint8Array, msg: Uint8Array, publicKey: Uint8Array) => boolean;
  };
};

function gen(opts: SlhParams, hashOpts: { isCompressed: boolean; getContext: GetContext }): SlhDsa {
  const { n: N, h: H, d: D, k: K, a: A, securityLevel } = opts;
  const getContext = hashOpts.getContext(opts);
  const W = 16; // Winternitz parameter (FIPS 205 fixes w = 16)
  const WOTS_LOGW = 4;
  const WOTS_LEN1 = Math.floor((8 * N) / WOTS_LOGW);
  const WOTS_LEN2 = N <= 8 ? 2 : N <= 136 ? 3 : 4;
  const TREE_HEIGHT = Math.floor(H / D);
  const WOTS_LEN = WOTS_LEN1 + WOTS_LEN2;

  let ADDR_BYTES = 22;
  let OFFSET_LAYER = 0;
  let OFFSET_TREE = 1;
  let OFFSET_TYPE = 9;
  let OFFSET_KP_ADDR2 = 12;
  let OFFSET_KP_ADDR1 = 13;
  let OFFSET_CHAIN_ADDR = 17;
  let OFFSET_TREE_INDEX = 18;
  let OFFSET_HASH_ADDR = 21;
  if (!hashOpts.isCompressed) {
    ADDR_BYTES = 32;
    OFFSET_LAYER += 3;
    OFFSET_TREE += 7;
    OFFSET_TYPE += 10;
    OFFSET_KP_ADDR2 += 10;
    OFFSET_KP_ADDR1 += 10;
    OFFSET_CHAIN_ADDR += 10;
    OFFSET_TREE_INDEX += 10;
    OFFSET_HASH_ADDR += 10;
  }

  type AddrOpts = {
    type?: (typeof AddressType)[keyof typeof AddressType];
    height?: number;
    tree?: bigint;
    index?: number;
    layer?: number;
    chain?: number;
    hash?: number;
    keypair?: number;
    subtreeAddr?: Uint8Array;
    keypairAddr?: Uint8Array;
  };

  /** Mutates and returns `addr` in place (fresh ADRS when omitted). */
  const setAddr = (o: AddrOpts, addr: Uint8Array = new Uint8Array(ADDR_BYTES)): Uint8Array => {
    if (o.height !== undefined) addr[OFFSET_CHAIN_ADDR] = o.height;
    if (o.layer !== undefined) addr[OFFSET_LAYER] = o.layer;
    if (o.type !== undefined) addr[OFFSET_TYPE] = o.type;
    if (o.chain !== undefined) addr[OFFSET_CHAIN_ADDR] = o.chain;
    if (o.hash !== undefined) addr[OFFSET_HASH_ADDR] = o.hash;
    if (o.index !== undefined) {
      addr[OFFSET_TREE_INDEX + 0] = o.index >>> 24;
      addr[OFFSET_TREE_INDEX + 1] = o.index >>> 16;
      addr[OFFSET_TREE_INDEX + 2] = o.index >>> 8;
      addr[OFFSET_TREE_INDEX + 3] = o.index;
    }
    if (o.subtreeAddr) addr.set(o.subtreeAddr.subarray(0, OFFSET_TREE + 8));
    if (o.tree !== undefined) {
      let t = o.tree;
      for (let i = 7; i >= 0; i--, t >>= 8n) addr[OFFSET_TREE + i] = Number(t & 0xffn);
    }
    if (o.keypair !== undefined) {
      addr[OFFSET_KP_ADDR1] = o.keypair;
      if (TREE_HEIGHT > 8) addr[OFFSET_KP_ADDR2] = o.keypair >>> 8;
    }
    if (o.keypairAddr) {
      addr.set(o.keypairAddr.subarray(0, OFFSET_TREE + 8));
      addr[OFFSET_KP_ADDR1] = o.keypairAddr[OFFSET_KP_ADDR1]!;
      if (TREE_HEIGHT > 8) addr[OFFSET_KP_ADDR2] = o.keypairAddr[OFFSET_KP_ADDR2]!;
    }
    return addr;
  };

  const chainCoder = base2b(WOTS_LEN2, WOTS_LOGW);
  const chainLengths = (msg: Uint8Array): Uint32Array => {
    const W1 = base2b(WOTS_LEN1, WOTS_LOGW)(msg);
    let csum = 0;
    for (let i = 0; i < W1.length; i++) csum += W - 1 - W1[i]!; // checksum
    // csum <<= (8 − ((len2 · lg(w)) mod 8)) mod 8
    csum <<= (8 - ((WOTS_LEN2 * WOTS_LOGW) % 8)) % 8;
    const W2 = chainCoder(numberToBytesBE(csum, Math.ceil((WOTS_LEN2 * WOTS_LOGW) / 8)));
    const lengths = new Uint32Array(WOTS_LEN);
    lengths.set(W1);
    lengths.set(W2, W1.length);
    return lengths;
  };
  const messageToIndices = base2b(K, A);

  const TREE_BITS = TREE_HEIGHT * (D - 1);
  const LEAF_BITS = TREE_HEIGHT;
  const hashMsgCoder = splitCoder(
    'hashedMessage',
    bytesCoder(Math.ceil((A * K) / 8)),
    bytesCoder(Math.ceil(TREE_BITS / 8)),
    bytesCoder(Math.ceil(TREE_HEIGHT / 8))
  );
  // digest ← Hmsg(R, PK.seed, PK.root, M); split into md / tree / leaf and
  // mask the spare high bits (the spec's mod-2^k steps).
  const hashMessage = (R: Uint8Array, pkSeed: Uint8Array, msg: Uint8Array, context: SlhContext) => {
    const digest = context.Hmsg(R, pkSeed, msg, hashMsgCoder.bytesLen);
    const [md, tmpIdxTree, tmpIdxLeaf] = hashMsgCoder.decode(digest);
    const tree = bytesToNumberBE(tmpIdxTree) & getMaskBig(TREE_BITS);
    const leafIdx = Number(bytesToNumberBE(tmpIdxLeaf)) & getMask(LEAF_BITS);
    return { tree, leafIdx, md };
  };

  // Iterative xmss_node/xmss_sign core: collapses sibling pairs on a stack
  // and records auth-path siblings while walking to the target leaf.
  const treehash =
    (height: number, leafFn: (leafIdx: number, addrOffset: number, context: SlhContext, info: any) => Uint8Array) =>
    (
      context: SlhContext,
      leafIdx: number,
      idxOffset: number,
      treeAddr: Uint8Array,
      info: any
    ): { root: Uint8Array; authPath: Uint8Array } => {
      const maxIdx = (1 << height) - 1;
      const stack = new Uint8Array(height * N);
      const authPath = new Uint8Array(height * N);
      const current = new Uint8Array(2 * N);
      const cur0 = current.subarray(0, N);
      const cur1 = current.subarray(N);
      for (let idx = 0; ; idx++) {
        const addrOffset = idx + idxOffset;
        cur1.set(leafFn(leafIdx, addrOffset, context, info));
        let h = 0;
        for (let i = idx, o = idxOffset, l = leafIdx; ; h++, i >>>= 1, l >>>= 1, o >>>= 1) {
          if (h === height) return { root: cur1, authPath };
          if ((i ^ l) === 1) authPath.set(cur1.subarray(0, N), h * N);
          if ((i & 1) === 0 && idx < maxIdx) break;
          setAddr({ height: h + 1, index: (i >> 1) + (o >> 1) }, treeAddr);
          cur0.set(stack.subarray(h * N, h * N + N));
          cur1.set(context.thashN(2, current, treeAddr));
        }
        stack.set(cur1.subarray(0, N), h * N);
      }
    };

  type LeafInfo = {
    wotsSig: Uint8Array;
    wotsSteps: Uint32Array;
    leafAddr: Uint8Array;
    pkAddr: Uint8Array;
  };
  const wotsTreehash = treehash(
    TREE_HEIGHT,
    (leafIdx: number, addrOffset: number, context: SlhContext, info: LeafInfo) => {
      const wotsPk = new Uint8Array(WOTS_LEN * N);
      // keygen() passes leafIdx = ~0 >>> 0 so no real leaf matches: every
      // chain runs to its public-key endpoint with no signature capture.
      const wotsKmask = addrOffset === leafIdx ? 0 : ~0 >>> 0;
      setAddr({ keypair: addrOffset }, info.leafAddr);
      setAddr({ keypair: addrOffset }, info.pkAddr);
      for (let i = 0; i < WOTS_LEN; i++) {
        const wotsK = info.wotsSteps[i]! | wotsKmask;
        const pk = wotsPk.subarray(i * N, (i + 1) * N);
        setAddr({ chain: i, hash: 0, type: AddressType.WOTSPRF }, info.leafAddr);
        pk.set(context.PRFaddr(info.leafAddr));
        setAddr({ type: AddressType.WOTS }, info.leafAddr);
        for (let k = 0; ; k++) {
          if (k === wotsK) info.wotsSig.set(pk, i * N);
          if (k === W - 1) break;
          setAddr({ hash: k }, info.leafAddr);
          pk.set(context.thash1(pk, info.leafAddr));
        }
      }
      return context.thashN(WOTS_LEN, wotsPk, info.pkAddr);
    }
  );

  const forsTreehash = treehash(
    A,
    (_leafIdx: number, addrOffset: number, context: SlhContext, forsLeafAddr: Uint8Array) => {
      setAddr({ type: AddressType.FORSPRF, index: addrOffset }, forsLeafAddr);
      const prf = context.PRFaddr(forsLeafAddr);
      setAddr({ type: AddressType.FORSTREE }, forsLeafAddr);
      return context.thash1(prf, forsLeafAddr);
    }
  );

  // xmss_sign fused with the subtree-root computation ht_sign needs: one
  // tree walk yields the WOTS/auth-path signature AND the next-layer root.
  const merkleSign = (
    context: SlhContext,
    wotsAddr: Uint8Array,
    treeAddr: Uint8Array,
    leafIdx: number,
    prevRoot: Uint8Array = new Uint8Array(N)
  ): { root: Uint8Array; sigWots: Uint8Array; sigAuth: Uint8Array } => {
    setAddr({ type: AddressType.HASHTREE }, treeAddr);
    const info: LeafInfo = {
      wotsSig: new Uint8Array(WOTS_LEN * N),
      wotsSteps: chainLengths(prevRoot),
      leafAddr: setAddr({ subtreeAddr: wotsAddr }),
      pkAddr: setAddr({ type: AddressType.WOTSPK, subtreeAddr: wotsAddr }),
    };
    const { root, authPath } = wotsTreehash(context, leafIdx, 0, treeAddr, info);
    return {
      root,
      sigWots: info.wotsSig.subarray(0, WOTS_LEN * N),
      sigAuth: authPath,
    };
  };

  // Algorithm 11: fold AUTH siblings into the root, reusing one 2N buffer
  // and swapping which half receives the sibling at each level.
  const computeRoot = (
    leaf: Uint8Array,
    leafIdx: number,
    idxOffset: number,
    authPath: Uint8Array,
    treeHeight: number,
    context: SlhContext,
    addr: Uint8Array
  ): Uint8Array => {
    const buffer = new Uint8Array(2 * N);
    const b0 = buffer.subarray(0, N);
    const b1 = buffer.subarray(N, 2 * N);
    if ((leafIdx & 1) !== 0) {
      b1.set(leaf.subarray(0, N));
      b0.set(authPath.subarray(0, N));
    } else {
      b0.set(leaf.subarray(0, N));
      b1.set(authPath.subarray(0, N));
    }
    leafIdx >>>= 1;
    idxOffset >>>= 1;
    for (let i = 0; i < treeHeight - 1; i++, leafIdx >>= 1, idxOffset >>= 1) {
      setAddr({ height: i + 1, index: leafIdx + idxOffset }, addr);
      const a = authPath.subarray((i + 1) * N, (i + 2) * N);
      if ((leafIdx & 1) !== 0) {
        b1.set(context.thashN(2, buffer, addr));
        b0.set(a);
      } else {
        buffer.set(context.thashN(2, buffer, addr));
        b1.set(a);
      }
    }
    setAddr({ height: treeHeight, index: leafIdx + idxOffset }, addr);
    return context.thashN(2, buffer, addr);
  };

  const seedCoder = splitCoder('seed', bytesCoder(N), bytesCoder(N), bytesCoder(N));
  const publicCoder = splitCoder('publicKey', bytesCoder(N), bytesCoder(N));
  // sk embeds the public key as raw bytes (noble uses a length number here).
  const secretCoder = splitCoder('secretKey', bytesCoder(N), bytesCoder(N), bytesCoder(publicCoder.bytesLen));
  const forsCoder = vecCoder(splitCoder('fors', bytesCoder(N), bytesCoder(N * A)), K);
  const wotsCoder = vecCoder(splitCoder('wots', bytesCoder(WOTS_LEN * N), bytesCoder(TREE_HEIGHT * N)), D);
  const sigCoder = splitCoder('signature', bytesCoder(N), forsCoder, wotsCoder); // R || fors || wots
  const lengths = Object.freeze({
    publicKey: publicCoder.bytesLen,
    secretKey: secretCoder.bytesLen,
    signature: sigCoder.bytesLen,
    seed: seedCoder.bytesLen,
    signRand: N,
  });

  const internal: SlhDsa['internal'] = {
    info: Object.freeze({ type: 'internal-slh-dsa' }),
    lengths,
    keygen(seed?: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array } {
      if (seed !== undefined) abytes(seed, seedCoder.bytesLen, 'seed');
      const seedBytes = seed === undefined ? randomBytes(seedCoder.bytesLen) : copyBytes(seed);
      // SK.seed, SK.prf, PK.seed: three random n-byte strings.
      const [secretSeed, secretPRF, publicSeed] = seedCoder.decode(seedBytes);
      const context = getContext(publicSeed, secretSeed);
      // ADRS.setLayerAddress(d − 1); PK.root ← xmss_node(SK.seed, 0, h′, ...)
      const topTreeAddr = setAddr({ layer: D - 1 });
      const wotsAddr = setAddr({ layer: D - 1 });
      const { root } = merkleSign(context, wotsAddr, topTreeAddr, ~0 >>> 0);
      const publicKey = publicCoder.encode([publicSeed, root]);
      const secretKey = secretCoder.encode([secretSeed, secretPRF, publicKey]);
      context.clean();
      cleanBytes(secretSeed, secretPRF, root, wotsAddr, topTreeAddr, seedBytes);
      return { publicKey, secretKey };
    },
    getPublicKey: (secretKey: Uint8Array): Uint8Array => {
      const [_skSeed, _skPRF, pk] = secretCoder.decode(secretKey);
      return Uint8Array.from(pk);
    },
    sign: (msg: Uint8Array, sk: Uint8Array, sigOpts: { extraEntropy?: Uint8Array | false } = {}) => {
      sigOpts = validateSigOpts(sigOpts, INTERNAL_SIG_OPT_KEYS) as { extraEntropy?: Uint8Array | false };
      let { extraEntropy: random } = sigOpts;
      const [skSeed, skPRF, pk] = secretCoder.decode(sk);
      const [pkSeed] = publicCoder.decode(pk);
      // opt_rand: PK.seed (deterministic), fresh randomness (hedged), or caller bytes.
      if (random === false) random = copyBytes(pkSeed);
      else if (random === undefined) random = randomBytes(N);
      else random = copyBytes(random);
      abytes(random, N, 'extraEntropy');
      const context = getContext(pkSeed, skSeed);
      // R ← PRFmsg(SK.prf, opt_rand, M)
      const R = context.PRFmsg(skPRF, random, msg);
      let { tree, leafIdx, md } = hashMessage(R, pk, msg, context);
      const wotsAddr = setAddr({ type: AddressType.WOTS, tree, keypair: leafIdx });
      const roots: Uint8Array[] = [];
      const forsLeaf = setAddr({ keypairAddr: wotsAddr });
      const forsTreeAddr = setAddr({ keypairAddr: wotsAddr });
      const indices = messageToIndices(md);
      const fors: [Uint8Array, Uint8Array][] = [];
      for (let i = 0; i < indices.length; i++) {
        const idxOffset = i << A;
        setAddr({ type: AddressType.FORSPRF, height: 0, index: indices[i]! + idxOffset }, forsTreeAddr);
        // Copy: PRFaddr may return a scratch view retained across forsTreehash.
        const prf = copyBytes(context.PRFaddr(forsTreeAddr));
        setAddr({ type: AddressType.FORSTREE }, forsTreeAddr);
        const { root, authPath } = forsTreehash(context, indices[i]!, idxOffset, forsTreeAddr, forsLeaf);
        roots.push(root);
        fors.push([prf, authPath]);
      }
      const forsPkAddr = setAddr({ type: AddressType.FORSPK, keypairAddr: wotsAddr });
      // Copy: root must survive every hash call in the hypertree loop below.
      const root = copyBytes(context.thashN(K, concatBytes(...roots), forsPkAddr));
      const treeAddr = setAddr({ type: AddressType.HASHTREE });
      const wots: [Uint8Array, Uint8Array][] = [];
      for (let i = 0; i < D; i++, tree >>= BigInt(TREE_HEIGHT)) {
        setAddr({ tree, layer: i }, treeAddr);
        setAddr({ subtreeAddr: treeAddr, keypair: leafIdx }, wotsAddr);
        const { sigWots, sigAuth, root: r } = merkleSign(context, wotsAddr, treeAddr, leafIdx, root);
        root.set(r);
        cleanBytes(r);
        wots.push([sigWots, sigAuth]);
        leafIdx = Number(tree & getMaskBig(TREE_HEIGHT));
      }
      context.clean();
      const SIG = sigCoder.encode([R, fors, wots]);
      cleanBytes(R, random, treeAddr, wotsAddr, forsLeaf, forsTreeAddr, indices, roots);
      return SIG;
    },
    verify: (sig: Uint8Array, msg: Uint8Array, publicKey: Uint8Array) => {
      validateVerOpts({}, INTERNAL_VER_OPT_KEYS);
      const [pkSeed, pubRoot] = publicCoder.decode(publicKey);
      const pk = publicKey;
      // FIPS 205 Algorithm 20 step 1: wrong-length signatures return false
      // (must precede sigCoder.decode, which would throw on length).
      abytes(sig, undefined, 'signature');
      if (sig.length !== sigCoder.bytesLen) return false;
      const [random, forsVec, wotsVec] = sigCoder.decode(sig);
      const context = getContext(pkSeed);
      let { tree, leafIdx, md } = hashMessage(random, pk, msg, context);
      const wotsAddr = setAddr({ type: AddressType.WOTS, tree, keypair: leafIdx });
      const roots: Uint8Array[] = [];
      const forsTreeAddr = setAddr({ type: AddressType.FORSTREE, keypairAddr: wotsAddr });
      const indices = messageToIndices(md);
      for (let i = 0; i < forsVec.length; i++) {
        const [prf, authPath] = forsVec[i]!;
        const idxOffset = i << A;
        setAddr({ height: 0, index: indices[i]! + idxOffset }, forsTreeAddr);
        const leaf = context.thash1(prf, forsTreeAddr);
        // Copy: computeRoot returns a thashN scratch view retained in roots.
        roots.push(copyBytes(computeRoot(leaf, indices[i]!, idxOffset, authPath, A, context, forsTreeAddr)));
      }
      const forsPkAddr = setAddr({ type: AddressType.FORSPK, keypairAddr: wotsAddr });
      let root = copyBytes(context.thashN(K, concatBytes(...roots), forsPkAddr));
      const treeAddr = setAddr({ type: AddressType.HASHTREE });
      const wotsPkAddr = setAddr({ type: AddressType.WOTSPK });
      const wotsPk = new Uint8Array(WOTS_LEN * N);
      for (let i = 0; i < wotsVec.length; i++, tree >>= BigInt(TREE_HEIGHT)) {
        const [wots, sigAuth] = wotsVec[i]!;
        setAddr({ tree, layer: i }, treeAddr);
        setAddr({ subtreeAddr: treeAddr, keypair: leafIdx }, wotsAddr);
        setAddr({ keypairAddr: wotsAddr }, wotsPkAddr);
        const chainLens = chainLengths(root);
        for (let j = 0; j < WOTS_LEN; j++) {
          setAddr({ chain: j }, wotsAddr);
          const steps = W - 1 - chainLens[j]!;
          const start = chainLens[j]!;
          const out = wotsPk.subarray(j * N);
          out.set(wots.subarray(j * N, (j + 1) * N));
          for (let k = start; k < start + steps && k < W; k++) {
            setAddr({ hash: k }, wotsAddr);
            out.set(context.thash1(out, wotsAddr));
          }
        }
        const leaf = context.thashN(WOTS_LEN, wotsPk, wotsPkAddr);
        // Copy: root is read by chainLengths after later hash calls.
        root = copyBytes(computeRoot(leaf, leafIdx, 0, sigAuth, TREE_HEIGHT, context, treeAddr));
        leafIdx = Number(tree & getMaskBig(TREE_HEIGHT));
      }
      return bytesEqual(root, pubRoot);
    },
  };

  return {
    info: Object.freeze({ type: 'slh-dsa' }),
    securityLevel,
    lengths,
    keygen: internal.keygen,
    getPublicKey: internal.getPublicKey,
    sign: (msg, secretKey, sigOpts = {}) => {
      sigOpts = validateSigOpts(sigOpts);
      const M = getMessage(msg, sigOpts.context);
      const res = internal.sign(
        M,
        secretKey,
        // Conditional spread: exactOptionalPropertyTypes rejects `undefined`.
        ...(sigOpts.extraEntropy !== undefined ? [{ extraEntropy: sigOpts.extraEntropy }] : [])
      );
      cleanBytes(M);
      return res;
    },
    verify: (sig, msg, publicKey, verOpts = {}) => {
      verOpts = validateVerOpts(verOpts);
      return internal.verify(sig, getMessage(msg, verOpts.context), publicKey);
    },
    internal,
  };
}

// --------------------------------------------------- SHAKE instantiation --

// FIPS 205 §11.1: SHAKE contexts hash full uncompressed 32-byte addresses.
// Each call is a fresh SHAKE256 absorb of PK.seed (or SK.prf) + inputs; no
// state is cached, so every result is an independent allocation.
const genShake: GetContext =
  (opts: SlhParams) =>
  (pubSeed: Uint8Array, skSeed?: Uint8Array): SlhContext => {
    const { n: N } = opts;
    const thash = (blocks: number, input: Uint8Array, addr: Uint8Array): Uint8Array => {
      const len = blocks * N;
      return shake256
        .create({ dkLen: N })
        .update(pubSeed)
        .update(addr)
        .update(input.length === len ? input : input.subarray(0, len))
        .digest();
    };
    return {
      PRFaddr: (addr: Uint8Array): Uint8Array => {
        if (!skSeed) throw new Error('no sk seed');
        return shake256.create({ dkLen: N }).update(pubSeed).update(addr).update(skSeed).digest();
      },
      PRFmsg: (skPRF: Uint8Array, random: Uint8Array, msg: Uint8Array): Uint8Array =>
        shake256.create({ dkLen: N }).update(skPRF).update(random).update(msg).digest(),
      Hmsg: (R: Uint8Array, pk: Uint8Array, m: Uint8Array, outLen: number): Uint8Array =>
        shake256.create({ dkLen: outLen }).update(R.subarray(0, N)).update(pk).update(m).digest(),
      thash1: (input: Uint8Array, addr: Uint8Array) => thash(1, input, addr),
      thashN: thash,
      clean: () => {},
    };
  };

// ----------------------------------------------------- SHA2 instantiation --

// FIPS 205 §11.2: compressed 22-byte addresses; category-1 (128) keeps
// everything on SHA-256, category-3/5 (192/256) keep PRFaddr/thash1 on
// SHA-256 but move PRFmsg/Hmsg/thashN to SHA-512.
// One tweaked-hash lane: clone the cached PK.seed-prefixed state, absorb
// ADRS + input, digest into the lane's scratch buffer, and expose its first
// n bytes (a view the caller must consume before the next lane call).
// Structural lane type: Sha256 and Sha512 share this exact surface, and a
// union-typed receiver would break TS's resolution of `_cloneInto`.
type Sha2Lane = {
  _cloneInto(t: any): any;
  update(d: Uint8Array): any;
  digestInto(o: Uint8Array): void;
};
function sha2Thash(base: Sha2Lane, tmp: any, out: Uint8Array, outN: Uint8Array, n: number) {
  return (blocks: number, input: Uint8Array, addr: Uint8Array): Uint8Array => {
    const len = blocks * n;
    base
      ._cloneInto(tmp)
      .update(addr)
      .update(input.length === len ? input : input.subarray(0, len))
      .digestInto(out);
    return outN;
  };
}

const genSha = /* @__PURE__ */ (() => {
  type LaneFn<H extends Sha256 | Sha512 = Sha256 | Sha512> = {
    create(): H;
    blockLen: number;
    outputLen: number;
  };
  return <H0 extends Sha256 | Sha512, H1 extends Sha256 | Sha512>(
    h0: LaneFn<H0>,
    h1: LaneFn<H1>
  ): GetContext =>
    (opts: SlhParams) =>
    (pubSeed: Uint8Array, skSeed?: Uint8Array): SlhContext => {
      const { n: N } = opts;
      // §11.2 prefixes PRF/F/H/T_l with PK.seed || toByte(0, blockLen − n);
      // cache that padded prefix once per lane and clone per call.
      const h0ps = h0.create().update(pubSeed).update(new Uint8Array(h0.blockLen - N));
      const h1ps = h1.create().update(pubSeed).update(new Uint8Array(h1.blockLen - N));
      const h0tmp = h0ps.clone();
      const h1tmp = h1ps.clone();
      const h0out = new Uint8Array(h0.outputLen);
      const h1out = new Uint8Array(h1.outputLen);
      const prfOut = new Uint8Array(h0.outputLen);
      const h0outN = h0out.subarray(0, N);
      const h1outN = h1out.subarray(0, N);
      const prfOutN = prfOut.subarray(0, N);

      const counterB = new Uint8Array(4);
      // RFC 8017 Appendix B.2.1 MGF1, restricted to SLH-DSA's small outputs.
      function mgf1(seed: Uint8Array, length: number, hash: LaneFn): Uint8Array {
        if (length > 2 ** 32) throw new Error('mask too long');
        const out = new Uint8Array(Math.ceil(length / hash.outputLen) * hash.outputLen);
        for (let counter = 0, o = out; o.length; counter++) {
          counterB[0] = counter >>> 24;
          counterB[1] = counter >>> 16;
          counterB[2] = counter >>> 8;
          counterB[3] = counter;
          hash
            .create()
            .update(seed)
            .update(counterB)
            .digestInto(o.subarray(0, hash.outputLen));
          o = o.subarray(hash.outputLen);
        }
        cleanBytes(out.subarray(length));
        return out.subarray(0, length);
      }

      const thash1 = sha2Thash(h0ps, h0tmp, h0out, h0outN, N);
      const thashN = sha2Thash(h1ps, h1tmp, h1out, h1outN, N);

      return {
        PRFaddr: (addr: Uint8Array): Uint8Array => {
          if (!skSeed) throw new Error('no sk seed');
          const lane: Sha2Lane = h0ps;
          lane._cloneInto(h0tmp).update(addr).update(skSeed).digestInto(prfOut);
          return prfOutN;
        },
        PRFmsg: (skPRF: Uint8Array, random: Uint8Array, msg: Uint8Array): Uint8Array =>
          hmac(h1, skPRF, random, msg).subarray(0, N),
        Hmsg: (R: Uint8Array, pk: Uint8Array, m: Uint8Array, outLen: number): Uint8Array => {
          const seed = concatBytes(
            R.subarray(0, N),
            pk.subarray(0, N),
            h1.create().update(R.subarray(0, N)).update(pk).update(m).digest()
          );
          return mgf1(seed, outLen, h1);
        },
        thash1: (input: Uint8Array, addr: Uint8Array) => thash1(1, input, addr),
        thashN,
        clean: () => {
          h0ps.destroy();
          h1ps.destroy();
          h0tmp.destroy();
          h1tmp.destroy();
          cleanBytes(h0out, h1out, prfOut);
        },
      };
    };
})();

const SHA256_SIMPLE = /* @__PURE__ */ { isCompressed: true, getContext: genSha(sha256, sha256) };
const SHA512_SIMPLE = /* @__PURE__ */ { isCompressed: true, getContext: genSha(sha256, sha512) };
const SHAKE_SIMPLE = /* @__PURE__ */ { isCompressed: false, getContext: genShake };

// Table 2 rows: pk 2n, sk 4n, seed 3n; signatures 7856 (128s) … 49856 (256f).
/** SLH-DSA-SHA2-128s: n=16, h=63, d=7, k=14, a=12; sig 7856 B. */
export const slh_dsa_sha2_128s: SlhDsa = /* @__PURE__ */ gen(PARAMS['128s']!, SHA256_SIMPLE);
/** SLH-DSA-SHA2-128f: n=16, h=66, d=22, k=33, a=6; sig 17088 B. */
export const slh_dsa_sha2_128f: SlhDsa = /* @__PURE__ */ gen(PARAMS['128f']!, SHA256_SIMPLE);
/** SLH-DSA-SHA2-192s: n=24, h=63, d=7, k=17, a=14; sig 16224 B. */
export const slh_dsa_sha2_192s: SlhDsa = /* @__PURE__ */ gen(PARAMS['192s']!, SHA512_SIMPLE);
/** SLH-DSA-SHA2-192f: n=24, h=66, d=22, k=33, a=8; sig 35664 B. */
export const slh_dsa_sha2_192f: SlhDsa = /* @__PURE__ */ gen(PARAMS['192f']!, SHA512_SIMPLE);
/** SLH-DSA-SHA2-256s: n=32, h=64, d=8, k=22, a=14; sig 29792 B. */
export const slh_dsa_sha2_256s: SlhDsa = /* @__PURE__ */ gen(PARAMS['256s']!, SHA512_SIMPLE);
/** SLH-DSA-SHA2-256f: n=32, h=68, d=17, k=35, a=9; sig 49856 B. */
export const slh_dsa_sha2_256f: SlhDsa = /* @__PURE__ */ gen(PARAMS['256f']!, SHA512_SIMPLE);
/** SLH-DSA-SHAKE-128s: n=16, h=63, d=7, k=14, a=12; sig 7856 B. */
export const slh_dsa_shake_128s: SlhDsa = /* @__PURE__ */ gen(PARAMS['128s']!, SHAKE_SIMPLE);
/** SLH-DSA-SHAKE-128f: n=16, h=66, d=22, k=33, a=6; sig 17088 B. */
export const slh_dsa_shake_128f: SlhDsa = /* @__PURE__ */ gen(PARAMS['128f']!, SHAKE_SIMPLE);
/** SLH-DSA-SHAKE-192s: n=24, h=63, d=7, k=17, a=14; sig 16224 B. */
export const slh_dsa_shake_192s: SlhDsa = /* @__PURE__ */ gen(PARAMS['192s']!, SHAKE_SIMPLE);
/** SLH-DSA-SHAKE-192f: n=24, h=66, d=22, k=33, a=8; sig 35664 B. */
export const slh_dsa_shake_192f: SlhDsa = /* @__PURE__ */ gen(PARAMS['192f']!, SHAKE_SIMPLE);
/** SLH-DSA-SHAKE-256s: n=32, h=64, d=8, k=22, a=14; sig 29792 B. */
export const slh_dsa_shake_256s: SlhDsa = /* @__PURE__ */ gen(PARAMS['256s']!, SHAKE_SIMPLE);
/** SLH-DSA-SHAKE-256f: n=32, h=68, d=17, k=35, a=9; sig 49856 B. */
export const slh_dsa_shake_256f: SlhDsa = /* @__PURE__ */ gen(PARAMS['256f']!, SHAKE_SIMPLE);
