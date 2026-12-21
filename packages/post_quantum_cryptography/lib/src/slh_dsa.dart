// SLH-DSA: Stateless Hash-Based Digital Signature Standard (FIPS 205),
// a.k.a. SPHINCS+ v3.1.
//
// Scope: the FIPS 205 pure (non-prehash) SLH-DSA interface across all 12
// parameter sets — keygen, getPublicKey, sign (hedged by default,
// `extraEntropy: false` for deterministic per FIPS 205 opt_rand = PK.seed),
// verify, plus the internal raw-message interface (signInternal /
// verifyInternal). Pre-hash SLH-DSA is out of scope and not exposed.
//
// ONE table-driven core (n, h, d, k, a + a shake/sha2 hash context) serves
// all twelve sets; the SHA2 instantiation needs SHA-256/SHA-512 + HMAC,
// owned in hashes/sha2.dart (zero runtime dependencies). Tree indices fit
// Dart's native 64-bit ints (max TREE_BITS = 64 for 256f), so no BigInt
// arithmetic is needed; `>>>` keeps shifted tree values unsigned.
//
// Ported from slh-dsa.ts in noble-post-quantum v0.7.1 (MIT, Copyright
// (c) 2024 Paul Miller) via this repo's TypeScript twin, and byte-validated
// against the NIST ACVP SLH-DSA keyGen/sigGen/sigVer vectors for every
// parameter set. Not constant-time; see SECURITY.md at the repository root.

import 'dart:typed_data';

import 'hashes/sha2.dart';
import 'hashes/shake.dart';
import 'ml_dsa.dart' show SigKeyPair;
import 'utils.dart';

/// FIPS 205 Table 2 core parameters shared by the SHA2/SHAKE pair of a row.
class SlhParams {
  const SlhParams({
    required this.name,
    required this.n,
    required this.h,
    required this.d,
    required this.k,
    required this.a,
    required this.securityLevel,
  });

  final String name;

  /// Security parameter in bytes.
  final int n;

  /// Total hypertree height.
  final int h;

  /// Number of hypertree layers.
  final int d;

  /// Number of FORS trees.
  final int k;

  /// Height of each FORS tree.
  final int a;

  /// Target security level in bits (128/192/256).
  final int securityLevel;
}

const SlhParams _p128s = SlhParams(
    name: 'SLH-DSA-128s', n: 16, h: 63, d: 7, k: 14, a: 12, securityLevel: 128);
const SlhParams _p128f = SlhParams(
    name: 'SLH-DSA-128f', n: 16, h: 66, d: 22, k: 33, a: 6, securityLevel: 128);
const SlhParams _p192s = SlhParams(
    name: 'SLH-DSA-192s', n: 24, h: 63, d: 7, k: 17, a: 14, securityLevel: 192);
const SlhParams _p192f = SlhParams(
    name: 'SLH-DSA-192f', n: 24, h: 66, d: 22, k: 33, a: 8, securityLevel: 192);
const SlhParams _p256s = SlhParams(
    name: 'SLH-DSA-256s', n: 32, h: 64, d: 8, k: 22, a: 14, securityLevel: 256);
const SlhParams _p256f = SlhParams(
    name: 'SLH-DSA-256f', n: 32, h: 68, d: 17, k: 35, a: 9, securityLevel: 256);

// FIPS 205 ADRS.setTypeAndClear selectors.
const int _adrsWots = 0;
const int _adrsWotsPk = 1;
const int _adrsHashTree = 2;
const int _adrsForsTree = 3;
const int _adrsForsPk = 4;
const int _adrsWotsPrf = 5;
const int _adrsForsPrf = 6;

final int _mask64 = 0xffffffffffffffff; // all-ones bit pattern

/// FIPS 205 Algorithm 4 `base_2^b`: big-endian bit stream to base-2^b digits.
Uint32List Function(Uint8List) _base2b(int outLen, int b) {
  final mask = (1 << b) - 1;
  return (Uint8List bytes) {
    final out = Uint32List(outLen);
    int pos = 0, bits = 0, total = 0;
    for (int i = 0; i < outLen; i++) {
      while (bits < b) {
        total = (total << 8) | bytes[pos++];
        bits += 8;
      }
      bits -= b;
      out[i] = (total >>> bits) & mask;
    }
    return out;
  };
}

/// Big-endian byte slice to int (bit pattern preserved even when the top bit
/// makes the Dart int negative — callers only use `&`/`>>>` on the result).
int _bytesToIntBE(Uint8List bytes) {
  var v = 0;
  for (final b in bytes) {
    v = (v << 8) | b;
  }
  return v;
}

Uint8List _intToBytesBE(int v, int len) {
  final out = Uint8List(len);
  var t = v;
  for (int i = len - 1; i >= 0; i--) {
    out[i] = t & 0xff;
    t >>>= 8;
  }
  return out;
}

/// Tweaked-hash context bound to one keypair: the five FIPS 205 hash
/// functions over one hash instantiation. SHAKE contexts return freshly
/// allocated buffers; SHA2 contexts return views into per-context scratch
/// (one lane each), so callers must consume or copy a result before the
/// next call on the same lane.
class _SlhContext {
  _SlhContext({
    required this.prfAddr,
    required this.prfMsg,
    required this.hMsg,
    required this.thash1,
    required this.thashN,
    required this.clean,
  });

  final Uint8List Function(Uint8List addr) prfAddr;
  final Uint8List Function(Uint8List skPrf, Uint8List random, Uint8List msg)
      prfMsg;
  final Uint8List Function(Uint8List r, Uint8List pk, Uint8List m, int outLen)
      hMsg;
  final Uint8List Function(Uint8List input, Uint8List addr) thash1;
  final Uint8List Function(int blocks, Uint8List input, Uint8List addr) thashN;
  final void Function() clean;
}

/// Leaf-capture state threaded through [_wotsTreehash] / [_wotsLeaf].
class _LeafInfo {
  _LeafInfo({
    required this.wotsSig,
    required this.wotsSteps,
    required this.leafAddr,
    required this.pkAddr,
  });

  final Uint8List wotsSig;
  final Uint32List wotsSteps;
  final Uint8List leafAddr;
  final Uint8List pkAddr;
}

/// SLH-DSA signer (FIPS 205); each Table 2 row instantiates one.
class SlhDsa {
  SlhDsa._(this.p, {required bool shake, required bool sha2Category1})
      : _isShake = shake,
        // SHA2 category 1 (128): everything on SHA-256; categories 3/5
        // (192/256) move PRFmsg/Hmsg/thashN to SHA-512 (FIPS 205 §11.2).
        _h0 = sha256Hash,
        _h1 = sha2Category1 ? sha256Hash : sha512Hash {
    final n = p.n;
    _w = 16; // Winternitz parameter (FIPS 205 fixes w = 16)
    _wotsLen1 = (8 * n) ~/ 4;
    _wotsLen2 = n <= 8 ? 2 : 3;
    _treeHeight = p.h ~/ p.d;
    _wotsLen = _wotsLen1 + _wotsLen2;
    _treeBits = _treeHeight * (p.d - 1);
    _leafBits = _treeHeight;
    _mdBytes = (p.a * p.k + 7) ~/ 8;
    _treeBytes = (_treeBits + 7) ~/ 8;
    _leafBytes = (_leafBits + 7) ~/ 8;
    _seedLen = 3 * n;
    _publicKeyLength = 2 * n;
    _secretKeyLength = 4 * n;
    _forsEntry = n * (1 + p.a);
    _wotsEntry = _wotsLen * n;
    _wotsAuth = _treeHeight * n;
    _signatureLength = n + p.k * _forsEntry + p.d * (_wotsEntry + _wotsAuth);
  }

  final SlhParams p;
  final bool _isShake;
  final Sha2HashFn _h0;
  final Sha2HashFn _h1;

  late final int _w;
  late final int _wotsLen1;
  late final int _wotsLen2;
  late final int _treeHeight;
  late final int _wotsLen;
  late final int _treeBits;
  late final int _leafBits;
  late final int _mdBytes;
  late final int _treeBytes;
  late final int _leafBytes;
  late final int _seedLen;
  late final int _publicKeyLength;
  late final int _secretKeyLength;
  late final int _forsEntry;
  late final int _wotsEntry;
  late final int _wotsAuth;
  late final int _signatureLength;

  /// Security level in bits (128/192/256).
  int get securityLevel => p.securityLevel;

  /// Deterministic keygen seed length (3n: SK.seed || SK.prf || PK.seed).
  int get seedLength => _seedLen;
  int get publicKeyLength => _publicKeyLength;
  int get secretKeyLength => _secretKeyLength;
  int get signatureLength => _signatureLength;

  /// Hedged randomness length (n bytes).
  int get signRandLength => p.n;

  // Compressed addresses (22 B) for SHA2, uncompressed (32 B) for SHAKE
  // (FIPS 205 §11.1/§11.2).
  int get _addrBytes => _isShake ? 32 : 22;
  int get _offLayer => _isShake ? 3 : 0;
  int get _offTree => _isShake ? 8 : 1;
  int get _offType => _isShake ? 19 : 9;
  int get _offKpAddr2 => _isShake ? 22 : 12;
  int get _offKpAddr1 => _isShake ? 23 : 13;
  int get _offChainAddr => _isShake ? 27 : 17;
  int get _offTreeIndex => _isShake ? 28 : 18;
  int get _offHashAddr => _isShake ? 31 : 21;

  /// Mutates and returns `addr` in place (fresh ADRS when omitted).
  Uint8List _setAddr(
    Uint8List? addr, {
    int? type,
    int? height,
    int? tree,
    int? index,
    int? layer,
    int? chain,
    int? hash,
    int? keypair,
    Uint8List? subtreeAddr,
    Uint8List? keypairAddr,
  }) {
    final a = addr ?? Uint8List(_addrBytes);
    if (height != null) a[_offChainAddr] = height;
    if (layer != null) a[_offLayer] = layer;
    if (type != null) a[_offType] = type;
    if (chain != null) a[_offChainAddr] = chain;
    if (hash != null) a[_offHashAddr] = hash;
    if (index != null) {
      a[_offTreeIndex + 0] = (index >>> 24) & 0xff;
      a[_offTreeIndex + 1] = (index >>> 16) & 0xff;
      a[_offTreeIndex + 2] = (index >>> 8) & 0xff;
      a[_offTreeIndex + 3] = index & 0xff;
    }
    if (subtreeAddr != null) {
      a.setRange(0, _offTree + 8, subtreeAddr);
    }
    if (tree != null) {
      var t = tree;
      for (int i = 7; i >= 0; i--) {
        a[_offTree + i] = t & 0xff;
        t >>>= 8;
      }
    }
    if (keypair != null) {
      a[_offKpAddr1] = keypair & 0xff;
      if (_treeHeight > 8) a[_offKpAddr2] = (keypair >>> 8) & 0xff;
    }
    if (keypairAddr != null) {
      a.setRange(0, _offTree + 8, keypairAddr);
      a[_offKpAddr1] = keypairAddr[_offKpAddr1];
      if (_treeHeight > 8) a[_offKpAddr2] = keypairAddr[_offKpAddr2];
    }
    return a;
  }

  // ------------------------------------------------------------ WOTS+ ----

  late final Uint32List Function(Uint8List) _chainCoder = _base2b(_wotsLen2, 4);

  /// WOTS+ chain lengths: message digits plus the Winternitz checksum.
  Uint32List _chainLengths(Uint8List msg) {
    final w1 = _base2b(_wotsLen1, 4)(msg);
    int csum = 0;
    for (int i = 0; i < w1.length; i++) {
      csum += _w - 1 - w1[i]; // checksum
    }
    // csum <<= (8 − ((len2 · lg(w)) mod 8)) mod 8
    csum <<= (8 - ((_wotsLen2 * 4) % 8)) % 8;
    final w2 = _chainCoder(_intToBytesBE(csum, (_wotsLen2 * 4 + 7) ~/ 8));
    final lengths = Uint32List(_wotsLen);
    lengths.setRange(0, w1.length, w1);
    lengths.setRange(w1.length, _wotsLen, w2);
    return lengths;
  }

  /// FORS message digest → k base-2^a indices.
  late final Uint32List Function(Uint8List) _indicesOf = _base2b(p.k, p.a);

  late final int _treeMask = _treeBits >= 64 ? _mask64 : (1 << _treeBits) - 1;

  /// Digest ← Hmsg(R, PK.seed, PK.root, M); split into md / tree / leaf and
  /// mask the spare high bits (the spec's mod-2^k steps).
  ({Uint8List md, int tree, int leafIdx}) _hashMessage(
    Uint8List r,
    Uint8List pk,
    Uint8List msg,
    _SlhContext context,
  ) {
    final outLen = _mdBytes + _treeBytes + _leafBytes;
    final digest = context.hMsg(r, pk, msg, outLen);
    final md = digest.sublist(0, _mdBytes);
    final tmpIdxTree = digest.sublist(_mdBytes, _mdBytes + _treeBytes);
    final tmpIdxLeaf = digest.sublist(_mdBytes + _treeBytes);
    final tree = _bytesToIntBE(tmpIdxTree) & _treeMask;
    final leafIdx = _bytesToIntBE(tmpIdxLeaf) & ((1 << _leafBits) - 1);
    return (md: md, tree: tree, leafIdx: leafIdx);
  }

  /// Iterative xmss_node/xmss_sign core: collapses sibling pairs on a stack
  /// and records auth-path siblings while walking to the target leaf.
  ({Uint8List root, Uint8List authPath}) _treehash(
    int height,
    _SlhContext context,
    int leafIdx,
    int idxOffset,
    Uint8List treeAddr,
    _LeafInfo? info,
    Uint8List Function(
            int leafIdx, int addrOffset, _SlhContext context, _LeafInfo? info)
        leafFn,
  ) {
    final n = p.n;
    final maxIdx = (1 << height) - 1;
    final stack = Uint8List(height * n);
    final authPath = Uint8List(height * n);
    final current = Uint8List(2 * n);
    final cur0 = Uint8List.sublistView(current, 0, n);
    final cur1 = Uint8List.sublistView(current, n);
    for (int idx = 0;; idx++) {
      final addrOffset = idx + idxOffset;
      cur1.setRange(0, n, leafFn(leafIdx, addrOffset, context, info));
      int h = 0;
      int i = idx, o = idxOffset, l = leafIdx;
      for (;; h++, i >>>= 1, l >>>= 1, o >>>= 1) {
        if (h == height) {
          return (root: Uint8List.fromList(cur1), authPath: authPath);
        }
        if ((i ^ l) == 1) {
          authPath.setRange(h * n, h * n + n, cur1);
        }
        if ((i & 1) == 0 && idx < maxIdx) break;
        _setAddr(treeAddr, height: h + 1, index: (i >> 1) + (o >> 1));
        cur0.setRange(0, n, stack.sublist(h * n, h * n + n));
        cur1.setRange(0, n, context.thashN(2, current, treeAddr));
      }
      stack.setRange(h * n, h * n + n, cur1);
    }
  }

  /// WOTS+ leaf: pk chains (capturing the signature chain at `wotsSteps`
  /// when this walk signs a real leaf) folded to the leaf root.
  Uint8List _wotsLeaf(
      int leafIdx, int addrOffset, _SlhContext context, _LeafInfo? info) {
    final n = p.n;
    final wotsPk = Uint8List(_wotsLen * n);
    // keygen() passes leafIdx = 0xffffffff so no real leaf matches: every
    // chain runs to its public-key endpoint with no signature capture.
    final wotsKmask = addrOffset == leafIdx ? 0 : 0xffffffff;
    _setAddr(info!.leafAddr, keypair: addrOffset);
    _setAddr(info.pkAddr, keypair: addrOffset);
    for (int i = 0; i < _wotsLen; i++) {
      final wotsK = info.wotsSteps[i] | wotsKmask;
      final pk = Uint8List.sublistView(wotsPk, i * n, (i + 1) * n);
      _setAddr(info.leafAddr, chain: i, hash: 0, type: _adrsWotsPrf);
      pk.setRange(0, n, context.prfAddr(info.leafAddr));
      _setAddr(info.leafAddr, type: _adrsWots);
      for (int k = 0;; k++) {
        if (k == wotsK) info.wotsSig.setRange(i * n, (i + 1) * n, pk);
        if (k == _w - 1) break;
        _setAddr(info.leafAddr, hash: k);
        pk.setRange(0, n, context.thash1(pk, info.leafAddr));
      }
    }
    return context.thashN(_wotsLen, wotsPk, info.pkAddr);
  }

  ({Uint8List root, Uint8List authPath}) _wotsTreehash(
    _SlhContext context,
    int leafIdx,
    int idxOffset,
    Uint8List treeAddr,
    _LeafInfo info,
  ) =>
      _treehash(
          _treeHeight, context, leafIdx, idxOffset, treeAddr, info, _wotsLeaf);

  /// FORS leaf: PRF then T_l keyed by the FORS tree address.
  Uint8List _forsLeaf(
      int leafIdx, int addrOffset, _SlhContext context, _LeafInfo? info) {
    final leafAddr = info!.leafAddr;
    _setAddr(leafAddr, type: _adrsForsPrf, index: addrOffset);
    final prf = context.prfAddr(leafAddr);
    _setAddr(leafAddr, type: _adrsForsTree);
    return context.thash1(prf, leafAddr);
  }

  ({Uint8List root, Uint8List authPath}) _forsTreehash(
    _SlhContext context,
    int leafIdx,
    int idxOffset,
    Uint8List treeAddr,
    Uint8List forsLeafAddr,
  ) {
    final holder = _LeafInfo(
      wotsSig: Uint8List(0),
      wotsSteps: Uint32List(0),
      leafAddr: forsLeafAddr,
      pkAddr: Uint8List(_addrBytes),
    );
    return _treehash(
        p.a, context, leafIdx, idxOffset, treeAddr, holder, _forsLeaf);
  }

  /// xmss_sign fused with the subtree-root computation ht_sign needs: one
  /// tree walk yields the WOTS/auth-path signature AND the next-layer root.
  ({Uint8List root, Uint8List sigWots, Uint8List sigAuth}) _merkleSign(
    _SlhContext context,
    Uint8List wotsAddr,
    Uint8List treeAddr,
    int leafIdx,
    Uint8List prevRoot,
  ) {
    _setAddr(treeAddr, type: _adrsHashTree);
    final info = _LeafInfo(
      wotsSig: Uint8List(_wotsEntry),
      wotsSteps: _chainLengths(prevRoot),
      leafAddr: _setAddr(null, subtreeAddr: wotsAddr),
      pkAddr: _setAddr(null, type: _adrsWotsPk, subtreeAddr: wotsAddr),
    );
    final res = _wotsTreehash(context, leafIdx, 0, treeAddr, info);
    return (
      root: res.root,
      sigWots: Uint8List.fromList(info.wotsSig),
      sigAuth: res.authPath,
    );
  }

  /// Algorithm 11: fold AUTH siblings into the root, reusing one 2n buffer
  /// and swapping which half receives the sibling at each level.
  Uint8List _computeRoot(
    Uint8List leaf,
    int leafIdx,
    int idxOffset,
    Uint8List authPath,
    int treeHeight,
    _SlhContext context,
    Uint8List addr,
  ) {
    final n = p.n;
    final buffer = Uint8List(2 * n);
    final b0 = Uint8List.sublistView(buffer, 0, n);
    final b1 = Uint8List.sublistView(buffer, n);
    if ((leafIdx & 1) != 0) {
      b1.setRange(0, n, leaf);
      b0.setRange(0, n, authPath);
    } else {
      b0.setRange(0, n, leaf);
      b1.setRange(0, n, authPath);
    }
    var idx = leafIdx >>> 1;
    var off = idxOffset >>> 1;
    for (int i = 0; i < treeHeight - 1; i++, idx >>>= 1, off >>>= 1) {
      _setAddr(addr, height: i + 1, index: idx + off);
      final a = Uint8List.sublistView(authPath, (i + 1) * n, (i + 2) * n);
      if ((idx & 1) != 0) {
        b1.setRange(0, n, context.thashN(2, buffer, addr));
        b0.setRange(0, n, a);
      } else {
        b0.setRange(0, n, context.thashN(2, buffer, addr));
        b1.setRange(0, n, a);
      }
    }
    _setAddr(addr, height: treeHeight, index: idx + off);
    return context.thashN(2, buffer, addr);
  }

  // ------------------------------------------------------ public API ----

  /// Generates a keypair. `seed` (3n bytes: SK.seed || SK.prf || PK.seed)
  /// makes keygen deterministic; omit it for fresh randomness.
  SigKeyPair keygen([Uint8List? seed]) {
    if (seed != null && seed.length != _seedLen) {
      throw ArgumentError('seed must be $_seedLen bytes, got ${seed.length}');
    }
    final seedBytes =
        seed == null ? randomBytes(_seedLen) : Uint8List.fromList(seed);
    // SK.seed, SK.prf, PK.seed: three random n-byte strings.
    final n = p.n;
    final secretSeed = Uint8List.sublistView(seedBytes, 0, n);
    final secretPrf = Uint8List.sublistView(seedBytes, n, 2 * n);
    final publicSeed = Uint8List.sublistView(seedBytes, 2 * n, 3 * n);
    final context = _getContext(publicSeed, secretSeed);
    // ADRS.setLayerAddress(d − 1); PK.root ← xmss_node(SK.seed, 0, h′, ...)
    final topTreeAddr = _setAddr(null, layer: p.d - 1);
    final wotsAddr = _setAddr(null, layer: p.d - 1);
    final res =
        _merkleSign(context, wotsAddr, topTreeAddr, 0xffffffff, Uint8List(n));
    final publicKey = Uint8List(_publicKeyLength)
      ..setRange(0, n, publicSeed)
      ..setRange(n, 2 * n, res.root);
    final secretKey = Uint8List(_secretKeyLength)
      ..setRange(0, n, secretSeed)
      ..setRange(n, 2 * n, secretPrf)
      ..setRange(2 * n, 4 * n, publicKey);
    context.clean();
    wipe(seedBytes);
    wipe(res.root);
    return SigKeyPair(publicKey: publicKey, secretKey: secretKey);
  }

  /// Re-derives the public key from a secret key.
  Uint8List getPublicKey(Uint8List secretKey) {
    _checkLen(secretKey, _secretKeyLength, 'secretKey');
    return Uint8List.fromList(secretKey.sublist(2 * p.n));
  }

  /// Signs `msg` (≤ 255-byte `context` per the FIPS 205 pure interface).
  /// `extraEntropy`: null = hedged (n fresh random bytes, default),
  /// `false` = deterministic (opt_rand = PK.seed), Uint8List = fixed n
  /// bytes of caller-chosen randomness.
  Uint8List sign(
    Uint8List msg,
    Uint8List secretKey, {
    Uint8List? context,
    Object? extraEntropy,
  }) {
    final formatted = _formatMessage(msg, context);
    try {
      return _signImpl(formatted, secretKey, extraEntropy);
    } finally {
      wipe(formatted);
    }
  }

  /// Internal interface: signs the message bytes AS-IS (no
  /// `0x00 || len || ctx` prefix — callers format M' themselves), per
  /// FIPS 205 §9.3.
  Uint8List signInternal(Uint8List msg, Uint8List secretKey,
          {Object? extraEntropy}) =>
      _signImpl(msg, secretKey, extraEntropy);

  Uint8List _signImpl(
      Uint8List msg, Uint8List secretKey, Object? extraEntropy) {
    final n = p.n;
    _checkLen(secretKey, _secretKeyLength, 'secretKey');
    final skSeed = Uint8List.sublistView(secretKey, 0, n);
    final skPrf = Uint8List.sublistView(secretKey, n, 2 * n);
    final pk = Uint8List.sublistView(secretKey, 2 * n);
    final pkSeed = Uint8List.sublistView(pk, 0, n);
    // opt_rand: PK.seed (deterministic), fresh randomness (hedged), or
    // caller bytes.
    Uint8List random;
    if (extraEntropy == null) {
      random = randomBytes(n);
    } else if (extraEntropy == false) {
      random = Uint8List.fromList(pkSeed);
    } else if (extraEntropy is Uint8List) {
      if (extraEntropy.length != n) {
        throw ArgumentError(
            'extraEntropy must be $n bytes, got ${extraEntropy.length}');
      }
      random = Uint8List.fromList(extraEntropy);
    } else {
      throw ArgumentError(
          'extraEntropy must be null, false, or a $n-byte Uint8List');
    }
    final context = _getContext(pkSeed, skSeed);
    // R ← PRFmsg(SK.prf, opt_rand, M)
    final r = context.prfMsg(skPrf, random, msg);
    final hm = _hashMessage(r, pk, msg, context);
    var tree = hm.tree;
    var leafIdx = hm.leafIdx;
    final wotsAddr =
        _setAddr(null, type: _adrsWots, tree: tree, keypair: leafIdx);
    final forsLeafAddr = _setAddr(null, keypairAddr: wotsAddr);
    final forsTreeAddr = _setAddr(null, keypairAddr: wotsAddr);
    final indices = _indicesOf(hm.md);
    final forsPrf = <Uint8List>[];
    final forsRoots = <Uint8List>[];
    final forsAuths = <Uint8List>[];
    for (int i = 0; i < indices.length; i++) {
      final idxOffset = i << p.a;
      _setAddr(forsTreeAddr,
          type: _adrsForsPrf, height: 0, index: indices[i] + idxOffset);
      // Copy: prfAddr may return a scratch view retained across forsTreehash.
      final prf = Uint8List.fromList(context.prfAddr(forsTreeAddr));
      _setAddr(forsTreeAddr, type: _adrsForsTree);
      final res = _forsTreehash(
          context, indices[i], idxOffset, forsTreeAddr, forsLeafAddr);
      // Copy: roots feed a hash call later; keep them independent.
      forsPrf.add(prf);
      forsRoots.add(Uint8List.fromList(res.root));
      forsAuths.add(res.authPath);
    }
    final forsPkAddr = _setAddr(null, type: _adrsForsPk, keypairAddr: wotsAddr);
    // Copy: root must survive every hash call in the hypertree loop below.
    final root = Uint8List.fromList(
        context.thashN(p.k, concatBytes(forsRoots), forsPkAddr));
    final treeAddr = _setAddr(null, type: _adrsHashTree);
    final wotsSigs = <Uint8List>[];
    final wotsAuths = <Uint8List>[];
    for (int i = 0; i < p.d; i++, tree >>>= _treeHeight) {
      _setAddr(treeAddr, tree: tree, layer: i);
      _setAddr(wotsAddr, subtreeAddr: treeAddr, keypair: leafIdx);
      final ms = _merkleSign(context, wotsAddr, treeAddr, leafIdx, root);
      root.setRange(0, n, ms.root);
      wipe(ms.root);
      wotsSigs.add(ms.sigWots);
      wotsAuths.add(ms.sigAuth);
      leafIdx = tree & ((1 << _treeHeight) - 1);
    }
    context.clean();
    // SIG = R || (FORS.prf || FORS.auth)×k || (WOTS.sig || WOTS.auth)×d
    final sig = Uint8List(_signatureLength);
    var off = 0;
    sig.setRange(off, off + n, r);
    off += n;
    for (int i = 0; i < p.k; i++) {
      sig.setRange(off, off + n, forsPrf[i]);
      off += n;
      sig.setRange(off, off + n * p.a, forsAuths[i]);
      off += n * p.a;
    }
    for (int i = 0; i < p.d; i++) {
      sig.setRange(off, off + _wotsEntry, wotsSigs[i]);
      off += _wotsEntry;
      sig.setRange(off, off + _wotsAuth, wotsAuths[i]);
      off += _wotsAuth;
    }
    wipe(r);
    wipe(random);
    return sig;
  }

  /// Verifies `sig` over `msg`; false for any malformed input (never
  /// throws on wrong-length signatures — FIPS 205 Algorithm 20 step 1).
  bool verify(
    Uint8List sig,
    Uint8List msg,
    Uint8List publicKey, {
    Uint8List? context,
  }) {
    final formatted = _formatMessage(msg, context);
    try {
      return verifyInternal(sig, formatted, publicKey);
    } finally {
      wipe(formatted);
    }
  }

  /// Internal interface: verifies the message bytes AS-IS (no
  /// `0x00 || len || ctx` prefix), per FIPS 205 §9.3.
  bool verifyInternal(Uint8List sig, Uint8List msg, Uint8List publicKey) {
    final n = p.n;
    _checkLen(publicKey, _publicKeyLength, 'publicKey');
    // FIPS 205 Algorithm 20 step 1: wrong-length signatures return false
    // (must precede any structured decode, which would throw on length).
    if (sig.length != _signatureLength) return false;
    final pkSeed = Uint8List.sublistView(publicKey, 0, n);
    final pubRoot = Uint8List.sublistView(publicKey, n);
    final context = _getContext(pkSeed, null);
    final r = Uint8List.sublistView(sig, 0, n);
    final hm = _hashMessage(r, publicKey, msg, context);
    var tree = hm.tree;
    var leafIdx = hm.leafIdx;
    final wotsAddr =
        _setAddr(null, type: _adrsWots, tree: tree, keypair: leafIdx);
    final roots = <Uint8List>[];
    final forsTreeAddr =
        _setAddr(null, type: _adrsForsTree, keypairAddr: wotsAddr);
    final indices = _indicesOf(hm.md);
    int off = n;
    for (int i = 0; i < indices.length; i++) {
      final prf = Uint8List.sublistView(sig, off, off + n);
      off += n;
      final authPath = Uint8List.sublistView(sig, off, off + n * p.a);
      off += n * p.a;
      final idxOffset = i << p.a;
      _setAddr(forsTreeAddr, height: 0, index: indices[i] + idxOffset);
      final leaf = context.thash1(prf, forsTreeAddr);
      // Copy: computeRoot returns a thashN scratch view retained in roots.
      roots.add(Uint8List.fromList(
        _computeRoot(
            leaf, indices[i], idxOffset, authPath, p.a, context, forsTreeAddr),
      ));
    }
    final forsPkAddr = _setAddr(null, type: _adrsForsPk, keypairAddr: wotsAddr);
    var root =
        Uint8List.fromList(context.thashN(p.k, concatBytes(roots), forsPkAddr));
    final treeAddr = _setAddr(null, type: _adrsHashTree);
    final wotsPkAddr = _setAddr(null, type: _adrsWotsPk);
    final wotsPk = Uint8List(_wotsEntry);
    for (int i = 0; i < p.d; i++, tree >>>= _treeHeight) {
      final wotsSig = Uint8List.sublistView(sig, off, off + _wotsEntry);
      off += _wotsEntry;
      final sigAuth = Uint8List.sublistView(sig, off, off + _wotsAuth);
      off += _wotsAuth;
      _setAddr(treeAddr, tree: tree, layer: i);
      _setAddr(wotsAddr, subtreeAddr: treeAddr, keypair: leafIdx);
      _setAddr(wotsPkAddr, keypairAddr: wotsAddr);
      final chainLens = _chainLengths(root);
      for (int j = 0; j < _wotsLen; j++) {
        _setAddr(wotsAddr, chain: j);
        final steps = _w - 1 - chainLens[j];
        final start = chainLens[j];
        final out = Uint8List.sublistView(wotsPk, j * n);
        out.setRange(0, n, wotsSig.sublist(j * n, (j + 1) * n));
        for (int k = start; k < start + steps && k < _w; k++) {
          _setAddr(wotsAddr, hash: k);
          out.setRange(0, n, context.thash1(out, wotsAddr));
        }
      }
      final leaf = context.thashN(_wotsLen, wotsPk, wotsPkAddr);
      // Copy: root is read by chainLengths after later hash calls.
      root = Uint8List.fromList(
        _computeRoot(leaf, leafIdx, 0, sigAuth, _treeHeight, context, treeAddr),
      );
      leafIdx = tree & ((1 << _treeHeight) - 1);
    }
    context.clean();
    return bytesEqual(root, pubRoot);
  }

  // ------------------------------------------------ hash instantiations --

  late final _SlhContext Function(Uint8List pubSeed, Uint8List? skSeed)
      _getContext = _isShake ? _makeShakeContext : _makeSha2Context;

  /// FIPS 205 §11.1: SHAKE contexts hash full uncompressed 32-byte addresses.
  /// Each call is a fresh SHAKE256 absorb of PK.seed (or SK.prf) + inputs.
  _SlhContext _makeShakeContext(Uint8List pubSeed, Uint8List? skSeed) {
    final n = p.n;
    Uint8List thash(int blocks, Uint8List input, Uint8List addr) {
      final len = blocks * n;
      return shake256(
        [
          pubSeed,
          addr,
          input.length == len ? input : Uint8List.sublistView(input, 0, len)
        ],
        n,
      );
    }

    return _SlhContext(
      prfAddr: (addr) {
        if (skSeed == null) throw StateError('no sk seed');
        return shake256([pubSeed, addr, skSeed], n);
      },
      prfMsg: (skPrf, random, msg) => shake256([skPrf, random, msg], n),
      hMsg: (r, pk, m, outLen) => shake256(
        [Uint8List.sublistView(r, 0, n), pk, m],
        outLen,
      ),
      thash1: (input, addr) => thash(1, input, addr),
      thashN: thash,
      clean: () {},
    );
  }

  /// FIPS 205 §11.2: compressed 22-byte addresses; category-1 (128) keeps
  /// everything on SHA-256, category-3/5 (192/256) keep prfAddr/thash1 on
  /// SHA-256 but move prfMsg/hMsg/thashN to SHA-512.
  /// One tweaked-hash lane per hash: clone the cached PK.seed-prefixed
  /// state, absorb ADRS + input, digest into the lane's scratch buffer, and
  /// expose its first n bytes (a view the caller must consume before the
  /// next call on the same lane).
  _SlhContext _makeSha2Context(Uint8List pubSeed, Uint8List? skSeed) {
    final n = p.n;
    final h0ps = _h0.create()
      ..update(pubSeed)
      ..update(Uint8List(_h0.blockLen - n));
    final h1ps = _h1.create()
      ..update(pubSeed)
      ..update(Uint8List(_h1.blockLen - n));
    Sha2Base h0tmp = h0ps.clone();
    Sha2Base h1tmp = h1ps.clone();
    final h0out = Uint8List(_h0.outputLen);
    final h1out = Uint8List(_h1.outputLen);
    final h0outN = Uint8List.sublistView(h0out, 0, n);
    final h1outN = Uint8List.sublistView(h1out, 0, n);

    // Lane 0 (SHA-256): PRFaddr + thash1.
    Uint8List lane0(List<Uint8List> inputs) {
      h0tmp.destroy();
      h0tmp = h0ps.clone();
      for (final input in inputs) {
        h0tmp.update(input);
      }
      h0tmp.digestInto(h0out);
      return h0outN;
    }

    // Lane 1 (SHA-256 for 128 / SHA-512 for 192/256): thashN.
    Uint8List lane1(List<Uint8List> inputs) {
      h1tmp.destroy();
      h1tmp = h1ps.clone();
      for (final input in inputs) {
        h1tmp.update(input);
      }
      h1tmp.digestInto(h1out);
      return h1outN;
    }

    Uint8List thashN(int blocks, Uint8List input, Uint8List addr) {
      final len = blocks * n;
      return lane1([
        addr,
        input.length == len ? input : Uint8List.sublistView(input, 0, len)
      ]);
    }

    return _SlhContext(
      prfAddr: (addr) {
        if (skSeed == null) throw StateError('no sk seed');
        return lane0([addr, skSeed]);
      },
      prfMsg: (skPrf, random, msg) =>
          hmac(_h1, skPrf, [random, msg]).sublist(0, n),
      hMsg: (r, pk, m, outLen) {
        final inner = _h1.create()
          ..update(Uint8List.sublistView(r, 0, n))
          ..update(pk)
          ..update(m);
        final seed = concatBytes([
          Uint8List.sublistView(r, 0, n),
          Uint8List.sublistView(pk, 0, n),
          inner.digest(),
        ]);
        return _mgf1(_h1, seed, outLen);
      },
      thash1: (input, addr) => lane0([
        addr,
        input.length == n ? input : Uint8List.sublistView(input, 0, n)
      ]),
      thashN: thashN,
      clean: () {
        h0ps.destroy();
        h1ps.destroy();
        h0tmp.destroy();
        h1tmp.destroy();
        wipe(h0out);
        wipe(h1out);
      },
    );
  }

  /// RFC 8017 Appendix B.2.1 MGF1, restricted to SLH-DSA's small outputs.
  Uint8List _mgf1(Sha2HashFn hashFn, Uint8List seed, int length) {
    if (length > 0x100000000) throw ArgumentError('mask too long');
    final outLen = ((length + hashFn.outputLen - 1) ~/ hashFn.outputLen) *
        hashFn.outputLen;
    final out = Uint8List(outLen);
    final counterB = ByteData(4);
    final block = Uint8List(hashFn.outputLen);
    int o = 0;
    for (int counter = 0; o < outLen; counter++) {
      counterB.setUint32(0, counter); // big-endian per RFC 8017
      final h = hashFn.create()
        ..update(seed)
        ..update(counterB.buffer.asUint8List());
      h.digestInto(block);
      out.setRange(o, o + hashFn.outputLen, block);
      o += hashFn.outputLen;
      h.destroy();
    }
    out.fillRange(length, outLen, 0); // hygiene: mask bytes beyond the request
    return out.sublist(0, length);
  }

  /// Pure-interface message formatting (FIPS 205 §9.2):
  /// `0x00 || len(ctx) || ctx || msg`. Context length 255 is valid; only
  /// longer is rejected.
  static Uint8List _formatMessage(Uint8List msg, Uint8List? ctx) {
    final c = ctx ?? Uint8List(0);
    if (c.length > 255) {
      throw RangeError('context should be 255 bytes or less');
    }
    return concatBytes([
      Uint8List.fromList([0, c.length]),
      c,
      msg
    ]);
  }

  void _checkLen(Uint8List bytes, int expected, String name) {
    if (bytes.length != expected) {
      throw ArgumentError('$name must be $expected bytes, got ${bytes.length}');
    }
  }
}

// Table 2 rows: pk 2n, sk 4n, seed 3n; signatures 7856 (128s) … 49856 (256f).
final SlhDsa slhDsaSha2_128s =
    SlhDsa._(_p128s, shake: false, sha2Category1: true);
final SlhDsa slhDsaSha2_128f =
    SlhDsa._(_p128f, shake: false, sha2Category1: true);
final SlhDsa slhDsaSha2_192s =
    SlhDsa._(_p192s, shake: false, sha2Category1: false);
final SlhDsa slhDsaSha2_192f =
    SlhDsa._(_p192f, shake: false, sha2Category1: false);
final SlhDsa slhDsaSha2_256s =
    SlhDsa._(_p256s, shake: false, sha2Category1: false);
final SlhDsa slhDsaSha2_256f =
    SlhDsa._(_p256f, shake: false, sha2Category1: false);
final SlhDsa slhDsaShake_128s =
    SlhDsa._(_p128s, shake: true, sha2Category1: false);
final SlhDsa slhDsaShake_128f =
    SlhDsa._(_p128f, shake: true, sha2Category1: false);
final SlhDsa slhDsaShake_192s =
    SlhDsa._(_p192s, shake: true, sha2Category1: false);
final SlhDsa slhDsaShake_192f =
    SlhDsa._(_p192f, shake: true, sha2Category1: false);
final SlhDsa slhDsaShake_256s =
    SlhDsa._(_p256s, shake: true, sha2Category1: false);
final SlhDsa slhDsaShake_256f =
    SlhDsa._(_p256f, shake: true, sha2Category1: false);
