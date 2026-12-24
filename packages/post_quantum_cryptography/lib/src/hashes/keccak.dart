// Keccak-f[1600] permutation and the sponge construction used by
// SHA3-256/384/512 and SHAKE128/256 (FIPS 202).
//
// Pure Dart, zero dependencies. The state is 25 lanes of 64 bits stored
// little-endian in a Uint64List (flat index = x + 5*y, matching the order
// lanes are consumed from the byte stream). Verified against the NIST CAVP
// known-answer tests and cross-checked byte-for-byte against @noble/hashes.

import 'dart:typed_data';

const int _laneBytes = 8;
const int _stateLanes = 25;
const int _stateBytes = _stateLanes * _laneBytes; // 200

/// Round constants for Keccak-f[1600].
const List<int> _roundConstants = [
  0x0000000000000001,
  0x0000000000008082,
  0x800000000000808a,
  0x8000000080008000,
  0x000000000000808b,
  0x0000000080000001,
  0x8000000080008081,
  0x8000000000008009,
  0x000000000000008a,
  0x0000000000000088,
  0x0000000080008009,
  0x000000008000000a,
  0x000000008000808b,
  0x800000000000008b,
  0x8000000000008089,
  0x8000000000008003,
  0x8000000000008002,
  0x8000000000000080,
  0x000000000000800a,
  0x800000008000000a,
  0x8000000080008081,
  0x8000000000008080,
  0x0000000080000001,
  0x8000000080008008,
];

/// Rho rotation offsets, flat-indexed (index = x + 5*y).
const List<int> _rhoOffsets = [
  0,
  1,
  62,
  28,
  27,
  36,
  44,
  6,
  55,
  20,
  3,
  10,
  43,
  25,
  39,
  41,
  45,
  15,
  21,
  8,
  18,
  2,
  61,
  56,
  14,
];

final int _mask64 = 0xffffffffffffffff;

/// theta/rotl helper: 64-bit left rotation. `n` must be in 1..63 (callers
/// guard the n == 0 case); Dart's `>>>` is the logical right shift.
int _rotl(int v, int n) => ((v << n) | (v >>> (64 - n))) & _mask64;

/// Applies the Keccak-p[1600] permutation to `state` in place: the full
/// 24-round Keccak-f1600 by default, or a round-reduced variant (TurboSHAKE
/// uses KP with 12 rounds, RFC 9861). Per the Keccak-p generalization, the
/// reduced permutation runs the LAST `rounds` round constants — RFC 9861's
/// KP table starts at 0x000000008000808b, the 13th entry of the 24.
void keccakF1600(Uint64List state, [int rounds = 24]) {
  final b = Uint64List(_stateLanes);
  final c = Uint64List(5);
  final d = Uint64List(5);
  final roundOffset = 24 - rounds;
  for (int i = 0; i < rounds; i++) {
    final round = roundOffset + i;
    // theta
    for (int x = 0; x < 5; x++) {
      c[x] = state[x] ^
          state[x + 5] ^
          state[x + 10] ^
          state[x + 15] ^
          state[x + 20];
    }
    for (int x = 0; x < 5; x++) {
      final prev = c[(x + 4) % 5];
      final next = _rotl(c[(x + 1) % 5], 1);
      d[x] = prev ^ next;
    }
    for (int x = 0; x < 5; x++) {
      for (int y = 0; y < 5; y++) {
        state[x + 5 * y] = (state[x + 5 * y] ^ d[x]) & _mask64;
      }
    }
    // rho + pi: B[y][(2x+3y) mod 5] = rot(A[x][y], r[x][y])
    for (int x = 0; x < 5; x++) {
      for (int y = 0; y < 5; y++) {
        final src = x + 5 * y;
        final nx = y;
        final ny = (2 * x + 3 * y) % 5;
        final dst = nx + 5 * ny;
        final n = _rhoOffsets[src];
        b[dst] = n == 0 ? state[src] : _rotl(state[src], n);
      }
    }
    // chi
    for (int y = 0; y < 5; y++) {
      for (int x = 0; x < 5; x++) {
        final a = b[x + 5 * y];
        final notB = (~b[(x + 1) % 5 + 5 * y]) & _mask64;
        final c2 = b[(x + 2) % 5 + 5 * y];
        state[x + 5 * y] = (a ^ (notB & c2)) & _mask64;
      }
    }
    // iota
    state[0] = (state[0] ^ _roundConstants[round]) & _mask64;
  }
}

/// XOR one full rate block (whole lanes + any tail bytes) into the state
/// and run the permutation. Byte-granular rates have 1-7 tail bytes after
/// the whole-lane prefix.
void _absorbPaddedBlock(
    Uint64List state, Uint8List bytes, int rate, int laneBytes, int rounds) {
  final lanes = laneBytes ~/ 8;
  if (lanes > 0) {
    final view = ByteData.sublistView(bytes, 0, laneBytes);
    for (int i = 0; i < lanes; i++) {
      state[i] ^= view.getUint64(i * 8, Endian.little);
    }
  }
  for (int j = laneBytes; j < rate; j++) {
    final lane = j >> 3;
    final shift = (j & 7) * 8;
    state[lane] ^= bytes[j] << shift;
  }
  keccakF1600(state, rounds);
}

/// Squeeze the state's head lanes out in little-endian order into `out`
/// starting at `start`, writing exactly `n` bytes (n <= 200).
void _dumpStateBytes(Uint64List state, Uint8List out, int start, int n) {
  final lanes = n ~/ _laneBytes;
  if (lanes > 0) {
    final view = ByteData.sublistView(out, start, start + lanes * _laneBytes);
    for (int i = 0; i < lanes; i++) {
      view.setUint64(i * _laneBytes, state[i], Endian.little);
    }
  }
  final rest = n - lanes * _laneBytes;
  if (rest > 0) {
    final head = Uint8List(_laneBytes);
    ByteData.sublistView(head).setUint64(0, state[lanes], Endian.little);
    out.setRange(start + lanes * _laneBytes, start + n, head, 0);
  }
}

/// Streaming sponge: absorb any number of byte chunks, then squeeze output of
/// arbitrary length. Create a fresh instance per message — instances are not
/// resettable by design.
class KeccakSponge {
  /// Byte-granular rates are allowed (TurboSHAKE256's 136-byte rate absorbs
  /// 17 whole lanes; a non-lane-aligned rate would absorb 1-7 tail bytes).
  KeccakSponge(
      {required int rateBytes, required int domainByte, int rounds = 24})
      : assert(rateBytes >= 8 && rateBytes <= _stateBytes),
        _rate = rateBytes,
        _domain = domainByte,
        _rounds = rounds {
    _laneBytesAligned = _rate - (_rate % _laneBytes);
    _buffer = Uint8List(_rate);
    _squeezeBuf = Uint8List(_rate);
    _squeezePos = _rate;
  }

  final int _rate;
  final int _domain;
  final int _rounds;
  late int _laneBytesAligned;

  /// Significant bits of [_domain] (3 for SHA-3's 0x06, 5 for SHAKE's 0x1f);
  /// drives partial-byte padding placement.
  late final int _domainBits = _computeDomainBits(_domain);
  final Uint64List _state = Uint64List(_stateLanes);
  late final Uint8List _buffer;
  int _bufferLen = 0;
  bool _finalized = false;
  // Squeezing position within the current output block, and whether the
  // next block dump needs a preceding permutation. absorbFinal already left
  // the state permuted, so the FIRST dump reads the head as-is; every later
  // block must permute first.
  late final Uint8List _squeezeBuf;
  late int _squeezePos;
  bool _needsPermute = false;

  /// Absorbs `data`. Must not be called after [absorbFinal].
  void absorb(Uint8List data) {
    if (_finalized) {
      throw StateError('sponge is finalized');
    }
    var offset = 0;
    while (offset < data.length) {
      final take = minInt(_rate - _bufferLen, data.length - offset);
      _buffer.setRange(_bufferLen, _bufferLen + take, data, offset);
      _bufferLen += take;
      offset += take;
      if (_bufferLen == _rate) {
        _absorbPaddedBlock(_state, _buffer, _rate, _laneBytesAligned, _rounds);
        _bufferLen = 0;
      }
    }
  }

  /// Absorbs the final chunk and applies the multi-rate padding.
  ///
  /// `bits` is the number of valid bits in `data`, MSB-first (defaults to
  /// 8 * data.length). Byte-aligned callers pass byte-length data and omit
  /// `bits`. When `bits % 8 != 0`, the trailing bits of the last byte are
  /// masked off and the domain/pad bits are merged at the exact bit position,
  /// which is what the NIST bit-level KATs exercise.
  void absorbFinal(Uint8List data, {int? bits}) {
    if (_finalized) {
      throw StateError('sponge is finalized');
    }
    final bitLen = bits ?? data.length * 8;
    if (bitLen > data.length * 8 || bitLen < 0) {
      throw ArgumentError('bits=$bitLen exceeds data length ${data.length}');
    }
    final fullBytes = bitLen ~/ 8;
    final rem = bitLen % 8;
    absorb(Uint8List.sublistView(data, 0, fullBytes));
    _finalized = true;
    // Multi-rate padding (FIPS 202): domain byte (0x06 SHA-3, 0x1f SHAKE),
    // zeros, and a final 1 bit on the last byte of the rate block. With a
    // partial trailing byte the domain bits start at bit position `rem`.
    if (rem == 0) {
      _buffer[_bufferLen] = _domain;
      for (int i = _bufferLen + 1; i < _rate; i++) {
        _buffer[i] = 0;
      }
      _buffer[_rate - 1] |= 0x80;
      _absorbPaddedBlock(_state, _buffer, _rate, _laneBytesAligned, _rounds);
      return;
    }
    // Partial byte: bit strings are packed LSB-first (message bit i = bit
    // (i mod 8) of byte i/8). pad01*1 appends the bits '0','1','1' — the
    // 01 domain merged with pad10*1's leading 1, which is why the byte value
    // 0x06 carries three set bits — then zeros and a final 1 on the last
    // bit of the block. (0x06 << rem) places '0','1','1' at rem..rem+2.
    final partial = data[fullBytes] & ((0xff >> (8 - rem)) & 0xff);
    final merged = partial | ((_domain << rem) & 0xff);
    // Domain bits beyond bit 7 of the partial byte spill upward: SHA-3's
    // domain has 3 significant bits (spill from rem=6), SHAKE's has 5
    // (spill from rem=4) — derived from the domain itself.
    final spill = (_domain >>> (8 - rem)) & 0xff;
    // When the domain bits end at (or past) the block's last bit there is no
    // free bit left for the pad's trailing '1', so it opens the next block:
    // [spill] + zeros + 0x80. Verified against the bit-level KAT cases
    // (e.g. SHA3-256 Len=1085, SHAKE Len=1339).
    final crosses = _bufferLen == _rate - 1 && rem + _domainBits >= 8;
    if (crosses) {
      _buffer[_bufferLen] = merged;
      _absorbPaddedBlock(_state, _buffer, _rate, _laneBytesAligned, _rounds);
      _buffer[0] = spill;
      for (int i = 1; i < _rate; i++) {
        _buffer[i] = 0;
      }
      _buffer[_rate - 1] |= 0x80;
      _absorbPaddedBlock(_state, _buffer, _rate, _laneBytesAligned, _rounds);
      return;
    }
    _buffer[_bufferLen] = merged;
    if (_bufferLen + 1 < _rate) {
      _buffer[_bufferLen + 1] = spill;
      for (int i = _bufferLen + 2; i < _rate; i++) {
        _buffer[i] = 0;
      }
    }
    _buffer[_rate - 1] |= 0x80;
    _absorbPaddedBlock(_state, _buffer, _rate, _laneBytesAligned, _rounds);
  }

  /// Squeezes exactly `out.length` bytes, continuing the output stream
  /// across calls. Must only be called after [absorbFinal].
  void squeezeInto(Uint8List out) {
    if (!_finalized) {
      throw StateError('call absorbFinal before squeezing');
    }
    var offset = 0;
    while (offset < out.length) {
      if (_squeezePos == _rate) {
        if (_needsPermute) {
          keccakF1600(_state, _rounds);
        }
        _needsPermute = true;
        _dumpStateBytes(_state, _squeezeBuf, 0, _rate);
        _squeezePos = 0;
      }
      final take = minInt(_rate - _squeezePos, out.length - offset);
      out.setRange(offset, offset + take, _squeezeBuf, _squeezePos);
      _squeezePos += take;
      offset += take;
    }
  }
}

// -------------------------------------------------------------- TurboSHAKE --
// TurboSHAKE (RFC 9861) is KangarooTwelve's leaf function: a Keccak sponge
// over the ROUND-REDUCED 12-round Keccak-p[1600] (KP), with the standard
// rates (128: 168 B like SHAKE128, 256: 136 B like SHAKE256) and a
// message-controlled domain byte D ∈ [0x01, 0x7f] replacing SHAKE's fixed
// 0x1f. Per RFC 9861 §5.1 the D byte integrates the first padding bit, so
// the pad is exactly `M || D || 0* || 0x80` — a plain FIPS 202 multi-rate
// pad with a different domain byte. RFC 9861 §5 KATs (D = 0x1f and others)
// pin the construction byte-for-byte.

/// One-shot TurboSHAKE per RFC 9861: `TurboSHAKE(M, D, L)`. The D byte is
/// absorbed as message data (its low bit doubles as the first pad bit per
/// §5.1) and the pad itself is the plain zero run + 0x80.
Uint8List _turboShake(Uint8List msg, int rate, int domain, int dkLen) {
  // RFC 9861 §5.1: D ∈ [0x01, 0x7f] — nonzero (it carries the first pad
  // bit) and MSB-clear (it must leave room for the pad's trailing bit).
  if (domain < 0x01 || domain > 0x7f) {
    throw ArgumentError('turboShake: domain byte $domain outside [0x01, 0x7f]');
  }
  final sponge = KeccakSponge(rateBytes: rate, domainByte: 0x00, rounds: 12);
  sponge.absorb(msg);
  sponge.absorb(Uint8List.fromList([domain]));
  sponge.absorbFinal(Uint8List(0));
  final out = Uint8List(dkLen);
  sponge.squeezeInto(out);
  return out;
}

/// One-shot TurboSHAKE128 (rate 168, RFC 9861). `domain` defaults to 0x1f
/// and must stay in [0x01, 0x7f].
Uint8List turboShake128(Uint8List msg,
        {required int dkLen, int domain = 0x1f}) =>
    _turboShake(msg, 168, domain, dkLen);

/// One-shot TurboSHAKE256 (rate 136, RFC 9861). `domain` defaults to 0x1f
/// and must stay in [0x01, 0x7f].
Uint8List turboShake256(Uint8List msg,
        {required int dkLen, int domain = 0x1f}) =>
    _turboShake(msg, 136, domain, dkLen);

int minInt(int a, int b) => a < b ? a : b;

int _computeDomainBits(int domain) {
  int bits = 0;
  for (int v = domain; v > 0; v >>= 1) {
    bits++;
  }
  return bits;
}
