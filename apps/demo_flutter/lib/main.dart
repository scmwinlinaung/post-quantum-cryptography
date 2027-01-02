// PQC demo app for `post_quantum_cryptography`:
//   - Tab 0 (Chat): ML-KEM / hybrid KEM key exchange + ML-DSA / SLH-DSA /
//     Falcon signed messages between Alice and Bob.
//   - Tab 1 (PQ Box): one-call PQ KEM-DEM Box (MLKEM768-X25519 + AES-256-GCM)
//     and RFC 9180 HPKE (X25519 + AES-128-GCM) with tamper rejection.
//   - Tab 2 (Encodings): X.509 SPKI, PKCS#8, PEM, and RFC 9964 COSE_Key
//     encode, canonical decode roundtrip, and tamper checks.
//
// Everything runs locally — this app is a teaching demo, not a real transport.

import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter/material.dart';
import 'package:post_quantum_cryptography/post_quantum_cryptography.dart';

void main() => runApp(const PqcDemoApp());

class PqcDemoApp extends StatelessWidget {
  const PqcDemoApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'PQC Demo',
      theme: ThemeData(
        brightness: Brightness.dark,
        colorScheme: ColorScheme.fromSeed(
          seedColor: const Color(0xFF4493F8),
          brightness: Brightness.dark,
        ),
        useMaterial3: true,
      ),
      home: const DemoHome(),
    );
  }
}

class DemoHome extends StatefulWidget {
  const DemoHome({super.key});

  @override
  State<DemoHome> createState() => _DemoHomeState();
}

class _DemoHomeState extends State<DemoHome> {
  int _index = 0;

  @override
  Widget build(BuildContext context) {
    const screens = <Widget>[ChatScreen(), BoxScreen(), EncodingsScreen()];
    return Scaffold(
      body: IndexedStack(index: _index, children: screens),
      bottomNavigationBar: NavigationBar(
        selectedIndex: _index,
        onDestinationSelected: (i) => setState(() => _index = i),
        destinations: const [
          NavigationDestination(
            icon: Icon(Icons.chat_bubble_outline),
            selectedIcon: Icon(Icons.chat_bubble),
            label: 'Chat',
          ),
          NavigationDestination(
            icon: Icon(Icons.lock_outline),
            selectedIcon: Icon(Icons.lock),
            label: 'PQ Box',
          ),
          NavigationDestination(
            icon: Icon(Icons.description_outlined),
            selectedIcon: Icon(Icons.description),
            label: 'Encodings',
          ),
        ],
      ),
    );
  }
}

/// One signed message shown in the conversation.
class ChatMessage {
  ChatMessage({
    required this.sender,
    required this.text,
    required this.scheme,
    required this.verified,
    required this.sigBytes,
  });

  final String sender;
  final String text;
  final String scheme; // signature scheme the message was signed with
  final bool verified; // verification result at the receiver
  final int sigBytes;
}

/// Common KEM shape shared by ML-KEM and the X-Wing / CG hybrids.
abstract class KemScheme {
  String get label;
  KemKeyPair keygen();
  EncapResult encapsulate(Uint8List publicKey);
  Uint8List decapsulate(Uint8List cipherText, Uint8List secretKey);
}

class MlKemScheme implements KemScheme {
  MlKemScheme(this._kem, this.label);

  final MlKem _kem;
  @override
  final String label;

  @override
  KemKeyPair keygen() => _kem.keygen();
  @override
  EncapResult encapsulate(Uint8List publicKey) => _kem.encapsulate(publicKey);
  @override
  Uint8List decapsulate(Uint8List cipherText, Uint8List secretKey) =>
      _kem.decapsulate(cipherText, secretKey);
}

class CallbackKemScheme implements KemScheme {
  CallbackKemScheme({
    required this.label,
    required KemKeyPair Function() keygenFn,
    required EncapResult Function(Uint8List publicKey) encapFn,
    required Uint8List Function(Uint8List cipherText, Uint8List secretKey)
    decapFn,
  }) : _keygen = keygenFn,
       _encap = encapFn,
       _decap = decapFn;

  @override
  final String label;
  final KemKeyPair Function() _keygen;
  final EncapResult Function(Uint8List publicKey) _encap;
  final Uint8List Function(Uint8List cipherText, Uint8List secretKey) _decap;

  @override
  KemKeyPair keygen() => _keygen();
  @override
  EncapResult encapsulate(Uint8List publicKey) => _encap(publicKey);
  @override
  Uint8List decapsulate(Uint8List cipherText, Uint8List secretKey) =>
      _decap(cipherText, secretKey);
}

/// Common signer shape shared by ML-DSA, SLH-DSA, and Falcon so the chat can
/// use any scheme through one code path.
abstract class Signer {
  String get label;
  int get signatureLength;
  SigKeyPair keygen();
  Uint8List sign(Uint8List msg, Uint8List secretKey);
  bool verify(Uint8List sig, Uint8List msg, Uint8List publicKey);
}

class MlDsaSigner implements Signer {
  MlDsaSigner(this._dsa, this.label);

  final MlDsa _dsa;
  @override
  final String label;
  @override
  int get signatureLength => _dsa.signatureLength;

  @override
  SigKeyPair keygen() => _dsa.keygen();
  @override
  Uint8List sign(Uint8List msg, Uint8List secretKey) =>
      _dsa.sign(msg, secretKey);
  @override
  bool verify(Uint8List sig, Uint8List msg, Uint8List publicKey) =>
      _dsa.verify(sig, msg, publicKey);
}

class SlhDsaSigner implements Signer {
  SlhDsaSigner(this._dsa, this.label);

  final SlhDsa _dsa;
  @override
  final String label;
  @override
  int get signatureLength => _dsa.signatureLength;

  @override
  SigKeyPair keygen() => _dsa.keygen();
  @override
  Uint8List sign(Uint8List msg, Uint8List secretKey) =>
      _dsa.sign(msg, secretKey);
  @override
  bool verify(Uint8List sig, Uint8List msg, Uint8List publicKey) =>
      _dsa.verify(sig, msg, publicKey);
}

class FalconSigner implements Signer {
  FalconSigner(this._falcon, this.label);

  final Falcon _falcon;
  @override
  final String label;
  @override
  int get signatureLength => _falcon.signatureLength;

  @override
  SigKeyPair keygen() => _falcon.keygen();
  @override
  Uint8List sign(Uint8List msg, Uint8List secretKey) =>
      _falcon.sign(msg, secretKey);
  @override
  bool verify(Uint8List sig, Uint8List msg, Uint8List publicKey) =>
      _falcon.verify(sig, msg, publicKey);
}

/// One step of the key-exchange timeline (mirrors the web playground).
class ExchangeStep {
  ExchangeStep(
    this.title,
    this.detail, {
    this.ok,
    this.codeBlock,
    this.plainOutput,
  });

  final String title;
  final String detail; // sizes, timings, hex previews
  final bool? ok; // null = informational, true/false = success/failure badge
  final String? codeBlock; // optional selectable PEM / error output
  final String? plainOutput; // optional decrypted plaintext preview
}

bool _bytesEqual(Uint8List a, Uint8List b) {
  if (a.length != b.length) return false;
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}

String _hex(Uint8List bytes, int headBytes) {
  final h = bytesToHex(bytes);
  return h.length <= headBytes * 2 ? h : '${h.substring(0, headBytes * 2)}…';
}

String _fmtMs(int ms) => ms < 1 ? '<1 ms' : '$ms ms';

String _pemHeadPreview(String pem, {int maxLines = 4}) {
  final lines = pem.trim().split('\n');
  if (lines.length <= maxLines + 1) return pem.trim();
  return [
    ...lines.take(maxLines),
    '… (${lines.length - maxLines - 1} more lines) …',
    lines.last,
  ].join('\n');
}

class ChatScreen extends StatefulWidget {
  const ChatScreen({super.key});

  @override
  State<ChatScreen> createState() => _ChatScreenState();
}

class _ChatScreenState extends State<ChatScreen> {
  final _input = TextEditingController();
  final _scroll = ScrollController();

  /// Signature schemes offered in the app bar. Every SLH-DSA f-variant signs
  /// in well under 1.5 s in Dart, so all six are playable; the s-variants
  /// take minutes and are intentionally omitted. Falcon keygens in under
  /// half a second and signs in milliseconds, so all four parameter sets are
  /// playable too. Static so [_signer] shares the exact instance the dropdown
  /// items are built from.
  static final List<Signer> _schemes = [
    MlDsaSigner(mlDsa44, 'ML-DSA-44'),
    MlDsaSigner(mlDsa65, 'ML-DSA-65'),
    MlDsaSigner(mlDsa87, 'ML-DSA-87'),
    SlhDsaSigner(slhDsaSha2_128f, 'SLH-DSA-SHA2-128f'),
    SlhDsaSigner(slhDsaSha2_192f, 'SLH-DSA-SHA2-192f'),
    SlhDsaSigner(slhDsaSha2_256f, 'SLH-DSA-SHA2-256f'),
    SlhDsaSigner(slhDsaShake_128f, 'SLH-DSA-SHAKE-128f'),
    SlhDsaSigner(slhDsaShake_192f, 'SLH-DSA-SHAKE-192f'),
    SlhDsaSigner(slhDsaShake_256f, 'SLH-DSA-SHAKE-256f'),
    FalconSigner(falcon512, 'Falcon-512'),
    FalconSigner(falcon1024, 'Falcon-1024'),
    FalconSigner(falcon512Padded, 'Falcon-512 padded'),
    FalconSigner(falcon1024Padded, 'Falcon-1024 padded'),
  ];

  static final List<KemScheme> _kems = [
    MlKemScheme(mlKem768, 'ML-KEM-768'),
    MlKemScheme(mlKem512, 'ML-KEM-512'),
    MlKemScheme(mlKem1024, 'ML-KEM-1024'),
    CallbackKemScheme(
      label: 'X-Wing',
      keygenFn: () {
        final kp = mlKem768X25519.keygen();
        return KemKeyPair(publicKey: kp.publicKey, secretKey: kp.secretKey);
      },
      encapFn: (pk) {
        final r = mlKem768X25519.encapsulate(pk);
        return EncapResult(
          cipherText: r.cipherText,
          sharedSecret: r.sharedSecret,
        );
      },
      decapFn: (ct, sk) => mlKem768X25519.decapsulate(ct, sk),
    ),
    CallbackKemScheme(
      label: 'MLKEM768-P256',
      keygenFn: () {
        final kp = mlKem768P256.keygen();
        return KemKeyPair(publicKey: kp.publicKey, secretKey: kp.secretKey);
      },
      encapFn: (pk) {
        final r = mlKem768P256.encapsulate(pk);
        return EncapResult(
          cipherText: r.cipherText,
          sharedSecret: r.sharedSecret,
        );
      },
      decapFn: (ct, sk) => mlKem768P256.decapsulate(ct, sk),
    ),
    CallbackKemScheme(
      label: 'MLKEM1024-P384',
      keygenFn: () {
        final kp = mlKem1024P384.keygen();
        return KemKeyPair(publicKey: kp.publicKey, secretKey: kp.secretKey);
      },
      encapFn: (pk) {
        final r = mlKem1024P384.encapsulate(pk);
        return EncapResult(
          cipherText: r.cipherText,
          sharedSecret: r.sharedSecret,
        );
      },
      decapFn: (ct, sk) => mlKem1024P384.decapsulate(ct, sk),
    ),
  ];

  KemScheme _kem = _kems[0]; // ML-KEM-768
  Signer _signer = _schemes[1]; // ML-DSA-65

  KemKeyPair? _aliceKp;
  KemKeyPair? _bobKp;
  Uint8List? _cipherText;
  Uint8List? _aliceSecret;
  Uint8List? _bobSecret;
  SigKeyPair? _aliceSigning;
  SigKeyPair? _bobSigning;

  bool _channelReady = false;
  String _sender = 'Alice';
  final List<ExchangeStep> _steps = [];
  final List<ChatMessage> _messages = [];

  @override
  void dispose() {
    _input.dispose();
    _scroll.dispose();
    super.dispose();
  }

  void _log(ExchangeStep step) => setState(() => _steps.add(step));

  /// Runs the full KEM exchange: Alice and Bob keygen, Bob encapsulates under
  /// Alice's public key, Alice decapsulates. Shows the two derived secrets.
  Future<void> _establishChannel() async {
    setState(() {
      _steps.clear();
      _messages.clear();
      _channelReady = false;
      _aliceSecret = null;
      _bobSecret = null;
    });

    // The crypto is CPU-bound and fast (<100 ms); yield a frame between steps
    // so the timeline animates visibly.
    await _delayed(() {
      final sw = Stopwatch()..start();
      _aliceKp = _kem.keygen();
      _bobKp = _kem.keygen();
      sw.stop();
      _log(
        ExchangeStep(
          'Keypairs generated',
          '${_kem.label} · Alice pk ${_aliceKp!.publicKey.length} B · '
              'Bob pk ${_bobKp!.publicKey.length} B · ${_fmtMs(sw.elapsedMilliseconds)}',
        ),
      );
    });
    await _delayed(() {
      final sw = Stopwatch()..start();
      final r = _kem.encapsulate(_aliceKp!.publicKey);
      _cipherText = r.cipherText;
      _bobSecret = r.sharedSecret;
      sw.stop();
      _log(
        ExchangeStep(
          'Bob encapsulates (sends ciphertext)',
          'ciphertext ${r.cipherText.length} B · ${_fmtMs(sw.elapsedMilliseconds)}',
          ok: true,
        ),
      );
    });
    await _delayed(() {
      final sw = Stopwatch()..start();
      _aliceSecret = _kem.decapsulate(_cipherText!, _aliceKp!.secretKey);
      sw.stop();
      final match = _bytesEqual(_aliceSecret!, _bobSecret!);
      _log(
        ExchangeStep(
          'Alice decapsulates',
          'shared secret ${_aliceSecret!.length} B · ${_fmtMs(sw.elapsedMilliseconds)} · '
              'secret ${_hex(_aliceSecret!, 12)}',
          ok: match,
        ),
      );
      if (match) {
        _log(
          ExchangeStep(
            'Secure channel established',
            'both parties hold the same ${_aliceSecret!.length}-byte shared secret',
            ok: true,
          ),
        );
        setState(() => _channelReady = true);
      }
    });

    // Signing keys for the chat phase, using the selected scheme.
    await _delayed(() {
      _aliceSigning = _signer.keygen();
      _bobSigning = _signer.keygen();
      _log(
        ExchangeStep(
          '${_signer.label} signing keys generated',
          'signature length ${_signer.signatureLength} B',
        ),
      );
    });
  }

  Future<void> _delayed(VoidCallback action) async {
    await Future<void>.delayed(const Duration(milliseconds: 120));
    action();
  }

  Future<void> _send() async {
    final text = _input.text.trim();
    if (!_channelReady || text.isEmpty) return;
    _input.clear();

    final sender = _sender;
    final receiver = sender == 'Alice' ? 'Bob' : 'Alice';
    final signingKey = sender == 'Alice' ? _aliceSigning! : _bobSigning!;
    final msgBytes = utf8.encode(text);

    final sw = Stopwatch()..start();
    final sig = _signer.sign(msgBytes, signingKey.secretKey);
    sw.stop();

    // The receiver verifies with the SENDER's public key.
    final receiverKey = sender == 'Alice' ? _aliceSigning! : _bobSigning!;
    final ok = _signer.verify(sig, msgBytes, receiverKey.publicKey);

    setState(() {
      _messages.add(
        ChatMessage(
          sender: sender,
          text: text,
          scheme: _signer.label,
          verified: ok,
          sigBytes: sig.length,
        ),
      );
      _sender = receiver; // alternate parties for the next message
    });
    await Future<void>.delayed(const Duration(milliseconds: 50));
    if (_scroll.hasClients) {
      _scroll.animateTo(
        _scroll.position.maxScrollExtent + 120,
        duration: const Duration(milliseconds: 200),
        curve: Curves.easeOut,
      );
    }
  }

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    return Scaffold(
      appBar: AppBar(
        title: const Text('Post-Quantum Chat'),
        actions: [
          Padding(
            padding: const EdgeInsets.only(right: 12),
            child: Center(
              child: DropdownButton<Signer>(
                value: _signer,
                underline: const SizedBox.shrink(),
                dropdownColor: scheme.surface,
                items: [
                  for (final s in _schemes)
                    DropdownMenuItem(value: s, child: Text(s.label)),
                ],
                onChanged: _channelReady
                    ? null
                    : (s) => setState(() => _signer = s!),
              ),
            ),
          ),
          Padding(
            padding: const EdgeInsets.only(right: 12),
            child: Center(
              child: DropdownButton<KemScheme>(
                value: _kem,
                underline: const SizedBox.shrink(),
                dropdownColor: scheme.surface,
                items: [
                  for (final k in _kems)
                    DropdownMenuItem(value: k, child: Text(k.label)),
                ],
                onChanged: _channelReady
                    ? null
                    : (kem) => setState(() => _kem = kem!),
              ),
            ),
          ),
        ],
      ),
      body: Center(
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 840),
          child: Column(
            children: [
              Padding(
                padding: const EdgeInsets.fromLTRB(16, 12, 16, 4),
                child: Row(
                  children: [
                    Expanded(
                      child: FilledButton.icon(
                        onPressed: _channelReady ? null : _establishChannel,
                        icon: const Icon(Icons.key),
                        label: Text(
                          _channelReady
                              ? 'Channel established ✓'
                              : 'Establish secure channel (${_kem.label})',
                        ),
                      ),
                    ),
                  ],
                ),
              ),
              Expanded(
                child: ListView(
                  controller: _scroll,
                  padding: const EdgeInsets.symmetric(
                    horizontal: 16,
                    vertical: 8,
                  ),
                  children: [
                    for (final step in _steps) _StepCard(step: step),
                    for (final m in _messages) _Bubble(message: m),
                  ],
                ),
              ),
              SafeArea(
                top: false,
                child: Padding(
                  padding: const EdgeInsets.fromLTRB(12, 4, 12, 12),
                  child: Row(
                    children: [
                      SegmentedButton<String>(
                        segments: const [
                          ButtonSegment(value: 'Alice', label: Text('Alice')),
                          ButtonSegment(value: 'Bob', label: Text('Bob')),
                        ],
                        selected: {_sender},
                        onSelectionChanged: (s) =>
                            setState(() => _sender = s.first),
                      ),
                      const SizedBox(width: 8),
                      Expanded(
                        child: TextField(
                          controller: _input,
                          enabled: _channelReady,
                          decoration: InputDecoration(
                            hintText: _channelReady
                                ? 'Message as $_sender (${_signer.label}-signed)'
                                : 'Establish the channel first',
                            border: const OutlineInputBorder(),
                            isDense: true,
                          ),
                          onSubmitted: (_) => _send(),
                        ),
                      ),
                      IconButton(
                        onPressed: _channelReady ? _send : null,
                        icon: const Icon(Icons.send),
                      ),
                    ],
                  ),
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

/// Tab 1: One-call PQ KEM-DEM Box (`hpkeBoxSeal` / `hpkeBoxUnpack`) +
/// RFC 9180 HPKE (X25519 + AES-128-GCM).
class BoxScreen extends StatefulWidget {
  const BoxScreen({super.key});

  @override
  State<BoxScreen> createState() => _BoxScreenState();
}

class _BoxScreenState extends State<BoxScreen> {
  final _msgCtrl = TextEditingController(
    text: 'Post-quantum sealed box — fresh ephemeral randomness on every call.',
  );
  final _aadCtrl = TextEditingController(text: 'demo-envelope-v1');

  HpkeBoxKeyPair? _kp;
  Uint8List? _blob;
  Uint8List? _aad;
  Uint8List? _plaintext;
  int _encLen = 0;
  int _ctLen = 0;
  int _tagLen = 0;

  final List<ExchangeStep> _steps = [];

  @override
  void dispose() {
    _msgCtrl.dispose();
    _aadCtrl.dispose();
    super.dispose();
  }

  void _clearSteps() {
    _kp = null;
    _blob = null;
    _aad = null;
    _plaintext = null;
    _steps.clear();
  }

  void _keygen() {
    final seed = randomBytes(32);
    final sw = Stopwatch()..start();
    final kp = hpkeBoxKeyPair(seed);
    sw.stop();
    setState(() {
      _clearSteps();
      _kp = kp;
      _steps.add(
        ExchangeStep(
          'Recipient keypair (MLKEM768-X25519)',
          'pk ${kp.publicKey.length} B · 32 B root seed ${_hex(seed, 12)} · '
              '${_fmtMs(sw.elapsedMilliseconds)}',
          ok: true,
        ),
      );
    });
  }

  void _seal() {
    final kp = _kp;
    if (kp == null) return;
    final pt = Uint8List.fromList(utf8.encode(_msgCtrl.text));
    final aad = Uint8List.fromList(utf8.encode(_aadCtrl.text));
    final sw = Stopwatch()..start();
    final sealed = hpkeBoxSeal(kp.publicKey, pt, aad);
    final blob = hpkeBoxPack(sealed);
    sw.stop();
    setState(() {
      _blob = blob;
      _aad = aad;
      _plaintext = pt;
      _encLen = sealed.enc.length;
      _ctLen = sealed.ciphertext.length;
      _tagLen = sealed.tag.length;
      _steps.removeWhere(
        (s) =>
            s.title.startsWith('Sealed & packed') ||
            s.title.startsWith('Unpacked & opened') ||
            s.title.startsWith('Tampered box'),
      );
      _steps.add(
        ExchangeStep(
          'Sealed & packed box blob (0x01 ‖ enc ‖ ct ‖ tag)',
          '${blob.length} B (enc $_encLen B · ct $_ctLen B · tag $_tagLen B) · '
              '${_fmtMs(sw.elapsedMilliseconds)} · ${_hex(blob, 16)}',
          ok: true,
        ),
      );
    });
  }

  void _open() {
    final kp = _kp;
    final blob = _blob;
    final aad = _aad;
    final pt = _plaintext;
    if (kp == null || blob == null || aad == null || pt == null) return;
    final sw = Stopwatch()..start();
    final out = hpkeBoxUnpack(blob, kp.secretKey, aad);
    sw.stop();
    final match = _bytesEqual(out, pt);
    setState(() {
      _steps.removeWhere(
        (s) =>
            s.title.startsWith('Unpacked & opened') ||
            s.title.startsWith('Tampered box'),
      );
      _steps.add(
        ExchangeStep(
          'Unpacked & opened box',
          '${out.length} B · ${_fmtMs(sw.elapsedMilliseconds)}',
          ok: match,
          plainOutput: utf8.decode(out),
        ),
      );
    });
  }

  void _tamper() {
    final kp = _kp;
    final blob = _blob;
    final aad = _aad;
    if (kp == null || blob == null || aad == null) return;
    final bad = Uint8List.fromList(blob);
    final idx = 1 + _encLen + (_ctLen >> 1);
    bad[idx] = bad[idx] ^ 0x01;
    final sw = Stopwatch()..start();
    try {
      hpkeBoxUnpack(bad, kp.secretKey, aad);
      throw StateError('Tampered box unexpectedly opened');
    } catch (err) {
      sw.stop();
      setState(() {
        _steps.removeWhere((s) => s.title.startsWith('Tampered box'));
        _steps.add(
          ExchangeStep(
            'Tampered box blob (1 flipped bit) → fail-closed',
            _fmtMs(sw.elapsedMilliseconds),
            ok: true,
            codeBlock: 'threw: $err',
          ),
        );
      });
    }
  }

  void _runRfc9180() {
    const params = HpkeParams(
      kemId: kemDhX25519,
      kdfId: kdfHkdfSha256,
      aeadId: aeadAes128Gcm,
      mode: modeBase,
    );
    final ikm = randomBytes(32);
    final pt = Uint8List.fromList(utf8.encode(_msgCtrl.text));
    final aad = Uint8List.fromList(utf8.encode(_aadCtrl.text));
    final sw = Stopwatch()..start();
    final kp = deriveKeyPair(ikm);
    final sealed = hpkeSeal(params, kp.publicKey, pt, aad);
    final out = hpkeOpen(
      params,
      sealed.enc,
      kp.secretKey,
      sealed.ciphertext,
      sealed.tag,
      aad,
    );
    sw.stop();
    final match = _bytesEqual(out, pt);
    setState(() {
      _steps.removeWhere((s) => s.title.startsWith('RFC 9180 HPKE'));
      _steps.add(
        ExchangeStep(
          'RFC 9180 HPKE (DHKEM(X25519) + AES-128-GCM)',
          'pk ${kp.publicKey.length} B · enc ${sealed.enc.length} B · '
              'ct ${sealed.ciphertext.length} B · tag ${sealed.tag.length} B · '
              '${_fmtMs(sw.elapsedMilliseconds)}',
          ok: match,
          plainOutput: utf8.decode(out),
        ),
      );
    });
  }

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    final hasKp = _kp != null;
    final hasBlob = _blob != null;
    return Scaffold(
      appBar: AppBar(title: const Text('PQ KEM-DEM Box & HPKE')),
      body: Center(
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 840),
          child: ListView(
            padding: const EdgeInsets.all(16),
            children: [
              Text(
                'One-call post-quantum authenticated encryption over '
                'MLKEM768-X25519 + HKDF-SHA256 + AES-256-GCM '
                '(draft-ietf-hpke-pq-05), plus standardized RFC 9180 X25519 HPKE.',
                style: TextStyle(color: scheme.outline, fontSize: 13),
              ),
              const SizedBox(height: 12),
              TextField(
                controller: _msgCtrl,
                decoration: const InputDecoration(
                  labelText: 'Plaintext',
                  border: OutlineInputBorder(),
                  isDense: true,
                ),
                maxLines: 2,
              ),
              const SizedBox(height: 10),
              TextField(
                controller: _aadCtrl,
                decoration: const InputDecoration(
                  labelText: 'Associated data (AAD, authenticated)',
                  border: OutlineInputBorder(),
                  isDense: true,
                ),
              ),
              const SizedBox(height: 12),
              Wrap(
                spacing: 8,
                runSpacing: 8,
                children: [
                  FilledButton(
                    onPressed: _keygen,
                    child: const Text('1 · Recipient keypair'),
                  ),
                  OutlinedButton(
                    onPressed: hasKp ? _seal : null,
                    child: const Text('2 · Seal & Pack'),
                  ),
                  OutlinedButton(
                    onPressed: hasBlob ? _open : null,
                    child: const Text('3 · Unpack & Open'),
                  ),
                  OutlinedButton(
                    onPressed: hasBlob ? _tamper : null,
                    child: const Text('4 · Tamper blob'),
                  ),
                  OutlinedButton(
                    onPressed: _runRfc9180,
                    child: const Text('RFC 9180 X25519 HPKE'),
                  ),
                ],
              ),
              const SizedBox(height: 14),
              for (final step in _steps) _StepCard(step: step),
            ],
          ),
        ),
      ),
    );
  }
}

/// Tab 2: X.509 SPKI, PKCS#8, PEM, and RFC 9964 ML-DSA COSE_Key inspector.
class EncodingsScreen extends StatefulWidget {
  const EncodingsScreen({super.key});

  @override
  State<EncodingsScreen> createState() => _EncodingsScreenState();
}

class _EncScheme {
  const _EncScheme.mlKem(this.kem, this.label) : dsa = null;
  const _EncScheme.mlDsa(this.dsa, this.label) : kem = null;

  final MlKem? kem;
  final MlDsa? dsa;
  final String label;

  bool get isMlDsa => dsa != null;
  int get seedLength => isMlDsa ? 32 : 64;
}

class _EncodingsScreenState extends State<EncodingsScreen> {
  static final List<_EncScheme> _schemes = [
    _EncScheme.mlKem(mlKem512, 'ML-KEM-512'),
    _EncScheme.mlKem(mlKem768, 'ML-KEM-768'),
    _EncScheme.mlKem(mlKem1024, 'ML-KEM-1024'),
    _EncScheme.mlDsa(mlDsa44, 'ML-DSA-44 (+ COSE)'),
    _EncScheme.mlDsa(mlDsa65, 'ML-DSA-65 (+ COSE)'),
    _EncScheme.mlDsa(mlDsa87, 'ML-DSA-87 (+ COSE)'),
  ];

  _EncScheme _scheme = _schemes[1]; // ML-KEM-768
  Pkcs8Form _form = Pkcs8Form.seed;

  Uint8List? _seed;
  Uint8List? _publicKey;
  Uint8List? _secretKey;
  Uint8List? _spkiDer;
  String? _spkiPem;
  Uint8List? _pkcs8Der;
  String? _pkcs8Pem;
  Uint8List? _coseKey;

  final List<ExchangeStep> _steps = [];

  void _reset() {
    _seed = null;
    _publicKey = null;
    _secretKey = null;
    _spkiDer = null;
    _spkiPem = null;
    _pkcs8Der = null;
    _pkcs8Pem = null;
    _coseKey = null;
    _steps.clear();
  }

  void _generate() {
    final seed = randomBytes(_scheme.seedLength);
    final sw = Stopwatch()..start();
    final Uint8List pk;
    final Uint8List sk;
    final Uint8List spkiDer;
    final Uint8List pkcs8Der;
    final Uint8List? coseKey;

    if (_scheme.isMlDsa) {
      final dsa = _scheme.dsa!;
      final kp = dsa.keygen(seed);
      pk = kp.publicKey;
      sk = kp.secretKey;
      spkiDer = mlDsaToSpki(dsa, pk);
      pkcs8Der = mlDsaToPkcs8(
        dsa,
        seed: seed,
        secretKey: sk,
        opts: Pkcs8Opts(form: _form),
      );
      coseKey = mlDsaToCoseKey(dsa, pk, seed);
    } else {
      final kem = _scheme.kem!;
      final kp = kem.keygen(seed);
      pk = kp.publicKey;
      sk = kp.secretKey;
      spkiDer = mlKemToSpki(kem, pk);
      pkcs8Der = mlKemToPkcs8(
        kem,
        seed: seed,
        secretKey: sk,
        opts: Pkcs8Opts(form: _form),
      );
      coseKey = null;
    }
    sw.stop();

    final spkiPem = pemEncode('PUBLIC KEY', spkiDer);
    final pkcs8Pem = pemEncode('PRIVATE KEY', pkcs8Der);

    setState(() {
      _reset();
      _seed = seed;
      _publicKey = pk;
      _secretKey = sk;
      _spkiDer = spkiDer;
      _spkiPem = spkiPem;
      _pkcs8Der = pkcs8Der;
      _pkcs8Pem = pkcs8Pem;
      _coseKey = coseKey;
      _steps.add(
        ExchangeStep(
          '${_scheme.label} · SPKI (${spkiDer.length} B)',
          'Encoded in ${_fmtMs(sw.elapsedMilliseconds)}',
          codeBlock: _pemHeadPreview(spkiPem),
        ),
      );
      _steps.add(
        ExchangeStep(
          'PKCS#8 (${_form.name}, ${pkcs8Der.length} B)',
          'RFC ${_scheme.isMlDsa ? "9881" : "9935"} OneAsymmetricKey',
          codeBlock: _pemHeadPreview(pkcs8Pem),
        ),
      );
      if (coseKey != null) {
        _steps.add(
          ExchangeStep(
            'COSE_Key (RFC 9964, ${coseKey.length} B)',
            'kty=7 (AKP) · ${_hex(coseKey, 18)}',
            ok: true,
          ),
        );
      }
    });
  }

  void _roundtrip() {
    final spkiPem = _spkiPem;
    final pkcs8Pem = _pkcs8Pem;
    final pk = _publicKey;
    final sk = _secretKey;
    final seed = _seed;
    if (spkiPem == null ||
        pkcs8Pem == null ||
        pk == null ||
        sk == null ||
        seed == null) {
      return;
    }
    final sw = Stopwatch()..start();
    final spkiDec = pemDecode(spkiPem, 'PUBLIC KEY');
    final pkcs8Dec = pemDecode(pkcs8Pem, 'PRIVATE KEY');

    bool ok;
    String detail;
    if (_scheme.isMlDsa) {
      final dsa = _scheme.dsa!;
      final decPk = mlDsaFromSpki(dsa, spkiDec);
      final priv = mlDsaFromPkcs8(dsa, pkcs8Dec);
      final cose = mlDsaFromCoseKey(dsa, _coseKey!);
      ok =
          _bytesEqual(decPk, pk) &&
          priv.form == _form &&
          _matchesPriv(priv, seed, sk) &&
          _bytesEqual(cose.publicKey, pk) &&
          cose.seed != null &&
          _bytesEqual(cose.seed!, seed);
      detail =
          'SPKI ${decPk.length} B · PKCS#8 ${priv.form.name} · '
          'COSE ${cose.publicKey.length} B pk + 32 B seed · '
          '${_fmtMs(sw.elapsedMilliseconds)}';
    } else {
      final kem = _scheme.kem!;
      final decPk = mlKemFromSpki(kem, spkiDec);
      final priv = mlKemFromPkcs8(kem, pkcs8Dec);
      ok =
          _bytesEqual(decPk, pk) &&
          priv.form == _form &&
          _matchesPriv(priv, seed, sk);
      detail =
          'SPKI ${decPk.length} B · PKCS#8 ${priv.form.name} · '
          '${_fmtMs(sw.elapsedMilliseconds)}';
    }

    setState(() {
      _steps.removeWhere(
        (s) =>
            s.title.startsWith('Canonical PEM') ||
            s.title.startsWith('Strict canonical'),
      );
      _steps.add(
        ExchangeStep(
          'Canonical PEM → DER${_scheme.isMlDsa ? " / CBOR" : ""} decode roundtrip',
          detail,
          ok: ok,
        ),
      );
    });
  }

  bool _matchesPriv(DecodedPrivateKey priv, Uint8List seed, Uint8List sk) {
    switch (_form) {
      case Pkcs8Form.seed:
        return priv.seed != null && _bytesEqual(priv.seed!, seed);
      case Pkcs8Form.expanded:
        return priv.expandedKey != null && _bytesEqual(priv.expandedKey!, sk);
      case Pkcs8Form.both:
        return priv.seed != null &&
            _bytesEqual(priv.seed!, seed) &&
            priv.expandedKey != null &&
            _bytesEqual(priv.expandedKey!, sk);
    }
  }

  void _tamper() {
    final spkiDer = _spkiDer;
    final pkcs8Der = _pkcs8Der;
    final pk = _publicKey;
    if (spkiDer == null || pkcs8Der == null || pk == null) return;
    final sw = Stopwatch()..start();
    final errors = <String>[];

    // Corrupt SPKI BIT STRING unused-bits byte (must be 0).
    final badSpki = Uint8List.fromList(spkiDer);
    final unusedIdx = badSpki.length - pk.length - 1;
    badSpki[unusedIdx] = badSpki[unusedIdx] ^ 0x01;
    try {
      if (_scheme.isMlDsa) {
        mlDsaFromSpki(_scheme.dsa!, badSpki);
      } else {
        mlKemFromSpki(_scheme.kem!, badSpki);
      }
      errors.add('SPKI unexpectedly accepted');
    } catch (e) {
      errors.add('SPKI rejected: $e');
    }

    // For 'both' form, flip the last byte to trigger the RFC §8.2 consistency
    // check; for 'seed'/'expanded', append a trailing byte.
    final Uint8List badPkcs8;
    if (_form == Pkcs8Form.both) {
      badPkcs8 = Uint8List.fromList(pkcs8Der);
      badPkcs8[badPkcs8.length - 1] = badPkcs8[badPkcs8.length - 1] ^ 0x01;
    } else {
      badPkcs8 = Uint8List(pkcs8Der.length + 1)
        ..setRange(0, pkcs8Der.length, pkcs8Der);
    }
    try {
      if (_scheme.isMlDsa) {
        mlDsaFromPkcs8(_scheme.dsa!, badPkcs8);
      } else {
        mlKemFromPkcs8(_scheme.kem!, badPkcs8);
      }
      errors.add('PKCS#8 unexpectedly accepted');
    } catch (e) {
      final tag = _form == Pkcs8Form.both
          ? 'PKCS#8 (§8.2 mismatch)'
          : 'PKCS#8 (trailing byte)';
      errors.add('$tag rejected: $e');
    }

    final cose = _coseKey;
    if (cose != null && _scheme.isMlDsa) {
      final badCose = Uint8List.fromList(cose);
      badCose[0] = 0x9f; // indefinite map — forbidden by canonical CBOR
      try {
        mlDsaFromCoseKey(_scheme.dsa!, badCose);
        errors.add('COSE unexpectedly accepted');
      } catch (e) {
        errors.add('COSE (non-canonical CBOR) rejected: $e');
      }
    }

    sw.stop();
    final allRejected = errors.every((e) => !e.contains('unexpectedly'));
    setState(() {
      _steps.removeWhere((s) => s.title.startsWith('Strict canonical'));
      _steps.add(
        ExchangeStep(
          'Strict canonical decoder tamper checks',
          _fmtMs(sw.elapsedMilliseconds),
          ok: allRejected,
          codeBlock: errors.join('\n'),
        ),
      );
    });
  }

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    final hasKeys = _spkiDer != null;
    return Scaffold(
      appBar: AppBar(title: const Text('Key Encodings (X.509 & COSE)')),
      body: Center(
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 840),
          child: ListView(
            padding: const EdgeInsets.all(16),
            children: [
              Text(
                'Canonical X.509 SPKI, PKCS#8 OneAsymmetricKey, PEM, and RFC 9964 '
                'COSE_Key (ML-DSA). Decoders enforce strict canonical DER/CBOR '
                'and RFC §8.2 seed↔expanded consistency.',
                style: TextStyle(color: scheme.outline, fontSize: 13),
              ),
              const SizedBox(height: 12),
              Wrap(
                spacing: 12,
                runSpacing: 10,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [
                  DropdownButton<_EncScheme>(
                    value: _scheme,
                    dropdownColor: scheme.surface,
                    items: [
                      for (final s in _schemes)
                        DropdownMenuItem(value: s, child: Text(s.label)),
                    ],
                    onChanged: (s) {
                      if (s == null) return;
                      setState(() {
                        _scheme = s;
                        _reset();
                      });
                    },
                  ),
                  DropdownButton<Pkcs8Form>(
                    value: _form,
                    dropdownColor: scheme.surface,
                    items: const [
                      DropdownMenuItem(
                        value: Pkcs8Form.seed,
                        child: Text('PKCS#8: seed'),
                      ),
                      DropdownMenuItem(
                        value: Pkcs8Form.expanded,
                        child: Text('PKCS#8: expanded'),
                      ),
                      DropdownMenuItem(
                        value: Pkcs8Form.both,
                        child: Text('PKCS#8: both (§8.2)'),
                      ),
                    ],
                    onChanged: (f) {
                      if (f == null) return;
                      setState(() {
                        _form = f;
                        _reset();
                      });
                    },
                  ),
                ],
              ),
              const SizedBox(height: 12),
              Wrap(
                spacing: 8,
                runSpacing: 8,
                children: [
                  FilledButton(
                    onPressed: _generate,
                    child: const Text('1 · Generate & Encode'),
                  ),
                  OutlinedButton(
                    onPressed: hasKeys ? _roundtrip : null,
                    child: const Text('2 · Decode & Verify'),
                  ),
                  OutlinedButton(
                    onPressed: hasKeys ? _tamper : null,
                    child: const Text('3 · Tamper DER & Decode'),
                  ),
                ],
              ),
              const SizedBox(height: 14),
              for (final step in _steps) _StepCard(step: step),
            ],
          ),
        ),
      ),
    );
  }
}

class _StepCard extends StatelessWidget {
  const _StepCard({required this.step});

  final ExchangeStep step;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    final ok = step.ok;
    return Card(
      elevation: 0,
      margin: const EdgeInsets.symmetric(vertical: 4),
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(10),
        side: BorderSide(color: scheme.outlineVariant),
      ),
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    step.title,
                    style: const TextStyle(fontWeight: FontWeight.w600),
                  ),
                  const SizedBox(height: 2),
                  Text(
                    step.detail,
                    style: TextStyle(
                      fontSize: 12,
                      color: scheme.outline,
                      fontFamily: 'monospace',
                    ),
                  ),
                  if (step.plainOutput != null) ...[
                    const SizedBox(height: 6),
                    Container(
                      width: double.infinity,
                      padding: const EdgeInsets.symmetric(
                        horizontal: 10,
                        vertical: 6,
                      ),
                      decoration: BoxDecoration(
                        color: scheme.surfaceContainerHighest,
                        borderRadius: BorderRadius.circular(6),
                      ),
                      child: SelectableText(
                        step.plainOutput!,
                        style: const TextStyle(
                          fontSize: 12,
                          fontFamily: 'monospace',
                        ),
                      ),
                    ),
                  ],
                  if (step.codeBlock != null) ...[
                    const SizedBox(height: 6),
                    Container(
                      width: double.infinity,
                      padding: const EdgeInsets.symmetric(
                        horizontal: 10,
                        vertical: 6,
                      ),
                      decoration: BoxDecoration(
                        color: scheme.surfaceContainerHighest,
                        borderRadius: BorderRadius.circular(6),
                      ),
                      child: SelectableText(
                        step.codeBlock!,
                        style: TextStyle(
                          fontSize: 11,
                          color: scheme.onSurface.withValues(alpha: 0.85),
                          fontFamily: 'monospace',
                        ),
                      ),
                    ),
                  ],
                ],
              ),
            ),
            if (ok != null)
              Padding(
                padding: const EdgeInsets.only(left: 8, top: 2),
                child: Icon(
                  ok ? Icons.check_circle : Icons.cancel,
                  color: ok ? Colors.greenAccent : Colors.redAccent,
                  size: 20,
                ),
              ),
          ],
        ),
      ),
    );
  }
}

class _Bubble extends StatelessWidget {
  const _Bubble({required this.message});

  final ChatMessage message;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    final isAlice = message.sender == 'Alice';
    return Align(
      alignment: isAlice ? Alignment.centerLeft : Alignment.centerRight,
      child: Container(
        margin: const EdgeInsets.symmetric(vertical: 4),
        padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
        constraints: const BoxConstraints(maxWidth: 320),
        decoration: BoxDecoration(
          color: isAlice ? scheme.primaryContainer : scheme.secondaryContainer,
          borderRadius: BorderRadius.circular(14),
        ),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              mainAxisSize: MainAxisSize.min,
              children: [
                Text(
                  message.sender,
                  style: TextStyle(
                    fontWeight: FontWeight.bold,
                    fontSize: 12,
                    color: scheme.onPrimaryContainer,
                  ),
                ),
                const SizedBox(width: 8),
                Icon(
                  Icons.verified,
                  size: 14,
                  color: message.verified
                      ? Colors.greenAccent
                      : Colors.redAccent,
                ),
                const SizedBox(width: 3),
                Flexible(
                  child: Text(
                    '${message.scheme} ${message.verified ? '✓' : '✗'} · ${message.sigBytes} B',
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(
                      fontSize: 11,
                      color: scheme.onPrimaryContainer.withValues(alpha: 0.8),
                    ),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 4),
            SelectableText(
              message.text,
              style: TextStyle(color: scheme.onPrimaryContainer),
            ),
          ],
        ),
      ),
    );
  }
}
