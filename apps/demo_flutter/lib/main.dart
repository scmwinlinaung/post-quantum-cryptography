// PQC chat demo: two simulated parties (Alice and Bob) establish a shared
// secret with a KEM, then exchange ML-DSA- or SLH-DSA-signed messages.
// Everything runs locally — this app is a teaching demo for the
// `post_quantum_cryptography` package, not a real transport.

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
      title: 'PQC Chat Demo',
      theme: ThemeData(
        brightness: Brightness.dark,
        colorScheme: ColorScheme.fromSeed(
          seedColor: const Color(0xFF4493F8),
          brightness: Brightness.dark,
        ),
        useMaterial3: true,
      ),
      home: const ChatScreen(),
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

/// Common signer shape shared by ML-DSA and SLH-DSA so the chat can use
/// either scheme through one code path.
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
  ExchangeStep(this.title, this.detail, {this.ok});

  final String title;
  final String detail; // sizes, timings, hex previews
  final bool? ok; // null = informational, true/false = success/failure badge
}

class ChatScreen extends StatefulWidget {
  const ChatScreen({super.key});

  @override
  State<ChatScreen> createState() => _ChatScreenState();
}

class _ChatScreenState extends State<ChatScreen> {
  final _input = TextEditingController();
  final _scroll = ScrollController();

  MlKem _kem = mlKem768;
  String _kemName = 'ML-KEM-768';

  /// Signature schemes offered in the app bar. Every SLH-DSA f-variant signs
  /// in well under 1.5 s in Dart, so all six are playable; the s-variants
  /// take minutes and are intentionally omitted. Falcon keygens in under
  /// half a second and signs in milliseconds, so all four parameter sets are
  /// playable too (compact sets emit variable-length signatures up to the
  /// listed maximum). Static so that [_signer] can share the exact instance
  /// the dropdown items are built from (DropdownButton matches its value by
  /// identity).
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
          'Alice pk ${_aliceKp!.publicKey.length} B · Bob pk ${_bobKp!.publicKey.length} B · ${_fmtMs(sw.elapsedMilliseconds)}',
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
    _scroll.animateTo(
      _scroll.position.maxScrollExtent + 120,
      duration: const Duration(milliseconds: 200),
      curve: Curves.easeOut,
    );
  }

  static bool _bytesEqual(Uint8List a, Uint8List b) {
    if (a.length != b.length) return false;
    for (var i = 0; i < a.length; i++) {
      if (a[i] != b[i]) return false;
    }
    return true;
  }

  static String _hex(Uint8List bytes, int headBytes) {
    final h = bytesToHex(bytes);
    return h.length <= headBytes * 2 ? h : '${h.substring(0, headBytes * 2)}…';
  }

  static String _fmtMs(int ms) => ms < 1 ? '<1 ms' : '$ms ms';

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
              child: DropdownButton<MlKem>(
                value: _kem,
                underline: const SizedBox.shrink(),
                dropdownColor: scheme.surface,
                items: [
                  DropdownMenuItem(
                    value: mlKem768,
                    child: const Text('ML-KEM-768'),
                  ),
                  DropdownMenuItem(
                    value: mlKem512,
                    child: const Text('ML-KEM-512'),
                  ),
                  DropdownMenuItem(
                    value: mlKem1024,
                    child: const Text('ML-KEM-1024'),
                  ),
                ],
                onChanged: _channelReady
                    ? null
                    : (kem) => setState(() {
                        _kem = kem!;
                        _kemName = kem == mlKem512
                            ? 'ML-KEM-512'
                            : kem == mlKem1024
                            ? 'ML-KEM-1024'
                            : 'ML-KEM-768';
                      }),
              ),
            ),
          ),
        ],
      ),
      body: Column(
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
                          : 'Establish secure channel ($_kemName)',
                    ),
                  ),
                ),
              ],
            ),
          ),
          Expanded(
            child: ListView(
              controller: _scroll,
              padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
              children: [
                for (final step in _steps) _StepCard(step: step),
                for (final m in _messages) _Bubble(message: m),
              ],
            ),
          ),
          SafeArea(
            child: Padding(
              padding: const EdgeInsets.fromLTRB(12, 4, 12, 12),
              child: Row(
                children: [
                  // Sender toggle: the demo runs both parties in one app.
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
                ],
              ),
            ),
            if (ok != null)
              Icon(
                ok ? Icons.check_circle : Icons.cancel,
                color: ok ? Colors.greenAccent : Colors.redAccent,
                size: 20,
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
