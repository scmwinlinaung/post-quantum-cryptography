# demo_flutter

Demo Flutter app for the [`post_quantum_cryptography`](../../packages/post_quantum_cryptography) Dart
package: two simulated parties (Alice and Bob) establish an ML-KEM shared
secret with a visible step-by-step timeline, then exchange ML-DSA-signed
messages with per-message verification badges.

## Run

```sh
flutter pub get
flutter run
```

The `post_quantum_cryptography` dependency resolves to the local package via a path dep —
clone the monorepo and run from this directory.

## Test

```sh
flutter test   # widget test runs the full keygen/encapsulate/decapsulate/sign/verify flow
```
