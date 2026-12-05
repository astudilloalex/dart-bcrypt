# bcrypt

Hash passwords when users sign up and verify them when they sign in. This Dart
package is based on jBCrypt and can also verify existing bcrypt hashes from
other applications.

[![style: lint](https://img.shields.io/badge/style-lint-4BC0F5.svg)](https://pub.dev/packages/lint)

## Installation

Add the package to your `pubspec.yaml` and run `dart pub get` (or `flutter pub get`
in a Flutter project).

```yaml
dependencies:
  bcrypt: ^1.2.2
```

## Hash and verify a password

```dart
import 'package:bcrypt/bcrypt.dart';

void main() {
  // At signup, generate a fresh salt and save the complete hash for this user.
  final storedHash = BCrypt.hashpw('coffee at sunrise', BCrypt.gensalt());

  // At sign-in, load that hash and check the password the user entered.
  print(BCrypt.checkpw('coffee at sunrise', storedHash)); // true
  print(BCrypt.checkpw('coffee at sunset', storedHash));  // false
}
```

A salt is a random value that makes the same password produce different hashes
each time you call `gensalt()`. The string returned by `hashpw` includes the
salt and the cost used to compute the hash. Store that whole string in the
user's password-hash field. At sign-in, `checkpw` reads both settings from it.

## Work with existing bcrypt hashes

If an existing account already has a bcrypt hash with a `$2a$`, `$2b$`, or
`$2y$` prefix, pass it directly to `BCrypt.checkpw`. Use a raw string when
pasting a hash into Dart code so the dollar signs stay literal.

```dart
const existingHash =
    r'$2a$10$r6huirn1laq6UXBVu6ga9.sHca6sr6tQl3Tiq9LB6/6LMpR37XEGu';
final matches = BCrypt.checkpw('password', existingHash); // true
```

## Choose a prefix and cost

`BCrypt.gensalt()` defaults to prefix `$2a` and cost `10`. To create hashes
for a system that expects `$2b$`, pass `r'$2b'` as the prefix. The
`logRounds` parameter sets the cost for each new hash. It accepts values from
4 to 31. Increasing it by one doubles the hashing work and slows down both
hashing and verification.

```dart
final salt = BCrypt.gensalt(prefix: r'$2b', logRounds: 12);
final hash = BCrypt.hashpw('coffee at sunrise', salt);
```

## Password length

Both `hashpw` and `checkpw` accept passwords up to **72 UTF-8 bytes** and
throw an `ArgumentError` for longer inputs. Accented letters and emoji can
take more than one byte. To check the limit in a form, import `dart:convert`
and use `utf8.encode(password).length <= 72`.

## Low-level encoding helpers

For code that works directly with bcrypt's binary format,
`BCrypt.encodeBase64(bytes, length)` encodes the first `length` bytes of an
`Int8List` using bcrypt's Base64 alphabet. `BCrypt.decodeBase64(text, maxLength)`
decodes up to `maxLength` bytes and returns an `Int8List`. The password methods
handle this encoding automatically.
