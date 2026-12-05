import 'package:bcrypt/bcrypt.dart';
import 'package:test/test.dart';

void main() {
  group('A group of tests', () {
    setUp(() {
      // Additional setup goes here.
    });

    test('Check BCrypt prefix', () {
      expect(BCrypt.gensalt().startsWith('\$2a'), isTrue);
      expect(BCrypt.gensalt(prefix: '\$2b').startsWith('\$2b'), isTrue);
      expect(BCrypt.gensalt(prefix: '\$2y').startsWith('\$2y'), isTrue);
    });

    test('checkpw accepts matching passwords and rejects mismatches', () {
      for (final prefix in ['\$2a', '\$2b', '\$2y']) {
        final salt = BCrypt.gensalt(prefix: prefix, logRounds: 4);
        final hashed = BCrypt.hashpw('correct password', salt);

        expect(BCrypt.checkpw('correct password', hashed), isTrue);
        expect(BCrypt.checkpw('incorrect password', hashed), isFalse);
      }
    });

    test('checkpw supports empty and UTF-8 passwords', () {
      final salt = BCrypt.gensalt(logRounds: 4);

      for (final password in ['', 'contraseña']) {
        final hashed = BCrypt.hashpw(password, salt);

        expect(BCrypt.checkpw(password, hashed), isTrue);
        expect(BCrypt.checkpw('different password', hashed), isFalse);
      }
    });

    test(
      "`hashpw` shouldn't accept passwords with a length greater to 72 characters.",
      () {
        final salt = BCrypt.gensalt();

        expect(() => BCrypt.hashpw('a' * 72, salt), returnsNormally);

        expect(
          () => BCrypt.hashpw('a' * 73, salt),
          throwsA(isA<ArgumentError>()),
        );

        // Different encoding (UTF-8) will result in different length
        expect(() => BCrypt.hashpw('ä' * 36, salt), returnsNormally);

        expect(
          () => BCrypt.hashpw('${'ä' * 36}a', salt),
          throwsA(isA<ArgumentError>()),
        );
      },
    );
  });
}
