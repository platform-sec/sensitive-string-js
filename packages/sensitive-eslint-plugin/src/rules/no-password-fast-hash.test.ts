import { describe } from 'vitest';
import { noPasswordFastHash } from './no-password-fast-hash.js';
import { runRuleTests, runTypeScriptRuleTests } from '../__tests__/rule-tester.js';

describe('no-password-fast-hash', () => {
  runRuleTests('no-password-fast-hash', noPasswordFastHash, {
    valid: [
      // The values hash() is for.
      "token.hash('sha256');",
      "secret.hash('sha256', { salt });",
      "apiKey.hmac('sha256', key);",
      "email.hmac('sha256', correlationKey);",

      // The name that matters is the value being hashed, not what holds it.
      "passwordService.token.hash('sha256');",
      "passwordStore.apiKey.hmac('sha256', key);",

      // The right thing to do with a password, in both spellings.
      'bcrypt.hash(password, 12);',
      'hashForStorage(password, { algorithm: 4 });',
      'argon2.hash(password);',

      // Other methods on a password are this rule's business only if they hash.
      "password.reveal({ name: 'login' });",
      'password.equals(input);',
      'password.mask();',

      // A narrowed configuration must narrow.
      {
        code: "password.hash('sha256');",
        options: [{ passwordNames: ['secretPhrase'] }],
      },
    ],

    invalid: [
      {
        code: "password.hash('sha256');",
        errors: [{ messageId: 'fastHash', data: { method: 'hash' } }],
      },
      {
        code: "user.password.hash('sha256');",
        errors: [{ messageId: 'fastHash', data: { method: 'hash' } }],
      },
      {
        code: "this.password.hash('sha512');",
        errors: [{ messageId: 'fastHash', data: { method: 'hash' } }],
      },
      // The fragment matches inside a longer name, in any case.
      {
        code: "newPassword.hash('sha256');",
        errors: [{ messageId: 'fastHash', data: { method: 'hash' } }],
      },
      {
        code: "plainPWD.hash('sha256');",
        errors: [{ messageId: 'fastHash', data: { method: 'hash' } }],
      },
      {
        code: "credentials.passwd.hash('sha256');",
        errors: [{ messageId: 'fastHash', data: { method: 'hash' } }],
      },
      {
        code: "passphrase.hmac('sha256', pepper);",
        errors: [{ messageId: 'fastHash', data: { method: 'hmac' } }],
      },
      // A key does not make a fast function slow.
      {
        code: "password.hmac('sha512', pepper);",
        errors: [{ messageId: 'fastHash', data: { method: 'hmac' } }],
      },
      // Reached through a call rather than a name.
      {
        code: "getPassword().hash('sha256');",
        errors: [{ messageId: 'fastHash', data: { method: 'hash' } }],
      },
      // Computed and optional forms reach the same method.
      {
        code: "password['hash']('sha256');",
        errors: [{ messageId: 'fastHash', data: { method: 'hash' } }],
      },
      {
        code: "password?.hash('sha256');",
        errors: [{ messageId: 'fastHash', data: { method: 'hash' } }],
      },
      // A configured list replaces the default rather than extending it.
      {
        code: "secretPhrase.hash('sha256');",
        options: [{ passwordNames: ['secretPhrase'] }],
        errors: [{ messageId: 'fastHash', data: { method: 'hash' } }],
      },
    ],
  });

  describe('function forms', () => {
    const HASH = "import { hash, hmac } from '@platform-sec/sensitive-string-lite/hash';\n";

    runRuleTests('no-password-fast-hash', noPasswordFastHash, {
      valid: [
        // The values hash() is for.
        `${HASH}hash(token, 'sha256', {}, ctx);`,
        `${HASH}hmac(email, 'sha256', correlationKey, {}, ctx);`,

        // bcryptjs's hash() is the right thing to do with a password, and is
        // told apart from the library's by its import alone.
        "import { hash } from 'bcryptjs';\nconst stored = await hash(password, 12);",
        "import bcrypt from 'bcryptjs';\nconst stored = await bcrypt.hash(password, 12);",
        "import { hash } from 'argon2';\nconst stored = await hash(password);",
        // So is the library's own KDF package.
        "import { hashForStorage } from '@platform-sec/sensitive-string-kdf';\nawait hashForStorage(password, { algorithm: 'argon2id' });",

        // A local binding that shadows the import is not the library's.
        `${HASH}function store(hash) { return hash(password, 12); }`,

        // Not imported at all.
        "hash(password, 'sha256');",

        // The library's other functions are this rule's business only if they hash.
        "import { mask } from '@platform-sec/sensitive-string-lite/mask';\nmask(password, {}, ctx);",

        // A narrowed configuration must narrow.
        {
          code: `${HASH}hash(password, 'sha256');`,
          options: [{ passwordNames: ['secretPhrase'] }],
        },
      ],

      invalid: [
        {
          code: `${HASH}hash(password, 'sha256');`,
          errors: [{ messageId: 'fastHash', data: { method: 'hash' } }],
        },
        {
          code: `${HASH}hash(user.password, 'sha256', { salt }, ctx);`,
          errors: [{ messageId: 'fastHash', data: { method: 'hash' } }],
        },
        {
          code: `${HASH}hmac(newPassword, 'sha512', pepper, {}, ctx);`,
          errors: [{ messageId: 'fastHash', data: { method: 'hmac' } }],
        },
        // An alias is reported under the library's name.
        {
          code: "import { hmac as mac } from '@platform-sec/sensitive-string-lite/hash';\nmac(passphrase, 'sha256', pepper);",
          errors: [{ messageId: 'fastHash', data: { method: 'hmac' } }],
        },
        // Through a namespace import, where the receiver is the module and the
        // value is the first argument.
        {
          code: "import * as hashing from '@platform-sec/sensitive-string-lite/hash';\nhashing.hash(password, 'sha256');",
          errors: [{ messageId: 'fastHash', data: { method: 'hash' } }],
        },
        // Reached through a call rather than a name.
        {
          code: `${HASH}hash(getPassword(), 'sha256');`,
          errors: [{ messageId: 'fastHash', data: { method: 'hash' } }],
        },
      ],
    });
  });

  describe('under the TypeScript parser', () => {
    runTypeScriptRuleTests('no-password-fast-hash', noPasswordFastHash, {
      valid: [
        "const stored = await hashForStorage(password, { algorithm: 'argon2id' });",
        "import { hash } from 'bcryptjs';\nconst stored: string = await hash(password as string, 12);",
      ],
      invalid: [
        // The typescript-eslint scope manager resolves the import the same way.
        {
          code: "import { hash } from '@platform-sec/sensitive-string-lite/hash';\nconst digest = hash(password!, 'sha256');",
          errors: [{ messageId: 'fastHash', data: { method: 'hash' } }],
        },
        {
          code: "const digest = (password as SensitiveString).hash('sha256');",
          errors: [{ messageId: 'fastHash', data: { method: 'hash' } }],
        },
        {
          code: "const digest = password!.hash('sha256');",
          errors: [{ messageId: 'fastHash', data: { method: 'hash' } }],
        },
      ],
    });
  });
});
