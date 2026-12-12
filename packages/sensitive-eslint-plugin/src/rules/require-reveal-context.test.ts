import { describe } from 'vitest';
import { requireRevealContext } from './require-reveal-context.js';
import {
  runRuleTests,
  runTypeAwareRuleTests,
  runTypeScriptRuleTests,
} from '../__tests__/rule-tester.js';

/** A value a test holds, which must never surface in a finding. */
const CANARY = 'LEAKED_SECRET_abc123xyz';

describe('require-reveal-context', () => {
  runRuleTests('require-reveal-context', requireRevealContext, {
    valid: [
      // TST-ESL-RRC-002: an explicit context.
      "const raw = secret.reveal({ name: 'payment' });",
      "const raw = secret.reveal({ name: 'payment', reason: 'charging the card' });",
      'const raw = secret.reveal(ctx);',
      'const raw = secret.reveal(buildContext());',

      // TST-ESL-RRC-003: a context installed for the whole scope.
      "withRevealContext({ name: 'handler' }, () => secret.reveal());",
      "await withRevealContext({ name: 'handler' }, async () => { const raw = secret.reveal(); return raw; });",
      'withAuditedReveals(sink, () => { secret.reveal(); });',
      'withRevealContext(ctx, () => { function inner() { return secret.reveal(); } return inner(); });',

      // Not a reveal.
      'secret.toString();',
      'secret.mask();',
      'reveal();',

      // hash() and hmac() are audited reads, but the name is not enough to know
      // that this one is: without types, these are as likely to be bcrypt.
      "secret.hash('sha256');",
      'bcrypt.hash(password, 12);',
      "crypto.hash('sha256', payload);",
      "signer.hmac('sha256', key);",
      'form.serialize();',
      "input.mask('###');",

      // A configured wrapper.
      {
        code: 'withAudit(ctx, () => secret.reveal());',
        options: [{ contextFunctions: ['withAudit'] }],
      },
    ],

    invalid: [
      // TST-ESL-RRC-001: no argument at all.
      {
        code: 'const raw = secret.reveal();',
        errors: [
          {
            messageId: 'missingContext',
            data: { method: 'reveal', contextFunction: 'withRevealContext' },
          },
        ],
      },
      {
        code: 'function f() { return token.reveal(); }',
        options: [{ contextFunctions: ['withAudit'] }],
        errors: [
          { messageId: 'missingContext', data: { method: 'reveal', contextFunction: 'withAudit' } },
        ],
      },

      // A placeholder argument is not a context.
      {
        code: 'secret.reveal(undefined);',
        errors: [{ messageId: 'missingContext' }],
      },
      {
        code: 'secret.reveal(void 0);',
        errors: [{ messageId: 'missingContext' }],
      },

      // A different wrapper does not install this library's context.
      {
        code: 'withTransaction(() => secret.reveal());',
        errors: [{ messageId: 'missingContext' }],
      },

      // A call that merely mentions the wrapper's name as an argument.
      {
        code: 'register(withRevealContext, () => secret.reveal());',
        errors: [{ messageId: 'missingContext' }],
      },

      // Computed and optional forms reach the same method.
      {
        code: "secret['reveal']();",
        errors: [{ messageId: 'missingContext' }],
      },
      {
        code: 'secret?.reveal();',
        errors: [{ messageId: 'missingContext' }],
      },
    ],
  });

  describe('requireReason', () => {
    runRuleTests('require-reveal-context', requireRevealContext, {
      valid: [
        // TST-ESL-RRC-004: the reason is present, spelled either way.
        {
          code: "secret.reveal({ name: 'a', reason: 'b' });",
          options: [{ requireReason: true }],
        },
        {
          code: "secret.reveal({ name: 'a', 'reason': 'b' });",
          options: [{ requireReason: true }],
        },
        // A spread may carry it, and reading that needs types this rule lacks.
        {
          code: "secret.reveal({ name: 'a', ...base });",
          options: [{ requireReason: true }],
        },
        // Not an object literal, so there is nothing to inspect.
        {
          code: 'secret.reveal(ctx);',
          options: [{ requireReason: true }],
        },
        // Off by default.
        "secret.reveal({ name: 'a' });",
      ],

      invalid: [
        {
          code: "secret.reveal({ name: 'a' });",
          options: [{ requireReason: true }],
          errors: [{ messageId: 'missingReason' }],
        },
        // A computed key could be anything, so it does not satisfy the check.
        {
          code: "secret.reveal({ name: 'a', [key]: 'b' });",
          options: [{ requireReason: true }],
          errors: [{ messageId: 'missingReason' }],
        },
        // Missing entirely still reports the missing context, not the reason.
        {
          code: 'secret.reveal();',
          options: [{ requireReason: true }],
          errors: [{ messageId: 'missingContext' }],
        },
      ],
    });
  });

  describe('with type information', () => {
    /**
     * The receiver types the rule separates, declared per case.
     *
     * `.hash()` is the reason this half of the rule needs types at all: the
     * wrapper and the KDF module are the same syntax and only the receiver
     * tells them apart, so both are declared here and both are exercised.
     */
    const DECLARATIONS = [
      // Generic, as the real class is: an instantiation still answers to the
      // name, and a project that aliases one answers to both.
      "declare class SensitiveString<C extends string = 'sensitive'> {",
      '  readonly klass: C;',
      '  reveal(ctx?: unknown): string;',
      '  mask(options?: unknown, ctx?: unknown): string;',
      '  serialize(ctx?: unknown): { value: string };',
      "  hash(algorithm: string, options?: unknown, ctx?: unknown): SensitiveString<'credential'>;",
      '  hmac(',
      '    algorithm: string,',
      '    key: unknown,',
      '    options?: unknown,',
      '    ctx?: unknown',
      "  ): SensitiveString<'credential'>;",
      '}',
      'declare class ApiKey extends SensitiveString {}',
      "type Token = SensitiveString<'credential'>;",
      'declare const secret: SensitiveString;',
      'declare const derived: ApiKey;',
      'declare const aliased: Token;',
      'declare const maybe: SensitiveString | undefined;',
      'declare const bcrypt: { hash(value: string, rounds: number): Promise<string> };',
      'declare const holder: { token: SensitiveString; hash(value: string): string };',
      'declare const untyped: any;',
      'declare const form: { serialize(): string };',
      'declare const input: { mask(pattern: string): void };',
      'declare const magician: { reveal(): void };',
      "declare function getToken(): SensitiveString<'credential'>;",
      // The base class every value is an instance of. Its gated members take
      // the context as a required argument, which `undefined` satisfies.
      "declare class Sensitive<C extends string = 'sensitive'> {",
      '  constructor(value: string, klass: C, label?: string);',
      '  readonly klass: C;',
      '  reveal(ctx: unknown): string;',
      '  serialize(ctx: unknown): { value: string };',
      '}',
      // A class from createSensitive(), whose values are typed `Sensitive`.
      'declare function createSensitive(options?: unknown): typeof Sensitive;',
      'const FactoryKey = createSensitive({ policies: {} });',
      "const factoryKey = new FactoryKey(CANARY, 'credential');",
      // A generic subclass, whose instantiation carries its bases on its target.
      'declare class SubString<C extends string> extends SensitiveString<C> {}',
      "declare const generic: SubString<'credential'>;",
      // A generic class with the same method names and nothing sensitive.
      'declare class Parcel<T> { readonly value: T; hash(algorithm: string): string; serialize(): string }',
      'declare class Shipment<T> extends Parcel<T> {}',
      'declare const shipment: Shipment<string>;',
      'declare const key: Uint8Array;',
      'declare const ctx: { name: string };',
      'declare const args: [string];',
      'declare const password: string;',
      'declare function withRevealContext<T>(context: unknown, run: () => T): T;',
      '',
    ].join('\n');

    const code = (source: string): string =>
      `declare const CANARY: '${CANARY}';\n${DECLARATIONS}${source}`;

    runTypeAwareRuleTests('require-reveal-context', requireRevealContext, {
      valid: [
        // The context is in the argument the method actually takes it in.
        code("secret.hash('sha256', {}, { name: 'lookup' });"),
        code("secret.hmac('sha256', key, {}, ctx);"),

        // Or from the scope, as for a reveal.
        code("withRevealContext(ctx, () => secret.hash('sha256'));"),

        // The other two reads that hand something over.
        code("secret.mask({ showLast: 4 }, { name: 'support' });"),
        code("secret.serialize({ name: 'transfer' });"),

        // Not a wrapper, whatever the method is called.
        code('bcrypt.hash(password, 12);'),
        code("holder.hash('sha256');"),
        code('form.serialize();'),
        code("input.mask('###');"),

        // A receiver the checker knows nothing about. The rule would rather
        // say nothing than report every `.hash()` in a file that lost its
        // types to an `any`.
        code("untyped.hash('sha256');"),

        // A configured list that does not name the library's type narrows the
        // rule to nothing, the same way it does for the type-aware rules.
        {
          code: code("secret.hash('sha256');"),
          options: [{ sensitiveTypes: ['SomeOtherWrapper'] }],
        },

        // A spread ahead of the context: which argument it is stops being a
        // question this rule can answer, so it says nothing.
        code('secret.hash(...args);'),

        // reveal() is unchanged by any of this.
        code("secret.reveal({ name: 'payment' });"),

        // A generic class whose bases hold nothing sensitive, with the same
        // method names as the wrapper.
        code("shipment.hash('sha256');"),
        code('shipment.serialize();'),

        // A value of a createSensitive() class, with its context.
        code("factoryKey.serialize({ name: 'transfer' });"),

        // The previous default, configured explicitly, does not reach a value
        // whose only name is the base's.
        {
          code: code('factoryKey.serialize(undefined);'),
          options: [{ sensitiveTypes: ['SensitiveString'] }],
        },
      ],

      invalid: [
        {
          code: code("secret.hash('sha256');"),
          errors: [
            {
              messageId: 'missingContext',
              data: { method: 'hash', contextFunction: 'withRevealContext' },
            },
          ],
        },
        // The options object is not the context: it sits one argument earlier.
        {
          code: code("secret.hash('sha256', { encoding: 'base64' });"),
          errors: [
            {
              messageId: 'missingContext',
              data: { method: 'hash', contextFunction: 'withRevealContext' },
            },
          ],
        },
        {
          code: code("secret.hash('sha256', {}, undefined);"),
          errors: [
            {
              messageId: 'missingContext',
              data: { method: 'hash', contextFunction: 'withRevealContext' },
            },
          ],
        },
        {
          code: code("secret.hmac('sha256', key);"),
          errors: [
            {
              messageId: 'missingContext',
              data: { method: 'hmac', contextFunction: 'withRevealContext' },
            },
          ],
        },
        // A subclass is still a wrapper.
        {
          code: code("derived.hash('sha256');"),
          errors: [
            {
              messageId: 'missingContext',
              data: { method: 'hash', contextFunction: 'withRevealContext' },
            },
          ],
        },
        // So is an optional one, which is a union with undefined.
        {
          code: code("maybe?.hash('sha256');"),
          errors: [
            {
              messageId: 'missingContext',
              data: { method: 'hash', contextFunction: 'withRevealContext' },
            },
          ],
        },
        // The reason check reaches the context wherever it sits.
        {
          code: code("secret.hash('sha256', {}, { name: 'lookup' });"),
          options: [{ requireReason: true }],
          errors: [{ messageId: 'missingReason', data: { method: 'hash' } }],
        },
        // An instantiation reached through an alias answers to both names.
        {
          code: code("aliased.hash('sha256');"),
          errors: [
            {
              messageId: 'missingContext',
              data: { method: 'hash', contextFunction: 'withRevealContext' },
            },
          ],
        },
        // The receiver need not be a name.
        {
          code: code("getToken().hash('sha256');"),
          errors: [
            {
              messageId: 'missingContext',
              data: { method: 'hash', contextFunction: 'withRevealContext' },
            },
          ],
        },
        // mask() takes its context second, after the options it renders with.
        {
          code: code('secret.mask({ showLast: 4 });'),
          errors: [
            {
              messageId: 'missingContext',
              data: { method: 'mask', contextFunction: 'withRevealContext' },
            },
          ],
        },
        // serialize() takes it first, like reveal().
        {
          code: code('secret.serialize();'),
          errors: [
            {
              messageId: 'missingContext',
              data: { method: 'serialize', contextFunction: 'withRevealContext' },
            },
          ],
        },
        // A value of a createSensitive() class, typed `Sensitive`.
        {
          code: code('factoryKey.serialize(undefined);'),
          errors: [
            {
              messageId: 'missingContext',
              data: { method: 'serialize', contextFunction: 'withRevealContext' },
            },
          ],
        },
        // A generic subclass, configured to the facade's name alone, so the
        // match has to come through the instantiation's target.
        {
          code: code("generic.hash('sha256');"),
          options: [{ sensitiveTypes: ['SensitiveString'] }],
          errors: [
            {
              messageId: 'missingContext',
              data: { method: 'hash', contextFunction: 'withRevealContext' },
            },
          ],
        },
        // Types do not narrow `reveal()`, deliberately: it is matched by name
        // in every configuration, and losing that where a program happens to
        // exist would be a silent hole rather than a precision gain.
        {
          code: code('magician.reveal();'),
          errors: [
            {
              messageId: 'missingContext',
              data: { method: 'reveal', contextFunction: 'withRevealContext' },
            },
          ],
        },
        {
          code: code('secret.reveal();'),
          errors: [
            {
              messageId: 'missingContext',
              data: { method: 'reveal', contextFunction: 'withRevealContext' },
            },
          ],
        },
      ],
    });
  });

  describe('function forms', () => {
    const HASH = "import { hash, hmac } from '@platform-sec/sensitive-string-lite/hash';\n";
    const MASK = "import { mask } from '@platform-sec/sensitive-string-lite/mask';\n";
    const missing = (method: string): { messageId: string; data: Record<string, string> } => ({
      messageId: 'missingFunctionContext',
      data: { method, contextFunction: 'withRevealContext' },
    });

    runRuleTests('require-reveal-context', requireRevealContext, {
      valid: [
        // The context in the argument each function takes it in.
        `${HASH}hash(key, 'sha256', {}, { name: 'lookup' });`,
        `${HASH}hmac(email, 'sha256', pepper, {}, ctx);`,
        `${MASK}mask(card, { showLast: 4 }, { name: 'support' });`,

        // Another library's function of the same name. bcryptjs's hash() is
        // the right way to store a password, and node:crypto's is a digest of
        // a plain string.
        "import { hash } from 'bcryptjs';\nawait hash(password, 12);",
        "import { hash } from 'node:crypto';\nhash('sha256', payload);",
        "import { mask } from 'imask';\nmask(input, { mask: '000' });",
        // A package whose name only starts like the library's.
        "import { hash } from '@platform-sec/sensitive-string-lite-extra/hash';\nhash(key, 'sha256');",
        "import { hash } from '@platform-sec/sensitive-string-kdf';\nhash(key, 'sha256');",

        // Not imported at all, so not the library's.
        "hash(key, 'sha256');",

        // A local binding that shadows the import is not the library's.
        `${HASH}function digest(hash) { return hash(key, 'sha256'); }`,
        `${HASH}{ const hash = (v) => v; hash(key, 'sha256'); }`,

        // Another export of the library, which takes no context.
        "import { concat } from '@platform-sec/sensitive-string-lite/strings';\nconcat(a, b);",

        // A spread ahead of the context.
        `${HASH}hash(...args);`,
      ],

      invalid: [
        {
          code: `${HASH}hash(key, 'sha256');`,
          errors: [missing('hash')],
        },
        // The options object is not the context: it sits one argument earlier.
        {
          code: `${HASH}hash(key, 'sha256', { encoding: 'base64' });`,
          errors: [missing('hash')],
        },
        {
          code: `${HASH}hmac(key, 'sha256', pepper, {});`,
          errors: [missing('hmac')],
        },
        {
          code: `${HASH}hmac(key, 'sha256', pepper, {}, undefined);`,
          errors: [missing('hmac')],
        },
        {
          code: `${MASK}mask(card, { showLast: 4 });`,
          errors: [missing('mask')],
        },
        // The context argument of the member form, one place too early here.
        {
          code: `${MASK}mask(card, {});`,
          errors: [missing('mask')],
        },
        // An alias is reported under the library's name.
        {
          code: "import { hash as digest } from '@platform-sec/sensitive-string-lite/hash';\ndigest(key, 'sha256');",
          errors: [missing('hash')],
        },
        // Through a namespace import.
        {
          code: "import * as hashing from '@platform-sec/sensitive-string-lite/hash';\nhashing.hash(key, 'sha256');",
          errors: [missing('hash')],
        },
        // The function forms read only the context passed to them, so an
        // enclosing withRevealContext() does not supply one.
        {
          code: `${HASH}withRevealContext(ctx, () => hash(key, 'sha256'));`,
          errors: [missing('hash')],
        },
        // The reason check reaches the context wherever it sits.
        {
          code: `${HASH}hash(key, 'sha256', {}, { name: 'lookup' });`,
          options: [{ requireReason: true }],
          errors: [{ messageId: 'missingReason', data: { method: 'hash' } }],
        },
      ],
    });
  });

  describe('under the TypeScript parser', () => {
    runTypeScriptRuleTests('require-reveal-context', requireRevealContext, {
      valid: [
        "const raw: string = secret.reveal({ name: 'a' } satisfies RevealContext);",
        "import { hash } from 'bcryptjs';\nconst stored: string = await hash(password as string, 12);",
      ],
      invalid: [
        // The typescript-eslint scope manager resolves the import the same way.
        {
          code: "import { mask } from '@platform-sec/sensitive-string-lite/mask';\nconst shown: string = mask(card!, { showLast: 4 });",
          errors: [
            {
              messageId: 'missingFunctionContext',
              data: { method: 'mask', contextFunction: 'withRevealContext' },
            },
          ],
        },
        {
          code: 'const raw: string = secret!.reveal();',
          errors: [{ messageId: 'missingContext' }],
        },
        {
          code: 'const raw = (secret as SensitiveString<"credential">).reveal();',
          errors: [{ messageId: 'missingContext' }],
        },
      ],
    });
  });
});
