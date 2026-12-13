import {
  Injectable,
  ValidationPipe,
  type ArgumentMetadata,
  type ValidationError,
  type ValidationPipeOptions,
} from '@nestjs/common';
import {
  isSensitiveStringValue,
  ownOptions,
  type SensitivityClass,
} from '@platform-sec/sensitive-string-core';
import { getSensitiveFields } from '../decorators/sensitive.decorator.js';
import { SensitivePipeSetupError } from '../errors.js';
import { wrapParameter } from './sensitive-transform.pipe.js';

/**
 * What `SensitiveValidationPipe` accepts: every `ValidationPipe` option, except
 * that `transform` can only be left on and `validationError` can only be left
 * off. Either is refused at construction when set the other way, since the
 * pipe would otherwise be ignoring something its caller asked for.
 */
export type SensitiveValidationPipeOptions = Omit<
  ValidationPipeOptions,
  'transform' | 'validationError'
> & {
  /** Always on. Wrapping a nested DTO needs the instance class-transformer builds. */
  transform?: true;
  /** Always off. Either field would attach a secret to every `ValidationError`. */
  validationError?: { target?: false; value?: false };
};

const OPERATION = 'SensitiveValidationPipe';

/**
 * Validate a parameter with class-validator, then wrap its `@Sensitive`
 * properties in `SensitiveString` instances, in one pipe.
 *
 * `ValidationPipe` followed by `SensitiveTransformPipe` does the same work in
 * two pipes, and is right only when the two run in that order. Which order
 * they run in depends on how each was registered: in NestJS 12 every
 * `APP_PIPE` runs before every `useGlobalPipes()` pipe, so the common setup of
 * `useGlobalPipes(new ValidationPipe())` in `main.ts` and the transform pipe in
 * a module wraps before validating. One pipe has no order to get wrong.
 *
 * It accepts every `ValidationPipe` option and differs in four ways:
 *
 * - `transform` is on, and an explicit `transform: false` is refused. The
 *   wrap finds a nested DTO by its runtime class, which only exists once
 *   class-transformer has built it.
 * - `validationError` is `{ target: false, value: false }`, and an option that
 *   turns either back on is refused.
 * - Before any exception factory sees the errors, the user's or the default
 *   one, every error loses its `value` and `target`, and every occurrence of a
 *   `@Sensitive` property's value in a constraint message is replaced with a
 *   redaction marker. class-validator fills `$value` in a message whatever
 *   `validationError` says, and a message function can read the whole object.
 * - A value that reaches it already holding a `SensitiveString` is refused
 *   with `SensitivePipeSetupError`, which names the pipe that ran first.
 *
 * `SensitiveModule.forRoot()` registers it as the `APP_PIPE` and also checks,
 * at bootstrap, that no other `ValidationPipe` is registered beside it.
 * Registered by hand, through `useGlobalPipes()` or `APP_PIPE`, it does the
 * same per request but nothing checks the rest of the setup.
 */
@Injectable()
export class SensitiveValidationPipe extends ValidationPipe {
  constructor(options?: SensitiveValidationPipeOptions) {
    super(forcedOptions(options));
  }

  override async transform(value: unknown, metadata: ArgumentMetadata): Promise<unknown> {
    // `ValidationPipe` substitutes `expectedType` for the declared class, and
    // the wrap has to look at the class that was validated.
    const declared = this.expectedType ? { ...metadata, metatype: this.expectedType } : metadata;

    // A parameter decorator such as `@SensitiveHeader()` hands over a value
    // that is wrapped already. There is nothing in it for class-validator to
    // check, which would fail it under `validateCustomDecorators`.
    if (isSensitiveStringValue(value, OPERATION)) {
      return value;
    }

    if (this.toValidate(declared)) {
      refuseWrapped(value);
    }

    const validated: unknown = await super.transform(value, metadata);

    return wrapParameter(validated, declared.metatype);
  }

  /**
   * Every validation goes through here, and the exception factory is called
   * with what this returns, so it is the last place that sees the errors
   * together with the object they were found in.
   */
  protected override async validate(
    object: object,
    validatorOptions?: ValidationPipeOptions
  ): Promise<ValidationError[]> {
    const errors = await super.validate(object, validatorOptions);

    // Read the object after validation rather than before: `whitelist` has
    // removed what it strips by then, and a message cannot hold a value that
    // was gone before any message was built.
    return errors.length === 0 ? errors : scrubErrors(errors, collectSecrets(object));
  }
}

/**
 * The options `ValidationPipe` is constructed with: the caller's, read as own
 * fields only, with `transform` and `validationError` forced.
 *
 * A null-prototype object, because `ValidationPipe` destructures its options,
 * and a destructuring read finds a field on a polluted `Object.prototype` that
 * the caller never set.
 */
function forcedOptions(options: SensitiveValidationPipeOptions | undefined): ValidationPipeOptions {
  const own = ownOptions(options as ValidationPipeOptions | undefined);

  if (own.transform !== undefined && own.transform !== true) {
    throw new TypeError(
      'SensitiveValidationPipe: transform must stay on. The wrap finds a nested DTO by the class ' +
        'class-transformer builds, so without it a nested @Sensitive field reaches the handler ' +
        'as a plain string. Leave transform out; the pipe sets it.'
    );
  }

  const validationError = ownOptions(own.validationError);

  for (const field of ['target', 'value'] as const) {
    if (validationError[field] !== undefined && validationError[field] !== false) {
      throw new TypeError(
        `SensitiveValidationPipe: validationError.${field} must stay false. class-validator ` +
          `would attach ${field === 'value' ? 'the rejected value' : 'the whole object'} to every ` +
          'ValidationError, where an exception factory or filter can send or log it. Leave ' +
          'validationError out; the pipe sets both fields to false.'
      );
    }
  }

  return Object.assign(Object.create(null) as ValidationPipeOptions, own, {
    transform: true,
    validationError: { target: false, value: false },
  });
}

/**
 * Refuse a value that already holds a `SensitiveString`, before validating it.
 *
 * class-validator cannot check a wrapped value, and class-transformer cannot
 * rebuild one: it calls the constructor with no arguments, which throws, and
 * the request fails with a 500 whose message names the constructor. The only
 * way a value gets here wrapped is a pipe that wrapped it first, so the
 * refusal names that instead.
 *
 * An explicit stack, so no depth of body overflows it. Own enumerable values
 * only, the same reach as the wrap. A sensitive value of another class or
 * copy is refused by name by `isSensitiveStringValue`.
 */
function refuseWrapped(value: unknown): void {
  const pending: unknown[] = [value];
  const seen = new WeakSet<object>();

  while (pending.length > 0) {
    const item = pending.pop();

    if (item === null || typeof item !== 'object' || seen.has(item)) {
      continue;
    }

    if (isSensitiveStringValue(item, OPERATION)) {
      throw new SensitivePipeSetupError(
        'SensitiveValidationPipe received a value that already holds a SensitiveString, so a ' +
          'pipe that wraps ran before it. Remove SensitiveTransformPipe from the pipes that run ' +
          'first: SensitiveValidationPipe validates and then wraps on its own.'
      );
    }

    seen.add(item);

    for (const child of Array.isArray(item) ? item : Object.values(item)) {
      pending.push(child);
    }
  }
}

/** A raw value found in a `@Sensitive` property, and the class it would be wrapped as. */
interface Secret {
  readonly text: string;
  readonly klass: SensitivityClass;
}

/**
 * Every raw value of a `@Sensitive` property in a validated object, found the
 * way the wrap finds them: by each object's runtime class. The wrap's fallback
 * to the declared class is not needed here, because the object being validated
 * is always the one class-transformer built, and `ValidationPipe` sets its
 * `constructor` to the declared class when it is anything else.
 */
function collectSecrets(root: object): Secret[] {
  const secrets: Secret[] = [];

  visitObject(root, new WeakSet(), secrets);

  return secrets;
}

function visitObject(value: unknown, seen: WeakSet<object>, secrets: Secret[]): void {
  if (value === null || typeof value !== 'object' || seen.has(value)) {
    return;
  }

  seen.add(value);

  if (Array.isArray(value)) {
    for (const item of value) {
      visitObject(item, seen, secrets);
    }

    return;
  }

  const fields = getSensitiveFields(value.constructor);

  if (fields) {
    for (const [key, { klass }] of fields) {
      collectLeaves((value as Record<string, unknown>)[key], klass, secrets, new WeakSet());
    }
  }

  for (const child of Object.values(value)) {
    visitObject(child, seen, secrets);
  }
}

/**
 * Every string and number under one `@Sensitive` property, however it is
 * nested. A number counts because class-validator fills `$value` with one; an
 * object or array counts by its leaves because a message function can render
 * it. A boolean says nothing a message could leak, and replacing `true` in
 * every message would. The empty string is skipped: it holds nothing, and
 * replacing it would put a marker between every two characters.
 */
function collectLeaves(
  value: unknown,
  klass: SensitivityClass,
  secrets: Secret[],
  seen: WeakSet<object>
): void {
  if (typeof value === 'string') {
    if (value !== '') {
      secrets.push({ text: value, klass });
    }
  } else if (typeof value === 'number' || typeof value === 'bigint') {
    secrets.push({ text: String(value), klass });
  } else if (value !== null && typeof value === 'object' && !seen.has(value)) {
    seen.add(value);

    for (const child of Array.isArray(value) ? value : Object.values(value)) {
      collectLeaves(child, klass, secrets, seen);
    }
  }
}

/**
 * Strip `value` and `target` from every error, nested ones included, and
 * replace every occurrence of a secret in every constraint message.
 *
 * Every message, not only those of the `@Sensitive` property: a message
 * function on another property receives the whole object and can render a
 * sibling. A message holding no secret is left exactly as it was, so a
 * non-sensitive property's `$value` still reads as its value.
 *
 * The replacement is one pass of one pattern, longest secret first, so a secret
 * that contains a shorter one is replaced whole. A short secret that happens to
 * occur in the message's own text is replaced there too: a garbled message is
 * the cost, and telling the two apart would mean rendering the message again.
 * The markers a pass inserts can join with the text beside them into another
 * secret; a message that still holds one after the pass is replaced whole.
 */
function scrubErrors(errors: ValidationError[], secrets: readonly Secret[]): ValidationError[] {
  const replace = messageScrubber(secrets);
  const pending = [...errors];

  while (pending.length > 0) {
    const error = pending.pop()!;

    delete error.value;
    delete error.target;

    if (replace && error.constraints) {
      for (const [type, message] of Object.entries(error.constraints)) {
        if (typeof message === 'string') {
          error.constraints[type] = replace(message);
        }
      }
    }

    // A loop rather than a spread: spreading a long list into push() throws.
    for (const child of error.children ?? []) {
      pending.push(child);
    }
  }

  return errors;
}

function messageScrubber(secrets: readonly Secret[]): ((message: string) => string) | undefined {
  if (secrets.length === 0) {
    return undefined;
  }

  const classOf = new Map<string, SensitivityClass>();

  for (const { text, klass } of secrets) {
    if (!classOf.has(text)) {
      classOf.set(text, klass);
    }
  }

  const texts = [...classOf.keys()].sort((a, b) => b.length - a.length);
  const pattern = new RegExp(texts.map(escapeRegExp).join('|'), 'g');
  const marker = (text: string): string => `[REDACTED:${classOf.get(text) ?? 'sensitive'}]`;

  return (message: string): string => {
    const replaced = message.replace(pattern, marker);
    const left = texts.find((text) => replaced.includes(text));

    return left === undefined ? replaced : marker(left);
  };
}

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}
