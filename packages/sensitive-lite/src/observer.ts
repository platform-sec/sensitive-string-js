/**
 * Observers of a class's values: what development mode, the redaction
 * observers and memory hygiene need to hear about a value, without the class
 * importing any of them.
 *
 * A class is given its observers once, when it is bound: `SensitiveString` has
 * the three the package makes, and a class from `createSensitive()` has the ones
 * passed as `observers`, none by default. The class composes their hooks into
 * one per event when it is bound, and a value calls that one, if there is one,
 * at three points:
 *
 * - `created`: in the constructor, after the last write to a public field and
 *   before a derivative's early return, so a derivative is reported like an
 *   owner. The value has no guards yet, and a construction that refuses its
 *   options afterwards has still been reported.
 * - `revealed`: after an exposing read has passed the gate, with the value it
 *   exposed. A comparison is not reported, and neither is a read the gate
 *   refused.
 * - `rendered`: after a redaction marker was rendered for a caller.
 *
 * Only the package makes an observer: `revealed` receives the plaintext, so an
 * observer is a capability, and a handle with a module-private constructor is
 * how the package keeps one from being made elsewhere. The hooks live in a
 * private field and nothing reads them but {@link compileObservers}.
 *
 * @internal
 */

import { registerLibraryFile } from './library-files.js';
import type { RedactionSurface } from './redaction-observer.js';
import type { Sensitive } from './sensitive-string.js';
import type { RevealContext, RevealDetails, SensitivityClass } from './types.js';

// The composed hooks below sit between the class and an observer that
// captures a stack.
registerLibraryFile();

type Value = Sensitive<SensitivityClass>;

/**
 * The value an exposure exposed, or a way to get it: a byte read passes a thunk,
 * so only an observer that needs a string decodes one.
 */
export type ExposedValue = string | (() => string);

/** What an observer is told. Each is optional. */
export interface ObserverHooks {
  readonly created?: (value: Value) => void;
  readonly revealed?: (
    value: Value,
    exposed: ExposedValue,
    ctx: RevealContext | null,
    details: RevealDetails
  ) => void;
  readonly rendered?: (value: Value, surface: RedactionSurface) => void;
}

/** One hook per event for a class, or `undefined` where no observer has it. */
export interface CompiledObservers {
  readonly onCreate: ((value: Value) => void) | undefined;
  readonly onReveal:
    | ((
        value: Value,
        exposed: ExposedValue,
        ctx: RevealContext | null,
        details: RevealDetails
      ) => void)
    | undefined;
  readonly onRender: ((value: Value, surface: RedactionSurface) => void) | undefined;
}

const MINT = Symbol('ValueObserver');

let hooksOf: (observer: unknown) => ObserverHooks | undefined;

/**
 * An observer of a class's values, for `createSensitive({ observers })`.
 *
 * Opaque: the package makes each one, and holding one grants nothing beyond
 * passing it to a factory.
 */
export class ValueObserver {
  readonly #name: string;
  readonly #hooks: ObserverHooks;

  /** @internal */
  constructor(mint: symbol, name: string, hooks: ObserverHooks) {
    if (mint !== MINT) {
      throw new TypeError('A value observer is made by the package');
    }

    this.#name = name;
    this.#hooks = hooks;
  }

  /** What the observer is for, as an error names it. */
  get name(): string {
    return this.#name;
  }

  static {
    hooksOf = (observer) =>
      typeof observer === 'object' && observer !== null && #hooks in observer
        ? observer.#hooks
        : undefined;
  }
}

/**
 * Make an observer. For the package's own modules.
 *
 * @internal
 */
export function defineObserver(name: string, hooks: ObserverHooks): ValueObserver {
  return new ValueObserver(MINT, name, Object.freeze({ ...hooks }));
}

/** No observer. */
export const NO_OBSERVERS: CompiledObservers = Object.freeze({
  onCreate: undefined,
  onReveal: undefined,
  onRender: undefined,
});

/**
 * One hook per event, calling each observer's in the order given.
 *
 * @throws TypeError For anything but a list of observers the package made, or
 *   one observer given twice, which would report every event twice.
 */
export function compileObservers(
  observers: readonly ValueObserver[] | undefined,
  caller: string
): CompiledObservers {
  if (observers === undefined) {
    return NO_OBSERVERS;
  }

  if (!Array.isArray(observers)) {
    throw new TypeError(`${caller}: observers must be an array of value observers`);
  }

  const hooks: ObserverHooks[] = [];

  for (const observer of observers as readonly unknown[]) {
    const own = hooksOf(observer);

    if (own === undefined) {
      throw new TypeError(
        `${caller}: an observer must be one the package makes, such as devModeObserver`
      );
    }

    if (hooks.includes(own)) {
      throw new TypeError(
        `${caller}: the ${(observer as ValueObserver).name} observer is given twice`
      );
    }

    hooks.push(own);
  }

  return Object.freeze({
    onCreate: onCreate(present(hooks.map((own) => own.created))),
    onReveal: onReveal(present(hooks.map((own) => own.revealed))),
    onRender: onRender(present(hooks.map((own) => own.rendered))),
  });
}

function present<T>(given: readonly (T | undefined)[]): T[] {
  return given.filter((hook): hook is T => hook !== undefined);
}

// One composer per event, each with its own fixed parameters: a value calls
// these on every construction, reveal and rendering, and a wrapper spreading
// `...args` cost `SensitiveString`, whose construction has two hooks, about
// 30 ns a value. A single hook is returned as itself, and none as `undefined`,
// so a class with no observer pays one `undefined` test.

type Created = NonNullable<ObserverHooks['created']>;
type Revealed = NonNullable<ObserverHooks['revealed']>;
type Rendered = NonNullable<ObserverHooks['rendered']>;

function onCreate(hooks: Created[]): Created | undefined {
  if (hooks.length <= 1) {
    return hooks[0];
  }

  if (hooks.length === 2) {
    const [first, second] = hooks as [Created, Created];
    return (value) => {
      first(value);
      second(value);
    };
  }

  return (value) => {
    for (const hook of hooks) {
      hook(value);
    }
  };
}

function onReveal(hooks: Revealed[]): Revealed | undefined {
  if (hooks.length <= 1) {
    return hooks[0];
  }

  return (value, exposed, ctx, details) => {
    for (const hook of hooks) {
      hook(value, exposed, ctx, details);
    }
  };
}

function onRender(hooks: Rendered[]): Rendered | undefined {
  if (hooks.length <= 1) {
    return hooks[0];
  }

  return (value, surface) => {
    for (const hook of hooks) {
      hook(value, surface);
    }
  };
}
