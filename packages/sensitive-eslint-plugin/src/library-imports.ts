/**
 * Calls to the library's own functions, recognised by where they were imported
 * from.
 *
 * The value operations exist as plain functions as well as members:
 * `hash(value, algorithm, options, ctx)` from
 * `@platform-sec/sensitive-string-lite/hash`, `mask(value, options, ctx)` from
 * `.../mask`, and so on. A class made with `createSensitive()` has no `hash`
 * or `mask` member, so the function is the only way to call one on its values.
 *
 * A bare `hash(...)` cannot be matched by its name. `bcryptjs` exports a
 * `hash` too, and that one is the correct way to store a password. What
 * separates them is the import, so that is what is read: the callee is
 * resolved through ESLint's scope analysis to the binding it refers to, and
 * the binding counts only when an `import` from one of the library's modules
 * made it. Resolving the binding rather than collecting imported names is what
 * keeps a local `function hash()` that shadows the import from being taken for
 * it.
 */
import {
  calleeOf,
  getSourceCode,
  identifierName,
  literalString,
  staticPropertyName,
  unwrap,
} from './ast.js';
import type { AstNode, RuleContext } from './types.js';

/**
 * The modules whose exports are the library's.
 *
 * Lite and core, at the root or at any subpath. Matched against the import's
 * source string as written, so a bundler alias or a vendored copy under another
 * name is not recognised; that is the plugin's standing trade of names for
 * resolution.
 */
export const LIBRARY_MODULE = /^@platform-sec\/sensitive-string-(lite|core)(\/|$)/;

/** One definition of a variable, as `eslint-scope` and typescript-eslint record it. */
interface DefinitionLike {
  readonly type: string;
  readonly node?: AstNode | null | undefined;
  readonly parent?: AstNode | null | undefined;
}

/** A variable in some scope. */
interface VariableLike {
  readonly defs: readonly DefinitionLike[];
}

/** A scope, as far as resolving a name through it goes. */
interface ScopeLike {
  readonly set: ReadonlyMap<string, VariableLike>;
  readonly upper: ScopeLike | null;
}

/** The scope lookups of ESLint 9's `SourceCode` and ESLint 8's context. */
interface ScopeSources {
  readonly sourceCode?: { getScope?(node: AstNode): ScopeLike } | undefined;
  getScope?(): ScopeLike;
}

/** Read one field of a node without pretending to know the node's shape. */
function field(node: AstNode, key: string): unknown {
  return (node as unknown as Record<string, unknown>)[key];
}

/** A node's field as a node, or `undefined`. */
function nodeField(node: AstNode | null | undefined, key: string): AstNode | undefined {
  if (node === null || node === undefined) {
    return undefined;
  }
  const value = field(node, key);
  return typeof value === 'object' &&
    value !== null &&
    typeof (value as { type?: unknown }).type === 'string'
    ? (value as AstNode)
    : undefined;
}

/**
 * The innermost scope around a node, across ESLint majors.
 *
 * ESLint 9 has it on `SourceCode` and takes the node; ESLint 8 has it on the
 * context and answers for the node being visited, which is the call itself.
 */
function scopeOf(context: RuleContext, node: AstNode): ScopeLike | undefined {
  const sources = context as unknown as ScopeSources;
  const sourceCode = getSourceCode(context) as ScopeSources['sourceCode'];

  if (sourceCode !== undefined && typeof sourceCode.getScope === 'function') {
    return sourceCode.getScope(node);
  }
  if (typeof sources.getScope === 'function') {
    return sources.getScope();
  }
  return undefined;
}

/**
 * The import binding a name refers to at a node, or `undefined` when the
 * nearest declaration of that name is anything else, or there is none.
 */
function importBindingOf(
  context: RuleContext,
  node: AstNode,
  name: string
): DefinitionLike | undefined {
  let scope = scopeOf(context, node) ?? null;

  while (scope !== null) {
    const variable = scope.set.get(name);
    if (variable !== undefined) {
      // The nearest declaration decides, whatever it is: a local `hash` that
      // shadows the import is not the library's.
      const [definition] = variable.defs;
      return definition?.type === 'ImportBinding' ? definition : undefined;
    }
    scope = scope.upper;
  }

  return undefined;
}

/** Whether an import binding was made by an `import` from one of the library's modules. */
function fromLibrary(definition: DefinitionLike): boolean {
  const source = nodeField(definition.parent, 'source');
  const path = source === undefined ? undefined : literalString(source);
  return path !== undefined && LIBRARY_MODULE.test(path);
}

/**
 * The library function a call calls, by its exported name, when it is one of
 * `names`.
 *
 * Two spellings are recognised: a name imported from the library, aliased or
 * not (`import { hash as digest }` makes `digest(...)` a call to `hash`), and a
 * member of a namespace imported from it (`import * as lite`, then
 * `lite.hash(...)`). A `require()` is not followed.
 */
export function libraryFunctionCalled(
  context: RuleContext,
  node: AstNode,
  names: ReadonlySet<string>
): string | undefined {
  if (node.type !== 'CallExpression') {
    return undefined;
  }

  const callee = calleeOf(node);
  if (callee === undefined) {
    return undefined;
  }

  const local = identifierName(callee);
  if (local !== undefined) {
    const definition = importBindingOf(context, callee, local);
    if (definition === undefined || definition.node?.type !== 'ImportSpecifier') {
      return undefined;
    }

    const imported = nodeField(definition.node, 'imported');
    const name =
      imported === undefined ? undefined : (identifierName(imported) ?? literalString(imported));
    return name !== undefined && names.has(name) && fromLibrary(definition) ? name : undefined;
  }

  if (callee.type === 'MemberExpression') {
    const name = staticPropertyName(callee);
    const object = nodeField(callee, 'object');
    const namespace = object === undefined ? undefined : identifierName(unwrap(object));
    if (name === undefined || !names.has(name) || namespace === undefined) {
      return undefined;
    }

    const definition = importBindingOf(context, callee, namespace);
    return definition?.node?.type === 'ImportNamespaceSpecifier' && fromLibrary(definition)
      ? name
      : undefined;
  }

  return undefined;
}
