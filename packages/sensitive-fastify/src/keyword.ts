import {
  SensitiveString,
  ownOptions,
  type SensitivityClass,
} from '@platform-sec/sensitive-string-core';

/** The value a `sensitive` keyword takes in a schema. */
export interface SensitiveKeywordSchema {
  /** Sensitivity class for the wrapped value. */
  klass: SensitivityClass;
  /** Audit label. Defaults to the property name. */
  label?: string;
}

/**
 * The part of Ajv's data context this keyword reads.
 *
 * Restated structurally so the published declaration names no Ajv type: a
 * consumer needs Ajv on disk (Fastify's validator compiler brings it) but not
 * in its own type graph.
 */
export interface SensitiveKeywordContext {
  /** The object or array holding the validated value, absent at the root. */
  parentData?: Record<string, unknown> | unknown[] | undefined;
  /** The key or index the value sits at in `parentData`. */
  parentDataProperty?: string | number | undefined;
}

/**
 * An Ajv user-defined keyword, shaped so no Ajv type appears in this package's
 * public declaration.
 */
export interface SensitiveKeywordDefinition {
  keyword: 'sensitive';
  type: 'string';
  schemaType: 'object';
  modifying: true;
  errors: false;
  metaSchema: Record<string, unknown>;
  validate(
    schema: SensitiveKeywordSchema,
    data: string,
    parentSchema?: unknown,
    context?: SensitiveKeywordContext
  ): boolean;
}

/** The keyword name, so a schema walk does not have to spell it twice. */
export const SENSITIVE_KEYWORD = 'sensitive';

/**
 * Ajv keyword that replaces a validated string with a `SensitiveString`.
 *
 * Ajv is configured when the Fastify instance is created, so this goes into the
 * constructor options rather than into a plugin. Fastify's Ajv runs in strict
 * mode: a schema using `sensitive` without the keyword registered fails at
 * route registration with `FST_ERR_SCH_VALIDATION_BUILD`.
 *
 * ```ts
 * const fastify = Fastify({ ajv: { customOptions: { keywords: [sensitiveKeyword] } } });
 * ```
 *
 * What it does, and where:
 *
 * - It applies to string values only, so `type`, `minLength`, `format`, and the
 *   property's other keywords all run on the raw string first. A failing check
 *   produces the usual 400 with no value in the message, and the keyword never
 *   runs for that property.
 * - It reaches nested objects, array items, `$ref` to schemas added with
 *   `fastify.addSchema`, and the querystring and params schemas, because
 *   `request.query` and `request.params` are plain mutable objects in Fastify.
 * - The label defaults to the property name. An array item has an index rather
 *   than a name, so it takes the label the schema gives it, or none.
 * - The keyword's own schema is checked at startup by `metaSchema`, so a typo
 *   fails at route registration rather than at the first request.
 *
 * Three places it must not be used:
 *
 * - A **headers schema**. The value it would replace lives in the raw Node
 *   headers object, which Fastify itself reads as strings. `sensitivePlugin`
 *   refuses such a route; use the plugin's `headers` option instead.
 * - A **response schema**, where it is simply inert: `fast-json-stringify`
 *   ignores it. Use the plugin's `responseFilter` option.
 * - A **union branch that can fail after the keyword has run**. Ajv applies a
 *   `modifying` keyword as it walks and does not undo the write when a later
 *   keyword in the same branch fails, so a sibling branch requiring
 *   `type: 'string'` then sees an object and the request is rejected with
 *   `must be string`. Measured. A union whose wrapping branch is the one that
 *   matches is fine, which covers the common nullable case:
 *   `anyOf: [{ type: 'null' }, { type: 'string', sensitive: { klass } }]`.
 *   Where two branches could both accept a string, wrap with the plugin's
 *   `body` option instead, which runs after validation.
 *
 * Under a custom validator compiler (`setValidatorCompiler`, a TypeBox or Zod
 * type provider) the keyword is absent and nothing is wrapped. Those
 * applications use the plugin's `body` option, or a schema library that
 * transforms during validation, such as sensitive-zod.
 *
 * @example
 * ```ts
 * fastify.post('/login', {
 *   schema: {
 *     body: {
 *       type: 'object',
 *       properties: {
 *         email: { type: 'string', format: 'email', sensitive: { klass: 'sensitive' } },
 *         password: { type: 'string', minLength: 8, sensitive: { klass: 'credential' } },
 *       },
 *     },
 *   },
 * }, async (request) => {
 *   // request.body.password is a SensitiveString<'credential'> labelled 'password'
 * });
 * ```
 */
/** The longest label core accepts, which a property name must fit to become one. */
const MAX_LABEL_LENGTH = 256;

export const sensitiveKeyword: SensitiveKeywordDefinition = {
  keyword: SENSITIVE_KEYWORD,
  type: 'string',
  schemaType: 'object',
  modifying: true,
  errors: false,
  metaSchema: {
    type: 'object',
    required: ['klass'],
    additionalProperties: false,
    properties: {
      klass: { enum: ['sensitive', 'credential'] },
      label: { type: 'string' },
    },
  },

  validate(schema, data, _parentSchema, context) {
    const parent = context?.parentData;

    // The root of a validated part is a string only when the schema says the
    // whole body is one. There is nothing to assign into, and Fastify would
    // read the replacement back as `request.body` anyway.
    if (parent === undefined || parent === null) {
      return true;
    }

    const property = context?.parentDataProperty;

    if (property === undefined) {
      return true;
    }

    // An array item is addressed by index, and an index is a useless audit
    // label, so only a property name becomes one by default. A name longer
    // than a label may be (256 characters) is left unlabelled rather than
    // failing the request: under `additionalProperties` the client chose it.
    //
    // The schema's own fields only: `label` is usually left out, and an
    // inherited one would label every such value with the attacker's name.
    const declared = ownOptions(schema);
    const label =
      declared.label ??
      (typeof property === 'string' && property.length <= MAX_LABEL_LENGTH ? property : undefined);

    (parent as Record<string | number, unknown>)[property] = new SensitiveString(
      data,
      declared.klass,
      label
    );

    return true;
  },
};

/**
 * Keywords whose value is a map of names to subschemas rather than a subschema.
 *
 * The keys under these are user-chosen names, so a property or a header called
 * `sensitive` is a name and not this package's keyword. Without the distinction
 * the headers guard refuses a route for declaring a header named `sensitive`.
 */
const SCHEMA_MAPS = new Set([
  'properties',
  'patternProperties',
  'definitions',
  '$defs',
  'dependentSchemas',
]);

/**
 * Does a schema use the `sensitive` keyword anywhere inside it?
 *
 * Used to refuse a headers schema before it can corrupt the raw headers object.
 * Subschemas are walked wherever they appear, including inside arrays; a `$ref`
 * is followed through `resolve`, which the caller backs with the route scope's
 * `fastify.getSchema`; and a schema already visited is not visited again, so a
 * recursive `$ref` terminates.
 *
 * The walk knows which keywords hold a map of names, so a property or header
 * literally called `sensitive` is not mistaken for the keyword.
 *
 * @param schema - The schema to inspect, of any shape
 * @param resolve - Looks up a schema by `$ref`, typically `fastify.getSchema`
 * @returns True when some subschema carries a `sensitive` keyword
 */
export function schemaUsesKeyword(
  schema: unknown,
  resolve: (ref: string) => unknown = () => undefined
): boolean {
  return walkSchema(schema, { resolve, seen: new Set<unknown>(), refs: new Set<string>() });
}

interface WalkState {
  resolve: (ref: string) => unknown;
  seen: Set<unknown>;
  refs: Set<string>;
}

/** Walk a node that stands where a subschema is expected. */
function walkSchema(node: unknown, state: WalkState): boolean {
  if (node === null || typeof node !== 'object') {
    return false;
  }

  if (state.seen.has(node)) {
    return false;
  }

  state.seen.add(node);

  // `anyOf`, `allOf`, `oneOf`, `items`, and `prefixItems` all hold arrays of
  // subschemas.
  if (Array.isArray(node)) {
    return node.some((item) => walkSchema(item, state));
  }

  const record = node as Record<string, unknown>;

  if (SENSITIVE_KEYWORD in record) {
    return true;
  }

  const ref = record['$ref'];

  if (typeof ref === 'string' && !state.refs.has(ref)) {
    state.refs.add(ref);

    // `fastify.getSchema` keys on the bare `$id`, so a JSON Pointer suffix is
    // dropped. A pointer into a shared schema therefore over-reports rather
    // than under-reports, which is the safe direction for a guard.
    if (walkSchema(state.resolve(ref.split('#')[0] ?? ref), state)) {
      return true;
    }
  }

  return Object.entries(record).some(([key, value]) =>
    SCHEMA_MAPS.has(key) ? walkSchemaMap(value, state) : walkSchema(value, state)
  );
}

/** Walk a map of names to subschemas, where the keys are not keywords. */
function walkSchemaMap(node: unknown, state: WalkState): boolean {
  if (node === null || typeof node !== 'object' || Array.isArray(node)) {
    // Not a map after all. `properties: [...]` is not valid JSON Schema, but a
    // guard is the wrong place to decide that, so it is walked as a subschema.
    return walkSchema(node, state);
  }

  if (state.seen.has(node)) {
    return false;
  }

  state.seen.add(node);

  return Object.values(node as Record<string, unknown>).some((value) => walkSchema(value, state));
}
