import { ownOptions, refuseUnreadKeys } from '@platform-sec/sensitive-string-core';
import {
  checkSensitiveFieldsWrapped,
  wrapSensitiveByPath,
} from '@platform-sec/sensitive-string-core/wrap';
import type { FastifyContextConfig, FastifyInstance, FastifyRequest } from 'fastify';
import { compilePathFields, mergeFields, type CompiledFields } from './fields.js';

/**
 * The media types a body is wrapped for unless the plugin is told otherwise.
 *
 * These two are what a parser produces as plain JSON-shaped data. The clone
 * inside core's `wrapSensitiveByPath` flattens anything else a body might hold:
 * a `Buffer` becomes a numeric-keyed object and a `Map` or `Set` becomes `{}`,
 * so a multipart body wrapped by default would reach the handler damaged.
 */
export const DEFAULT_CONTENT_TYPES = ['application/json', 'application/x-www-form-urlencoded'];

/**
 * Install the instance-level `preHandler` hook that applies field maps.
 *
 * The hook is installed even when the registration carries no `body` option,
 * because a route's own `config.sensitive.body` has to be honoured by any
 * registration whose scope contains that route.
 *
 * `onRoute` would be the tidier place to attach a route-level hook, and it
 * misses routes: it fires synchronously at route registration, so routes
 * declared before the plugin, and routes declared after a `register()` that was
 * not awaited in the same scope, are never seen. An instance-level hook reaches
 * all of them, because Fastify resolves a route's hooks when its scope finishes
 * loading rather than when the route is declared.
 *
 * The cost of that choice is one property read and one cache lookup per request
 * on a route that declares nothing. The cache is keyed on
 * `request.routeOptions.config`, which is one stable object per route, so a
 * merged map is built once per route rather than once per request.
 *
 * The position is the last instance-level one before the handler, so validators
 * and anything else reading the body as plain strings still see strings.
 *
 * @param fastify - The instance to hook, already scoped by fastify-plugin
 * @param scopeFields - The registration's `body` option, compiled
 * @param contentTypes - Media types to wrap for, lower-cased and parameter-free
 */
export function installBodyWrapping(
  fastify: FastifyInstance,
  scopeFields: CompiledFields | undefined,
  contentTypes: readonly string[]
): void {
  const perRoute = new WeakMap<object, CompiledFields | null>();
  const wrapped = new Set(contentTypes);

  // The callback form rather than an async one: the work is synchronous, so a
  // promise per request would buy nothing. Fastify calls a hook inside a
  // try/catch, so a malformed route config still reaches the error handler.
  fastify.addHook('preHandler', (request, _reply, done) => {
    const body: unknown = request.body;

    // A GET, a POST with no payload, and a body that parsed to a primitive all
    // land here. None is an error and none has anything to wrap.
    if (body === null || typeof body !== 'object') {
      done();
      return;
    }

    // A body a custom parser produced can hold a Buffer, a Map, or a Set, none
    // of which survives the clone. Checked before the field lookup, so a route
    // outside the configured types pays nothing else.
    const mediaType = mediaTypeOf(request);

    if (mediaType === undefined || !wrapped.has(mediaType)) {
      done();
      return;
    }

    const fields = fieldsFor(request.routeOptions.config, scopeFields, perRoute);

    if (fields === null) {
      done();
      return;
    }

    // An outer registration may already have wrapped these paths, and a body
    // may simply not carry them. Either way there is nothing to clone.
    if (checkSensitiveFieldsWrapped(body, fields).allWrapped) {
      done();
      return;
    }

    request.body = wrapSensitiveByPath(body, fields);
    done();
  });
}

/**
 * The merged map for one route, computed once and cached on its config object.
 *
 * `null` means the route declares nothing, from either side.
 */
function fieldsFor(
  config: FastifyContextConfig | undefined,
  scopeFields: CompiledFields | undefined,
  cache: WeakMap<object, CompiledFields | null>
): CompiledFields | null {
  // `request.routeOptions.config` is always an object on a matched route. A 404
  // has no route config to key a cache on, and no route config to read.
  if (config === undefined || config === null) {
    return scopeFields ?? null;
  }

  const cached = cache.get(config);

  if (cached !== undefined) {
    return cached;
  }

  const merged = mergeFields(scopeFields, routeBodyFields(config));

  cache.set(config, merged);

  return merged;
}

/**
 * A route's own body map, compiled, or `undefined` when it declares none.
 *
 * `config.sensitive` is read for `body` alone: a map written straight under it
 * (`{ sensitive: { password: 'credential' } }`) or a `headers` map, which only
 * the plugin's options take, was ignored and the field arrived plain. Called
 * when a route is declared after the plugin, and again when a request reaches
 * any route, which is what holds for a route declared before it.
 */
export function routeBodyFields(
  config: FastifyContextConfig | undefined
): CompiledFields | undefined {
  // Read through copies of what the route declared. A route usually declares
  // no `sensitive`, and read directly, one inherited from `Object.prototype`
  // was merged over the scope's map: a field the scope declared a credential
  // was wrapped as `sensitive` instead.
  const sensitive = ownOptions(config).sensitive;

  if (sensitive === undefined) {
    return undefined;
  }

  refuseUnreadKeys(sensitive, ['body'], 'route config.sensitive');
  const declared = ownOptions(sensitive).body;

  return declared === undefined
    ? undefined
    : compilePathFields(declared, 'route config.sensitive.body');
}

/**
 * The request's media type: `Content-Type` with its parameters dropped.
 *
 * Read from the header rather than from `request.mediaType`, which arrived
 * partway through Fastify 5 and would narrow the peer range for nothing.
 */
function mediaTypeOf(request: FastifyRequest): string | undefined {
  const header = request.headers['content-type'];

  if (typeof header !== 'string') {
    return undefined;
  }

  const separator = header.indexOf(';');

  return (separator === -1 ? header : header.slice(0, separator)).trim().toLowerCase();
}
