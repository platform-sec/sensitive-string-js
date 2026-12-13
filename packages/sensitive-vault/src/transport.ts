import { ownOptions } from '@platform-sec/sensitive-string-core';

/**
 * The transport.
 *
 * The API surface this package needs is small enough that a `fetch` adapter is
 * the whole vendor client, so the SDK is optional rather than required. The
 * interface is exported so a caller can supply their own with retries, mTLS, or
 * a proxy already configured, and it is also what bounds the OpenBao divergence
 * surface: a handful of endpoints is a small enough contract that a divergence
 * has to show up in one of a handful of places.
 *
 * Retry and backoff live nowhere in this package. An application that has
 * configured its own HTTP stack should not have a second policy wrapped around
 * it, and the single-flight in the shared cache is concurrency control rather
 * than retry.
 */

export interface VaultRequest {
  readonly method: 'GET' | 'POST' | 'PUT' | 'DELETE';
  /** Path below `/v1`, such as `kv/data/prod/db`. Already URL-safe. */
  readonly path: string;
  readonly query?: Readonly<Record<string, string>>;
  readonly body?: unknown;
  readonly headers: Readonly<Record<string, string>>;
  /**
   * Called by the default transport before it follows a redirect to another
   * origin, with the new host, and expected to throw to refuse it. The source
   * reveals the token again here under that host, so a token bound with
   * core's `destinations` is checked against every host it reaches and each
   * hop is audited where it went. A transport of your own may ignore it.
   */
  readonly authorizeHop?: (host: string) => void;
}

export interface VaultResponse {
  readonly status: number;
  /** The decoded JSON body, or undefined for an empty response. */
  readonly body: unknown;
}

export interface VaultTransport {
  request(request: VaultRequest): Promise<VaultResponse>;
}

/**
 * A Vault API failure.
 *
 * It carries the status and Vault's own `errors` array, which describes policy
 * and paths rather than values. That is a deliberate exception to the rule that
 * nothing here carries provider output: without it an operator debugging a
 * denied read has a status code and nothing else. `includeServerErrors: false`
 * turns it off for a deployment that would rather have less.
 */
export class VaultRequestError extends Error {
  override readonly name = 'VaultRequestError';

  constructor(
    readonly status: number,
    readonly path: string,
    readonly errors: readonly string[]
  ) {
    super(
      `Vault request to '${path}' failed with status ${String(status)}` +
        (errors.length === 0 ? '.' : `: ${errors.join('; ')}`)
    );
  }
}

/**
 * A redirect the default transport would not follow.
 *
 * Node's `fetch` follows a redirect to another origin and sends `X-Vault-Token`
 * along, since the Fetch specification strips only `Authorization` there, so a
 * Vault server or anything in front of it could send the token to a host
 * nobody named. The transport follows a redirect itself: a same-origin one,
 * and one to a host in `allowedRedirectHosts` over the endpoint's scheme. A
 * location carrying credentials is refused too, since `fetch` would refuse
 * it with a TypeError quoting the whole URL. Anything else stops here,
 * before a request is sent toward the new host. The error names the host,
 * never the path or query the server sent, which can carry a value.
 */
export class VaultRedirectError extends Error {
  override readonly name = 'VaultRedirectError';

  constructor(
    readonly status: number,
    readonly path: string,
    readonly reason: string
  ) {
    super(`Vault request to '${path}' was redirected (status ${String(status)}): ${reason}.`);
  }
}

export interface FetchTransportOptions {
  /** The API base, such as `https://vault.internal:8200`. */
  readonly endpoint: string;
  /** Injected for tests and for a caller with their own agent. Defaults to global `fetch`. */
  readonly fetch?: typeof globalThis.fetch;
  /**
   * Hosts (`host` or `host:port`, as `new URL(url).host` gives them) a
   * redirect to another origin may go to, with the token, over the
   * endpoint's scheme. A redirect within the endpoint's origin is followed
   * without one. Vault's HA standbys redirect to the active node when request
   * forwarding is off: list the nodes here, and in the token's `destinations`
   * if it has any, since `VaultSecretSource` reveals the token again under
   * each followed host through the request's `authorizeHop`.
   */
  readonly allowedRedirectHosts?: readonly string[];
  /** Request timeout in milliseconds. */
  readonly timeoutMs?: number;
  /** Whether a failure carries Vault's own `errors` array. Defaults to true. */
  readonly includeServerErrors?: boolean;
}

const DEFAULT_TIMEOUT_MS = 10_000;

/** Redirect hops followed for one request before it is refused. */
const MAX_REDIRECTS = 5;

const REDIRECT_STATUSES: ReadonlySet<number> = new Set([301, 302, 303, 307, 308]);

/**
 * The allowed redirect hosts, lowercased, each refused at construction unless
 * it is a bare host: a URL, a path or userinfo in the list would match
 * nothing and only look like a constraint.
 */
function redirectHosts(given: readonly string[] | undefined): ReadonlySet<string> {
  if (given === undefined) {
    return new Set();
  }

  if (!Array.isArray(given)) {
    throw new TypeError('fetchTransport: allowedRedirectHosts is a list of hosts.');
  }

  return new Set(
    given.map((entry: unknown) => {
      let host: string | undefined;

      try {
        host = typeof entry === 'string' ? new URL(`https://${entry}`).host : undefined;
      } catch {
        host = undefined;
      }

      if (host === undefined || host === '' || host !== String(entry).toLowerCase()) {
        throw new TypeError(
          'fetchTransport: each allowedRedirectHosts entry is a host such as ' +
            "'vault-2.internal:8200', with no scheme, path or userinfo."
        );
      }

      return host;
    })
  );
}

/** Vault's error shape, which is an array of strings under `errors`. */
function serverErrors(body: unknown): string[] {
  if (body === null || typeof body !== 'object') {
    return [];
  }

  const errors = (body as { errors?: unknown }).errors;

  if (!Array.isArray(errors)) {
    return [];
  }

  return errors.filter((entry): entry is string => typeof entry === 'string');
}

/**
 * The default transport.
 *
 * The `Response` object is consumed here and never returned, so no caller can
 * reach a body a second time and no error object retains one. A body that is
 * not JSON produces a failure that names the status and not the content, since
 * a decoder that fails on content puts content in its error.
 */
export function fetchTransport(input: FetchTransportOptions): VaultTransport {
  // Own fields only, so an `endpoint` the caller left out is refused rather
  // than read from `Object.prototype` and sent the token, and a left-out
  // `includeServerErrors` keeps its default.
  const options = ownOptions(input);
  const base = options.endpoint.replace(/\/+$/, '');
  const doFetch = options.fetch ?? globalThis.fetch;
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const includeServerErrors = options.includeServerErrors ?? true;
  const allowedHosts = redirectHosts(options.allowedRedirectHosts);

  return {
    async request(given: VaultRequest): Promise<VaultResponse> {
      // The request's own fields only. A read with no version leaves `query`
      // out, and one read from `Object.prototype` would pin every such read to
      // a version nobody asked for. The body is sent as it was given.
      const request = ownOptions(given);
      const url = new URL(`${base}/v1/${request.path.replace(/^\/+/, '')}`);

      for (const [key, value] of Object.entries(request.query ?? {})) {
        url.searchParams.set(key, value);
      }

      const controller = new AbortController();
      let timedOut = false;
      const timer = setTimeout(() => {
        timedOut = true;
        controller.abort();
      }, timeoutMs);

      try {
        let target = url;
        let method: string = request.method;
        let sent = request.body === undefined ? undefined : JSON.stringify(request.body);
        let response: Response;

        for (let hops = 0; ; hops += 1) {
          response = await doFetch(target, {
            method,
            headers: {
              ...request.headers,
              ...(sent === undefined ? {} : { 'content-type': 'application/json' }),
            },
            ...(sent === undefined ? {} : { body: sent }),
            redirect: 'manual',
            signal: controller.signal,
          });

          if (!REDIRECT_STATUSES.has(response.status)) {
            break;
          }

          // Drained, so the connection is released before the next hop.
          await response.body?.cancel();

          const location = response.headers.get('location');
          let next: URL | undefined;

          try {
            next = location === null ? undefined : new URL(location, target);
          } catch {
            next = undefined;
          }

          if (next === undefined) {
            throw new VaultRedirectError(
              response.status,
              request.path,
              'the response named no location that parses'
            );
          }

          // `fetch` refuses a URL with credentials in a TypeError that quotes
          // it whole, path and query included.
          if (next.username !== '' || next.password !== '') {
            throw new VaultRedirectError(
              response.status,
              request.path,
              'the location carries credentials'
            );
          }

          if (next.origin !== target.origin) {
            if (!allowedHosts.has(next.host)) {
              throw new VaultRedirectError(
                response.status,
                request.path,
                `refused to send the token to '${next.host}', another origin. ` +
                  'List it in allowedRedirectHosts to follow it'
              );
            }

            // A listed host names where the token may go, not how: an
            // https endpoint redirected to http would send it in cleartext.
            if (next.protocol !== url.protocol) {
              throw new VaultRedirectError(
                response.status,
                request.path,
                `refused to send the token to '${next.host}' over ${next.protocol.slice(0, -1)}, ` +
                  `where the endpoint uses ${url.protocol.slice(0, -1)}`
              );
            }

            request.authorizeHop?.(next.host);
          }

          if (hops >= MAX_REDIRECTS) {
            throw new VaultRedirectError(
              response.status,
              request.path,
              `stopped after ${String(MAX_REDIRECTS)} redirects`
            );
          }

          // As `fetch` would: a 303, and a 301 or 302 answering a POST, is
          // followed as a GET without the body; a 307 or 308 keeps both.
          if (
            response.status === 303 ||
            ((response.status === 301 || response.status === 302) && method === 'POST')
          ) {
            method = 'GET';
            sent = undefined;
          }

          target = next;
        }

        const text = await response.text();
        let body: unknown;

        if (text !== '') {
          try {
            body = JSON.parse(text);
          } catch {
            // The response was not JSON. Its content does not go into the
            // error, because a response body from a secrets API is the last
            // thing to put into a message that reaches a tracker.
            throw new VaultRequestError(response.status, request.path, [
              'the response body was not JSON',
            ]);
          }
        }

        if (!response.ok) {
          throw new VaultRequestError(
            response.status,
            request.path,
            includeServerErrors ? serverErrors(body) : []
          );
        }

        return { status: response.status, body };
      } catch (error) {
        // A timeout surfaces from `fetch` as an `AbortError`, which names
        // neither the request nor the reason. Reporting it as this package's
        // own error means a caller has one type to catch and a message that
        // says which path gave up. Status 0 because there was no response.
        if (timedOut) {
          throw new VaultRequestError(0, request.path, [
            `the request timed out after ${String(timeoutMs)}ms`,
          ]);
        }

        throw error;
      } finally {
        clearTimeout(timer);
      }
    },
  };
}
