import { SecretError } from '@platform-sec/sensitive-string-secrets';

/**
 * A read through the API server failed, with the response body left behind.
 *
 * `@kubernetes/client-node` answers every status but 200 and 401 with an
 * `ApiException` whose `message` is `JSON.stringify` of the response body and
 * whose `body` property is the body itself. Measured on 2.0.2: a 500
 * whose body was the Secret put its base64 `data` and its plaintext
 * `last-applied-configuration` annotation into both, and a 200 whose JSON was
 * malformed next to a value threw a `SyntaxError` quoting ten characters of it.
 * The 0.x clients' `HttpError` keeps the parsed body on `body` too (read from
 * their source, not measured here), and its status is read the same way. Passing
 * the client's error through would hand all of that to whatever reports the
 * failure, so this is what is thrown instead.
 *
 * What survives is the HTTP status, on `code` as `ApiException` had it and on
 * `statusCode` as `HttpError` had it, so a caller branching on either keeps
 * working, and the `reason` of a Kubernetes `Status` body (`Forbidden`,
 * `Unauthorized`), which is an enumeration rather than text. A failure with no
 * status names the original error's class and its system error code
 * (`ECONNREFUSED`) and nothing else. There is no `cause`, for the reason
 * `@platform-sec/sensitive-string-secrets` gives in its own errors module.
 */
export class K8sApiError extends SecretError {
  override readonly name = 'K8sApiError';

  constructor(
    message: string,
    path: string,
    /** The HTTP status, where the client reported one. */
    readonly code: number | undefined,
    /** The `reason` of a Kubernetes `Status` body, where there was one. */
    readonly reason: string | undefined
  ) {
    super(message, path);
  }

  /** The HTTP status again, under the name the 0.x client used. */
  get statusCode(): number | undefined {
    return this.code;
  }
}

/** A field of an unknown error, without running a getter that throws. */
function field(target: unknown, key: string): unknown {
  if ((typeof target !== 'object' && typeof target !== 'function') || target === null) {
    return undefined;
  }

  try {
    return (target as Record<string, unknown>)[key];
  } catch {
    return undefined;
  }
}

function asStatus(value: unknown): number | undefined {
  return typeof value === 'number' && Number.isInteger(value) && value >= 100 && value <= 599
    ? value
    : undefined;
}

/** The HTTP status of a client error, in any of the shapes `isAbsence` accepts. */
export function statusOf(error: unknown): number | undefined {
  return (
    asStatus(field(error, 'code')) ??
    asStatus(field(error, 'statusCode')) ??
    asStatus(field(field(error, 'response'), 'statusCode'))
  );
}

/** A `Status` reason is one CamelCase word. Anything else is not kept. */
const REASON = /^[A-Z][A-Za-z]{0,63}$/;

/** The `reason` of a `Status` body, whether the client kept it as text or parsed it. */
function reasonOf(error: unknown): string | undefined {
  let body = field(error, 'body');

  if (typeof body === 'string') {
    try {
      body = JSON.parse(body) as unknown;
    } catch {
      return undefined;
    }
  }

  if (field(body, 'kind') !== 'Status') {
    return undefined;
  }

  const reason = field(body, 'reason');

  return typeof reason === 'string' && REASON.test(reason) ? reason : undefined;
}

/** A system error code such as `ECONNREFUSED`, from the error or its cause. */
const SYSTEM_CODE = /^E[A-Z0-9_]{1,31}$/;

function systemCodeOf(error: unknown): string | undefined {
  for (const candidate of [field(error, 'code'), field(field(error, 'cause'), 'code')]) {
    if (typeof candidate === 'string' && SYSTEM_CODE.test(candidate)) {
      return candidate;
    }
  }

  return undefined;
}

/** The name of an error's class, if it looks like one. */
function errorName(error: unknown): string {
  const name = field(error, 'name');

  return typeof name === 'string' && /^[A-Za-z][A-Za-z0-9]{0,63}$/.test(name) ? name : 'Error';
}

/**
 * The error to throw in place of one the API client threw.
 *
 * Nothing of the original crosses but its status, a `Status` reason, its class
 * name and a system error code, each checked against a shape that cannot hold
 * a value from a Secret.
 */
export function scrubbedApiError(error: unknown, path: string): K8sApiError {
  const code = statusOf(error);

  if (code !== undefined) {
    const reason = reasonOf(error);

    return new K8sApiError(
      `Reading Secret '${path}' failed with HTTP status ${String(code)}` +
        `${reason === undefined ? '' : ` (${reason})`}. The client's error is not passed on, ` +
        `because it carries the response body.`,
      path,
      code,
      reason
    );
  }

  const name = errorName(error);
  const system = systemCodeOf(error);

  return new K8sApiError(
    `Reading Secret '${path}' failed before a status was read: ${name}` +
      `${system === undefined ? '' : ` (${system})`}. The client's error is not passed on, ` +
      `because a response it failed to parse is quoted in it.`,
    path,
    undefined,
    undefined
  );
}
