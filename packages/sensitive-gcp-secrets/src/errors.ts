import { SecretError } from '@platform-sec/sensitive-string-secrets';

/**
 * gRPC status names, by number, for the message. The number is what a caller
 * switches on and stays on `code`.
 */
const STATUS_NAMES = [
  'OK',
  'CANCELLED',
  'UNKNOWN',
  'INVALID_ARGUMENT',
  'DEADLINE_EXCEEDED',
  'NOT_FOUND',
  'ALREADY_EXISTS',
  'PERMISSION_DENIED',
  'RESOURCE_EXHAUSTED',
  'FAILED_PRECONDITION',
  'ABORTED',
  'OUT_OF_RANGE',
  'UNIMPLEMENTED',
  'INTERNAL',
  'UNAVAILABLE',
  'DATA_LOSS',
  'UNAUTHENTICATED',
] as const;

/**
 * A Secret Manager call failed, with the client's error left behind.
 *
 * A gax error carries text the far side wrote, and over the REST transport
 * (`fallback: true`) that text can be the response itself. Measured on
 * `@google-cloud/secret-manager` 7.2.0 with google-gax 6.16.0: a non-JSON
 * error body is pasted into the message (up to 1024 characters) and kept whole
 * under the `google-gax.rawHttpResponsePayload` symbol, so a proxy's 500 that
 * echoed the response put the payload's base64 into the error; a JSON body on a
 * failure status is kept under that symbol too; and a 200 whose JSON was
 * malformed next to the payload was retried until the deadline and reported
 * with V8's `SyntaxError` text, which quotes ten characters on either side of
 * the fault. Over gRPC the error carries the status `details` and trailing
 * `metadata` as the server wrote them.
 *
 * What survives is what a caller branches on: the gRPC status on `code`, the
 * HTTP status on `httpStatusCode` where the REST transport had one, and the
 * `reason` and `domain` of an `ErrorInfo` detail, which are identifiers
 * rather than text. There is no `cause`, for the reason
 * `@platform-sec/sensitive-string-secrets` gives in its own errors module.
 */
export class GcpSecretError extends SecretError {
  override readonly name = 'GcpSecretError';

  constructor(
    message: string,
    path: string,
    version: string | undefined,
    /** The gRPC status, where the client reported one. */
    readonly code: number | undefined,
    /** The HTTP status, over the REST transport. */
    readonly httpStatusCode: number | undefined,
    /** `ErrorInfo.reason`, such as `ACCESS_TOKEN_SCOPE_INSUFFICIENT`. */
    readonly reason: string | undefined,
    /** `ErrorInfo.domain`, such as `googleapis.com`. */
    readonly domain: string | undefined
  ) {
    super(message, path, version);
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

function integerIn(value: unknown, low: number, high: number): number | undefined {
  return typeof value === 'number' && Number.isInteger(value) && value >= low && value <= high
    ? value
    : undefined;
}

function matching(value: unknown, shape: RegExp): string | undefined {
  return typeof value === 'string' && shape.test(value) ? value : undefined;
}

/**
 * The error to throw in place of one the client threw.
 *
 * Nothing of the original crosses but its numeric statuses and the two
 * `ErrorInfo` identifiers, each checked against a shape that cannot hold a
 * value from a secret.
 */
export function scrubbedClientError(
  error: unknown,
  path: string,
  version: string | undefined
): GcpSecretError {
  const code = integerIn(field(error, 'code'), 0, STATUS_NAMES.length - 1);
  const httpStatusCode = integerIn(field(error, 'httpStatusCode'), 100, 599);
  const reason = matching(field(error, 'reason'), /^[A-Z][A-Z0-9_]{0,63}$/);
  const domain = matching(field(error, 'domain'), /^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/);
  const status =
    code === undefined
      ? 'no gRPC status'
      : `gRPC status ${String(code)} ${STATUS_NAMES[code] ?? ''}`.trimEnd();

  return new GcpSecretError(
    `Reading secret '${path}' failed with ${status}` +
      (httpStatusCode === undefined ? '' : `, HTTP status ${String(httpStatusCode)}`) +
      (reason === undefined ? '' : ` (${reason})`) +
      `. The client's error is not passed on, because it can carry the response.`,
    path,
    version,
    code,
    httpStatusCode,
    reason,
    domain
  );
}
