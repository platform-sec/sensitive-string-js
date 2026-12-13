/**
 * An SDK error, without the response it was raised on.
 *
 * The SDK hangs the HTTP response on every error raised after one arrived, as
 * the non-enumerable `$response` its own message tells an operator to inspect,
 * and the response's stream keeps the body bytes it collected. When the body
 * fails to deserialize on a 200, which is a truncated body, a proxy's page or a
 * `SecretBinary` that is not base64, that body is the secret: measured on
 * `@aws-sdk/client-secrets-manager` 3.1164.0 against a local endpoint, the
 * canary was in `error.$response.body`'s collected bytes for a non-JSON body
 * and an invalid `SecretBinary`. `JSON.parse` also puts the first ten
 * characters of a body that is not JSON into the `SyntaxError` the SDK throws,
 * and an error document's fields it does not model are copied onto the
 * exception as own properties.
 *
 * So an error that carries a response is rebuilt from the fields a caller
 * acts on, on the original prototype so `instanceof` against an SDK exception
 * class still holds: `name`, `$fault`, `$retryable`, `$metadata` (status,
 * request id, attempts), and `code`, `errno` and `syscall` where a socket
 * error set them. A service exception keeps its message, which is the error
 * document AWS wrote about a refusal rather than the secret, since a refusal
 * has no secret to carry; any other error is one the response's own body
 * raised, and its message is replaced. Nothing is chained through `cause`.
 */

/** The fields a caller acts on. None of them is read from a response body. */
const KEPT = ['name', '$fault', '$retryable', '$metadata', 'code', 'errno', 'syscall'] as const;

/** The frames of a stack, without the header that repeats the message. */
function frames(stack: unknown): string {
  if (typeof stack !== 'string') {
    return '';
  }

  return stack
    .split('\n')
    .filter((line) => /^\s+at /.test(line))
    .map((line) => `\n${line}`)
    .join('');
}

export function withoutResponse(error: unknown): unknown {
  if (
    !(error instanceof Error) ||
    !(Object.hasOwn(error, '$response') || Object.hasOwn(error, '$responseBodyText'))
  ) {
    // An error raised before a response arrived has no body to carry, and a
    // socket error's own fields are left as the runtime set them.
    return error;
  }

  const serviceException = Object.hasOwn(error, '$fault');
  const scrubbed = Object.create(Object.getPrototypeOf(error) as object) as Error;

  for (const key of KEPT) {
    const descriptor = Object.getOwnPropertyDescriptor(error, key);

    if (descriptor !== undefined && 'value' in descriptor) {
      Object.defineProperty(scrubbed, key, descriptor);
    }
  }

  const message = serviceException
    ? error.message
    : `The Secrets Manager response could not be read (${error.name}). The response body is ` +
      `not kept on this error, because on a successful read the body is the secret.`;

  Object.defineProperty(scrubbed, 'message', {
    value: message,
    writable: true,
    enumerable: serviceException,
    configurable: true,
  });
  Object.defineProperty(scrubbed, 'stack', {
    value: `${error.name}: ${message}${frames(error.stack)}`,
    writable: true,
    enumerable: false,
    configurable: true,
  });

  return scrubbed;
}
