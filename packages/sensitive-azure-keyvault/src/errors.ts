/**
 * A `RestError`, without the request and response it was raised on.
 *
 * Measured on `@azure/keyvault-secrets` 4.12.0 (core-rest-pipeline 1.25.0)
 * against a local vault: a 200 whose body is not JSON, or is cut short, raises
 * a `RestError` with code `PARSE_ERROR` whose message ends with the whole body
 * (`occurred while parsing the response body - <body>`), and on a successful
 * read that body is the secret. Every `RestError` also keeps the response as the
 * hidden `response`, with `bodyAsText`, the parsed error document as `details`,
 * and the request as the hidden `request`, whose `authorization` header is the
 * vault access token. `RestError`'s own `inspect` hides the last two, and
 * nothing hides them from code that reads the properties, or the message from
 * anything.
 *
 * So such an error is rebuilt on its own prototype, which keeps `instanceof
 * RestError` and `isRestError()` true, with `name`, `code` and `statusCode`.
 * The message stays when the service refused (a status of 400 or more that was
 * not a parse failure), since it is the error document Key Vault wrote about
 * the refusal and a refusal carries no secret, and when no response arrived
 * at all; otherwise it is replaced. Nothing is chained through `cause`.
 */

/** The fields a caller acts on. None of them is read from a response body. */
const KEPT = ['name', 'code', 'statusCode'] as const;

/** Where a `RestError` keeps what it was raised on. */
const CARRIERS = ['request', 'response', 'details'] as const;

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
  if (!(error instanceof Error) || !CARRIERS.some((key) => Object.hasOwn(error, key))) {
    return error;
  }

  const { code, statusCode } = error as { code?: unknown; statusCode?: unknown };
  const refusal =
    code !== 'PARSE_ERROR' &&
    (statusCode === undefined || (typeof statusCode === 'number' && statusCode >= 400));
  const scrubbed = Object.create(Object.getPrototypeOf(error) as object) as Error;

  for (const key of KEPT) {
    const descriptor = Object.getOwnPropertyDescriptor(error, key);

    if (descriptor !== undefined && 'value' in descriptor) {
      Object.defineProperty(scrubbed, key, descriptor);
    }
  }

  const message = refusal
    ? error.message
    : `The Key Vault response could not be read (${typeof code === 'string' ? code : error.name}). ` +
      `The response body is not kept on this error, because on a successful read the body is ` +
      `the secret.`;

  Object.defineProperty(scrubbed, 'message', {
    value: message,
    writable: true,
    enumerable: false,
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
