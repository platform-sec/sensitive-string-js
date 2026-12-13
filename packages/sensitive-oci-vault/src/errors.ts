/**
 * A body parse failure, without the body.
 *
 * The client parses a 200 with `response.json()`, and `JSON.parse` puts the
 * first ten characters of a body that is not JSON into the `SyntaxError` it
 * throws: measured on `oci-secrets` 2.145.0 against a local endpoint, a body
 * that began with the secret arrived as `Unexpected token 'L', "LEAKED_SEC"...
 * is not valid JSON`. A real bundle begins with `{`, so what that leaks in
 * practice is whatever a proxy or a captive page put in its place, but a 200
 * on this path is the secret's response and the message is replaced. A
 * truncated body reports only a position, and gets the same message so the two
 * read alike.
 *
 * An `OciError`, which is what a refusal raises, is left as the SDK built it:
 * it holds the status, the service code, the request id and a message taken
 * from the error document, and nothing that was read from a 200.
 */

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

export function withoutBody(error: unknown): unknown {
  if (!(error instanceof Error) || error.name !== 'SyntaxError') {
    return error;
  }

  const message =
    'The OCI Secrets response could not be parsed as JSON. The body is not quoted here, ' +
    'because on a successful read the body is the secret.';
  const scrubbed = Object.create(Object.getPrototypeOf(error) as object) as Error;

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
