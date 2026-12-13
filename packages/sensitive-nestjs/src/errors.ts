/**
 * A pipe setup that would validate or wrap in the wrong order.
 *
 * Thrown from `app.init()` by `SensitiveModule.forRoot()` when another pipe
 * would run in the wrong order around the one it registers, and from a request
 * by `SensitiveValidationPipe` when a value reaches it already wrapped. Either
 * way the fault is in the application's setup rather than in the request, so
 * Nest answers a request that meets it with a 500. The message names the fix
 * and never a value.
 */
export class SensitivePipeSetupError extends Error {
  override readonly name = 'SensitivePipeSetupError';
}
