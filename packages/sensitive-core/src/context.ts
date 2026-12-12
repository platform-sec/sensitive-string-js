import { AsyncLocalStorage } from 'node:async_hooks';
import type {
  AuditContext,
  ISensitiveString,
  RevealContext,
  RevealDetails,
} from '@platform-sec/sensitive-string-lite';
import { ownOptions } from '@platform-sec/sensitive-string-lite';
import { getGlobalSingleton } from './global-state.js';

/**
 * AsyncLocalStorage instance for reveal context propagation.
 * Allows context to flow through async call chains without explicit threading.
 */
const revealContextStorage = getGlobalSingleton(
  'reveal-context-storage',
  () => new AsyncLocalStorage<RevealContext>()
);

/**
 * Execute a function within a reveal context.
 * The context will be available via getCurrentRevealContext() for the duration of fn.
 *
 * @param ctx - The reveal context to set
 * @param fn - The function to execute within the context
 * @returns The return value of fn
 *
 * @example
 * ```ts
 * const result = await withRevealContext(
 *   { name: 'api-handler', reason: 'processing payment' },
 *   async () => {
 *     // sensitiveString.reveal() will use this context
 *     return processPayment(sensitiveString);
 *   }
 * );
 * ```
 *
 * @remarks
 * Context does NOT propagate to worker threads or child processes: the store is
 * per isolate. `toWorkerPayload()` carries the `name`, `reason` and `tags` of
 * the active context across the boundary alongside the values, and
 * `withWorkerPayload()` installs them on the far side with that side's own
 * `auditReveal`, which is the one field that cannot cross.
 */
export function withRevealContext<T>(ctx: RevealContext, fn: () => T): T {
  return revealContextStorage.run(ctx, fn);
}

/**
 * Get the current reveal context, if any.
 *
 * @returns The current RevealContext or null if none is set
 */
export function getCurrentRevealContext(): RevealContext | null {
  return revealContextStorage.getStore() ?? null;
}

/**
 * Create a child context that inherits from the current context.
 * Useful for adding context-specific tags while preserving parent context.
 *
 * @param overrides - Properties to override in the child context
 * @returns A new RevealContext with merged properties
 */
export function createChildContext(
  overrides: Partial<RevealContext> & { name: string }
): RevealContext {
  const current = getCurrentRevealContext();
  if (!current) {
    return overrides;
  }

  // Both contexts are read through copies holding only what their callers set.
  // A spread reads `tags` through the prototype when a context has none of its
  // own, so under any ambient context without tags a polluted
  // `Object.prototype.tags` became an own field of the child, and the gate took
  // its `sink` or `host` as stated.
  const parent = ownOptions(current);
  const child = ownOptions(overrides);

  return {
    ...parent,
    ...child,
    tags: {
      ...ownOptions(parent.tags),
      ...ownOptions(child.tags),
    },
  };
}

/**
 * Convenience function to run with an audit callback.
 * Creates a context that logs all reveal operations.
 *
 * @param name - Context name
 * @param auditFn - Function called on each reveal
 * @param fn - The function to execute
 * @returns The return value of fn
 *
 * @example
 * ```ts
 * await withAuditedReveals('payment-processing', (value, details, context) => {
 *   logger.info('Revealed sensitive value', {
 *     class: value.klass,
 *     op: details.operation,
 *     ...context.tags,
 *   });
 * }, async () => {
 *   // All reveals in this scope will be audited
 * });
 * ```
 *
 * @remarks
 * `auditFn` receives the context each operation ran under, which is the one
 * built here only while nothing nests a child over it. A two-parameter
 * function stays valid; the third argument is there to be ignored.
 *
 * The value is the whole `ISensitiveString`, matching what `auditReveal`
 * itself is handed. It used to be typed as `{ klass }` alone, which left a sink
 * written against this wrapper unable to read `label` and so unable to say
 * which credential was read.
 */
export function withAuditedReveals<T>(
  name: string,
  auditFn: (value: ISensitiveString, details: RevealDetails, context: AuditContext) => void,
  fn: () => T
): T {
  return withRevealContext(
    {
      name,
      auditReveal: auditFn,
    },
    fn
  );
}
