/**
 * Masking a protected value for display, as a function of the value.
 *
 * `SensitiveString` has it as the `mask()` member, which fills a missing
 * context from the ambient one; a class from `createSensitive()` has it here.
 * The planning and rendering live in `mask.ts`, which development mode imports
 * for the class floor, so this function lives apart from them: `mask.ts` must
 * not import the class.
 */

import { registerLibraryFile } from './library-files.js';
import { applyMask, maskAuditDetails, planMask } from './mask.js';
import { ownedField } from './own-property.js';
import { livePolicyOf, readExposed, type Sensitive } from './sensitive-string.js';
import type { MaskOptions, RevealContext, SensitivityClass } from './types.js';

// This runs between the caller and the gate, so a stack development mode
// captures drops its frames along with the gate's.
registerLibraryFile();

/**
 * A partially masked rendering of the value, for display.
 *
 * This is a partial reveal: it runs the same authorization and audit hooks as
 * a reveal, and the audit record says `operation: 'mask'` so a log can tell
 * the two apart. The result is a plain string and is not protected; it is
 * meant for a support screen, a confirmation prompt, or a log line, not for
 * further processing.
 *
 * The rendering must hide at least `minMasked` characters, which defaults to
 * 4 for `sensitive` and 8 for `credential` and may only be raised. Positional
 * masking clamps what it shows to satisfy the floor; a strategy that cannot
 * reach it, including one applied to a value of the wrong shape, falls back
 * to the class's full redaction. Counts are code points, and the length of
 * the value is disclosed by construction.
 *
 * @param value - The value to read.
 * @param options - Positional bounds or a format strategy. Defaults to hiding everything.
 * @param ctx - Reveal context for authorization and auditing.
 * @throws Error If the class policy sets `allowMask: false`, as `credential` does by default.
 * @throws TypeError If an option has the wrong type or names an unknown strategy.
 * @throws RangeError If a count is not a whole number, or `minMasked` is below the class floor.
 *
 * @example
 * ```ts
 * const key = new Bound('sk_live_abc123xyz9', 'sensitive', 'api_key');
 * mask(key, { showFirst: 2, showLast: 4 }, ctx); // 'sk************xyz9'
 *
 * const email = new Bound('jane@example.com', 'sensitive', 'email');
 * mask(email, { strategy: 'email' }, ctx); // 'j***@e******.com'
 * ```
 */
export function mask(
  value: Sensitive<SensitivityClass>,
  options: MaskOptions = {},
  ctx: RevealContext | undefined
): string {
  const policy = livePolicyOf(value);

  if (!(ownedField(policy, 'allowMask') ?? value.klass === 'sensitive')) {
    const label = value.label !== undefined ? ` (${value.label})` : '';
    throw new Error(`Masking is not allowed for sensitivity class '${value.klass}'${label}`);
  }

  // Options are validated before the value is read, so a rejected call leaves
  // no audit record for a mask that was never rendered.
  const plan = planMask(options, value.klass);
  const raw = readExposed(value, ctx, maskAuditDetails(plan));

  return applyMask(raw, plan, (read) => policy.redact(read));
}
