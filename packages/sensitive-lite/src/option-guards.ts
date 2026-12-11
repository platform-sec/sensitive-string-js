/**
 * `SensitiveString`'s options as guards: the expiry, the reveal budget, a
 * revocation registry, the environment restrictions, the destinations and the
 * release each become the spec of the package's guard of that kind.
 *
 * The facade's binding carries this, and no other class's does: the base class
 * and a class from `createSensitive()` take their guards through `guards` and
 * refuse these options, so a value never loses a constraint it was given
 * because its class does not know the option. Kept apart from the class, so a
 * class without it loads none of the six guard modules.
 */

import { budgetSpec } from './reveal-budget.js';
import { destinationSpec } from './destination.js';
import { environmentSpec } from './environment.js';
import type { GuardSpec } from './guard.js';
import { defineOptionReader, type OptionReader } from './class-policies.js';
import { registerLibraryFile } from './library-files.js';
import { releaseSpec } from './release.js';
import { revocationSpec } from './revocation.js';
import type { OptionGuards } from './sensitive-string.js';
import { ttlSpec } from './ttl.js';
import type { SensitiveStringOptions } from './types.js';

// Called from the constructor, between development mode's creation stack and
// the caller.
registerLibraryFile();

const NONE: readonly GuardSpec[] = Object.freeze([]);

/** The answer for options that ask for no guard, shared, so it costs nothing to give. */
const NO_GUARDS: OptionGuards = Object.freeze({ specs: NONE, registered: undefined });

/**
 * The specs the options stand for, read and checked in the order the options
 * were checked before they became guards: the expiry, the budget, the
 * registry, the restrictions, the destinations, the release. The caller's
 * `guards` come after, and the class reads those itself. The registry's guard
 * is returned apart, because it takes the place of the revocation guard the
 * class would otherwise give the value.
 */
export function optionGuards(options: SensitiveStringOptions): OptionGuards {
  const ttl = ttlSpec(options);
  const budget = budgetSpec(options);
  const registry = options.revocationRegistry;
  const registered = registry === undefined ? undefined : revocationSpec(registry);
  const environment = environmentSpec(options);
  const destination = destinationSpec(options);
  const release = releaseSpec(options);

  if (
    ttl === undefined &&
    budget === undefined &&
    environment === undefined &&
    destination === undefined &&
    release === undefined
  ) {
    return registered === undefined ? NO_GUARDS : { specs: NONE, registered };
  }

  const specs: GuardSpec[] = [];

  if (ttl !== undefined) specs.push(ttl);
  if (budget !== undefined) specs.push(budget);
  if (environment !== undefined) specs.push(environment);
  if (destination !== undefined) specs.push(destination);
  if (release !== undefined) specs.push(release);

  return { specs, registered };
}

/**
 * `SensitiveString`'s options, read as the package's guards. What
 * `SensitiveString` is bound with; a class bound with it takes `ttl`,
 * `maxReveals`, `revocationRegistry`, `restrictions`, `destinations` and
 * `releasedBy` as `SensitiveString` does, and any other class refuses them.
 */
export const sensitiveStringOptions: OptionReader = defineOptionReader(optionGuards);
