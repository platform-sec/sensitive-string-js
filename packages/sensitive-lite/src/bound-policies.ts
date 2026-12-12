import type { SensitivityClass, SensitivityPolicy } from './types.js';

/**
 * The policies of every class bound with a policy record of its own, so the
 * marker scans can recognise what such a class renders.
 *
 * `redactionMatchers()` derived its needles from the registry alone. A class of
 * `createSensitive({ policies })` renders through its own policies, so a value
 * of one turned into its marker, by `${value}` in a header or a column, got
 * past every guard that asks whether a string is a redaction: a request went
 * out with `Bearer [api-key]`, a child process was handed `[api-key]` as its
 * key. Each binding adds its policy map here when it is built.
 *
 * Held weakly, so a class that is dropped does not keep its policies alive
 * through this list. The map is the one the binding's `policyFor` reads, which
 * lives exactly as long as the class does.
 */
const bound = new Set<WeakRef<ReadonlyMap<SensitivityClass, SensitivityPolicy>>>();
let version = 0;

/** Record a binding's policies. Called once per binding, when it is built. */
export function rememberBoundPolicies(
  policies: ReadonlyMap<SensitivityClass, SensitivityPolicy>
): void {
  bound.add(new WeakRef(policies));
  version += 1;
}

/**
 * Moves each time a binding is recorded. A binding collected since does not
 * move it: its markers stay recognised until the next change, which errs
 * toward refusing a string, the direction a marker scan must err in.
 */
export function boundPolicyVersion(): number {
  return version;
}

/** Every policy of every live binding recorded so far. */
export function boundPolicies(): SensitivityPolicy[] {
  const found: SensitivityPolicy[] = [];

  for (const ref of bound) {
    const policies = ref.deref();

    if (policies === undefined) {
      bound.delete(ref);
      continue;
    }

    found.push(...policies.values());
  }

  return found;
}
