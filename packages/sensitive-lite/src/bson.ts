/**
 * The BSON adapter's module. The class's own `toBSON()` throws the error, so it
 * is defined in `errors.ts` with the other refusals the base raises, and the
 * class does not import this module. Step 3 makes this the adapter's entry
 * point.
 */
export { SensitiveBsonError } from './errors.js';
