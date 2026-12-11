/**
 * `@platform-sec/sensitive-string-lite/hygiene`: Memory hygiene: its observer, its process-global
 * switches and the sweep that clears every tracked value.
 */

export {
  memoryHygieneObserver,
  clearAllSensitiveValues,
  setMemoryHygiene,
  getMemoryHygiene,
  resetMemoryHygiene,
  trackedInstanceCount,
  type MemoryHygieneConfig,
} from '../hygiene.js';
