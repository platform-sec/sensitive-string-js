/**
 * `@platform-sec/sensitive-string-lite/sealing`: Sealing: the storage that holds a value as
 * ciphertext, and the process's sealing switches and key.
 */

export { sealedStorage, isSealed } from '../sealed-storage.js';
export {
  setSealing,
  getSealing,
  resetSealing,
  destroySealingKey,
  SealingUnavailableError,
  SealingKeyDestroyedError,
  SealedValueIntegrityError,
  type SealingConfig,
} from '../sealing.js';
