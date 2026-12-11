/**
 * `@platform-sec/sensitive-string-lite/dev-mode`: Development mode: its observer, its process-
 * global switch and what it records of a value.
 */

export {
  devModeObserver,
  devInfo,
  setDevMode,
  getDevModeConfig,
  withDevMode,
  type DevModeConfig,
  type DevInfo,
  type RepeatedRevealOptions,
  type RevealLogOptions,
} from '../dev-mode.js';
export { registerLibraryFile } from '../library-files.js';
