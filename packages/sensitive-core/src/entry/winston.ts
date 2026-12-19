/**
 * `@platform-sec/sensitive-string-core/winston`: a winston format that redacts
 * every sensitive value in a log entry.
 */

export { sensitiveFormat } from '@platform-sec/sensitive-string-lite/winston';
export type {
  SensitiveFormatOptions,
  WinstonFormat,
  WinstonInfo,
} from '@platform-sec/sensitive-string-lite/winston';
