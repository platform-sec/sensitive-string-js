/**
 * @platform-sec/sensitive-string-nestjs
 *
 * NestJS integration for SensitiveString: DTO properties are wrapped by a
 * pipe, reveal context is established by an interceptor, and response bodies
 * are redacted on the way out.
 *
 * @example
 * ```ts
 * // app.module.ts
 * @Module({
 *   imports: [
 *     // Validates every DTO, then wraps its @Sensitive fields. Takes the
 *     // place of the application's own ValidationPipe, whose options go under
 *     // `validation`; app.init() fails if another one is still registered.
 *     SensitiveModule.forRoot({ validation: { whitelist: true } }),
 *   ],
 *   providers: [
 *     { provide: SENSITIVE_CONTEXT_FACTORY, useValue: contextFactory },
 *     { provide: APP_INTERCEPTOR, useClass: SensitiveContextInterceptor },
 *     { provide: APP_INTERCEPTOR, useClass: SensitiveResponseInterceptor },
 *   ],
 * })
 * export class AppModule {}
 *
 * // login.dto.ts
 * export class LoginDto {
 *   @Sensitive('sensitive', 'email') @IsEmail() email!: SensitiveString<'sensitive'>;
 *   @Sensitive('credential', 'password') @MinLength(8) password!: SensitiveString<'credential'>;
 * }
 * ```
 *
 * @packageDocumentation
 */

// Metadata keys and DI tokens
export {
  REVEAL_CONTEXT_KEY,
  SENSITIVE_CONTEXT_FACTORY,
  SENSITIVE_FIELDS_KEY,
} from './constants.js';

// Types
export type { HandlerRevealContext, RevealContextFactory } from './types.js';

// DTO decorators
export { Sensitive, getSensitiveFields } from './decorators/sensitive.decorator.js';
export type {
  SensitiveFieldMap,
  SensitiveFieldMetadata,
} from './decorators/sensitive.decorator.js';

// Handler decorator
export { WithRevealContext } from './decorators/with-reveal-context.decorator.js';

// Parameter decorators
export { SensitiveHeader } from './decorators/sensitive-header.decorator.js';
export { SensitiveParam } from './decorators/sensitive-param.decorator.js';
export { SensitiveQuery } from './decorators/sensitive-query.decorator.js';

// Module
export { SensitiveModule } from './sensitive.module.js';
export type { SensitiveModuleOptions } from './sensitive.module.js';

// Pipes
export { SensitiveValidationPipe } from './pipes/sensitive-validation.pipe.js';
export type { SensitiveValidationPipeOptions } from './pipes/sensitive-validation.pipe.js';
export { SensitiveTransformPipe } from './pipes/sensitive-transform.pipe.js';

// Errors
export { SensitivePipeSetupError } from './errors.js';

// Interceptors
export { SensitiveContextInterceptor } from './interceptors/sensitive-context.interceptor.js';
export { SensitiveResponseInterceptor } from './interceptors/sensitive-response.interceptor.js';
