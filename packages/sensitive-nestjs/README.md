# @platform-sec/sensitive-string-nestjs

NestJS integration for SensitiveString: DTO fields are wrapped by a pipe, reveal context is
established by an interceptor, and response bodies are redacted on the way out.

## Installation

```bash
pnpm add @platform-sec/sensitive-string-nestjs
```

## Requirements

- Node.js 22.12+
- NestJS 10, 11, or 12 (`@nestjs/common`, `@nestjs/core`, `reflect-metadata`, `rxjs`)
- `@platform-sec/sensitive-string-core` (peer dependency)
- `class-validator` and `class-transformer` for the DTO examples below

`sensitive-string-core` is a peer dependency rather than a regular one on purpose. The pipe and the
response interceptor both test `instanceof SensitiveString`, which fails if the application and this
package resolve different copies of core.

## Quick Start

```typescript
// app.module.ts
import { Module } from '@nestjs/common';
import { APP_INTERCEPTOR } from '@nestjs/core';
import {
  SENSITIVE_CONTEXT_FACTORY,
  SensitiveContextInterceptor,
  SensitiveModule,
  SensitiveResponseInterceptor,
  type RevealContextFactory,
} from '@platform-sec/sensitive-string-nestjs';

const contextFactory: RevealContextFactory = (ctx) => {
  const req = ctx.switchToHttp().getRequest();

  return {
    name: `${req.method} ${req.path}`,
    auditReveal: (value) => logger.info('sensitive_access', { klass: value.klass }),
  };
};

@Module({
  imports: [
    // Validates every DTO, then wraps its @Sensitive fields. Takes the place
    // of your own ValidationPipe: its options go under `validation`.
    SensitiveModule.forRoot({ validation: { whitelist: true } }),
  ],
  providers: [
    { provide: SENSITIVE_CONTEXT_FACTORY, useValue: contextFactory },
    { provide: APP_INTERCEPTOR, useClass: SensitiveContextInterceptor },
    { provide: APP_INTERCEPTOR, useClass: SensitiveResponseInterceptor },
  ],
})
export class AppModule {}
```

```typescript
// main.ts
const app = await NestFactory.create(AppModule);
// No app.useGlobalPipes(new ValidationPipe()) here: the module validates, and
// app.init() fails if another ValidationPipe is registered beside it.
await app.listen(3000);
```

```typescript
// login.dto.ts
import { SensitiveString } from '@platform-sec/sensitive-string-core';
import { Sensitive } from '@platform-sec/sensitive-string-nestjs';
import { IsEmail, IsString, MinLength } from 'class-validator';

export class LoginDto {
  @Sensitive('sensitive', 'email')
  @IsEmail()
  email!: SensitiveString<'sensitive'>;

  @Sensitive('credential', 'password')
  @IsString()
  @MinLength(8)
  password!: SensitiveString<'credential'>;
}
```

```typescript
// auth.controller.ts
@Controller('auth')
export class AuthController {
  @Post('login')
  @WithRevealContext({ name: 'user-authentication' })
  async login(@Body() dto: LoginDto) {
    // dto.email and dto.password are already SensitiveString instances, and
    // every reveal() below is audited under the merged context.
    return this.authService.authenticate(dto.email, dto.password);
  }
}
```

## What `SensitiveModule.forRoot()` Does

`forRoot()` registers `SensitiveValidationPipe` as the `APP_PIPE`. The pipe is a `ValidationPipe`
that takes the same options and does three more things in the same `transform()` call.

It wraps after validating. class-validator sees plain strings, and the handler receives
`SensitiveString` instances, exactly as `SensitiveTransformPipe` would wrap them (see
[What Gets Wrapped](#what-gets-wrapped)). With one pipe doing both, there is no order between two
pipes to get wrong.

It keeps the value out of validation errors:

- `validationError` is `{ target: false, value: false }`. An option that turns either back on is
  refused with a `TypeError` when the pipe is constructed, which for `forRoot()` is the line that
  calls it
- Before any exception factory sees the errors, yours or the default one, it removes `value` and
  `target` from every error, nested ones included, and replaces every occurrence of a `@Sensitive`
  field's value in every constraint message with `[REDACTED:<class>]`. That covers `$value` in a
  message, which class-validator fills whatever `validationError` says, and a message function on
  another field that renders the whole object. A message that holds no sensitive value is left as
  it is, so `$value` on a field that is not `@Sensitive` still shows that field's value

The replacement works on the finished message, so it cannot tell a value from the same characters
in the message's own text. A one-character password `a` turns
`password must be longer than or equal to 8 characters` into a garbled line with markers where
each `a` was. It never leaves a value in place.

It sets `transform: true`, and refuses an explicit `transform: false`. The wrap finds a nested DTO by
the class class-transformer builds, so without `transform` a nested secret would reach the handler
as a plain string. Refusing is preferred to overriding the option quietly: an application that set
`transform: false` had a reason, and should hear that the two do not combine. If your
`ValidationPipe` ran without `transform`, the module changes two things beyond wrapping: handlers
receive DTO class instances instead of plain objects, and a `@Param()` or `@Query()` typed `number`
or `boolean` is converted from its string, as `ValidationPipe` does under `transform`.

### What it refuses at startup

When the application initializes (`app.init()`, which `app.listen()` calls), the module looks for
any other pipe that would run in the wrong order around its own, and throws
`SensitivePipeSetupError` naming each one:

- A `ValidationPipe` (or a subclass, `SensitiveValidationPipe` included) passed to
  `app.useGlobalPipes()` or registered under another `APP_PIPE`. In NestJS 12 every `APP_PIPE`
  runs before every `useGlobalPipes()` pipe, so the one in `main.ts` would validate values the
  module had already wrapped, which is a 500 on every request with a top-level secret. One that
  ran first would hand its errors to an exception factory before anything scrubbed them
- A `ValidationPipe` in `@UsePipes()` on a controller or handler, or passed to a parameter
  decorator such as `@Body(new ValidationPipe())`. Route pipes run after global ones
- A `SensitiveTransformPipe` registered globally. Before the module's pipe it wraps first; after
  it, it has nothing left to do. A `SensitiveTransformPipe` on a route runs after the module's pipe,
  finds everything wrapped, and is allowed

The fix is the same in each case: remove the pipe, and move a removed `ValidationPipe`'s options into
`SensitiveModule.forRoot({ validation: {...} })`. A route that needs different validation options
than the rest of the application cannot have them through a second `ValidationPipe`.

The check reads what NestJS's public API exposes, and some setups are out of its reach:

- An `APP_PIPE` with `scope: Scope.REQUEST` registered through `useFactory` or `useExisting`,
  whose class is not known until a request builds it. One registered with `useClass` is checked
- `app.useGlobalPipes()` called after `app.init()`. NestJS has already built the routes by then and
  the pipe applies to none of them, so there is nothing to refuse
- Pipes configured on a microservice or a WebSocket gateway of their own

### What it refuses per request

A value that reaches `SensitiveValidationPipe` already holding a `SensitiveString` means a pipe that
wraps ran before it. class-validator cannot check a wrapped value and class-transformer cannot
rebuild one, so the pipe throws `SensitivePipeSetupError` naming the fix instead of letting
class-transformer fail with a message about the `SensitiveString` constructor. The request is a 500.
This is the check that covers `SensitiveValidationPipe` registered by hand, without `forRoot()`,
where nothing runs at startup.

A parameter whose whole value is already a `SensitiveString`, which is what `@SensitiveHeader()`,
`@SensitiveQuery()` and `@SensitiveParam()` produce, is passed through without validation even under
`validateCustomDecorators`.

### Rule 3 still applies

`@Sensitive` registers no class-validator metadata, so under `whitelist: true` a field carrying only
`@Sensitive` is stripped before anything sees it. Give every sensitive field a validator; see
[rule 3](#3-give-every-sensitive-field-a-class-validator-decorator) below.

## Manual Setup With `SensitiveTransformPipe`

An application that keeps its own `ValidationPipe` can register `SensitiveTransformPipe` after it
instead of using the module. Nothing checks this setup at startup, so the three rules below are on
the application:

```typescript
@Module({
  providers: [
    // Validate plain strings first, then wrap. Both under APP_PIPE, so the
    // order is the registration order.
    {
      provide: APP_PIPE,
      useFactory: () =>
        new ValidationPipe({
          transform: true,
          whitelist: true,
          validationError: { target: false, value: false },
        }),
    },
    { provide: APP_PIPE, useClass: SensitiveTransformPipe },
  ],
})
export class AppModule {}
```

## Three Rules That Are Not Optional

Each of these is a way to get a working-looking application that leaks or breaks.
`SensitiveModule.forRoot()` enforces the first two. The third applies to every setup.

### 1. ValidationPipe runs before SensitiveTransformPipe

class-validator decorators validate plain strings. `@IsEmail()` and `@MinLength(8)` on a wrapped
value do not merely fail; with the pipes in the wrong order class-transformer tries to rebuild each
`SensitiveString` and the request fails with a 500. The logged error is
`SensitiveString expects a string value; received undefined`, which names the constructor rather
than the pipe order.

The wrong order is not always a 500. A DTO whose only sensitive fields sit in a nested DTO gets
through: the transform pipe sees the plain body before class-transformer has built the nested
class, wraps nothing, and the handler receives the nested secret as a plain string.

Register both pipes through the same mechanism, either both in `useGlobalPipes` or both under
`APP_PIPE`. The relative order of a `useGlobalPipes` pipe and an `APP_PIPE` pipe is an implementation
detail of NestJS bootstrap. In NestJS 12 every `APP_PIPE` runs first, because providers are applied
when the module compiles, so the common combination of `app.useGlobalPipes(new ValidationPipe())` in
`main.ts` and `SensitiveTransformPipe` under `APP_PIPE` is the wrong order. A `ValidationPipe` given
to `@UsePipes()` or `@Body()` runs after every global pipe, which is the wrong order too when
`SensitiveTransformPipe` is global.

### 2. Turn off `validationError.value` and `validationError.target`

class-validator attaches the offending value and the whole target object to every `ValidationError`.
Any exception filter or custom `exceptionFactory` that serializes one echoes the secret back to the
client:

```typescript
new ValidationPipe({ validationError: { target: false, value: false } })
```

`SensitiveTransformPipe` runs after `ValidationPipe` has built and thrown the errors, so it cannot
change them, and the setting is part of the manual setup.
NestJS 12's `ValidationPipe` defaults `target` to `false`, but `value` stays on, and a default is
not something to rely on across NestJS majors. The default exception factory sends only the constraint messages, so the
leak needs a factory or filter that sends the `ValidationError` objects themselves, such as
`exceptionFactory: (errors) => new BadRequestException(errors)`, which is a common one.

Avoid `$value` in a custom constraint message. class-validator fills it from the value whatever
`validationError` says, and the default factory sends it, so it leaks under the settings above.
`SensitiveModule.forRoot()` replaces it; the manual setup cannot.

### 3. Give every sensitive field a class-validator decorator

`@Sensitive` registers no class-validator metadata. Under `whitelist: true` a property carrying only
`@Sensitive` is stripped from the payload before the pipe ever sees it, and the handler receives
`undefined`. Add a validator that checks the type:

```typescript
export class TokenDto {
  @Sensitive('credential', 'refresh_token')
  @IsString()
  refreshToken!: SensitiveString<'credential'>;
}
```

`@Allow()` keeps the field but checks nothing, so `{ "refreshToken": { "x": "<secret>" } }` gets past
validation. `SensitiveTransformPipe` refuses that with a 400 naming the field rather than hand the
handler a plain object holding the secret, but the client is told about it by this package instead
of by your validator.

## What Gets Wrapped

`SensitiveTransformPipe` walks any parameter whose declared type is a user-defined class, which
covers `@Body()`, `@Query()`, and `@Param()` DTOs as well as GraphQL `@Args()`. It skips parameters
typed as `String`, `Number`, `Boolean`, `Array`, or `Object`, which is the same test `ValidationPipe`
applies before validating.

Within that parameter it wraps:

- Every `@Sensitive` property of the DTO, and of any nested value whose runtime class carries
  `@Sensitive` metadata
- Arrays of strings, element by element
- Properties inherited from a parent DTO class, which a subclass may re-decorate to change the class
  or label of one field

`@Sensitive` throws at class-definition time if it is applied to a static or a symbol-keyed property.
Neither can be populated by a request payload, and the only other symptom of either would be a field
that is quietly never wrapped.

It refuses, with a `BadRequestException` whose message names the property and never the value:

- Any other value in a `@Sensitive` property, or in an array there: a number, a boolean, an object.
  It is not coerced into a `"[object Object]"` credential, and it is not passed through either,
  since a handler that logs its DTO would log whatever the structure holds. A `ValidationPipe`
  with `@IsString()` on the field rejects these first; the refusal is for the setups where nothing
  did (`@Allow()`, no validator under `whitelist: false`, no `ValidationPipe`)

It leaves alone:

- Values that are already `SensitiveString` instances, so running the pipe twice is safe
- `null` and `undefined`, in a property or in an array
- Nested plain objects. A nested DTO is discovered by its runtime class, so it needs
  `@Type(() => NestedDto)` and `transform: true` for class-transformer to build that class first,
  which is the same requirement class-validator's `@ValidateNested()` already has

The pipe returns the instance it received rather than a copy, so the DTO prototype survives.

### The raw `request.body` is not wrapped

The pipe wraps the value injected into the handler parameter. The parsed body on the underlying
Express or Fastify request object keeps its plain strings. An application that logs `request.body`
from middleware or a logging interceptor needs `sensitive-express` or `sensitive-fastify`
underneath; this package does not cover that path.

## Reveal Context

`SensitiveContextInterceptor` opens an `AsyncLocalStorage` scope for the request, so `reveal()` calls
inside it are audited without threading a context through every function.

The request-level context comes from a `RevealContextFactory` registered under
`SENSITIVE_CONTEXT_FACTORY`. `@WithRevealContext` adds a per-handler or per-controller context on
top; method metadata overrides class metadata, `name`, `reason`, and `auditReveal` override the
request-level values, and `tags` are merged with the handler's winning on conflict. The decorator
also accepts a factory, which receives the `ExecutionContext`:

```typescript
@Post('refund/:orderId')
@WithRevealContext((ctx) => ({
  name: 'refund-processing',
  tags: { orderId: ctx.switchToHttp().getRequest().params.orderId },
}))
async refund(@Param('orderId') orderId: string) {}
```

Without the interceptor registered, `@WithRevealContext` is a no-op.

### What the scope covers

| Stage | Sees the context |
|---|---|
| Middleware, guards | No, they run before any interceptor |
| `intercept()` of an interceptor registered after this one | Yes |
| Pipes | Yes |
| The route handler | Yes |
| Response operators (`map`, `tap`) of an interceptor registered after this one | No |
| Exception filters | No |

The last row is the surprising one. NestJS emits the handler result from outside the region it bound
to the async context, and an inner interceptor's response operators run before this interceptor's own
boundary on the way out, so nothing here can restore it for them. Code in any of the "No" positions
passes an explicit context:

```typescript
value.reveal({ name: 'auth-guard', reason: 'checking API key' });
```

## Response Redaction

`SensitiveString.toJSON()` already redacts, so a JSON response is safe before this interceptor is
involved. `SensitiveResponseInterceptor` covers two cases `toJSON()` cannot. The first is something
serializing the body without `JSON.stringify`, and `ClassSerializerInterceptor` is the common one: its
`instanceToPlain` copies the public `klass` and `label` fields of a `SensitiveString` and drops the
`[REDACTED:...]` marker, so a client cannot tell a redacted field from a missing one. The second is a
`serialize()` result in the body. Its raw `value` is meant for service-to-service transport, and
`JSON.stringify` emits it faithfully; the interceptor replaces the whole object with the redaction of
the class it names.

Register it after any serializer. Interceptors process responses innermost first and later
registration is inner, so this order redacts before `instanceToPlain` runs:

```typescript
{ provide: APP_INTERCEPTOR, useClass: ClassSerializerInterceptor },
{ provide: APP_INTERCEPTOR, useClass: SensitiveResponseInterceptor },
```

The walk is core's `redactCopy`. It never mutates what the handler returned, since an entity may be
shared with an ORM identity map or a cache. It returns copies that keep each object's prototype,
passes `Buffer`, `Date`, `Map`, `Set`, `RegExp`, `URL`, and streams through untouched, and preserves
an object referenced twice as one shared reference rather than reporting the second occurrence as
circular. A `StreamableFile` returned from the handler is passed through before the walk.

Values reachable only through a prototype getter are not visited by the walk. Those are still
redacted by `toJSON()` during JSON serialization.

## Parameter Decorators

For sensitive data that arrives outside a DTO:

```typescript
import {
  SensitiveHeader,
  SensitiveParam,
  SensitiveQuery,
} from '@platform-sec/sensitive-string-nestjs';

@Controller('api')
export class ApiController {
  @Get('resource')
  async getResource(
    @SensitiveHeader('authorization', 'credential') auth: SensitiveString<'credential'> | null,
    @SensitiveQuery('api_key', 'credential') apiKey: SensitiveString<'credential'> | null,
  ) {}

  @Get('users/:userId')
  async getUser(
    @SensitiveParam('userId', 'sensitive') userId: SensitiveString<'sensitive'> | null,
  ) {}
}
```

Each yields `null` when the value is absent or empty, so the parameter type is nullable. A repeated
header or query parameter uses its first value. Leave `validateCustomDecorators` off: with it on,
class-validator is asked to validate a `SensitiveString` that carries no validation metadata, which
fails under `forbidUnknownValues`.

## Decorators, Legacy and Stage 3

NestJS requires legacy TypeScript decorators (`experimentalDecorators: true`,
`emitDecoratorMetadata: true`), and a file is compiled under one decorator model or the other.
`@platform-sec/sensitive-string-decorators` targets Stage 3 decorators, so the two packages share
names and semantics but no code, and this one has no dependency on it.

The mechanics differ too. There, `@Sensitive` wraps a value at assignment time through an accessor
decorator; here it records metadata and the pipe wraps. There, `@WithRevealContext` wraps the method
call; here it is metadata the interceptor reads.

## Not Covered

- Wrapping the raw `request.body` (see above)
- Reveal context in middleware, guards, and exception filters
- WebSocket gateways and microservice transports (`@MessagePattern`, `@EventPattern`)
- A `SensitiveZodPipe` for `sensitive-zod` users

## License

MIT
