import 'reflect-metadata';
import {
  BadRequestException,
  Body,
  Catch,
  Controller,
  Get,
  Logger,
  Post,
  Scope,
  UsePipes,
  ValidationPipe,
  type ArgumentsHost,
  type INestApplication,
  type LoggerService,
  type PipeTransform,
  type ValidationError,
} from '@nestjs/common';
import { APP_FILTER, APP_PIPE, BaseExceptionFilter } from '@nestjs/core';
import { Test } from '@nestjs/testing';
import { SensitiveString } from '@platform-sec/sensitive-string-core';
import { Type } from 'class-transformer';
import { IsString, MinLength, ValidateNested, type ValidationArguments } from 'class-validator';
import { inspect } from 'node:util';
import request from 'supertest';
import { afterEach, describe, expect, test, vi } from 'vitest';
import { SensitiveHeader } from '../decorators/sensitive-header.decorator.js';
import { Sensitive } from '../decorators/sensitive.decorator.js';
import { SensitivePipeSetupError } from '../errors.js';
import { SensitiveTransformPipe } from '../pipes/sensitive-transform.pipe.js';
import {
  SensitiveValidationPipe,
  type SensitiveValidationPipeOptions,
} from '../pipes/sensitive-validation.pipe.js';
import { SensitiveModule, type SensitiveModuleOptions } from '../sensitive.module.js';
import { CANARY } from './fixtures.js';

/**
 * `SensitiveModule.forRoot()` and the pipe it registers, measured the way
 * setup-rules.test.ts measures the manual setup: over a real HTTP request, with
 * the status, the body, everything the Nest logger and the console received,
 * and what an exception filter was handed. Each handler logs its DTO, so a
 * sensitive field that arrives unwrapped shows up in the captured log.
 */

/** Long enough to pass `@MinLength(30)` and still contain the canary. */
const VALID_PASSWORD = `${CANARY}_long_enough_padding`;

class PasswordDto {
  @Sensitive('credential', 'password')
  @IsString()
  @MinLength(30)
  password!: SensitiveString<'credential'>;

  @IsString()
  @MinLength(3)
  clientId!: string;
}

class InnerDto {
  @Sensitive('credential', 'card_number')
  @IsString()
  @MinLength(10)
  number!: SensitiveString<'credential'>;
}

/** Sensitive data only in a nested DTO, so the outer class carries no metadata. */
class NestedDto {
  @ValidateNested()
  @Type(() => InnerDto)
  card!: InnerDto;
}

class ArrayDto {
  @Sensitive('credential', 'backup_code')
  @IsString({ each: true })
  @MinLength(10, { each: true })
  codes!: SensitiveString<'credential'>[];

  @ValidateNested({ each: true })
  @Type(() => InnerDto)
  cards!: InnerDto[];
}

/** `$value` in a message, on a sensitive field and on another. */
class DollarDto {
  @Sensitive('credential', 'password')
  @IsString()
  @MinLength(30, { message: 'password $value is too short' })
  password!: SensitiveString<'credential'>;

  @IsString()
  @MinLength(10, { message: 'clientId $value is too short' })
  clientId!: string;
}

/** A message function on a non-sensitive field that renders a sensitive sibling. */
class SiblingMessageDto {
  @Sensitive('credential', 'password')
  @IsString()
  password!: SensitiveString<'credential'>;

  @IsString({
    message: (args: ValidationArguments) =>
      `clientId must be a string (password was ${String((args.object as { password?: unknown }).password)})`,
  })
  clientId!: string;
}

/** Two secrets where replacing one inserts a marker that completes the other. */
class JoinDto {
  @Sensitive('credential', 'a')
  @IsString()
  @MinLength(5, { message: 'a $valueZ' })
  a!: SensitiveString<'credential'>;

  @Sensitive('credential', 'b')
  @IsString()
  b!: SensitiveString<'credential'>;
}

class InnerDollarDto {
  @Sensitive('credential', 'card_number')
  @IsString()
  @MinLength(100, { message: 'number $value is too short' })
  number!: SensitiveString<'credential'>;
}

/** `$value` on a @Sensitive field of a nested DTO, inside an array. */
class NestedDollarDto {
  @ValidateNested({ each: true })
  @Type(() => InnerDollarDto)
  cards!: InnerDollarDto[];
}

/** One secret is a prefix of another, and the longer one is in a message. */
class PrefixDto {
  @Sensitive('credential', 'short')
  @IsString()
  short!: SensitiveString<'credential'>;

  @Sensitive('credential', 'long')
  @IsString()
  @MinLength(100, { message: 'long $value is too short' })
  long!: SensitiveString<'credential'>;
}

/** A number and an object in sensitive fields, each rendered by its message. */
class NonStringDto {
  @Sensitive('credential', 'pan')
  @IsString({ message: 'pan $value must be a string' })
  pan!: SensitiveString<'credential'>;

  @Sensitive('credential', 'token')
  @IsString({
    message: (args: ValidationArguments) => `token ${JSON.stringify(args.value)} must be a string`,
  })
  token!: SensitiveString<'credential'>;
}

/** Rule 3 broken: `@Sensitive` and no class-validator decorator. */
class BareDto {
  @Sensitive('credential', 'refresh_token')
  refreshToken!: SensitiveString<'credential'>;

  @IsString()
  clientId!: string;
}

const handlerLog = new Logger('Handler');

@Controller('m')
class ModuleController {
  @Post('password')
  password(@Body() dto: PasswordDto) {
    handlerLog.log(dto);

    return { ok: true, wrapped: dto.password instanceof SensitiveString };
  }

  @Post('nested')
  nested(@Body() dto: NestedDto) {
    handlerLog.log(dto);

    return { ok: true, wrapped: dto.card.number instanceof SensitiveString };
  }

  @Post('array')
  array(@Body() dto: ArrayDto) {
    handlerLog.log(dto);

    return {
      ok: true,
      codes: dto.codes.map((code) => code instanceof SensitiveString),
      cards: dto.cards.map((card) => card.number instanceof SensitiveString),
    };
  }

  @Post('dollar')
  dollar(@Body() dto: DollarDto) {
    handlerLog.log(dto);

    return { ok: true };
  }

  @Post('sibling')
  sibling(@Body() dto: SiblingMessageDto) {
    handlerLog.log(dto);

    return { ok: true };
  }

  @Post('join')
  join(@Body() dto: JoinDto) {
    handlerLog.log(dto);

    return { ok: true };
  }

  @Post('nested-dollar')
  nestedDollar(@Body() dto: NestedDollarDto) {
    handlerLog.log(dto);

    return { ok: true };
  }

  @Post('prefix')
  prefix(@Body() dto: PrefixDto) {
    handlerLog.log(dto);

    return { ok: true };
  }

  @Post('non-string')
  nonString(@Body() dto: NonStringDto) {
    handlerLog.log(dto);

    return { ok: true };
  }

  @Post('bare')
  bare(@Body() dto: BareDto) {
    handlerLog.log(dto);

    return { ok: true };
  }

  /** Typed without `| null`, so the parameter's metatype is SensitiveString. */
  @Get('header')
  header(@SensitiveHeader('x-api-key', 'credential') key: SensitiveString<'credential'>) {
    handlerLog.log({ key });

    return { ok: true, wrapped: key instanceof SensitiveString };
  }
}

/** A logger that keeps every call, rendered the way a pretty or JSON logger would see it. */
class CaptureLogger implements LoggerService {
  readonly lines: string[] = [];

  log(...args: unknown[]): void {
    this.keep('log', args);
  }

  error(...args: unknown[]): void {
    this.keep('error', args);
  }

  warn(...args: unknown[]): void {
    this.keep('warn', args);
  }

  debug(...args: unknown[]): void {
    this.keep('debug', args);
  }

  verbose(...args: unknown[]): void {
    this.keep('verbose', args);
  }

  fatal(...args: unknown[]): void {
    this.keep('fatal', args);
  }

  private keep(level: string, args: unknown[]): void {
    this.lines.push(`${level} ${inspect(args, { depth: Infinity })}`);
  }
}

/** What an exception filter was handed, kept before Nest's own handling runs. */
const filterSeen: string[] = [];

@Catch()
class RecordingFilter extends BaseExceptionFilter {
  override catch(exception: unknown, host: ArgumentsHost): void {
    filterSeen.push(inspect(exception, { depth: Infinity }));
    filterSeen.push(JSON.stringify(exception) ?? '');
    super.catch(exception, host);
  }
}

/** The exception factory most applications copy: the errors, verbatim. */
const errorsVerbatim = (errors: ValidationError[]) => new BadRequestException(errors);

type PipeEntry = PipeTransform | (new () => PipeTransform);

interface Setup {
  /** `SensitiveModule.forRoot()` with these options; leave out for no module. */
  forRoot?: SensitiveModuleOptions;
  /** Registered under `APP_PIPE`, in this order, after the module's. */
  appPipes?: PipeEntry[];
  /** Passed to `app.useGlobalPipes()`, in this order. */
  globalPipes?: PipeTransform[];
  /** Registered under `APP_PIPE` with `Scope.REQUEST`. */
  requestPipes?: (new () => PipeTransform)[];
  /** Controllers, when not the default one. */
  controllers?: (new () => unknown)[];
}

interface Outcome {
  status: number;
  body: string;
  logs: string;
  filter: string;
}

let app: INestApplication | undefined;
let logger = new CaptureLogger();

async function closeApp(): Promise<void> {
  await app?.close();
  app = undefined;
  filterSeen.length = 0;
  vi.restoreAllMocks();
}

afterEach(closeApp);

function asProvider(pipe: PipeEntry) {
  return typeof pipe === 'function'
    ? { provide: APP_PIPE, useClass: pipe }
    : { provide: APP_PIPE, useValue: pipe };
}

/** Compile, create and initialize an app for one setup. */
async function boot(setup: Setup): Promise<INestApplication> {
  await closeApp();

  logger = new CaptureLogger();

  const moduleRef = await Test.createTestingModule({
    imports: setup.forRoot ? [SensitiveModule.forRoot(setup.forRoot)] : [],
    controllers: setup.controllers ?? [ModuleController],
    providers: [
      ...(setup.appPipes ?? []).map(asProvider),
      ...(setup.requestPipes ?? []).map((useClass) => ({
        provide: APP_PIPE,
        useClass,
        scope: Scope.REQUEST,
      })),
      { provide: APP_FILTER, useClass: RecordingFilter },
    ] as never[],
  }).compile();

  app = moduleRef.createNestApplication({ logger });

  if (setup.globalPipes?.length) {
    app.useGlobalPipes(...setup.globalPipes);
  }

  await app.init();

  return app;
}

/** Boot, send one request, and collect every place the canary could surface. */
async function run(
  setup: Setup,
  path: string,
  body?: Record<string, unknown>,
  headers: Record<string, string> = {}
): Promise<Outcome> {
  const booted = await boot(setup);
  const consoleLines: string[] = [];
  const keep = (...args: unknown[]) => {
    consoleLines.push(inspect(args, { depth: Infinity }));
  };

  for (const method of ['log', 'info', 'warn', 'error', 'debug'] as const) {
    vi.spyOn(console, method).mockImplementation(keep);
  }

  const server = booted.getHttpServer() as Parameters<typeof request>[0];
  const call = body === undefined ? request(server).get(path) : request(server).post(path);

  for (const [name, value] of Object.entries(headers)) {
    void call.set(name, value);
  }

  const response = body === undefined ? await call : await call.send(body);

  return {
    status: response.status,
    body: response.text,
    logs: [...logger.lines, ...consoleLines].join('\n'),
    filter: filterSeen.join('\n'),
  };
}

function leaks(outcome: Outcome, secret = CANARY) {
  return {
    status: outcome.status,
    body: outcome.body.includes(secret),
    logs: outcome.logs.includes(secret),
    filter: outcome.filter.includes(secret),
  };
}

const NO_LEAK = { body: false, logs: false, filter: false };

describe('forRoot() alone', () => {
  test('a top-level @Sensitive field is wrapped', async () => {
    const outcome = await run({ forRoot: {} }, '/m/password', {
      password: VALID_PASSWORD,
      clientId: 'web',
    });

    expect(leaks(outcome)).toEqual({ status: 201, ...NO_LEAK });
    expect(JSON.parse(outcome.body)).toEqual({ ok: true, wrapped: true });
    expect(outcome.logs).toContain('[REDACTED:credential]');
  });

  test('a DTO whose only @Sensitive field is nested is wrapped', async () => {
    const outcome = await run({ forRoot: {} }, '/m/nested', { card: { number: CANARY } });

    expect(leaks(outcome)).toEqual({ status: 201, ...NO_LEAK });
    expect(JSON.parse(outcome.body)).toEqual({ ok: true, wrapped: true });
  });

  test('an array field and an array of nested DTOs are wrapped element by element', async () => {
    const outcome = await run({ forRoot: {} }, '/m/array', {
      codes: [`${CANARY}_1`, `${CANARY}_2`],
      cards: [{ number: `${CANARY}_3` }, { number: `${CANARY}_4` }],
    });

    expect(leaks(outcome)).toEqual({ status: 201, ...NO_LEAK });
    expect(JSON.parse(outcome.body)).toEqual({
      ok: true,
      codes: [true, true],
      cards: [true, true],
    });
  });

  test('enableImplicitConversion leaves a @Sensitive field a string to validate and wrap', async () => {
    const outcome = await run(
      { forRoot: { validation: { transformOptions: { enableImplicitConversion: true } } } },
      '/m/password',
      { password: VALID_PASSWORD, clientId: 'web' }
    );

    expect(leaks(outcome)).toEqual({ status: 201, ...NO_LEAK });
    expect(JSON.parse(outcome.body)).toEqual({ ok: true, wrapped: true });
  });

  test('options pass through to validation: whitelist strips a bare @Sensitive field', async () => {
    const outcome = await run(
      { forRoot: { validation: { whitelist: true, forbidNonWhitelisted: true } } },
      '/m/bare',
      { refreshToken: CANARY, clientId: 'web' }
    );

    expect(leaks(outcome)).toEqual({ status: 400, ...NO_LEAK });
    expect(JSON.parse(outcome.body)).toMatchObject({
      message: ['property refreshToken should not exist'],
    });
  });

  test('a @SensitiveHeader parameter passes through, even under validateCustomDecorators', async () => {
    const outcome = await run(
      { forRoot: { validation: { validateCustomDecorators: true } } },
      '/m/header',
      undefined,
      { 'x-api-key': CANARY }
    );

    expect(leaks(outcome)).toEqual({ status: 200, ...NO_LEAK });
    expect(JSON.parse(outcome.body)).toEqual({ ok: true, wrapped: true });
  });
});

/** name, path, body */
const FAILURES: [string, string, Record<string, unknown>][] = [
  [
    'a top-level sensitive field is too short',
    '/m/password',
    { password: CANARY, clientId: 'web' },
  ],
  [
    'a top-level sensitive field is the wrong type',
    '/m/password',
    { password: { x: CANARY }, clientId: 'web' },
  ],
  [
    'a non-sensitive field fails beside a valid sensitive one',
    '/m/password',
    { password: VALID_PASSWORD, clientId: 7 },
  ],
  ['a nested sensitive field is too short', '/m/nested', { card: { number: CANARY.slice(0, 8) } }],
  [
    'an array element is too short',
    '/m/array',
    { codes: [VALID_PASSWORD, CANARY.slice(0, 8)], cards: [{ number: VALID_PASSWORD }] },
  ],
  [
    'a nested DTO in an array fails beside a valid sibling',
    '/m/array',
    { codes: [VALID_PASSWORD], cards: [{ number: VALID_PASSWORD }, { number: 7 }] },
  ],
];

/** name, module options */
const FACTORIES: [string, SensitiveModuleOptions][] = [
  ['the default factory', {}],
  ['the default factory, grouped', { validation: { errorFormat: 'grouped' } }],
  [
    'a factory that sends the errors verbatim',
    { validation: { exceptionFactory: errorsVerbatim } },
  ],
  [
    'a verbatim factory under forbidNonWhitelisted',
    {
      validation: {
        whitelist: true,
        forbidNonWhitelisted: true,
        exceptionFactory: errorsVerbatim,
      },
    },
  ],
];

const MATRIX = FACTORIES.flatMap(([factory, options]) =>
  FAILURES.map(([failure, path, body]) => [`${factory}, ${failure}`, options, path, body] as const)
);

describe('validation failures under forRoot()', () => {
  test.each(MATRIX)('%s: a 400 and no canary anywhere', async (_name, options, path, body) => {
    const outcome = await run({ forRoot: options }, path, body);

    expect(leaks(outcome, CANARY.slice(0, 8))).toEqual({ status: 400, ...NO_LEAK });
  });

  test('a verbatim factory is handed errors with no value and no target', async () => {
    const seen: ValidationError[][] = [];
    const outcome = await run(
      {
        forRoot: {
          validation: {
            exceptionFactory: (errors: ValidationError[]) => {
              seen.push(errors);
              return new BadRequestException(errors);
            },
          },
        },
      },
      '/m/array',
      { codes: [CANARY], cards: [{ number: CANARY.slice(0, 8) }] }
    );

    expect(outcome.status).toBe(400);
    expect(seen).toHaveLength(1);
    expect(keysOf(seen[0])).not.toContain('value');
    expect(keysOf(seen[0])).not.toContain('target');
    expect(JSON.stringify(seen[0])).toContain('"cards"');
  });

  test('the bare forbidNonWhitelisted leak of setup-rules is closed', async () => {
    const outcome = await run(
      {
        forRoot: {
          validation: {
            whitelist: true,
            forbidNonWhitelisted: true,
            exceptionFactory: errorsVerbatim,
          },
        },
      },
      '/m/bare',
      { refreshToken: CANARY, clientId: 'web' }
    );

    expect(leaks(outcome)).toEqual({ status: 400, ...NO_LEAK });
  });
});

/** Every key of every object in a structure. */
function keysOf(value: unknown, keys = new Set<string>()): Set<string> {
  if (value !== null && typeof value === 'object') {
    for (const [key, child] of Object.entries(value)) {
      keys.add(key);
      keysOf(child, keys);
    }
  }

  return keys;
}

describe('constraint messages', () => {
  test('$value on a @Sensitive field is replaced with the redaction marker', async () => {
    const outcome = await run({ forRoot: {} }, '/m/dollar', {
      password: CANARY,
      clientId: 'a-long-client-id',
    });

    expect(leaks(outcome)).toEqual({ status: 400, ...NO_LEAK });
    expect(JSON.parse(outcome.body)).toMatchObject({
      message: ['password [REDACTED:credential] is too short'],
    });
  });

  test('$value on a @Sensitive field of a nested DTO in an array is replaced too', async () => {
    const outcome = await run({ forRoot: {} }, '/m/nested-dollar', {
      cards: [{ number: CANARY }],
    });

    expect(leaks(outcome)).toEqual({ status: 400, ...NO_LEAK });
    expect(JSON.parse(outcome.body)).toMatchObject({
      message: ['cards.0.number [REDACTED:credential] is too short'],
    });
  });

  test('$value on a non-sensitive field keeps its value', async () => {
    const outcome = await run({ forRoot: {} }, '/m/dollar', {
      password: VALID_PASSWORD,
      clientId: 'short',
    });

    expect(leaks(outcome)).toEqual({ status: 400, ...NO_LEAK });
    expect(JSON.parse(outcome.body)).toMatchObject({ message: ['clientId short is too short'] });
  });

  test('a non-sensitive field whose message renders a sensitive sibling is scrubbed', async () => {
    const outcome = await run({ forRoot: {} }, '/m/sibling', { password: CANARY, clientId: 7 });

    expect(leaks(outcome)).toEqual({ status: 400, ...NO_LEAK });
    expect(JSON.parse(outcome.body)).toMatchObject({
      message: ['clientId must be a string (password was [REDACTED:credential])'],
    });
  });

  test('a secret that starts with another is replaced whole', async () => {
    const outcome = await run({ forRoot: {} }, '/m/prefix', {
      short: CANARY.slice(0, 8),
      long: CANARY,
    });

    expect(leaks(outcome, CANARY.slice(8))).toEqual({ status: 400, ...NO_LEAK });
    expect(JSON.parse(outcome.body)).toMatchObject({
      message: ['long [REDACTED:credential] is too short'],
    });
  });

  test('a number and the strings inside an object are replaced too', async () => {
    const PAN = 4111111111111111;
    const outcome = await run({ forRoot: {} }, '/m/non-string', {
      pan: PAN,
      token: { x: CANARY },
    });

    expect(leaks(outcome)).toEqual({ status: 400, ...NO_LEAK });
    expect(leaks(outcome, String(PAN))).toEqual({ status: 400, ...NO_LEAK });
    expect(JSON.parse(outcome.body)).toMatchObject({
      message: expect.arrayContaining([
        'pan [REDACTED:credential] must be a string',
        'token {"x":"[REDACTED:credential]"} must be a string',
      ]) as unknown,
    });
  });

  test('a marker that joins with the text beside it into another secret replaces the message', async () => {
    // "a QZ" becomes "a [REDACTED:credential]Z", which holds b's value.
    const secret = 'credential]Z';
    const outcome = await run({ forRoot: {} }, '/m/join', { a: 'Q', b: secret });

    expect(leaks(outcome, secret)).toEqual({ status: 400, ...NO_LEAK });
    expect(JSON.parse(outcome.body)).toMatchObject({ message: ['[REDACTED:credential]'] });
  });
});

@Controller('route')
class RouteUsePipesController {
  @Post()
  @UsePipes(new ValidationPipe())
  create(@Body() dto: PasswordDto) {
    return dto;
  }
}

@Controller('route')
@UsePipes(ValidationPipe)
class ClassUsePipesController {
  @Post()
  create(@Body() dto: PasswordDto) {
    return dto;
  }
}

@Controller('route')
class ParamPipeController {
  @Post()
  create(@Body(new ValidationPipe({ whitelist: true })) dto: PasswordDto) {
    return dto;
  }
}

@Controller('route')
class RouteTransformPipeController {
  @Post()
  @UsePipes(SensitiveTransformPipe)
  create(@Body() dto: PasswordDto) {
    return { ok: true, wrapped: dto.password instanceof SensitiveString };
  }
}

/** An application's own subclass, as a class reference rather than an instance. */
class AppValidationPipe extends ValidationPipe {}

/** name, setup, what the error names */
const CONFLICTS: [string, () => Setup, string][] = [
  [
    'useGlobalPipes(new ValidationPipe())',
    () => ({ forRoot: {}, globalPipes: [new ValidationPipe()] }),
    'ValidationPipe through useGlobalPipes() or another APP_PIPE',
  ],
  [
    'another ValidationPipe under APP_PIPE',
    () => ({ forRoot: {}, appPipes: [new ValidationPipe({ transform: true })] }),
    'ValidationPipe through useGlobalPipes() or another APP_PIPE',
  ],
  [
    'a second SensitiveValidationPipe through useGlobalPipes',
    () => ({ forRoot: {}, globalPipes: [new SensitiveValidationPipe()] }),
    'SensitiveValidationPipe through useGlobalPipes() or another APP_PIPE',
  ],
  [
    'SensitiveTransformPipe under APP_PIPE',
    () => ({ forRoot: {}, appPipes: [SensitiveTransformPipe] }),
    'SensitiveTransformPipe through useGlobalPipes() or another APP_PIPE',
  ],
  [
    'SensitiveTransformPipe through useGlobalPipes',
    () => ({ forRoot: {}, globalPipes: [new SensitiveTransformPipe()] }),
    'SensitiveTransformPipe through useGlobalPipes() or another APP_PIPE',
  ],
  [
    'a ValidationPipe subclass as a request-scoped APP_PIPE',
    () => ({ forRoot: {}, requestPipes: [AppValidationPipe] }),
    'AppValidationPipe as a request-scoped APP_PIPE',
  ],
  [
    '@UsePipes(new ValidationPipe()) on a handler',
    () => ({ forRoot: {}, controllers: [RouteUsePipesController] }),
    'ValidationPipe in @UsePipes() on RouteUsePipesController.create()',
  ],
  [
    '@UsePipes(ValidationPipe) on a controller',
    () => ({ forRoot: {}, controllers: [ClassUsePipesController] }),
    'ValidationPipe in @UsePipes() on ClassUsePipesController',
  ],
  [
    '@Body(new ValidationPipe())',
    () => ({ forRoot: {}, controllers: [ParamPipeController] }),
    'ValidationPipe in a parameter decorator of ParamPipeController.create()',
  ],
];

describe('forRoot() beside another pipe', () => {
  test.each(CONFLICTS)('%s: app.init() fails and names the fix', async (_name, setup, names) => {
    const failure = await boot(setup()).then(
      () => undefined,
      (error: unknown) => error
    );

    expect(failure).toBeInstanceOf(SensitivePipeSetupError);
    expect((failure as Error).message).toContain(names);
    expect((failure as Error).message).toContain('SensitiveModule.forRoot({ validation: {...} })');
  });

  test('a SensitiveTransformPipe on a route runs after the module and is allowed', async () => {
    const outcome = await run(
      { forRoot: {}, controllers: [RouteTransformPipeController] },
      '/route',
      { password: VALID_PASSWORD, clientId: 'web' }
    );

    expect(leaks(outcome)).toEqual({ status: 201, ...NO_LEAK });
    expect(JSON.parse(outcome.body)).toEqual({ ok: true, wrapped: true });
  });
});

describe('SensitiveValidationPipe registered by hand, after a pipe that wraps', () => {
  const wrongOrder = (): Setup => ({
    appPipes: [SensitiveTransformPipe],
    globalPipes: [new SensitiveValidationPipe()],
  });

  test('a top-level field arrives wrapped: a 500 that names the fix, and nothing leaks', async () => {
    const outcome = await run(wrongOrder(), '/m/password', {
      password: VALID_PASSWORD,
      clientId: 'web',
    });

    expect(leaks(outcome)).toEqual({ status: 500, ...NO_LEAK });
    expect(outcome.filter).toContain('SensitivePipeSetupError');
    expect(outcome.filter).toContain('Remove SensitiveTransformPipe from the pipes that run first');
  });

  test('a nested-only DTO arrives plain and is validated and wrapped', async () => {
    const outcome = await run(wrongOrder(), '/m/nested', { card: { number: CANARY } });

    expect(leaks(outcome)).toEqual({ status: 201, ...NO_LEAK });
    expect(JSON.parse(outcome.body)).toEqual({ ok: true, wrapped: true });
  });
});

describe('options that would put a value on a ValidationError', () => {
  test.each([
    ['validationError.value: true', { validationError: { value: true } }, 'validationError.value'],
    [
      'validationError.target: true',
      { validationError: { target: true } },
      'validationError.target',
    ],
    [
      'validationError with both on',
      { validationError: { target: true, value: true } },
      'validationError.target',
    ],
    ['transform: false', { transform: false }, 'transform must stay on'],
  ])('%s is refused at construction and by forRoot()', (_name, options, names) => {
    const refused = options as unknown as SensitiveValidationPipeOptions;

    expect(() => new SensitiveValidationPipe(refused)).toThrow(TypeError);
    expect(() => new SensitiveValidationPipe(refused)).toThrow(names);
    expect(() => SensitiveModule.forRoot({ validation: refused })).toThrow(names);
  });

  test.each([
    ['nothing', undefined],
    ['transform: true', { transform: true }],
    [
      'validationError: { target: false, value: false }',
      { validationError: { target: false, value: false } },
    ],
    ['validationError: {}', { validationError: {} }],
  ])('%s is accepted, and the pipe validates with both off and transform on', (_name, options) => {
    const pipe = new SensitiveValidationPipe(options as SensitiveValidationPipeOptions);
    const internals = pipe as unknown as {
      validatorOptions: { validationError?: unknown };
      isTransformEnabled: boolean;
    };

    expect(internals.validatorOptions.validationError).toEqual({ target: false, value: false });
    expect(internals.isTransformEnabled).toBe(true);
  });

  test('expectedType is the class that is validated and wrapped', async () => {
    const pipe = new SensitiveValidationPipe({ expectedType: PasswordDto });
    const result = await pipe.transform(
      { password: VALID_PASSWORD, clientId: 'web' },
      { type: 'body', metatype: Object, data: undefined }
    );

    expect(result).toBeInstanceOf(PasswordDto);
    expect((result as PasswordDto).password).toBeInstanceOf(SensitiveString);
  });

  test('errors are stripped even when the options were loosened after construction', async () => {
    // Stands in for a subclass or a later change to the options: with them
    // loosened, class-validator attaches both, and only the strip removes them.
    const seen: ValidationError[][] = [];
    const pipe = new SensitiveValidationPipe({
      exceptionFactory: (errors: ValidationError[]) => {
        seen.push(errors);
        return new BadRequestException();
      },
    });

    (
      pipe as unknown as { validatorOptions: { validationError: unknown } }
    ).validatorOptions.validationError = { target: true, value: true };

    await expect(
      pipe.transform(
        { password: CANARY, clientId: 'web' },
        { type: 'body', metatype: PasswordDto, data: undefined }
      )
    ).rejects.toThrow(BadRequestException);

    expect(seen).toHaveLength(1);
    expect(keysOf(seen[0])).not.toContain('value');
    expect(keysOf(seen[0])).not.toContain('target');
    expect(inspect(seen[0], { depth: Infinity })).not.toContain(CANARY);
  });
});
