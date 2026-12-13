import 'reflect-metadata';
import {
  BadRequestException,
  Body,
  Catch,
  Controller,
  Get,
  Logger,
  Post,
  UsePipes,
  ValidationPipe,
  type ArgumentsHost,
  type INestApplication,
  type LoggerService,
  type PipeTransform,
  type ValidationError,
  type ValidationPipeOptions,
} from '@nestjs/common';
import { APP_FILTER, APP_PIPE, BaseExceptionFilter } from '@nestjs/core';
import { Test } from '@nestjs/testing';
import { SensitiveString } from '@platform-sec/sensitive-string-core';
import { Type } from 'class-transformer';
import { Allow, IsString, MinLength, ValidateNested } from 'class-validator';
import { appendFileSync } from 'node:fs';
import { inspect } from 'node:util';
import request from 'supertest';
import { afterEach, describe, expect, test, vi } from 'vitest';
import { SensitiveHeader } from '../decorators/sensitive-header.decorator.js';
import { Sensitive } from '../decorators/sensitive.decorator.js';
import { SensitiveTransformPipe } from '../pipes/sensitive-transform.pipe.js';
import { CANARY } from './fixtures.js';

/**
 * Every way the README's setup rules can be broken, measured over a real HTTP
 * request: the status, the response body, everything the Nest logger and the
 * console received, and what an exception filter was handed.
 *
 * Each handler logs the DTO it received through the Nest logger, the way an
 * application would, so a sensitive field that reaches the handler unwrapped
 * shows up in the captured log instead of going unnoticed.
 *
 * Measured on NestJS 12 and class-validator 0.15. NestJS 12's `ValidationPipe`
 * defaults `validationError.target` to `false`, which the "unset" rows below
 * depend on. The peer range admits NestJS 10 and 11, which this suite does not
 * run; where a major attaches the target by default, those rows leak it too.
 *
 * `SETUP_RULES_PRINT=<file>` appends every outcome to that file.
 */

/** Long enough to pass `@MinLength(30)` and still contain the canary. */
const VALID_PASSWORD = `${CANARY}_long_enough_padding`;

class PasswordDto {
  @Sensitive('credential', 'password')
  @IsString()
  @MinLength(30)
  password!: SensitiveString<'credential'>;

  @IsString()
  clientId!: string;
}

/** Rule 3 broken: `@Sensitive` and no class-validator decorator. */
class BareDto {
  @Sensitive('credential', 'refresh_token')
  refreshToken!: SensitiveString<'credential'>;

  @IsString()
  clientId!: string;
}

/** Rule 3 met with `@Allow()`, which checks nothing about the type. */
class AllowDto {
  @Sensitive('credential', 'refresh_token')
  @Allow()
  refreshToken!: SensitiveString<'credential'>;
}

/** The constraint message the README warns about. */
class DollarValueDto {
  @Sensitive('credential', 'password')
  @IsString()
  @MinLength(30, { message: 'password $value is too short' })
  password!: SensitiveString<'credential'>;
}

class InnerDto {
  @Sensitive('credential', 'card_number')
  @IsString()
  number!: SensitiveString<'credential'>;
}

/** Sensitive data only in a nested DTO, so the outer class carries no metadata. */
class NestedDto {
  @ValidateNested()
  @Type(() => InnerDto)
  card!: InnerDto;
}

/** A nested DTO without `@Type`, so class-transformer leaves it a plain object. */
class NestedNoTypeDto {
  @ValidateNested()
  card!: InnerDto;
}

/** The README's ValidationPipe options. */
function recommended(overrides: ValidationPipeOptions = {}): ValidationPipeOptions {
  return {
    transform: true,
    whitelist: true,
    validationError: { target: false, value: false },
    ...overrides,
  };
}

const handlerLog = new Logger('Handler');

@Controller('setup')
class SetupController {
  @Post('password')
  password(@Body() dto: PasswordDto) {
    handlerLog.log(dto);

    return { ok: true, wrapped: dto.password instanceof SensitiveString };
  }

  @Post('bare')
  bare(@Body() dto: BareDto) {
    handlerLog.log(dto);

    return {
      ok: true,
      present: dto.refreshToken !== undefined,
      wrapped: dto.refreshToken instanceof SensitiveString,
    };
  }

  @Post('allow')
  allow(@Body() dto: AllowDto) {
    handlerLog.log(dto);

    return { ok: true, wrapped: dto.refreshToken instanceof SensitiveString };
  }

  @Post('dollar')
  dollar(@Body() dto: DollarValueDto) {
    handlerLog.log(dto);

    return { ok: true };
  }

  @Post('nested')
  nested(@Body() dto: NestedDto) {
    handlerLog.log(dto);

    return { ok: true, wrapped: dto.card.number instanceof SensitiveString };
  }

  @Post('nested-no-type')
  nestedNoType(@Body() dto: NestedNoTypeDto) {
    handlerLog.log(dto);

    return { ok: true, wrapped: dto.card.number instanceof SensitiveString };
  }

  /** Validation declared on the route, which runs after every global pipe. */
  @Post('route-validation')
  @UsePipes(new ValidationPipe(recommended()))
  routeValidation(@Body() dto: PasswordDto) {
    handlerLog.log(dto);

    return { ok: true };
  }

  @Post('route-validation-nested')
  @UsePipes(new ValidationPipe(recommended()))
  routeValidationNested(@Body() dto: NestedDto) {
    handlerLog.log(dto);

    return { ok: true, wrapped: dto.card.number instanceof SensitiveString };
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

/**
 * Stands in for an application's logging filter. It records the exception the
 * way a filter that logs `inspect(exception)` or `JSON.stringify(exception)`
 * would, then defers to Nest's default handling, so the status and body are
 * what Nest would have sent and a 500 is still logged by the default code.
 */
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
  /** Registered under `APP_PIPE`, in this order. */
  appPipes?: PipeEntry[];
  /** Passed to `app.useGlobalPipes()`, in this order. */
  globalPipes?: PipeTransform[];
  /** Install `RecordingFilter`. Off leaves Nest's default `ExceptionsHandler`. */
  filter?: boolean;
}

interface Outcome {
  status: number;
  body: string;
  logs: string;
  filter: string;
}

let app: INestApplication | undefined;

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

const PRINT = process.env['SETUP_RULES_PRINT'];

/**
 * Boot an app for one setup, send one request, and collect every place the
 * canary could surface. A `GET` when there is no body.
 */
async function run(
  setup: Setup,
  path: string,
  body?: Record<string, unknown>,
  headers: Record<string, string> = {}
): Promise<Outcome> {
  await closeApp();

  const logger = new CaptureLogger();
  const providers: unknown[] = (setup.appPipes ?? []).map(asProvider);

  if (setup.filter !== false) {
    providers.push({ provide: APP_FILTER, useClass: RecordingFilter });
  }

  const moduleRef = await Test.createTestingModule({
    controllers: [SetupController],
    providers: providers as never[],
  }).compile();

  app = moduleRef.createNestApplication({ logger });

  if (setup.globalPipes?.length) {
    app.useGlobalPipes(...setup.globalPipes);
  }

  await app.init();

  // Anything that goes around the Nest logger to the console.
  const consoleLines: string[] = [];
  const keep = (...args: unknown[]) => {
    consoleLines.push(inspect(args, { depth: Infinity }));
  };

  for (const method of ['log', 'info', 'warn', 'error', 'debug'] as const) {
    vi.spyOn(console, method).mockImplementation(keep);
  }

  const server = app.getHttpServer() as Parameters<typeof request>[0];
  const call = body === undefined ? request(server).get(path) : request(server).post(path);

  for (const [name, value] of Object.entries(headers)) {
    void call.set(name, value);
  }

  const response = body === undefined ? await call : await call.send(body);
  const outcome: Outcome = {
    status: response.status,
    body: response.text,
    logs: [...logger.lines, ...consoleLines].join('\n'),
    filter: filterSeen.join('\n'),
  };

  if (PRINT) {
    appendFileSync(
      PRINT,
      `\n=== ${path} ${outcome.status}\n--- body\n${outcome.body}\n--- logs\n${outcome.logs}\n--- filter\n${outcome.filter}\n`
    );
  }

  return outcome;
}

/** Where the canary surfaced, as one comparable value. */
function leaks(outcome: Outcome) {
  return {
    status: outcome.status,
    body: outcome.body.includes(CANARY),
    logs: outcome.logs.includes(CANARY),
    filter: outcome.filter.includes(CANARY),
  };
}

const NO_LEAK = { body: false, logs: false, filter: false };

const validBody = { password: VALID_PASSWORD, clientId: 'web' };
const nestedBody = { card: { number: CANARY } };

const validation = () => new ValidationPipe(recommended());

/** Rule 1 met, three ways. */
const CORRECT_ORDER: [string, () => Setup][] = [
  [
    'ValidationPipe then SensitiveTransformPipe, both APP_PIPE',
    () => ({ appPipes: [validation(), SensitiveTransformPipe] }),
  ],
  [
    'ValidationPipe then SensitiveTransformPipe, both useGlobalPipes',
    () => ({ globalPipes: [validation(), new SensitiveTransformPipe()] }),
  ],
  [
    'ValidationPipe as APP_PIPE, SensitiveTransformPipe through useGlobalPipes',
    () => ({ appPipes: [validation()], globalPipes: [new SensitiveTransformPipe()] }),
  ],
];

/** Rule 1 broken, four ways. A `route` row posts to a route with its own ValidationPipe. */
const WRONG_ORDER: [string, () => Setup, 'global' | 'route'][] = [
  [
    'SensitiveTransformPipe then ValidationPipe, both APP_PIPE',
    () => ({ appPipes: [SensitiveTransformPipe, validation()] }),
    'global',
  ],
  [
    'SensitiveTransformPipe then ValidationPipe, both useGlobalPipes',
    () => ({ globalPipes: [new SensitiveTransformPipe(), validation()] }),
    'global',
  ],
  // The common shape: main.ts already has useGlobalPipes(new ValidationPipe())
  // and a module adds the transform pipe. APP_PIPE providers are applied when
  // the module compiles, before main.ts calls useGlobalPipes.
  [
    'ValidationPipe through useGlobalPipes, SensitiveTransformPipe as APP_PIPE',
    () => ({ appPipes: [SensitiveTransformPipe], globalPipes: [validation()] }),
    'global',
  ],
  [
    'SensitiveTransformPipe global, ValidationPipe on the route',
    () => ({ appPipes: [SensitiveTransformPipe] }),
    'route',
  ],
];

describe('rule 1: ValidationPipe runs before SensitiveTransformPipe', () => {
  test.each(CORRECT_ORDER)('%s: wrapped, nothing leaks', async (_name, setup) => {
    const outcome = await run(setup(), '/setup/password', validBody);

    expect(leaks(outcome)).toEqual({ status: 201, ...NO_LEAK });
    expect(JSON.parse(outcome.body)).toEqual({ ok: true, wrapped: true });
    expect(outcome.logs).toContain('[REDACTED:credential]');
  });

  test.each(CORRECT_ORDER)('%s: a nested DTO is wrapped too', async (_name, setup) => {
    const outcome = await run(setup(), '/setup/nested', nestedBody);

    expect(leaks(outcome)).toEqual({ status: 201, ...NO_LEAK });
    expect(JSON.parse(outcome.body)).toEqual({ ok: true, wrapped: true });
  });

  test.each(WRONG_ORDER)(
    '%s: a top-level sensitive field is a 500, and nothing leaks',
    async (_name, setup, where) => {
      const path = where === 'route' ? '/setup/route-validation' : '/setup/password';
      const outcome = await run(setup(), path, validBody);

      expect(leaks(outcome)).toEqual({ status: 500, ...NO_LEAK });
      expect(JSON.parse(outcome.body)).toEqual({
        statusCode: 500,
        message: 'Internal server error',
      });
      // class-transformer rebuilding the wrapped value: the message names the
      // constructor, not the pipe order, so the log does not say what to fix.
      expect(outcome.filter).toContain(
        'SensitiveString expects a string value; received undefined'
      );
      expect(outcome.logs).toContain('ExceptionsHandler');
    }
  );

  test('the same 500 under the default ExceptionsHandler logs a stack and no value', async () => {
    const outcome = await run(
      { ...WRONG_ORDER[0]![1](), filter: false },
      '/setup/password',
      validBody
    );

    expect(leaks(outcome)).toEqual({ status: 500, ...NO_LEAK });
    expect(outcome.logs).toContain('SensitiveString expects a string value');
  });

  // Not a 500: the transform pipe runs on the plain body, where the nested
  // object is not yet an InnerDto, so it wraps nothing; then ValidationPipe
  // builds and validates the DTO and the handler receives a plain string.
  test.each(WRONG_ORDER)(
    '%s: a DTO whose only sensitive field is nested gets through unwrapped, and the log leaks',
    async (_name, setup, where) => {
      const path = where === 'route' ? '/setup/route-validation-nested' : '/setup/nested';
      const outcome = await run(setup(), path, nestedBody);

      expect(leaks(outcome)).toEqual({ status: 201, body: false, logs: true, filter: false });
      expect(JSON.parse(outcome.body)).toEqual({ ok: true, wrapped: false });
    }
  );
});

/**
 * Rule 2. The default exception factory sends constraint messages only, so
 * the value and target reach the client only through a factory or filter that
 * sends the `ValidationError` objects themselves.
 *
 * name, setting, whether the value is attached, whether the target is
 */
const VALIDATION_ERROR_SETTINGS: [
  string,
  ValidationPipeOptions['validationError'],
  boolean,
  boolean,
][] = [
  ['unset', undefined, true, false],
  ['{ target: false, value: false }', { target: false, value: false }, false, false],
  ['{ target: false, value: true }', { target: false, value: true }, true, false],
  ['{ target: true, value: false }', { target: true, value: false }, false, true],
  ['{ target: true, value: true }', { target: true, value: true }, true, true],
];

/** name, body, whether the sensitive field is the one that failed */
const FAILURES: [string, Record<string, unknown>, boolean][] = [
  ['the sensitive field is too short', { password: CANARY, clientId: 'web' }, true],
  ['the sensitive field is the wrong type', { password: { x: CANARY }, clientId: 'web' }, true],
  [
    'another field fails beside a valid sensitive one',
    { password: VALID_PASSWORD, clientId: 7 },
    false,
  ],
];

const MATRIX = VALIDATION_ERROR_SETTINGS.flatMap(([name, setting, value, target]) =>
  (['default', 'verbatim'] as const).flatMap((factory) =>
    FAILURES.map(([failure, body, sensitiveFailed]) => {
      const leaksToClient = factory === 'verbatim' && ((value && sensitiveFailed) || target);

      return [
        `${name}, ${factory} factory, ${failure}`,
        setting,
        factory,
        body,
        leaksToClient,
      ] as const;
    })
  )
);

describe('rule 2: validationError settings', () => {
  test.each(MATRIX)('%s', async (_name, setting, factory, body, leaksToClient) => {
    const options: ValidationPipeOptions = { transform: true, whitelist: true };

    if (setting) {
      options.validationError = setting;
    }

    if (factory === 'verbatim') {
      options.exceptionFactory = errorsVerbatim;
    }

    const outcome = await run(
      { appPipes: [new ValidationPipe(options), SensitiveTransformPipe] },
      '/setup/password',
      body
    );

    // A 4xx is never logged by Nest, and the handler never ran. What the
    // client is sent is exactly what a filter is handed.
    expect(leaks(outcome)).toEqual({
      status: 400,
      body: leaksToClient,
      logs: false,
      filter: leaksToClient,
    });
  });

  test('$value in a constraint message leaks under the recommended settings', async () => {
    const outcome = await run(
      { appPipes: [validation(), SensitiveTransformPipe] },
      '/setup/dollar',
      { password: CANARY }
    );

    // The message template is filled from the value whatever validationError
    // says, and the default factory sends messages.
    expect(leaks(outcome)).toEqual({ status: 400, body: true, logs: false, filter: true });
  });

  test('disableErrorMessages sends nothing whatever validationError says', async () => {
    const outcome = await run(
      {
        appPipes: [
          new ValidationPipe({ transform: true, disableErrorMessages: true }),
          SensitiveTransformPipe,
        ],
      },
      '/setup/password',
      { password: CANARY, clientId: 'web' }
    );

    expect(leaks(outcome)).toEqual({ status: 400, ...NO_LEAK });
  });
});

describe('rule 3: a class-validator decorator on every @Sensitive field', () => {
  test('without one, whitelist drops the field: no leak, and the handler gets undefined', async () => {
    const outcome = await run({ appPipes: [validation(), SensitiveTransformPipe] }, '/setup/bare', {
      refreshToken: CANARY,
      clientId: 'web',
    });

    expect(leaks(outcome)).toEqual({ status: 201, ...NO_LEAK });
    expect(JSON.parse(outcome.body)).toEqual({ ok: true, present: false, wrapped: false });
  });

  test('with forbidNonWhitelisted, a 400 that names the property only', async () => {
    const outcome = await run(
      {
        appPipes: [
          new ValidationPipe(recommended({ forbidNonWhitelisted: true })),
          SensitiveTransformPipe,
        ],
      },
      '/setup/bare',
      { refreshToken: CANARY, clientId: 'web' }
    );

    expect(leaks(outcome)).toEqual({ status: 400, ...NO_LEAK });
    expect(JSON.parse(outcome.body)).toMatchObject({
      message: ['property refreshToken should not exist'],
    });
  });

  test('with forbidNonWhitelisted and a verbatim factory, the value leaks unless rule 2 is met', async () => {
    const outcome = await run(
      {
        appPipes: [
          new ValidationPipe({
            transform: true,
            whitelist: true,
            forbidNonWhitelisted: true,
            exceptionFactory: errorsVerbatim,
          }),
          SensitiveTransformPipe,
        ],
      },
      '/setup/bare',
      { refreshToken: CANARY, clientId: 'web' }
    );

    expect(leaks(outcome)).toEqual({ status: 400, body: true, logs: false, filter: true });
  });

  test('without whitelist, a string is still wrapped', async () => {
    const outcome = await run(
      {
        appPipes: [new ValidationPipe(recommended({ whitelist: false })), SensitiveTransformPipe],
      },
      '/setup/bare',
      { refreshToken: CANARY, clientId: 'web' }
    );

    expect(leaks(outcome)).toEqual({ status: 201, ...NO_LEAK });
    expect(JSON.parse(outcome.body)).toEqual({ ok: true, present: true, wrapped: true });
  });

  // Each of these reached the handler as a plain value or structure holding
  // the secret before the pipe refused non-strings, and the handler's log line
  // leaked it.
  const PAN = 4111111111111111;

  test.each([
    ['@Allow() and an object', '/setup/allow', { refreshToken: { x: CANARY } }, recommended()],
    [
      '@Allow() and an array holding an object',
      '/setup/allow',
      { refreshToken: [{ x: CANARY }] },
      recommended(),
    ],
    ['@Allow() and a number', '/setup/allow', { refreshToken: PAN }, recommended()],
    [
      'no validator, no whitelist, and an object',
      '/setup/bare',
      { refreshToken: { x: CANARY }, clientId: 'web' },
      recommended({ whitelist: false }),
    ],
  ])('%s is a 400 that names the field and not the value', async (_name, path, body, options) => {
    const outcome = await run(
      { appPipes: [new ValidationPipe(options), SensitiveTransformPipe] },
      path,
      body
    );

    expect(leaks(outcome)).toEqual({ status: 400, ...NO_LEAK });
    expect(JSON.parse(outcome.body)).toEqual({
      statusCode: 400,
      error: 'Bad Request',
      message: ['refreshToken must be a string or an array of strings'],
    });
    expect(`${outcome.body}\n${outcome.logs}\n${outcome.filter}`).not.toContain(String(PAN));
  });

  test('with no ValidationPipe at all, an object in a sensitive field is a 400 too', async () => {
    const outcome = await run({ appPipes: [SensitiveTransformPipe] }, '/setup/password', {
      password: { x: CANARY },
      clientId: 'web',
    });

    expect(leaks(outcome)).toEqual({ status: 400, ...NO_LEAK });
  });
});

describe('nested DTOs need transform: true and @Type', () => {
  test('with no ValidationPipe, a nested sensitive field reaches the handler unwrapped', async () => {
    const outcome = await run({ appPipes: [SensitiveTransformPipe] }, '/setup/nested', nestedBody);

    expect(leaks(outcome)).toEqual({ status: 201, body: false, logs: true, filter: false });
  });

  test('with transform: false, the same', async () => {
    const outcome = await run(
      {
        appPipes: [new ValidationPipe(recommended({ transform: false })), SensitiveTransformPipe],
      },
      '/setup/nested',
      nestedBody
    );

    expect(leaks(outcome)).toEqual({ status: 201, body: false, logs: true, filter: false });
  });

  test('without @Type, whitelist strips the nested object, so nothing leaks', async () => {
    const outcome = await run(
      { appPipes: [validation(), SensitiveTransformPipe] },
      '/setup/nested-no-type',
      nestedBody
    );

    expect(leaks(outcome)).toEqual({ status: 201, ...NO_LEAK });
  });

  test('without @Type and without whitelist, it reaches the handler unwrapped', async () => {
    const outcome = await run(
      {
        appPipes: [new ValidationPipe(recommended({ whitelist: false })), SensitiveTransformPipe],
      },
      '/setup/nested-no-type',
      nestedBody
    );

    expect(leaks(outcome)).toEqual({ status: 201, body: false, logs: true, filter: false });
  });
});

describe('parameter decorators and validateCustomDecorators', () => {
  test('off, as the README says: the header is wrapped', async () => {
    const outcome = await run(
      { appPipes: [validation(), SensitiveTransformPipe] },
      '/setup/header',
      undefined,
      { 'x-api-key': CANARY }
    );

    expect(leaks(outcome)).toEqual({ status: 200, ...NO_LEAK });
    expect(JSON.parse(outcome.body)).toEqual({ ok: true, wrapped: true });
  });

  test('on, with a non-nullable parameter type: a 500, and nothing leaks', async () => {
    const outcome = await run(
      {
        appPipes: [
          new ValidationPipe(recommended({ validateCustomDecorators: true })),
          SensitiveTransformPipe,
        ],
      },
      '/setup/header',
      undefined,
      { 'x-api-key': CANARY }
    );

    expect(leaks(outcome)).toEqual({ status: 500, ...NO_LEAK });
    expect(outcome.filter).toContain('SensitiveString expects a string value');
  });
});
