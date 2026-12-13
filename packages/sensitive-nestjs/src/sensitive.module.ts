import {
  Inject,
  Injectable,
  Module,
  ValidationPipe,
  type DynamicModule,
  type OnApplicationBootstrap,
} from '@nestjs/common';
import { PIPES_METADATA, ROUTE_ARGS_METADATA } from '@nestjs/common/constants.js';
import { APP_PIPE, ApplicationConfig, DiscoveryModule, DiscoveryService } from '@nestjs/core';
import { ownOptions } from '@platform-sec/sensitive-string-core';
import { SensitivePipeSetupError } from './errors.js';
import { SensitiveTransformPipe } from './pipes/sensitive-transform.pipe.js';
import {
  SensitiveValidationPipe,
  type SensitiveValidationPipeOptions,
} from './pipes/sensitive-validation.pipe.js';

/** A class, as the check reads one: its name for the message, its prototype for the methods. */
interface ClassLike {
  readonly name: string;
  readonly prototype: object;
}

type AnyClass = abstract new (...args: never[]) => unknown;

/** What `SensitiveModule.forRoot()` accepts. */
export interface SensitiveModuleOptions {
  /**
   * The options of the `SensitiveValidationPipe` the module registers, which
   * are `ValidationPipe`'s less the two it fixes. Pass here what a removed
   * `new ValidationPipe({...})` was given.
   */
  validation?: SensitiveValidationPipeOptions;
}

/**
 * Registers `SensitiveValidationPipe` as the `APP_PIPE`, and refuses, when the
 * application initializes, any other pipe that would validate or wrap in the
 * wrong order around it.
 *
 * ```ts
 * @Module({
 *   imports: [SensitiveModule.forRoot({ validation: { whitelist: true } })],
 * })
 * export class AppModule {}
 * ```
 *
 * The pipe validates and then wraps every `@Sensitive` field, so the
 * application's own `ValidationPipe` goes: its options move into
 * `validation`. Left in place, through `useGlobalPipes()`, another
 * `APP_PIPE`, `@UsePipes()` or a parameter decorator, it would either
 * validate values that are wrapped already, which fails the request with a
 * 500, or validate before this pipe and hand an exception factory errors
 * nothing has scrubbed. `app.init()` throws `SensitivePipeSetupError` naming
 * each one, and so does a `SensitiveTransformPipe` registered globally.
 */
@Module({})
export class SensitiveModule {
  static forRoot(options: SensitiveModuleOptions = {}): DynamicModule {
    // Built here rather than by the injector, so an option the pipe refuses
    // throws where forRoot() is called, with that line in the stack.
    const pipe = new SensitiveValidationPipe(ownOptions(options).validation);

    return {
      module: SensitiveModule,
      imports: [DiscoveryModule],
      providers: [
        { provide: SensitiveValidationPipe, useValue: pipe },
        { provide: APP_PIPE, useExisting: SensitiveValidationPipe },
        SensitivePipeSetupCheck,
      ],
    };
  }
}

/**
 * The bootstrap check. `onApplicationBootstrap` runs inside `app.init()`
 * (which `app.listen()` calls), after the routes have been built, so the
 * global pipes it reads are the ones every route was given: `useGlobalPipes()`
 * called before `init()` is seen, and one called after it applies to no HTTP
 * route anyway.
 *
 * It reads `ApplicationConfig`, which every module can inject, and the
 * controllers and providers through `DiscoveryService`, both public API of
 * `@nestjs/core`. What it cannot see is listed in the README: a request-scoped
 * `APP_PIPE` registered through `useFactory`, whose class is not known before
 * a request builds it, and a pipe given to a microservice or WebSocket
 * gateway's own configuration.
 */
@Injectable()
class SensitivePipeSetupCheck implements OnApplicationBootstrap {
  constructor(
    @Inject(ApplicationConfig) private readonly config: ApplicationConfig,
    @Inject(DiscoveryService) private readonly discovery: DiscoveryService,
    @Inject(SensitiveValidationPipe) private readonly pipe: SensitiveValidationPipe
  ) {}

  onApplicationBootstrap(): void {
    const found: string[] = [];

    for (const other of this.config.getGlobalPipes()) {
      if (other !== this.pipe && conflictsGlobally(other)) {
        found.push(`${nameOf(other)} through useGlobalPipes() or another APP_PIPE`);
      }
    }

    for (const wrapper of this.config.getGlobalRequestPipes()) {
      if (conflictsGlobally(wrapper.metatype)) {
        found.push(`${nameOf(wrapper.metatype)} as a request-scoped APP_PIPE`);
      }
    }

    const classes = new Set<ClassLike>();

    for (const wrapper of [...this.discovery.getControllers(), ...this.discovery.getProviders()]) {
      const metatype: unknown = wrapper.metatype;

      if (typeof metatype === 'function' && metatype.prototype) {
        classes.add(metatype);
      }
    }

    for (const cls of classes) {
      found.push(...routePipesOf(cls));
    }

    if (found.length > 0) {
      throw new SensitivePipeSetupError(
        'SensitiveModule.forRoot() registers SensitiveValidationPipe, which validates and then ' +
          'wraps every @Sensitive field. These pipes would run in the wrong order around it:\n' +
          found.map((line) => `  - ${line}`).join('\n') +
          '\nRemove each of them. Options a removed ValidationPipe was given go to ' +
          'SensitiveModule.forRoot({ validation: {...} }); a SensitiveTransformPipe is not needed.'
      );
    }
  }
}

/**
 * Whether a global pipe, given as an instance or a class, conflicts with the
 * module's. Any other `ValidationPipe`, this package's included: one that
 * runs after the module's validates wrapped values, and one that runs before
 * it sends its errors to an exception factory unscrubbed. And any
 * `SensitiveTransformPipe`: before the module's, it wraps first; after it, it
 * does nothing, so the module's pipe is the place to say it can go.
 */
function conflictsGlobally(pipe: unknown): boolean {
  return isA(pipe, ValidationPipe) || isA(pipe, SensitiveTransformPipe);
}

/**
 * The `@UsePipes()` and parameter pipes of one controller or provider that
 * would validate after the module's pipe has wrapped. A `SensitiveTransformPipe`
 * there runs after the module's pipe too and finds everything wrapped, so it is
 * left alone.
 */
function routePipesOf(cls: ClassLike): string[] {
  const found: string[] = [];
  const pipesOf = (target: object): unknown[] => {
    const pipes: unknown = Reflect.getMetadata(PIPES_METADATA, target);

    return Array.isArray(pipes) ? pipes : [];
  };

  for (const pipe of pipesOf(cls)) {
    if (isA(pipe, ValidationPipe)) {
      found.push(`${nameOf(pipe)} in @UsePipes() on ${cls.name}`);
    }
  }

  for (const [method, handler] of methodsOf(cls)) {
    for (const pipe of pipesOf(handler)) {
      if (isA(pipe, ValidationPipe)) {
        found.push(`${nameOf(pipe)} in @UsePipes() on ${cls.name}.${method}()`);
      }
    }

    const args: unknown = Reflect.getMetadata(ROUTE_ARGS_METADATA, cls, method);

    for (const arg of args !== null && typeof args === 'object' ? Object.values(args) : []) {
      const pipes: unknown = (arg as { pipes?: unknown } | null)?.pipes;

      for (const pipe of Array.isArray(pipes) ? pipes : []) {
        if (isA(pipe, ValidationPipe)) {
          found.push(`${nameOf(pipe)} in a parameter decorator of ${cls.name}.${method}()`);
        }
      }
    }
  }

  return found;
}

/**
 * The methods of a class and its parents, the nearest definition of each name,
 * read from property descriptors so that no getter runs.
 */
function methodsOf(cls: ClassLike): Map<string, object> {
  const methods = new Map<string, object>();
  const shadowed = new Set<string>();

  for (
    let proto: object | null = cls.prototype;
    proto !== null && proto !== Object.prototype;
    proto = Object.getPrototypeOf(proto) as object | null
  ) {
    for (const name of Object.getOwnPropertyNames(proto)) {
      if (name === 'constructor' || shadowed.has(name)) {
        continue;
      }

      shadowed.add(name);

      const value: unknown = Object.getOwnPropertyDescriptor(proto, name)?.value;

      if (typeof value === 'function') {
        methods.set(name, value);
      }
    }
  }

  return methods;
}

/** Whether a pipe, as an instance or as a class to be instantiated, is a `base`. */
function isA(pipe: unknown, base: AnyClass): boolean {
  if (typeof pipe === 'function') {
    return pipe === base || (pipe as ClassLike).prototype instanceof base;
  }

  return pipe instanceof base;
}

function nameOf(pipe: unknown): string {
  return typeof pipe === 'function' ? (pipe as ClassLike).name : (pipe as object).constructor.name;
}
