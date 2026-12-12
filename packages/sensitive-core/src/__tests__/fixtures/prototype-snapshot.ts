/**
 * A record of the built-in prototypes, for the property suites' "no prototype
 * pollution" invariant.
 *
 * Every own key of each prototype, string and symbol alike, with its
 * descriptor's value or accessors by identity and its flags, plus the
 * prototype's own prototype and extensibility. Two snapshots are equal only
 * when nothing was added, removed, redefined or reparented, which is what a
 * `__proto__` or `constructor.prototype` write through a walk would do.
 */

const PROTOTYPES: readonly (readonly [string, object])[] = [
  ['Object.prototype', Object.prototype],
  ['Array.prototype', Array.prototype],
  ['Function.prototype', Function.prototype],
  ['String.prototype', String.prototype],
  ['Number.prototype', Number.prototype],
  ['Boolean.prototype', Boolean.prototype],
  ['Symbol.prototype', Symbol.prototype],
  ['BigInt.prototype', BigInt.prototype],
  ['Map.prototype', Map.prototype],
  ['Set.prototype', Set.prototype],
  ['WeakMap.prototype', WeakMap.prototype],
  ['WeakSet.prototype', WeakSet.prototype],
  ['Date.prototype', Date.prototype],
  ['RegExp.prototype', RegExp.prototype],
  ['Error.prototype', Error.prototype],
  ['Promise.prototype', Promise.prototype],
  ['Object', Object],
  ['Array', Array],
];

export type PrototypeSnapshot = ReadonlyMap<string, string>;

/** One line per key, by identity, so a changed value or accessor differs. */
function describeObject(target: object, ids: Map<unknown, number>): string {
  const id = (value: unknown): string => {
    if (value === null || (typeof value !== 'object' && typeof value !== 'function')) {
      return typeof value === 'symbol' ? value.toString() : JSON.stringify(String(value));
    }
    let known = ids.get(value);
    if (known === undefined) {
      known = ids.size;
      ids.set(value, known);
    }
    return `#${known}`;
  };
  const lines = Reflect.ownKeys(target).map((key) => {
    const descriptor = Reflect.getOwnPropertyDescriptor(target, key)!;
    return [
      String(key),
      'value' in descriptor
        ? id(descriptor.value)
        : `get=${id(descriptor.get)} set=${id(descriptor.set)}`,
      descriptor.enumerable ? 'e' : '-',
      descriptor.configurable ? 'c' : '-',
      descriptor.writable ? 'w' : '-',
    ].join(' ');
  });
  lines.push(`proto=${id(Object.getPrototypeOf(target))}`, `ext=${Object.isExtensible(target)}`);
  return lines.join('\n');
}

const identities = new Map<unknown, number>();

export function snapshotPrototypes(): PrototypeSnapshot {
  return new Map(PROTOTYPES.map(([name, target]) => [name, describeObject(target, identities)]));
}

/** The names of the prototypes that differ between two snapshots. */
export function changedPrototypes(before: PrototypeSnapshot, after: PrototypeSnapshot): string[] {
  return [...before.keys()].filter((name) => before.get(name) !== after.get(name));
}
