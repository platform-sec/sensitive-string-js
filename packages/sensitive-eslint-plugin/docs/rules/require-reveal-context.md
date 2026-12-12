# require-reveal-context

Require an audit context on `reveal()`, and on `mask()`, `hash()`, `hmac()` and
`serialize()` where types are available, from an argument or an enclosing
`withRevealContext()`; and on the `mask()`, `hash()` and `hmac()` functions
imported from the library, from an argument.

Severity in `recommended`: **warn**.

## Why

The audit hook records that a value was read. Without a context it cannot record
*who* read it or *why*, which is the part an incident review needs.

Four other methods are read the same way by the library. `mask()` returns a
partial view as a plain string and `serialize()` returns the raw value in a wire
object; `hash()` and `hmac()` keep the result wrapped but reach the value
through the same gate, charge the same reveal budget, and write the same audit
record with `operation: 'hash'` on it. A record saying a credential was read,
with nothing about who read it, is the gap this rule exists to close, whichever
method produced it.

What is not covered is the transforms, `substring` and `map` and the rest. They
audit too, and requiring a context on `token.trim()` would make the rule
unusable long before it made an audit log better.

## Examples

Incorrect:

```js
const raw = secret.reveal();
secret.reveal(undefined);
```

```ts
// Only where types are available; see below.
const lookupKey = token.hash('sha256');
const pseudonym = email.hmac('sha256', key);
const shown = card.mask({ showLast: 4 });
const payload = token.serialize();
```

Correct:

```js
const raw = secret.reveal({ name: 'payment', reason: 'charging the card' });

await withRevealContext({ name: 'handler' }, async () => {
  const raw = secret.reveal(); // context comes from AsyncLocalStorage
});
```

```ts
const lookupKey = token.hash('sha256', {}, { name: 'session-lookup' });
const pseudonym = email.hmac('sha256', key, {}, ctx);
const shown = card.mask({ showLast: 4 }, { name: 'support-screen' });
const payload = token.serialize({ name: 'transfer' });
```

The context is the argument each method actually takes it in: the first for
`reveal()` and `serialize()`, the second for `mask()`, the third for `hash()`,
the fourth for `hmac()`. An options object in the position before it is not a
context, and is reported as one missing.

## Function forms

The operations are plain functions as well as members, and for a class made
with `createSensitive()` the functions are the only way to call them: the base
class has no `hash` or `mask` member. Each takes the value first, so the context
sits one place later than in the member:

```ts
import { hash, hmac } from '@platform-sec/sensitive-string-lite/hash';
import { mask } from '@platform-sec/sensitive-string-lite/mask';

hash(apiKey, 'sha256'); // incorrect
hash(apiKey, 'sha256', {}, { name: 'session-lookup' }); // context is the fourth
hmac(email, 'sha256', key, {}, ctx); // the fifth
mask(card, { showLast: 4 }, { name: 'support-screen' }); // the third
```

A call counts when its function was imported from a module matching
`^@platform-sec/sensitive-string-(lite|core)(/|$)`, by name, under an alias
(`import { hash as digest }`), or through a namespace (`import * as hashing`,
then `hashing.hash(...)`). The import is what separates the library's `hash`
from `bcryptjs`'s or `node:crypto`'s, so no type information is needed, and a
local binding that shadows the import is not taken for it. A `require()` is
not followed.

**An enclosing `withRevealContext()` does not satisfy a function form.** The
library's functions read only the context they are passed, never the one
`AsyncLocalStorage` holds; that is filled in by `SensitiveString`'s members
alone. A function form called inside `withRevealContext()` with no context
argument writes an audit record with no context in it, so it is reported under
its own message saying so.

## What needs type information

`reveal()` is matched by its name, in every configuration. The other four are
matched only when the receiver's type can be read and its name, or the name of
a class it extends, is in `sensitiveTypes`: by default `SensitiveString` and
`Sensitive`, the base class of every value, including one of a class made with
`createSensitive()` or bound with `bindSensitive()`. `reveal` by name and
everything else by type is the whole rule in a line, the function forms above
aside.

That asymmetry is deliberate. `magician.reveal()` being reported is the standing
cost of an untyped rule, and `.reveal()` is rare enough for that to be a fair
trade. The others are not: `bcrypt` and `node:crypto` have a `hash`, every ORM
and form library has a `serialize`, `mask` belongs to half the input libraries
on npm, and a rule that reported those in a codebase would be turned off within
the hour.

In a file with no program the rule stays on and checks `reveal()` alone. It does
not report the missing type information the way `no-stringify-sensitive` does,
because it is not reduced to silence: most of its job needs no types.

The same goes for a receiver the checker knows nothing about. A value typed
`any` is not a wrapper as far as this rule can tell, so a `.hash()` on one is
not reported. That is the direction to miss in: the alternative is reporting
every `.hash()` call in a file that lost its types to one `any`.

## Options

| Option | Default |
|---|---|
| `requireReason` | `false` |
| `contextFunctions` | `withRevealContext`, `withAuditedReveals` |
| `sensitiveTypes` | `SensitiveString`, `Sensitive` |

`requireReason: true` additionally reports a context object literal with no
`reason` key. An object built elsewhere, or one carrying a spread, is left
alone: reading what it contributes means following a value rather than naming a
type, which is not what the receiver check above does, and warning on a context
that is very likely complete would train people to disable the rule. The `strict` preset sets it.

## Why this is a warning

The enclosing-context check is lexical. It sees

```js
withRevealContext(ctx, () => secret.reveal());
```

and misses a reveal in a function that is merely *called* from inside one:

```js
withRevealContext(ctx, () => readSecret());
function readSecret() {
  return secret.reveal(); // reported, though the context is present at runtime
}
```

Following that would need a call graph. The rule is therefore wrong in the
direction of a needless warning, and a warning is the honest severity for a
check with that shape.

The exception is a member call on a value of a class other than
`SensitiveString`. Only `SensitiveString`'s members read the context
`withRevealContext()` installs; the base class's take the one passed and nothing
else. So `withRevealContext(ctx, () => apiKey.reveal(undefined))` on a
`createSensitive()` value is not reported and still reveals with no context.
The function forms are not exempted this way, as described above.

`reveal` is also matched by name, so an unrelated `magician.reveal()` is
reported. That is the standing cost of a rule that reads syntax rather than
types, and the reason the other four are not matched that way.

A spread ahead of the context argument, `secret.hash(...args)`, is left alone:
which argument is the context stops being a question syntax can answer.

Receiver types are matched by name, so a project's unrelated type called
`Sensitive` with a `serialize()` method is checked as a wrapper. Drop
`Sensitive` from `sensitiveTypes` there, at the cost of missing the values of
every class made with `createSensitive()`.
