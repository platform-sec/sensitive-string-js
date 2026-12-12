---
'@platform-sec/sensitive-string-lite': patch
'@platform-sec/sensitive-string-core': patch
---

Four more reads take only what the caller set, so a field that a merge of untrusted JSON wrote onto
`Object.prototype` is read as absent:

- `createChildContext()` no longer gives the child the inherited `tags` of an ambient context
  that has none. Before, a polluted `tags.sink` or `tags.host` satisfied a value's destination
  binding under any such context.
- `sensitiveTemplate()` and `templateFor()` no longer reveal interpolations under an inherited
  `ctx` or name the result with an inherited `label`.
- A classification spec no longer takes an inherited `fields`, `rules` or `fallback`. Before, an
  inherited `fields` entry classed a credential `'plain'`.
- `deriveKeyedToken()` no longer takes an inherited `length` or `domain`.
