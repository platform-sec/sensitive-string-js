---
'@platform-sec/sensitive-string-lite': minor
'@platform-sec/sensitive-string-core': minor
---

`ownOptions(options)`, from both roots: a copy of an options object holding only what its caller
set, with a null prototype. Code that reads an option its caller usually leaves out
(`options.allowInsecureTransport === true`, `options.endpoint ?? DEFAULT`) reads
`Object.prototype` when the field is absent, so after a merge of untrusted JSON wrote
`{"__proto__": {...}}` the attacker's value answers for every caller. Read through the copy, an
unset field is `undefined`. Fields from a class prototype below `Object.prototype` are kept, each
getter read once. The integrations read their options through it.
