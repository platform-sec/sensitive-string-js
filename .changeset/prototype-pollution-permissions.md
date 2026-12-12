---
'@platform-sec/sensitive-string-lite': patch
'@platform-sec/sensitive-string-core': patch
'@platform-sec/sensitive-string-llm': patch
---

A field on `Object.prototype` no longer loosens a check. A merge of untrusted JSON that writes
`{"__proto__": {...}}` puts a field on every object in the process, and checks that read a field
usually left out took it as stated:

- `sink`, `host` and `principal` let a reveal through a destination binding when the reveal
  context's `tags` did not state them, and `tags` did when the context had none.
- `allowMask` and `allowPartialQueries` allowed masking and partial queries for a class whose
  policy did not set them, and `allowRenewal` made a credential renewable, since the built-in
  `credential` policy does not set it either.
- `sealed: false` turned `sealByDefault` off for a value built with any options object.
- `region` and `datacenter` satisfied an environment restriction when the environment info stated
  neither, and `setEnvironmentInfo()` took an inherited field as the caller's.
- `allowUnaudited` let `fromWorkerPayload()` accept an audited payload with no hook, and a
  payload with no `context` (or a context with no `tags`) took the inherited one.
- In `@platform-sec/sensitive-string-llm`, `advisory` and `allowSendToExternal` let
  `sendToExternal()` send a value whose policy said nothing about external sinks.

Each is now read as absent when only `Object.prototype` has it. A field from anywhere else in the
prototype chain still counts, so a policy written as a class with getters reads as before.

Pollution that adds a constraint still adds it. A value's wire form is decoded with every
enumerable field counted, inherited ones included, so after such a merge `deserialize()` refuses
every payload for a field no kind owns, and an inherited `revoked` revokes. A field one of the
built-in guard kinds reads, already on `Object.prototype` when core loads, stops it from loading.
