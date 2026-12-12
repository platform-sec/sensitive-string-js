---
'@platform-sec/sensitive-string-lite': minor
---

A class from `createSensitive()` reads no ambient context: its values are read under the context each
call passes and no other, so `withRevealContext()` reaches them only through a function that fills the context for them: the
root's `toWorkerPayload()` and `unwrapSensitiveByPath()`, and a `SensitiveString`'s `equals()` reading
one as its operand. `SensitiveString` still fills
a missing context from the ambient one in every member, and so do the root functions that take a
context. A tag from `templateFor()` takes only its configured form, with `ctx` required, and
`workerFor()` returns `fromWorkerPayload` alone, which forwards no ambient audit hook.
`Sensitive.clear()` takes the context as a required argument, like the gated members.
