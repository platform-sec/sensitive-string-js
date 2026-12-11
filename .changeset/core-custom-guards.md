---
'@platform-sec/sensitive-string-lite': minor
'@platform-sec/sensitive-string-core': minor
---

Add custom guards: `defineGuard()`, the `guards` option, `guardsOf()`, `renewGuard()` and
`policyOf()`. A guard runs in one of seven gate slots whose order the library owns, after the
built-in check of its slot. A refused read reaches neither the policy nor the audit hook, and
`commit()` runs only after both. A guarded value refuses `serialize()` and the worker handoff rather
than lose the guard on the wire. The built-in refusals now extend the new `GuardRefusal` and carry a
`slot`, with their names, codes and fields unchanged.
