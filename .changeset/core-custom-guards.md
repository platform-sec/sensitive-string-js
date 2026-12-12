---
'@platform-sec/sensitive-string-lite': minor
'@platform-sec/sensitive-string-core': minor
---

Add custom guards: `defineGuard()`, `guardsOf()`, `renewGuard()` and `policyOf()` in the lite
package, and the `guards` option. A guard runs in one of seven gate slots whose order the library owns, after the
built-in check of its slot. A refused read reaches neither the policy nor the audit hook, and
`commit()` runs only after both. A value with a guard of a kind its class was not given refuses
`serialize()` and the worker handoff rather than lose the guard on the wire. The built-in refusals now extend the new `GuardRefusal` and carry a
`slot`, with their names, codes and fields unchanged.
