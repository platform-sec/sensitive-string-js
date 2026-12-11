---
'@platform-sec/sensitive-string-lite': patch
'@platform-sec/sensitive-string-core': patch
---

`equals()` refuses a comparand that is neither a string nor a sensitive value with a `TypeError`, on
every path and before either value is read. An unsealed `credential` used to compare a `Buffer` by
its bytes and answer `true` for `Buffer.from(itself)`, an unsealed `sensitive` value answered `false`
for any comparand of the wrong type, `undefined` included, and a sealed value raised.
