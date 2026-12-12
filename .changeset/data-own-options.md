---
'@platform-sec/sensitive-string-drizzle': patch
'@platform-sec/sensitive-string-typeorm': patch
'@platform-sec/sensitive-string-prisma': patch
'@platform-sec/sensitive-string-data': patch
'@platform-sec/sensitive-string-env': patch
'@platform-sec/sensitive-string-envalid': patch
'@platform-sec/sensitive-string-kdf': patch
'@platform-sec/sensitive-string-decorators': patch
'@platform-sec/sensitive-string-zod': patch
'@platform-sec/sensitive-string-testing': patch
---

The data-layer, configuration, hashing, decorator, Zod and testing packages read their options
and specs through `ownOptions()`, so an option the caller left out stays absent after a merge of
untrusted JSON has written `{"__proto__": {...}}` somewhere in the process. Before, the option was
read from `Object.prototype`:

- an inherited `refuse: false`, `detectUnwrapped: false` or `allowCachedPlaintext` turned a
  parameter guard or a schema check off (Drizzle, Prisma, TypeORM);
- an inherited `keys` or `fields` returned a classified column or variable as plaintext;
- an inherited `tags.sink` satisfied a destination binding;
- an inherited `source`, `files` or `sensitiveDefault` loaded or defaulted secrets nobody named;
- an inherited bcrypt `rounds` or argon2 cost stored a weaker hash, and `needsRehash()` hid it;
- an inherited `value` or `customPattern` made a test's leak check pass.

Options passed as a class instance now keep their getters where these packages used to spread
them (TypeORM's `defineSchema()` defaults and `schema.column()`, `@Sensitive`). TypeORM's
`schema.spec` is the copy, envalid's validator specs have a null prototype, and
`zConditionalSensitive(null)` throws the configuration error.
