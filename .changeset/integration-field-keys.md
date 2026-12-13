---
'@platform-sec/sensitive-string-express': minor
'@platform-sec/sensitive-string-fastify': minor
---

**Breaking for code that passed `options`.** A field map's entry is read for `klass` and `label`.
Core's `SensitiveFieldConfig` also allows `options`, which these packages never passed to the wrap,
so `{ klass: 'credential', options: { ttl: 60_000 } }` typechecked and wrapped with no deadline. An
entry carrying any other key, `options` and a misplaced `ttl` included, now throws a `TypeError`
naming the key and the path: express's `sensitiveBody()` and `sensitiveHeaders()` when the
middleware is built, fastify's plugin `body` and `headers` at registration, and a route's
`config.sensitive.body` on each request to that route, as a malformed route map already was. As in
core's wrap, every string key below `Object.prototype` is checked, and a key set to `undefined` and
`constructor` are taken as absent. The fastify `sensitive` schema keyword already refused an extra
key through its meta-schema.
