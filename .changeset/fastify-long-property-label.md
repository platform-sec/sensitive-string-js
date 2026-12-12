---
'@platform-sec/sensitive-string-fastify': patch
---

A body property whose name is longer than 256 characters, the most a label may be, is wrapped
without a label instead of failing the request with a 500. Under `additionalProperties` the client
chooses the name.
