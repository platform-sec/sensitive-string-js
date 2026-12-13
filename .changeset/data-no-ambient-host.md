---
'@platform-sec/sensitive-string-data': patch
'@platform-sec/sensitive-string-prisma': patch
---

A column write no longer inherits the ambient context's `host` or `proxy` tag. Before, a write
inside a scope tagged for an HTTP host (`host: 'api.partner.example'`) revealed a value bound to
that host into the database, because the child context merged the ambient tags. A data-layer
reveal now states no host and no proxy unless the caller's own `tags` give one. This applies to
Drizzle, TypeORM and Prisma.
