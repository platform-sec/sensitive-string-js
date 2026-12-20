---
'@platform-sec/sensitive-string-data': minor
'@platform-sec/sensitive-string-drizzle': minor
'@platform-sec/sensitive-string-env': minor
'@platform-sec/sensitive-string-express': minor
'@platform-sec/sensitive-string-fastify': minor
'@platform-sec/sensitive-string-http': minor
'@platform-sec/sensitive-string-llm': minor
'@platform-sec/sensitive-string-nestjs': minor
'@platform-sec/sensitive-string-scrub': minor
'@platform-sec/sensitive-string-secrets': minor
'@platform-sec/sensitive-string-sops': minor
'@platform-sec/sensitive-string-typeorm': minor
'@platform-sec/sensitive-string-zod': minor
---

Imports the names core's root no longer exports from the core subpaths that hold them, each package
from the ones it uses (`/redact`, `/wrap`, `/classification`, `/template`, `/redaction-marker` or
`/reference`). Needs core 0.8.0.
