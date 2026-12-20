---
'@platform-sec/sensitive-string-core': minor
---

Core's root loads what `SensitiveString` loads and three modules more (the root, the brand check
and lite's `/derive` entry): 63 modules and about 7,000 lines of code, where it loaded 86 and 9,200.
The builders and the structure walks moved off the root to subpaths of core, named as lite's are,
and load only when imported:

| Subpath             | Names                                                                                                                                                                                          |
| ------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `/redact`           | `safeLog`, `safeStringify`, `redactInStructure`, `redactCopy`, `containsSensitive`, `sensitiveClassesIn`, `createSensitiveSerializer`, `UNREADABLE`, `SafeStringifyOptions`                    |
| `/wrap`             | `wrapSensitiveByPath`, `unwrapSensitiveByPath`, `wrapSensitiveByClassification`, `validateSensitiveFieldConfig`, `checkSensitiveFieldsWrapped`, `checkClassifiedFieldsWrapped` and their types |
| `/classification`   | `compileClassification`, `classifyField` and their types                                                                                                                                       |
| `/template`         | `st`, `sensitiveTemplate` and their types                                                                                                                                                      |
| `/worker`           | `toWorkerPayload`, `fromWorkerPayload`, `withWorkerPayload`, the seven handoff errors and their types                                                                                          |
| `/redaction-marker` | `containsRedactionMarker`, `redactionMatchers`, `MARKER_PREFIX`                                                                                                                                |
| `/reference`        | `REFERENCE_VERSION`, `carriesReferenceMarker`, `isSensitiveValueReference`, `referenceFormatVersion`, `SensitiveValueReference`                                                                |
| `/deterministic`    | `deterministicRedaction`, `createDeterministicRedactor`, `DeterministicRedactionNotAllowedError`, `DeterministicRedactorOptions`                                                               |
| `/winston`          | `sensitiveFormat` and its types                                                                                                                                                                |
| `/patterns`         | `patterns`                                                                                                                                                                                     |

This breaks an import of a moved name from the root. Each name keeps its behaviour, including the
ambient context: `unwrapSensitiveByPath` and the `/worker` functions fill a missing one
themselves, and the `/template` tags read through each value's `reveal()`, which fills it. Change the import path:
`import { safeLog } from '@platform-sec/sensitive-string-core'` becomes `import { safeLog } from
'@platform-sec/sensitive-string-core/redact'`. A project on `"module": "commonjs"` without
`exports` support finds each subpath's types through `typesVersions`.

The integrations import these names from the subpaths, and need a core with them.
