---
'@platform-sec/sensitive-string-testing': patch
---

`expectNotLeaked()` and `findRawValue()` no longer report a target clean when the walk stopped
early. The walk visits at most 200,000 values so a pathological target cannot hang a suite, and a
leak past that point passed. It now throws `LeakScanIncompleteError`, exported from the root,
unless the value was found before the walk stopped, which is then reported as a leak.
