---
'@platform-sec/sensitive-string-scrub': patch
---

`expectNoCanary()` from `/testing` no longer prints the canary in its failure message. Before, it
replaced only the first copy in the window around a sighting, so a second copy close by was
printed whole, or cut in half at the window's edge. An encoded copy beside the raw one (base64,
base64url, hex, percent encoding) was printed too, and a Map key holding the canary appeared in
the path. The window and the path now replace each of those forms.
