---
'@platform-sec/sensitive-string-lite': patch
'@platform-sec/sensitive-string-core': patch
---

`hash()` and `hmac()` read a sealed value, and a protected HMAC key, as bytes they zero, instead
of as a string. The string read left a plaintext copy of a sealed value in process memory on every
digest, and its cost depended on the characters the value held: at 1024 bytes of two-byte UTF-8
characters, `hmac()` took about 6us more than for ASCII, out of about 20us. Digests are unchanged.
A string read of a sealed value (`reveal()` and the operations that need text) now also zeroes the
buffer it decoded from, which was left in freed memory beside the string.
