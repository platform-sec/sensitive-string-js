---
'@platform-sec/sensitive-string-lite': patch
'@platform-sec/sensitive-string-core': patch
---

`onExpire` is called as a plain function, with `this` undefined. It used to be called as a method of
the value's expiry state, so a callback written as a method could move the deadline, allow renewal
or plan one, and a later reveal of an expired value returned the plaintext with no `renew()`, no
policy check and no audit record of a renewal, even for a credential whose policy forbids renewing.
A callback that read `this` now gets `undefined`.
