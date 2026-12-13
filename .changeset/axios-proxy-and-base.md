---
'@platform-sec/sensitive-string-axios': patch
---

The `host` and `proxy` tags now name where axios actually sends the request.

- A proxy, `httpAgent` or `httpsAgent` set on the instance (`axios.create({ proxy })`) was
  ignored, so a value bound to the target host was revealed and sent through a proxy it was not
  bound to. An instance with `proxy: false` and a proxy in the environment was wrongly refused.
  The instance defaults are now merged as axios merges them.
- With `allowAbsoluteUrls: false`, axios joins every URL onto `baseURL`, but the tag named the
  absolute URL's host, and a relative URL was sent to a doubled path. The URL is now resolved as
  axios resolves it and sent as resolved.
