---
'@platform-sec/sensitive-string-secrets': patch
'@platform-sec/sensitive-string-doppler': patch
'@platform-sec/sensitive-string-infisical': patch
'@platform-sec/sensitive-string-vault': patch
'@platform-sec/sensitive-string-aws-secrets': patch
'@platform-sec/sensitive-string-azure-keyvault': patch
'@platform-sec/sensitive-string-gcp-secrets': patch
'@platform-sec/sensitive-string-oci-vault': patch
'@platform-sec/sensitive-string-k8s': patch
'@platform-sec/sensitive-string-sops': patch
---

The secret sources read their options, references and classification specs through `ownOptions()`,
so an option the caller left out stays absent after a merge of untrusted JSON has written
`{"__proto__": {...}}` somewhere in the process. Before, the option was read from
`Object.prototype`:

- an inherited `endpoint` sent the source's token to another host (Doppler, Infisical, Vault);
- an inherited `binary` or `env.PATH` ran another program with `SOPS_AGE_KEY` set;
- an inherited `fallback`, `fields` or `rules` left a secret field plain;
- an inherited `allowRenewal`, `staleOnError` or `lifetime` kept a secret past its expiry;
- an inherited `version`, `namespace`, `project` or `vaultId` read a different secret.

`normalizeRef()` now returns a null-prototype object, so a custom provider that calls
`ref.hasOwnProperty()` on it should use `Object.hasOwn()`. An unknown Kubernetes secret type now
throws a `TypeError` naming the type.

Responses from a provider's SDK or API are still read as they arrive.
