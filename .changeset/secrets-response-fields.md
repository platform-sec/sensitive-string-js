---
'@platform-sec/sensitive-string-secrets': minor
'@platform-sec/sensitive-string-aws-secrets': patch
'@platform-sec/sensitive-string-azure-keyvault': patch
'@platform-sec/sensitive-string-gcp-secrets': patch
'@platform-sec/sensitive-string-oci-vault': patch
'@platform-sec/sensitive-string-infisical': patch
'@platform-sec/sensitive-string-vault': patch
'@platform-sec/sensitive-string-k8s': patch
---

The secret sources read the provider response fields that choose or loosen what they return as
absent when only `Object.prototype` has them. These are fields that are legitimately missing at
times. Before, a merge of untrusted JSON that wrote `{"__proto__": {...}}` anywhere in the process
supplied the missing field for every response:

- an AWS secret stored as binary was returned as a polluted `SecretString`, wrapped as the
  credential;
- an empty Kubernetes Secret gained a polluted `data` map;
- Vault, Infisical, GCP, OCI and Key Vault took a polluted value or secret map when the response
  had none;
- a polluted `renewable` or `lease_duration` loosened a Vault lease, and a polluted
  `nanos` or `seconds` moved a GCP deadline later.

`responseField(target, key)` is exported from sensitive-secrets for a custom source to read its
responses the same way. A field on a class prototype below `Object.prototype` still counts, so a
protobuf message or SDK model reads as before. An OCI response with no secret bundle, and a Vault
response whose `wrap_info` is `null`, now throw `SecretPayloadError` instead of a `TypeError`.
