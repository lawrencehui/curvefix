# P1 signatures and keys: report only

The December 2026 NSA advisory (PP-26-4956) asks for an inventory that flags
elliptic curves other than P-384 and P-521 and EdDSA. Whether 256-bit curves
are weakened is an inference some cryptographers draw from that list, not a
published result. curvefix reports these so you can plan; it never changes
them, because each change rotates keys and must reach every verifier.

| Finding | Stopgap now | Post-quantum target |
|---|---|---|
| JWT `ES256`, `EdDSA` you sign and verify | `ES384` (P-384) with a new key and JWKS | ML-DSA once your JOSE library and every verifier support it |
| Terraform `tls_private_key` `ecdsa_curve = "P256"` / `ED25519` | `P384`, created alongside, then cut over (changing these attributes forces replacement, per the provider's `RequiresReplace`) | ML-DSA when the provider supports it |
| AWS KMS `customer_master_key_spec = "ECC_NIST_P256"` (not a Route 53 DNSSEC key) | an `ECC_NIST_P384` key alongside | AWS KMS already offers `ML_DSA_44/65/87` signing keys ([AWS docs](https://docs.aws.amazon.com/kms/latest/developerguide/symm-asymm-choose-key-spec.html)); usable once every verifier accepts ML-DSA |
| cert-manager `ECDSA` `size: 256` | `size: 384` (valid sizes 256, 384, 521; applies at next renewal) | ML-DSA keys are on cert-manager's main branch behind a feature gate, not in v1.21.3; and your CA must issue ML-DSA certificates |
| SSH `ssh-ed25519` / `ecdsa-sha2-nistp256` keys | keep, and add `ssh-keygen -t mldsa44-ed25519` keys (OpenSSH 10.6+) | the hybrid key |
| CryptoKit `P256.KeyAgreement`, `Curve25519.KeyAgreement` (P0) | none: needs a protocol change | ML-KEM in CryptoKit (iOS/macOS 26) combined with the classical exchange |
| CryptoKit `P256.Signing`, `Curve25519.Signing` | P-384 | ML-DSA in CryptoKit (iOS/macOS 26) |

## External mandates: leave these alone

- Apple APNs token-based authentication: "APNs supports only the ES256
  algorithm" ([Apple](https://developer.apple.com/documentation/usernotifications/establishing-a-token-based-connection-to-apns)).
- Apple App Store Server API: "All JWTs must be signed with ES256"
  ([Apple](https://developer.apple.com/documentation/appstoreserverapi/generating-json-web-tokens-for-api-requests)).
  The same file may also verify Apple-signed JWS transactions, also ES256.
- Web Push VAPID: the signature "MUST use ECDSA on the NIST P-256 curve"
  ([RFC 8292](https://www.rfc-editor.org/rfc/rfc8292#section-2)).
- Route 53 DNSSEC: the key-signing key's KMS key "must be an asymmetric
  customer managed key with an ECC_NIST_P256 key spec"
  ([AWS](https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/dns-configuring-dnssec-cmk-requirements.html)).

The scanner marks a finding `external` when the same file mentions APNs or
VAPID/Web Push, or, for a Terraform KMS key, when the key's block names
`dnssec-route53.amazonaws.com` or an `aws_route53_key_signing_key` in the same
file references it. That is a heuristic: if an external finding is in fact your
own key, treat it as P1.
