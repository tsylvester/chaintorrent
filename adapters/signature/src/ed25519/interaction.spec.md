# `ed25519` interaction spec

## Branch contract

### `Ed25519Adapter::try_new(params: Ed25519AdapterConstructorParams) -> Ed25519AdapterTryNewReturn`

- Admitted
  - Condition: any params.
  - Decision: none.
  - Dependency call: none.
  - Outcome: `Ok(Ed25519Adapter)`, the fieldless adapter. `ED25519_DECLARATION` is read directly from the concrete's interface without an instance, and through `signature/lookup_signature_declaration` by consumers, so no branch reads or holds a declaration.

### `Ed25519PublicKey::try_new(params: Ed25519PublicKeyConstructorParams) -> Ed25519PublicKeyTryNewReturn`

- Wrong length
  - Condition: `params.bytes.len()` differs from `ED25519_PUBLIC_KEY_LENGTH`, decided by the conversion of `params.bytes` into `[u8; 32]` failing.
  - Decision: that conversion.
  - Dependency call: none.
  - Outcome: `Err(Ed25519PublicKeyTryNewErrorReturn::Length { expected: ED25519_PUBLIC_KEY_LENGTH, actual: params.bytes.len() })`.
- Not a curve point
  - Condition: the conversion succeeds and `VerifyingKey::from_bytes` over the array returns `Err(error)`.
  - Decision: that result.
  - Dependency call: `VerifyingKey::from_bytes`, exactly once.
  - Outcome: `Err(Ed25519PublicKeyTryNewErrorReturn::Point(error))`, the error unchanged.
- Admitted
  - Condition: the conversion succeeds and `VerifyingKey::from_bytes` returns `Ok(key)`.
  - Decision: that result.
  - Dependency call: none.
  - Outcome: `Ok(Ed25519PublicKey { key })`; `to_bytes` returns `key.to_bytes()`.

### `Ed25519Signature::try_new(params: Ed25519SignatureConstructorParams) -> Ed25519SignatureTryNewReturn`

- Wrong length
  - Condition: `params.bytes.len()` differs from `ED25519_SIGNATURE_LENGTH`, decided by the conversion of `params.bytes` into `[u8; 64]` failing.
  - Decision: that conversion.
  - Dependency call: none.
  - Outcome: `Err(Ed25519SignatureTryNewErrorReturn::Length { expected: ED25519_SIGNATURE_LENGTH, actual: params.bytes.len() })`.
- Admitted
  - Condition: the conversion succeeds.
  - Decision: that conversion.
  - Dependency call: none.
  - Outcome: `Ok(Ed25519Signature { bytes })`; `to_bytes` returns the stored bytes.

### `sign`

- Wrong secret key length
  - Condition: the conversion of `payload.secret_key.expose()` into `[u8; 32]` fails.
  - Decision: that conversion, before any signing.
  - Dependency call: none.
  - Outcome: `Err(SignErrorReturn::SecretKeyLength { expected: ED25519_SECRET_KEY_LENGTH, actual: payload.secret_key.expose().len() })`.
- Signed
  - Condition: the conversion succeeds.
  - Decision: `SigningKey::from_bytes` over the converted array.
  - Dependency calls: `SigningKey::from_bytes` over the converted array, then `Signer::sign` over `payload.message` exactly once, then `Zeroize::zeroize` on the converted array.
  - Outcome: `Ok(SignSuccessReturn { signature })` with `signature` an `Ed25519Signature` holding `ed25519_dalek::Signature::to_bytes` of the signature, so the signature covers every byte of `payload.message`.

### `is_valid_signature`

- Valid
  - Condition: `payload.public_key.key.verify_strict(payload.message, &ed25519_dalek::Signature::from_bytes(&payload.signature.to_bytes()))` returns `Ok(())`.
  - Decision: that result.
  - Dependency call: `verify_strict`, exactly once.
  - Outcome: `Ok(IsValidSignatureSuccessReturn { valid: true })`.
- Invalid
  - Condition: `verify_strict` returns `Err`.
  - Decision: the same result.
  - Dependency call: none.
  - Outcome: `Ok(IsValidSignatureSuccessReturn { valid: false })`; the vendor's refusal is the answer the function returns and is not carried; the public key is already a curve point, so the point's validity is decided by `Ed25519PublicKey::try_new` alone.

## Ordering

- The length conversion precedes any signing.
- The secret key's array is zeroized after the signature is produced.
- The same secret key and message always yield the same signature.
- No operation takes a domain, a layer, or a prehash; the message is passed to the vendor whole.

## Own entries

### `signing_then_verifying_accepts_a_signature_over_the_complete_message_and_refuses_every_other_message`

- Condition: a secret key drawn through the randomness family signs a message, and the signature is verified under the public key derived from that secret key.
- Outcome: `valid: true` for the signed message and `valid: false` for the message with its last byte changed, for the message with its last byte removed, and for the message with a byte appended.
- Variation: the public key of a second drawn secret key, under which the same signature is `valid: false`, and messages that differ from the signed one only at the last byte, in length, and by one appended byte, so a verification that checks a prefix or a prehash accepts one it must refuse.
- The failure that must survive composition: a signature that verifies for bytes other than the complete bytes it was made over.

### `signing_leaves_the_borrowed_secret_key_intact`

- Condition: `sign` is called with a living `Secret<Vec<u8>>` borrowed in the payload.
- Outcome: after the call the secret's `expose()` equals the bytes it held before.
- Variation: the secret key is a drawn key whose bytes are not all zero, so a zeroized secret reads differently from an intact one.
- The failure that must survive composition: the zeroization of the converted array reaching the caller's secret.

## Private surface

- Chain of real functions: `build_ed25519_adapter` through `Ed25519Adapter::try_new`, then `Ed25519Adapter::sign`, then `Ed25519Adapter::is_valid_signature` over `Ed25519PublicKey::try_new` and `Ed25519Signature::try_new`, running `ed25519_dalek::SigningKey`, `ed25519_dalek::VerifyingKey`, `Zeroize::zeroize`, and `Secret::expose` for real.
- Outer-edge collaborator: the randomness family's mock concrete, which `create_random_source` hands through `ConsumeRandomSourcePayload<K> { source }` to `IRandomSourceConsumer::consume_random_source`, whose method calls `fill_bytes` to draw the secret keys; no source is returned or read outside that method.
- Observable result: the `valid` field of each verification and the bytes read through `expose()` of the secret key before and after signing.

## Callee dispositions

- The entries of `random/factory` and `random/os` concern the randomness family's own concrete draws, which the outer-edge mock concrete stands in for, so no callee entry is carried or absorbed here.
- No entry of `domain` passes through a function of this node or ends at a test of this node.
