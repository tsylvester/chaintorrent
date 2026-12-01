# `ml_dsa_65` interaction spec

## Branch contract

### `MlDsa65Adapter::try_new(params: MlDsa65AdapterConstructorParams<'a>) -> MlDsa65AdapterTryNewReturn<'a>`

- Admitted
  - Condition: any params.
  - Decision: none.
  - Dependency call: none.
  - Outcome: `Ok(MlDsa65Adapter { random_source: params.random_source })`, the adapter borrowing the source it is handed for its lifetime. `ML_DSA_65_DECLARATION` is read directly from the concrete's interface without an instance, and through `signature/lookup_signature_declaration` by consumers, so no branch reads or holds a declaration and the constructor reads no `domain` identifier.

### `MlDsa65PublicKey::try_new(params: MlDsa65PublicKeyConstructorParams) -> MlDsa65PublicKeyTryNewReturn`

- Wrong length
  - Condition: the conversion of `params.bytes` into `[u8; 1952]` fails.
  - Decision: that conversion.
  - Dependency call: none.
  - Outcome: `Err(MlDsa65PublicKeyTryNewErrorReturn::Length { expected: ML_DSA_65_PUBLIC_KEY_LENGTH, actual: params.bytes.len() })`.
- Refused by the vendor
  - Condition: the conversion succeeds and `SerDes::try_from_bytes` over the array returns `Err(message)`.
  - Decision: that result.
  - Dependency call: `try_from_bytes`, exactly once.
  - Outcome: `Err(MlDsa65PublicKeyTryNewErrorReturn::Encoding(message))`, the message unchanged. The vendor's decoding accepts every array of the scheme's length, since each packed value decodes within its range, so no input reaches this branch and it has no unit test.
- Admitted
  - Condition: `try_from_bytes` returns `Ok(key)`.
  - Decision: that result.
  - Dependency call: none.
  - Outcome: `Ok(MlDsa65PublicKey { key, bytes })` with `bytes` the converted array; `to_bytes` returns it.

### `MlDsa65Signature::try_new(params: MlDsa65SignatureConstructorParams) -> MlDsa65SignatureTryNewReturn`

- Wrong length
  - Condition: the conversion of `params.bytes` into `[u8; 3309]` fails.
  - Decision: that conversion.
  - Dependency call: none.
  - Outcome: `Err(MlDsa65SignatureTryNewErrorReturn::Length { expected: ML_DSA_65_SIGNATURE_LENGTH, actual: params.bytes.len() })`.
- Admitted
  - Condition: the conversion succeeds.
  - Decision: that conversion.
  - Dependency call: none.
  - Outcome: `Ok(MlDsa65Signature { bytes })`, the vendor deciding the validity of a signature at verification; `to_bytes` returns the stored bytes.

### `sign`

- Wrong secret key length
  - Condition: the conversion of `payload.secret_key.expose()` into `[u8; 32]` fails.
  - Decision: that conversion, before any draw.
  - Dependency call: none.
  - Outcome: `Err(SignErrorReturn::SecretKeyLength { expected: ML_DSA_65_SECRET_KEY_LENGTH, actual: payload.secret_key.expose().len() })`.
- Randomness refused
  - Condition: the conversion succeeds and `fill_bytes` over `FillBytesPayload { length: ML_DSA_65_RANDOMNESS_LENGTH }` on `self.random_source`, the borrowed source the adapter holds, returns `Err(error)`.
  - Decision: that result.
  - Dependency call: `fill_bytes`, exactly once.
  - Outcome: `Err(SignErrorReturn::MlDsa65(MlDsa65SignErrorReturn::RandomSource(error)))`, the `FillBytesErrorReturn` unchanged; the seed's array is zeroized before the return.
- Randomness of the wrong length
  - Condition: `fill_bytes` returns `Ok` and the conversion of the drawn bytes into `[u8; 32]` fails.
  - Decision: that conversion.
  - Dependency call: none.
  - Outcome: `Err(SignErrorReturn::MlDsa65(MlDsa65SignErrorReturn::RandomnessLength { expected: ML_DSA_65_RANDOMNESS_LENGTH, actual }))`; the seed's array is zeroized before the return. A source returns exactly the length requested, so no input reaches this branch and it has no unit test.
- Refused by the vendor
  - Condition: both conversions succeed and `Signer::try_sign_with_seed` over the randomness array, `payload.message`, and `ML_DSA_65_CONTEXT` on the private key `KeyGen::keygen_from_seed` derives from the seed's array returns `Err(message)`.
  - Decision: that result.
  - Dependency calls: `keygen_from_seed`, then `try_sign_with_seed`, each exactly once.
  - Outcome: `Err(SignErrorReturn::MlDsa65(MlDsa65SignErrorReturn::Fips204(message)))`, the message unchanged; both arrays are zeroized before the return. The context is shorter than the vendor's limit and a key derived from a seed is well formed, so no input reaches this branch and it has no unit test.
- Signed
  - Condition: `try_sign_with_seed` returns `Ok(bytes)`.
  - Decision: that result.
  - Dependency calls: `keygen_from_seed` over the seed's array, then `try_sign_with_seed` over the randomness array, `payload.message`, and `ML_DSA_65_CONTEXT` on the derived private key, each exactly once, then `Zeroize::zeroize` on both converted arrays.
  - Outcome: `Ok(SignSuccessReturn { signature })` with `signature` an `MlDsa65Signature` holding `bytes`, so the signature covers every byte of `payload.message` under `ML_DSA_65_CONTEXT`; both arrays are zeroized before the return.

### `is_valid_signature`

- Valid
  - Condition: `payload.public_key.key.verify(payload.message, &payload.signature.to_bytes(), ML_DSA_65_CONTEXT)` returns `true`.
  - Decision: that result.
  - Dependency call: `verify`, exactly once.
  - Outcome: `Ok(IsValidSignatureSuccessReturn { valid: true })`.
- Invalid
  - Condition: `verify` returns `false`.
  - Decision: the same result.
  - Dependency call: none.
  - Outcome: `Ok(IsValidSignatureSuccessReturn { valid: false })`; the vendor's answer is the answer the function returns.

## Ordering

- The length conversion precedes any draw and any vendor call.
- The randomness is drawn once per signature, after the seed's length is admitted and before the signing key is derived.
- The signing key is derived from the seed's array and dropped when the signing returns, its drop zeroizing it.
- Both converted arrays are zeroized on every path that produced them.
- The same seed and message yield a different signature on each call, because each call draws fresh randomness.
- No operation takes a domain, a layer, or a prehash; the message is passed to the vendor whole.

## Own entries

### `signing_then_verifying_accepts_a_signature_over_the_complete_message_and_refuses_every_other_message`

- Condition: a seed drawn through the randomness family signs a message, and the signature is verified under the public key the vendor's key generation derives from that seed.
- Outcome: `valid: true` for the signed message and `valid: false` for the message with its last byte changed, for the message with its last byte removed, for the message with a byte appended, and under the public key derived from a second drawn seed.
- Variation: messages that differ from the signed one only at the last byte, in length, and by one appended byte, and a second key, so a verification that checks a prefix or ignores the key accepts one it must refuse.
- The failure that must survive composition: a signature that verifies for bytes other than the complete bytes it was made over.

### `a_signature_the_concrete_makes_is_bound_to_the_concrete_context`

- Condition: a drawn seed signs a message and the vendor verifies the signature under the public key derived from that seed.
- Outcome: the vendor accepts the signature under `ML_DSA_65_CONTEXT` and refuses it under the empty context, and `is_valid_signature` refuses a signature the vendor made under the empty context for the same seed and message.
- Variation: the context the vendor verifies and signs under, the concrete's against the empty one, so a concrete that signs or verifies under no context accepts what it must refuse.
- The failure that must survive composition: a signature that is valid under a context other than the concrete's, which would make the context string no domain separation.

### `signing_leaves_the_borrowed_secret_key_intact`

- Condition: `sign` is called with a living `Secret<Vec<u8>>` borrowed in the payload.
- Outcome: after the call the secret's `expose()` equals the bytes it held before.
- Variation: the seed is a drawn one whose bytes are not all zero, so a zeroized secret reads differently from an intact one.
- The failure that must survive composition: the zeroization of the converted arrays reaching the caller's secret.

## Private surface

- Route: `create_random_source` into `IRandomSourceConsumer::consume_random_source`, where the consumer draws the seeds through `payload.source.fill_bytes` and builds the adapter over `&payload.source`, and inside which `MlDsa65Adapter::sign` draws each signature's randomness through `fill_bytes` on that borrowed source.
- Chain of real functions: `build_ml_dsa_65_adapter` through `MlDsa65Adapter::try_new`, then `MlDsa65Adapter::sign`, then `MlDsa65Adapter::is_valid_signature` over `MlDsa65PublicKey::try_new` and `MlDsa65Signature::try_new`, running `KeyGen::keygen_from_seed`, `Signer::try_sign_with_seed`, `Verifier::verify`, `Zeroize::zeroize`, and `Secret::expose` for real.
- Outer-edge collaborator: the randomness family's mock concrete, borrowed for the whole consume method, supplying the seeds and each signature's randomness; no source is returned or read outside that method.
- Observable result: the `valid` field of each verification, the vendor's own verdict on a signature the concrete made, and the bytes read through `expose()` of the secret key before and after signing.

## Callee dispositions

- No entry of `random/factory` or `signature/ed25519` passes through a function of this node or ends at a test of this node.
- The entries of `random/factory` concern the draws of its own concretes, which the outer-edge mock concrete stands in for inside the consume method, so no callee entry is carried or absorbed here; the entries of `signature/ed25519` concern that concrete alone.
