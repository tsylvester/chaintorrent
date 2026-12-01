# `secp256k1` interaction spec

## Branch contract

### `Secp256k1Adapter::try_new(params: Secp256k1AdapterConstructorParams) -> Secp256k1AdapterTryNewReturn`

- Admitted
  - Condition: any params.
  - Decision: none.
  - Dependency call: none.
  - Outcome: `Ok(Secp256k1Adapter)`, the fieldless adapter. `SECP256K1_DECLARATION` is read directly from the concrete's interface without an instance, and through `signature/lookup_signature_declaration` by consumers, so no branch reads or holds a declaration.

### `Secp256k1PublicKey::try_new(params: Secp256k1PublicKeyConstructorParams) -> Secp256k1PublicKeyTryNewReturn`

- Wrong length
  - Condition: `params.bytes.len()` differs from `SECP256K1_PUBLIC_KEY_LENGTH`, decided by the conversion of `params.bytes` into `[u8; 33]` failing.
  - Decision: that conversion.
  - Dependency call: none.
  - Outcome: `Err(Secp256k1PublicKeyTryNewErrorReturn::Length { expected: SECP256K1_PUBLIC_KEY_LENGTH, actual: params.bytes.len() })`, so the 65-byte uncompressed encoding is refused here.
- Not a curve point
  - Condition: the conversion succeeds and `VerifyingKey::from_sec1_bytes` over the bytes returns `Err(error)`.
  - Decision: that result.
  - Dependency call: `VerifyingKey::from_sec1_bytes`, exactly once.
  - Outcome: `Err(Secp256k1PublicKeyTryNewErrorReturn::Point(error))`, the error unchanged.
- Admitted
  - Condition: `from_sec1_bytes` returns `Ok(key)`.
  - Decision: that result.
  - Dependency call: none.
  - Outcome: `Ok(Secp256k1PublicKey { key, bytes })` with `bytes` the converted array; `to_bytes` returns it.

### `Secp256k1Signature::try_new(params: Secp256k1SignatureConstructorParams) -> Secp256k1SignatureTryNewReturn`

- Wrong length
  - Condition: `params.bytes.len()` differs from `SECP256K1_SIGNATURE_LENGTH`, decided by the conversion of `params.bytes` into `[u8; 65]` failing.
  - Decision: that conversion.
  - Dependency call: none.
  - Outcome: `Err(Secp256k1SignatureTryNewErrorReturn::Length { expected: SECP256K1_SIGNATURE_LENGTH, actual: params.bytes.len() })`.
- Refused by the vendor
  - Condition: the conversion succeeds and `Signature::from_raw_array` over the array returns `Err(error)`.
  - Decision: that result.
  - Dependency call: `Signature::from_raw_array`, exactly once.
  - Outcome: `Err(Secp256k1SignatureTryNewErrorReturn::Signature(error))`, the error unchanged.
- Admitted
  - Condition: `from_raw_array` returns `Ok(signature)`.
  - Decision: that result.
  - Dependency call: none.
  - Outcome: `Ok(Secp256k1Signature { signature })`; `to_bytes` returns `signature.as_bytes()`.

### `sign`

- Wrong secret key length
  - Condition: `payload.secret_key.expose().len()` differs from `SECP256K1_SECRET_KEY_LENGTH`, decided before any vendor call since the vendor's constructor pads a short input.
  - Decision: that comparison, before any vendor call.
  - Dependency call: none.
  - Outcome: `Err(SignErrorReturn::SecretKeyLength { expected: SECP256K1_SECRET_KEY_LENGTH, actual: payload.secret_key.expose().len() })`.
- Wrong message length
  - Condition: the secret key's length is right and the conversion of `payload.message` into `[u8; 32]` fails.
  - Decision: that conversion, before any vendor call.
  - Dependency call: none.
  - Outcome: `Err(SignErrorReturn::MessageLength { expected: SECP256K1_MESSAGE_LENGTH, actual: payload.message.len() })`.
- Invalid secret key
  - Condition: both lengths are right and the borrowed big-endian secret slice, read in place through `payload.secret_key.expose()` and never copied into an array, is all zero or is not below `SECP256K1_GROUP_ORDER`.
  - Decision: that comparison, before any vendor call.
  - Dependency call: none.
  - Outcome: `Err(SignErrorReturn::SecretKeyInvalid)`.
- Key constructor refused
  - Condition: the secret is a scalar in range and `PrivateKeySigner::from_slice` over the borrowed slice returns `Err(error)`.
  - Decision: that result.
  - Dependency call: `PrivateKeySigner::from_slice`, exactly once.
  - Outcome: `Err(SignErrorReturn::Secp256k1(Secp256k1SignErrorReturn::PrivateKeySigner(error)))`, the vendor error unchanged; the concrete's own range check admits every scalar the vendor accepts, so no input reaches this branch and it has no unit or integration entry.
- Signing refused
  - Condition: the signer is built and `SignerSync::sign_hash_sync` over the message as a `B256` returns `Err(error)`.
  - Decision: that result.
  - Dependency call: `sign_hash_sync`, exactly once.
  - Outcome: `Err(SignErrorReturn::Secp256k1(Secp256k1SignErrorReturn::SignerSync(error)))`, the vendor error unchanged; a well-formed secret key and digest always produce a signature, so no input reaches this branch and it has no unit or integration entry.
- Signed
  - Condition: `sign_hash_sync` returns `Ok(signature)`.
  - Decision: that result.
  - Dependency calls: `PrivateKeySigner::from_slice` over the borrowed slice, then `SignerSync::sign_hash_sync` over the message as a `B256`, each exactly once.
  - Outcome: `Ok(SignSuccessReturn { signature })` with `signature` a `Secp256k1Signature` holding it, whose `s` is in the low half of the group order and whose recovery byte is 27 or 28.

### `is_valid_signature`

- Message not 32 bytes
  - Condition: the conversion of `payload.message` into `[u8; 32]` fails.
  - Decision: that conversion, before any vendor call.
  - Dependency call: none.
  - Outcome: `Ok(IsValidSignatureSuccessReturn { valid: false })`.
- High `s`
  - Condition: the conversion succeeds and `payload.signature.signature.normalize_s()` returns `Some`.
  - Decision: that result.
  - Dependency call: `Signature::normalize_s`, exactly once.
  - Outcome: `Ok(IsValidSignatureSuccessReturn { valid: false })`.
- No key recovered
  - Condition: `normalize_s()` returns `None` and `recover_from_prehash` over the message as a `B256` returns `Err`.
  - Decision: that result.
  - Dependency call: `recover_from_prehash`, exactly once.
  - Outcome: `Ok(IsValidSignatureSuccessReturn { valid: false })`; the vendor's refusal is the answer and is not carried.
- Key compared
  - Condition: `recover_from_prehash` returns `Ok(key)`.
  - Decision: the comparison `key == payload.public_key.key`.
  - Dependency call: none.
  - Outcome: `Ok(IsValidSignatureSuccessReturn { valid: true })` when `key` equals `payload.public_key.key` and `Ok(IsValidSignatureSuccessReturn { valid: false })` otherwise.

## Ordering

- The secret-length check, then the message-length check, then the secret's range comparison against `SECP256K1_GROUP_ORDER`, each decided before any vendor call.
- The secret key's bytes are read in place and never copied by this concrete.
- The same secret key and digest always yield the same signature.
- No operation takes a domain, a layer, or a prefix; the 32 bytes are passed to the vendor whole.

## Own entries

### `signing_then_verifying_accepts_the_signed_digest_and_refuses_every_other_digest`

- Condition: a secret key drawn through the randomness family signs a 32-byte digest and the signature is verified under the public key built from that secret key's compressed point.
- Outcome: `valid: true` for the signed digest and `valid: false` for the digest with its last byte changed, for the digest with its first byte changed, for a 31-byte prefix of it, and under the compressed public key of a second drawn secret key.
- Variation: digests that differ from the signed one only at the first byte, at the last byte, and in length, and a second key, so a verification that ignores part of the digest or of the key accepts one it must refuse.
- The failure that must survive composition: a signature that verifies for a digest other than the one it was made over.

### `a_signature_the_concrete_makes_recovers_the_signing_public_key`

- Condition: a drawn secret key signs a digest and the signature's 65 bytes are read back through `Secp256k1Signature::try_new`.
- Outcome: the key `Signature::recover_from_prehash` returns over the digest equals the key `PrivateKeySigner::credential` holds for that secret key, and the signature's `s` is in the low half.
- Variation: two distinct drawn secret keys, so a recovery byte that is always the same parity fails for one of them.
- The failure that must survive composition: a signature whose recovery byte does not name the signer, which the declared recovery support promises.

### `the_high_s_twin_of_a_valid_signature_is_refused`

- Condition: the signature a drawn secret key made is replaced by its twin, `s` replaced by the group order minus `s` and the recovery byte flipped.
- Outcome: the twin recovers the signing key and `is_valid_signature` returns `valid: false` for it while returning `valid: true` for the original.
- Variation: the original against its twin over the same key and digest, so a verification that checks recovery alone accepts the twin.
- The failure that must survive composition: a malleated signature accepted as the signer's.

### `signing_leaves_the_borrowed_secret_key_intact`

- Condition: `sign` is called with a living `Secret<Vec<u8>>` borrowed in the payload.
- Outcome: after the call the secret's `expose()` equals the bytes it held before.
- Variation: the secret key is a drawn key whose bytes are not all zero.
- The failure that must survive composition: the vendor's key handling reaching the caller's secret.

## Private surface

- Chain of real functions: `build_secp256k1_adapter` through `Secp256k1Adapter::try_new`, then `Secp256k1Adapter::sign`, then `Secp256k1Adapter::is_valid_signature` over `Secp256k1PublicKey::try_new` and `Secp256k1Signature::try_new`, running `PrivateKeySigner`, `SignerSync::sign_hash_sync`, `Signature::recover_from_prehash`, and `Signature::normalize_s` for real.
- Outer-edge collaborator: the randomness family's mock concrete, which `create_random_source` hands through `ConsumeRandomSourcePayload<K> { source }` to `IRandomSourceConsumer::consume_random_source`, whose method calls `payload.source.fill_bytes` to draw the secret keys; the source is used only inside that method.
- Observable result: the `valid` field of each verification, the recovered key and `s` of a signature, and the bytes read through `expose()` of the secret key before and after signing.

## Callee dispositions

- The entries of `random/factory` and `random/os` concern the randomness family's own concrete draws, which the outer-edge mock replaces, so no callee entry is carried or absorbed here.
- No entry of `domain` or `signature/ed25519` passes through a function of this node or ends at a test of this node; the `signature/ed25519` entries concern that concrete alone.
