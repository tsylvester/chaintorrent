# `BaseChainEip712DigestIntent` exact `32`-byte (`EIP712_HASH_BYTES`) digest width across `signature-port/declaration` and `concrete-signature-secp256k1/error`

- **Kind:** a proposed correction
- **Blocks:** `packages/concrete-signature-secp256k1/src/error`, `packages/concrete-signature-secp256k1/src/concrete`
- **Status:** `released`
- **Resolution:** released by owner as amended under `## What to amend` (`signature-port/declaration` and `signature-port/call` coupled `@vN` amendment + unbuilt `concrete-signature-secp256k1/src/error` module-documentation edit)

## Source

Run `90dce5b1-73f3-415c-abce-063a0b3b3230`, role `generate`, selection `packages/concrete-signature-secp256k1/src/concrete` (verbatim report):

> ## Discovery
>
> Two committed upstream module-documentation contracts conflict over the message-byte width of `SignatureMessageFormDescriptor::BaseChainEip712DigestIntent`, blocking `packages/concrete-signature-secp256k1/src/concrete/mod.rs` from satisfying both its own sibling `error` contract and `signature-port/call`'s mandatory producer and consumer contract runners:
>
> 1. **`packages/concrete-signature-secp256k1/src/declaration/mod.rs` and `packages/concrete-signature-secp256k1/src/error/mod.rs` require exact prehashed digest-width refusal on `BaseChainEip712DigestIntent`.**
>    - `Secp256k1Declaration` admits three message forms (`SECP256K1_ACCEPTED_MESSAGE_FORMS`): `ClaimVoucherNonEmptyContext` (`RequiredNonEmpty`), `BaseChainExplicitContextIntent` (`RequiredNonEmpty`), and `BaseChainEip712DigestIntent` (`EmptyExternalStandard`, `0`-byte `domain_context`, restricted exclusively to `SignatureSchemeId::Secp256k1`).
>    - `packages/concrete-signature-secp256k1/src/error/mod.rs` declares both `Secp256k1SignReason::InvalidMessageDigestLength { expected_bytes: usize, actual_bytes: usize }` and `Secp256k1VerifyReason::InvalidMessageDigestLength { expected_bytes: usize, actual_bytes: usize }` (`ValueRefusal`: *"decoded external-standard prehashed digest length disagrees with the required digest width (`CR-03`, `X33`)"*), matching `EIP712_HASH_BYTES = 32` in `packages/protocol-products/src/intent_and_voucher_forms/mod.rs` so `Base` EIP-712 `32`-byte digests are signed and verified directly via prehash ECDSA (`Base` EVM `ecrecover(bytes32 digest, uint8 v, bytes32 r, bytes32 s)`).
> 2. **`packages/signature-port/src/declaration/mod.rs` admits `1..=2_097_152`-byte payloads on `BaseChainEip712DigestIntent` and generates non-`32`-byte valid samples.**
>    - `packages/signature-port/src/declaration/mod.rs` specifies `MIN_SIGNATURE_MESSAGE_BYTES..=MAX_SIGNATURE_MESSAGE_BYTES` (`1..=2_097_152`) across all `SignatureMessageFormDescriptor` variants in `SignatureMessageProduct` (`try_new`, `decode_receipt`, `BRANCH-PUBLIC-PRODUCT-TRY-NEW-INVARIANT-REFUSAL`) with no `EIP712_HASH_BYTES` (`32`-byte) bound on `BaseChainEip712DigestIntent`.
>    - `arb_signature_message_product_for_form` generates valid-form samples covering *"minimum and interior message widths"* for every `SignatureMessageFormDescriptor` variant, producing non-`32`-byte `message_bytes` for `BaseChainEip712DigestIntent`.
> 3. **`packages/signature-port/src/call/mod.rs` requires `concrete-signature-secp256k1/concrete` to succeed on every `arb_signature_message_product_for_form` sample for every declared accepted message form.**
>    - `run_signature_producer_contract` (`BRANCH-PRODUCER-CONTRACT-OUTPUT-VIOLATION`, `BRANCH-PRODUCER-CONTRACT-ALL-CHECKS-PASS`) and `run_signature_consumer_contract` (`BRANCH-CONSUMER-CONTRACT-ACCEPTANCE-OR-REFUSAL-VIOLATION`, `BRANCH-CONSUMER-CONTRACT-ALL-CHECKS-PASS`) iterate over `params.declaration.accepted_message_forms()` (including `BaseChainEip712DigestIntent`), draw seeded samples from `arb_signature_message_product_for_form(message_form)`, invoke `call_signature` (`Sign` and `Verify`), and fail with `SignatureContractViolation::UnexpectedCallFailure` on any `Err(SignatureError)`.
>
> No implementation of `packages/concrete-signature-secp256k1/src/concrete` can simultaneously enforce `EIP712_HASH_BYTES` (`32`-byte) prehash semantics with `Secp256k1{Sign,Verify}Reason::InvalidMessageDigestLength` and pass `run_signature_producer_contract` / `run_signature_consumer_contract` over non-`32`-byte `BaseChainEip712DigestIntent` samples from `arb_signature_message_product_for_form`. Nothing was written to `packages/concrete-signature-secp256k1/src/concrete/mod.rs`.
>
> ## Impact
>
> - **`packages/signature-port/src/declaration`** (built, committed): owns `SignatureMessageFormDescriptor::BaseChainEip712DigestIntent::message_byte_bounds()`, `SignatureMessageProduct::{try_new, decode_receipt}`, `arb_signature_message_product_for_form`, and `arb_malformed_signature_message_product`. Because `BaseChainEip712DigestIntent` is restricted exclusively to `SignatureSchemeId::Secp256k1`, narrowing its `message_byte_bounds()` to `EIP712_HASH_BYTES..=EIP712_HASH_BYTES` (`32..=32`) affects no other `concrete-signature-*` package and requires no contract change to `packages/signature-port/src/call`, `packages/signature-port/src/acceptance`, or `packages/concrete-signature-secp256k1/src/declaration`.
> - **`packages/concrete-signature-secp256k1/src/error`** (built, committed): once `SignatureMessageProduct::decode_receipt` in `signature-port/declaration` enforces `EIP712_HASH_BYTES` (`32`) on `BaseChainEip712DigestIntent` before returning `SignatureMessageView`, non-`32`-byte `BaseChainEip712DigestIntent` frames fail receipt decoding via `Secp256k1SignReason::MessageReceipt(SignatureDeclarationError)` and `Secp256k1VerifyReason::MessageReceipt(SignatureDeclarationError)`, making `Secp256k1SignReason::InvalidMessageDigestLength` and `Secp256k1VerifyReason::InvalidMessageDigestLength` unreachable.
> - **`packages/concrete-signature-secp256k1/src/concrete`** (plan-only, target of this run): blocked until the upstream amendments to `signature-port/declaration` and `concrete-signature-secp256k1/error` are revised and committed.
>
> ## Proposed planning update
>
> Route to the owner queue / `correction` as a coupled amendment across two built folders (no `Cargo.toml` dependency changes and no module-documentation cross-reference additions required, because `packages/signature-port/src/declaration/mod.rs` already cross-references `[`protocol_products::intent_and_voucher_forms`]`):
>
> 1. **Amend `packages/signature-port/src/declaration/mod.rs`** (coupled with `packages/concrete-signature-secp256k1/src/error/mod.rs`):
>    - **Requirements:** increment `CR-03@v3` → `CR-03@v4` and `X33` → `X33@v2` (retaining `LC08`, `S40`).
>    - **Surface & bounds:** reuse `EIP712_HASH_BYTES` (`32`) from [`protocol_products::intent_and_voucher_forms`]; narrow `SignatureMessageFormDescriptor::BaseChainEip712DigestIntent::message_byte_bounds()` to exact `EIP712_HASH_BYTES..=EIP712_HASH_BYTES` (`32..=32`) and its `max_encoded_bytes` ceiling accordingly (keeping the other nine `SignatureMessageFormDescriptor` variants at `MIN_SIGNATURE_MESSAGE_BYTES..=MAX_SIGNATURE_MESSAGE_BYTES`).
>    - **Branch contract revisions:**
>      - `BRANCH-FORM-DESCRIPTOR-SPELLING-CODE-AND-PROJECTIONS@v2`: project `32..=32` (`EIP712_HASH_BYTES`) from `BaseChainEip712DigestIntent::message_byte_bounds()` and its tightened `max_encoded_bytes`.
>      - `BRANCH-PUBLIC-PRODUCT-TRY-NEW-INVARIANT-REFUSAL@v2`, `BRANCH-PUBLIC-PRODUCT-TRY-NEW-VALID@v2`, `BRANCH-PUBLIC-PRODUCT-DECODE-MALFORMED-OR-INVARIANT-REFUSAL@v2`, and `BRANCH-PUBLIC-PRODUCT-DECODE-VALID@v2`: enforce `form_descriptor.message_byte_bounds()` on `SignatureMessageProduct::{try_new, decode_receipt}`, refusing non-`32`-byte `BaseChainEip712DigestIntent` payloads with `SignatureDeclarationError::MessageLengthOutOfBounds { min_bytes: 32, max_bytes: 32, actual_bytes }`.
>      - `BRANCH-CONFORMANCE-ALL-CHECKS-PASS@v3`: draw exact `32`-byte digests in `arb_signature_message_product_for_form(SignatureMessageFormDescriptor::BaseChainFormDescriptor / BaseChainEip712DigestIntent)` and include non-`32`-byte payloads (`0`, `1..=31`, `33+`) in `arb_malformed_signature_message_product(SignatureMessageFormDescriptor::BaseChainEip712DigestIntent)`.
>    - Re-verify `signature-port/call` tests and `signature-port` fuzz target against the tightened `BaseChainEip712DigestIntent` form bounds during `revise`.
>
> 2. **Amend `packages/concrete-signature-secp256k1/src/error/mod.rs`** (coupled with `packages/signature-port/src/declaration/mod.rs`):
>    - **Requirements:** increment `CR-03` → `CR-03@v2` and `X33` → `X33@v2`.
>    - **Surface:** remove `Secp256k1SignReason::InvalidMessageDigestLength { expected_bytes, actual_bytes }` and `Secp256k1VerifyReason::InvalidMessageDigestLength { expected_bytes, actual_bytes }`, because `SignatureMessageProduct::decode_receipt` enforces `EIP712_HASH_BYTES` (`32`) on `BaseChainEip712DigestIntent` before returning `SignatureMessageView` and surfaces non-`32`-byte payloads through `Secp256k1SignReason::MessageReceipt(SignatureDeclarationError)` and `Secp256k1VerifyReason::MessageReceipt(SignatureDeclarationError)`.
>    - **Branch contract revisions:** increment `BRANCH-SIGN-REASON-VALUE-REFUSAL@v2`, `BRANCH-VERIFY-REASON-VALUE-REFUSAL@v2`, `BRANCH-ERROR-SOURCE-CONFINED-LEAF@v2`, and `BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE@v2` to reflect removal of the unreachable `InvalidMessageDigestLength` variants.
>
> 3. **Re-dispatch `generate` on `packages/concrete-signature-secp256k1/src/concrete`** once both coupled revisions are committed, authoring `packages/concrete-signature-secp256k1/src/concrete/mod.rs` with `BaseChainEip712DigestIntent` prehash `32`-byte signing/verification (`k256` `PrehashSigner`/`PrehashVerifier`), explicit-context `SHA-256` signing/verification for `ClaimVoucherNonEmptyContext` and `BaseChainExplicitContextIntent`, `tiny-keccak` `cSHAKE256-512` `CT-KEY-COMMIT-V1` key-commitment verification, `telemetry-capture/capture` instrumentation proofs, and `signature-port/call` producer and consumer contract runners.

## What holds up
- **The conflict is real.** `message_byte_bounds()` returns `1..=2_097_152` for every form ([descriptors_message_and_outputs.rs:217](packages/signature-port/src/declaration/descriptors_message_and_outputs.rs:217)). The generator then draws 1 to 4,096-byte payloads for the EIP-712 form too ([mock_proptest.rs:176](packages/signature-port/src/declaration/mock_proptest.rs:176)). A strict 32-byte `secp256k1` signer would fail the contract runners.
- **The fix is in the right place.** Only `secp256k1` accepts this form, and `try_new` and `decode_receipt` already enforce the form's bounds. The new maximum encoded size is 53 bytes.
- **Dropping `InvalidMessageDigestLength` is right.** `MessageReceipt` would already cover that failure.

## What to amend
1. **`signature-port/call` must change too.** The item says it needs no contract change. Its consumer runner builds a fixed 35-byte message for every accepted form, including EIP-712 ([mock_consumer_bounds.rs:48](packages/signature-port/src/call/mock_consumer_bounds.rs:48)). After narrowing, that hits an `.expect` and panics, including in the existing `secp256k1` consumer test.
2. **`concrete-signature-secp256k1/src/error` is not built.** It contains only a `mod.rs` spec, so it needs a documentation edit, with no `@v2` tags and no place in the coupled set. The coupled set should be `signature-port/declaration` and `signature-port/call`.
3. **This is not an "adopted change".** Both packages have `Requirements:` tags, so that label could send it to `amend-adopted`. It belongs with `correction`, then `validate` and `revise`.
4. **The `declaration` work list is incomplete.** It also needs:
   - **Default builder:** its payload is 43 bytes ([mock.rs:41](packages/signature-port/src/declaration/mock.rs:41)), so building a default EIP-712 message would panic. The malformed generator, the port tests and the `call` runner all use it.
   - **Malformed frames:** the context and replay cases use a 1-byte message. They need a valid 32-byte one so each case tests a single fault.
   - **Existing test:** [test_layers_and_descriptors.rs:412](packages/signature-port/src/declaration/test_layers_and_descriptors.rs:412) asserts the old bounds.
5. **There is a typo.** `SignatureMessageFormDescriptor::BaseChainFormDescriptor` doesn't exist; it should be `BaseChainEip712DigestIntent`.

For `call`, I'd add `CR-03@v2` and `BRANCH-CONSUMER-CONTRACT-ALL-CHECKS-PASS@v2`, so the walk sends it to `revise`. The runner should take its message length from `message_form.message_byte_bounds()` rather than another fixed string.
