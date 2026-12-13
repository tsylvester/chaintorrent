//! Explicit-nonce signed intent and dual-signed claim-voucher boundary product forms over [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`canonical_codec::field_frame`], [`canonical_codec::evm_abi`], [`crate::deployment_identity`], [`crate::merkle_commitment`], and [`crate::key_commitment`].
//!
//! This shared-product folder sits in `protocol-products` with zero process-boundary dependencies and zero vendor cryptographic, RPC, or wallet runtime dependencies, owning the explicit-`IntentNonce` (`LC-13`, `X33`) signed-intent and explicit-`VoucherNonce` (`PC-03`, `X33`) `CT-CLAIM-VOUCHER-V1` claim-voucher boundary types exchanged across `chain-forms-port`, `chain-port`, `wallet-port`, `submission-port`, `publisher-proof-port`, `claim-verifier-port`, `idempotency-store-port`, `identity-stage-port`, `delivery-stage-port`, `publish-stage-port`, `claim-stage-port`, and composition-root packages.
//! Because replaying or duplicating a signed account intent or claim-verifier attestation voucher breaks single-nonce spend semantics (`X33`), both `SignedIntentProduct` and `ClaimVoucherProduct` are move-only (`!Clone`, `!Copy`) single-use boundary products pairing a closed bounded form descriptor with a private canonical `32`-byte-word EVM ABI encoding produced via `EvmAbiCodec` from [`canonical_codec::evm_abi`] over `FieldFrameSchema` and `FieldFrame` from [`canonical_codec::field_frame`] and held inside a private custody-protected `SingleUseWrapper` from [`boundary_wrappers::single_use_wrapper`] over `SecretWrapper` from [`boundary_wrappers::secret_wrapper`].
//! Each product is constructed in production exclusively through its form encoder (`try_new`), is inspected without consumption exclusively through its borrow-decoding receipt-decoder conformance check (`decode_receipt`), exposes unsigned canonical transcript frames (`X33`, excluding signature bytes so re-signing or hybrid signature mauling never alters replay or deduplication keys), supports encrypted in-flight `idempotency-store-port` custody and single-commit consumption with pre-effect move recovery, and supports domain-separated `NIST SP 800-185` `KMAC256` fingerprinting without exposing private canonical bytes.
//!
//! Requirements:
//! - `LC-13`
//! - `PC-03`
//! - `X33`
//! - `XA-01`
//!
//! Architectural surface and owned types:
//! - Domain-separation, signature-width, payload-bound, and encoded-frame ceiling constants (reusing `BYTES64_IDENTIFIER_BYTES` (`64`), `EVM_PRINCIPAL_ID_BYTES` (`20`), and `MAX_PRODUCT_DIGEST_CONTEXT_BYTES` (`32_768`) from [`crate::deployment_identity`] and `ML_DSA_87_SIGNATURE_BYTES` (`4_627`) from [`crate::key_commitment`]):
//!   - Domain and signing-context tags: `SIGNED_INTENT_DOMAIN_TAG` (`b"CT-SIGNED-INTENT-V1"`), `CLAIM_VOUCHER_SCHEMA_TAG` (`b"CT-CLAIM-VOUCHER-V1"`), `CLAIM_VOUCHER_MLDSA87_SIGNING_CONTEXT` (`b"chaintorrent.claim-voucher.v1"`), and `INTENT_AND_VOUCHER_KEYED_DIGEST_CUSTOMIZATION` (`b"chaintorrent.intent-and-voucher.digest.v1"`).
//!   - Intent digest and call-payload bounds: `EIP712_HASH_BYTES` (`32`), `MIN_INTENT_CALL_PAYLOAD_BYTES` (`1`), and `MAX_INTENT_CALL_PAYLOAD_BYTES` (`1_572_864`).
//!   - Per-scheme signature byte bounds (projected via standalone `const fn signature_byte_bounds_for_scheme(scheme_id: SignatureSchemeId) -> ByteLengthBounds` matching `SignatureByteBoundsForSchemeFn` (`fn(SignatureSchemeId) -> ByteLengthBounds`)): `ML_DSA_65_SIGNATURE_BYTES` (`3_309`), `ED25519_SIGNATURE_BYTES` (`64`), `MIN_SECP256K1_SIGNATURE_BYTES` (`64`), `MAX_SECP256K1_SIGNATURE_BYTES` (`65`), `MIN_ECDSA_P256_SIGNATURE_BYTES` (`64`), `MAX_ECDSA_P256_SIGNATURE_BYTES` (`72`), `MIN_ECDSA_P384_SIGNATURE_BYTES` (`96`), `MAX_ECDSA_P384_SIGNATURE_BYTES` (`104`), `MIN_CLASSICAL_SIGNATURE_BYTES` (`64`), `MAX_CLASSICAL_SIGNATURE_BYTES` (`104`), `MIN_COMPOSITE_MLDSA87_P384_SIGNATURE_BYTES` (`4_723`), `MAX_COMPOSITE_MLDSA87_P384_SIGNATURE_BYTES` (`4_731`), `MIN_COMPOSITE_MLDSA65_P384_SIGNATURE_BYTES` (`3_405`), `MAX_COMPOSITE_MLDSA65_P384_SIGNATURE_BYTES` (`3_413`), `MIN_SIGNATURE_BYTES` (`64`), and `MAX_SIGNATURE_BYTES` (`4_731`).
//!   - Canonical `EvmAbiCodec` frame ceilings: `MAX_EVM_SIGNED_INTENT_ENCODED_BYTES` (`1_578_080`), `MAX_PQ_SIGNED_INTENT_ENCODED_BYTES` (`1_578_048`), `MAX_UNSIGNED_INTENT_FRAME_ENCODED_BYTES` (`1_573_440`), `MAX_BASE_DUAL_CLAIM_VOUCHER_ENCODED_BYTES` (`5_632`), `PQ_CLAIM_VOUCHER_ENCODED_BYTES` (`5_344`), and `MAX_UNSIGNED_CLAIM_VOUCHER_PREIMAGE_ENCODED_BYTES` (`704`).
//! - Closed domain, intent-action, and publisher-proof-class identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`), each exposing `ALL`, total lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str)` (`TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8`, and boundary wire-code admission `try_from_wire_code(wire_code: u8)` (`TryFrom<u8>`) returning its named `*AdmissionReturn` alias (`Result<<Identifier>, IntentAndVoucherFormsError>`):
//!   - `IntentAndVoucherDomain` (`IntentAndVoucherDomainAdmissionReturn`; `Domain`, `IntentAction`, `ClaimProofClass`, `SignedIntentForm`, `ClaimVoucherForm`, wire codes `1_u8..=5_u8`) typing unknown-spelling and unknown-wire-code refusals without holding closed-set names as text.
//!   - `IntentActionKind` (`IntentActionKindAdmissionReturn`; `BindHandshakeKey`, `RotatePqKeyCommitment`, `AdmitDevice`, `RescopeDevice`, `RevokeDevice`, `RegisterEnvelopeKeys`, `RequestGrants`, `WithdrawGrantRequests`, `Grant`, `Mint`, `Lock`, `Deliver`, `WithdrawLapsedLock`, `Replace`, `RegisterAsset`, `RegisterDeployment`, `AddSidecar`, `RegisterParameterSet`, `RetireParameterSet`, `RegisterEscrow`, `ClaimEscrow`, `TransferAuthority`, `RotateSourceKey`, `RevokeSourceKey`, `RotateVerifierKey`, `RevokeVerifierKey`, spellings `"bind_handshake_key"` through `"revoke_verifier_key"`, wire codes `1_u8..=26_u8`, plus `const fn requires_control_branch(self) -> bool` returning `true` for control-branch account mutations `BindHandshakeKey`, `RotatePqKeyCommitment`, `AdmitDevice`, `RescopeDevice`, and `RevokeDevice` per `LC-13`).
//!   - `ClaimProofClassIdentifier` (`ClaimProofClassIdentifierAdmissionReturn`; `Provenance`, `MaintainerOauth`, spellings `"provenance"`, `"maintainer_oauth"`, wire codes `1_u8`, `2_u8`, plus `const fn strength_rank(self) -> u8` ordering `Provenance` (`2_u8`) strictly above `MaintainerOauth` (`1_u8`) per `PC-03`).
//! - Validated explicit replay-keying value objects (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) enforcing signature-byte-independent replay keying (`X33`) over `ReplayKeyingModeIdentifier` from [`crate::key_commitment`]:
//!   - `IntentNonce` (private `counter: u64`, constructed exclusively via `IntentNonce::try_new(params: IntentNonceConstructorParams) -> IntentNonceTryNewReturn` over `IntentNonceConstructorParams { pub replay_mode: ReplayKeyingModeIdentifier, pub counter: u64 }` requiring `ReplayKeyingModeIdentifier::IntentCounter`, exposing `const fn counter(self) -> u64`, `const fn replay_mode(self) -> ReplayKeyingModeIdentifier`, and `checked_next(self) -> IntentNonceTryNewReturn` refusing `u64::MAX` wraparound).
//!   - `VoucherNonce` (private `nonce: u64`, constructed exclusively via `VoucherNonce::try_new(params: VoucherNonceConstructorParams) -> VoucherNonceTryNewReturn` over `VoucherNonceConstructorParams { pub replay_mode: ReplayKeyingModeIdentifier, pub nonce: u64 }` requiring `ReplayKeyingModeIdentifier::VoucherIdentifier` and `nonce >= 1`, exposing `const fn nonce(self) -> u64` and `const fn replay_mode(self) -> ReplayKeyingModeIdentifier`).
//! - Closed bounded form descriptors (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`), each exposing `ALL`, `const fn name(self) -> &'static str`, `try_from_name(name: &str)` (`TryFrom<&str>`), `const fn wire_code(self) -> u8`, `try_from_wire_code(wire_code: u8)` (`TryFrom<u8>`), `const fn principal_form(self) -> PrincipalIdFormDescriptor` over [`crate::deployment_identity`], and `schema(self) -> IntentVoucherFormSchemaReturn` (`Result<FieldFrameSchema, IntentAndVoucherFormsError>`) over [`canonical_codec::field_frame`]:
//!   - `SignedIntentFormDescriptor` (`SignedIntentFormDescriptorAdmissionReturn`; `EvmEip712`, `PqNativeMlDsa87`, spellings `"signed_intent_evm_eip712"` and `"signed_intent_pq_native_ml_dsa_87"`, wire codes `1_u8` and `2_u8`):
//!     - `EvmEip712` schema: `[Uint64, Bytes20, Bytes20, Uint8, Uint64, Uint64, Bytes32, Bytes32, Bytes(MIN_INTENT_CALL_PAYLOAD_BYTES..=MAX_INTENT_CALL_PAYLOAD_BYTES), Uint16, Bytes64, Bytes(MIN_SIGNATURE_BYTES..=MAX_SIGNATURE_BYTES)]` with `max_encoded_bytes: MAX_EVM_SIGNED_INTENT_ENCODED_BYTES` (`PrincipalIdFormDescriptor::EvmBytes20`).
//!     - `PqNativeMlDsa87` schema: `[Uint64, Bytes64, Bytes64, Uint8, Uint64, Uint64, Bytes64, Bytes(MIN_INTENT_CALL_PAYLOAD_BYTES..=MAX_INTENT_CALL_PAYLOAD_BYTES), Uint16, Bytes64, Bytes(ML_DSA_87_SIGNATURE_BYTES..=ML_DSA_87_SIGNATURE_BYTES)]` with `max_encoded_bytes: MAX_PQ_SIGNED_INTENT_ENCODED_BYTES` (`PrincipalIdFormDescriptor::ProtocolBytes64`).
//!   - `ClaimVoucherFormDescriptor` (`ClaimVoucherFormDescriptorAdmissionReturn`; `BaseDualSigned`, `PqPureMlDsa87`, spellings `"claim_voucher_base_dual_signed"` and `"claim_voucher_pq_pure_ml_dsa_87"`, wire codes `1_u8` and `2_u8`):
//!     - `BaseDualSigned` schema: `[Uint64, Bytes20, Uint64, Bytes64, Bytes20, Bytes64, Bytes64, Uint8, Bytes64, Uint64, Uint64, Uint16, Bytes64, Bytes(ML_DSA_87_SIGNATURE_BYTES..=ML_DSA_87_SIGNATURE_BYTES), Bytes64, Uint16, Bytes64, Bytes(MIN_CLASSICAL_SIGNATURE_BYTES..=MAX_CLASSICAL_SIGNATURE_BYTES)]` with `max_encoded_bytes: MAX_BASE_DUAL_CLAIM_VOUCHER_ENCODED_BYTES` (`PrincipalIdFormDescriptor::EvmBytes20`).
//!     - `PqPureMlDsa87` schema: `[Uint64, Bytes64, Uint64, Bytes64, Bytes64, Bytes64, Bytes64, Uint8, Bytes64, Uint64, Uint64, Uint16, Bytes64, Bytes(ML_DSA_87_SIGNATURE_BYTES..=ML_DSA_87_SIGNATURE_BYTES)]` with `max_encoded_bytes: PQ_CLAIM_VOUCHER_ENCODED_BYTES` (`PrincipalIdFormDescriptor::ProtocolBytes64`).
//! - Typed views (`Clone`, `Debug`, `PartialEq`, `Eq`) exposing exact form-declared properties and signature-byte-independent unsigned preimage framing (`X33`):
//!   - `EvmSignedIntentView { pub chain_id: u64, pub target_contract: [u8; EVM_PRINCIPAL_ID_BYTES], pub acting_identity: [u8; EVM_PRINCIPAL_ID_BYTES], pub action_kind: IntentActionKind, pub intent_nonce: IntentNonce, pub expires_at_unix_seconds: u64, pub eip712_domain_separator: [u8; EIP712_HASH_BYTES], pub eip712_struct_hash: [u8; EIP712_HASH_BYTES], pub call_payload: Vec<u8>, pub signer_scheme: SignatureSchemeId, pub signer_key_commitment: [u8; BYTES64_IDENTIFIER_BYTES], pub signature_bytes: Vec<u8> }`.
//!   - `PqSignedIntentView { pub chain_id: u64, pub target_contract: [u8; BYTES64_IDENTIFIER_BYTES], pub acting_identity: [u8; BYTES64_IDENTIFIER_BYTES], pub action_kind: IntentActionKind, pub intent_nonce: IntentNonce, pub expires_at_unix_seconds: u64, pub unsigned_intent_digest: [u8; BYTES64_IDENTIFIER_BYTES], pub call_payload: Vec<u8>, pub signer_scheme: SignatureSchemeId, pub signer_key_commitment: [u8; BYTES64_IDENTIFIER_BYTES], pub signature_bytes: Vec<u8> }`.
//!   - `SignedIntentView { EvmEip712(EvmSignedIntentView), PqNativeMlDsa87(PqSignedIntentView) }` exposing `const fn form_descriptor(&self) -> SignedIntentFormDescriptor`, `const fn intent_nonce(&self) -> IntentNonce`, and `encode_unsigned_frame(&self) -> UnsignedFrameEncodeReturn` (`Result<Vec<u8>, IntentAndVoucherFormsError>`, framing `SIGNED_INTENT_DOMAIN_TAG`, `form_descriptor.wire_code()`, and the unsigned call and `IntentNonce` fields via `EvmAbiCodec` while excluding signer and signature bytes per `X33`).
//!   - `BaseDualSignedClaimVoucherView { pub chain_id: u64, pub registry_contract: [u8; EVM_PRINCIPAL_ID_BYTES], pub voucher_nonce: VoucherNonce, pub verifier_key_id: [u8; BYTES64_IDENTIFIER_BYTES], pub claimant_identity: [u8; EVM_PRINCIPAL_ID_BYTES], pub claimant_pq_commitment: [u8; BYTES64_IDENTIFIER_BYTES], pub claimant_param_set_digest: [u8; BYTES64_IDENTIFIER_BYTES], pub proof_class: ClaimProofClassIdentifier, pub claim_set_root: MerkleRoot, pub issued_at_unix_seconds: u64, pub expires_at_unix_seconds: u64, pub pq_verifier_scheme: SignatureSchemeId, pub pq_verifier_key_commitment: [u8; BYTES64_IDENTIFIER_BYTES], pub mldsa87_signature: Vec<u8>, pub classical_verifier_key_id: [u8; BYTES64_IDENTIFIER_BYTES], pub classical_verifier_scheme: SignatureSchemeId, pub classical_verifier_key_commitment: [u8; BYTES64_IDENTIFIER_BYTES], pub classical_signature: Vec<u8> }`.
//!   - `PqClaimVoucherView { pub chain_id: u64, pub registry_contract: [u8; BYTES64_IDENTIFIER_BYTES], pub voucher_nonce: VoucherNonce, pub verifier_key_id: [u8; BYTES64_IDENTIFIER_BYTES], pub claimant_identity: [u8; BYTES64_IDENTIFIER_BYTES], pub claimant_pq_commitment: [u8; BYTES64_IDENTIFIER_BYTES], pub claimant_param_set_digest: [u8; BYTES64_IDENTIFIER_BYTES], pub proof_class: ClaimProofClassIdentifier, pub claim_set_root: MerkleRoot, pub issued_at_unix_seconds: u64, pub expires_at_unix_seconds: u64, pub pq_verifier_scheme: SignatureSchemeId, pub pq_verifier_key_commitment: [u8; BYTES64_IDENTIFIER_BYTES], pub mldsa87_signature: Vec<u8> }`.
//!   - `ClaimVoucherView { BaseDualSigned(BaseDualSignedClaimVoucherView), PqPureMlDsa87(PqClaimVoucherView) }` exposing `const fn form_descriptor(&self) -> ClaimVoucherFormDescriptor`, `const fn voucher_nonce(&self) -> VoucherNonce`, `const fn verifier_key_id(&self) -> [u8; BYTES64_IDENTIFIER_BYTES]`, and `encode_unsigned_voucher_preimage(&self) -> UnsignedFrameEncodeReturn` (framing `CLAIM_VOUCHER_SCHEMA_TAG`, `form_descriptor.wire_code()`, and the 11 unsigned `CT-CLAIM-VOUCHER-V1` payload fields via `EvmAbiCodec` while excluding `pq_verifier_scheme`, `pq_verifier_key_commitment`, `mldsa87_signature`, `classical_verifier_key_id`, `classical_verifier_scheme`, `classical_verifier_key_commitment`, and `classical_signature` per `PC-03` and `X33`).
//! - Move-only single-use boundary product wrappers (omitting `Clone` and `Copy`, never reference-shared via `Arc` or `Rc`, `Send + Sync + 'static`), each keeping `form_descriptor` and custody-protected `custody: SingleUseWrapper` in private fields, rendering only form-descriptor metadata in `Debug` and `Display`, and zeroizing inner buffers on drop:
//!   - Shared wrapper operations: form encoder `try_new`, descriptor reader `form_descriptor`, non-consuming borrow-only receipt-decoder conformance check `decode_receipt`, encrypted-store custody borrow `expose_for_custody` returning `IntentVoucherCustodyBytesReturn<'a>` (`Result<&'a [u8], IntentAndVoucherFormsError>` on `SignedIntentProduct::expose_for_custody` and `ClaimVoucherProduct::expose_for_custody`), single-commit transition `commit` with pre-effect move recovery, and `KMAC256` fingerprinter `keyed_digest(&self, params: IntentVoucherKeyedDigestParams<'_>) -> IntentVoucherKeyedDigestReturn` (`Result<KeyedDigest, IntentAndVoucherFormsError>` over `IntentVoucherKeyedDigestParams<'a> { pub digest_key: &'a [u8], pub context: &'a [u8] }`).
//!   - `SignedIntentProduct` (`SignedIntentConstructorParams { pub form_descriptor: SignedIntentFormDescriptor, pub view: SignedIntentView }`, `SignedIntentReceiptParams { pub accepted_form: SignedIntentFormDescriptor }`, `SignedIntentProductTryNewReturn`, `SignedIntentProductDecodeReceiptReturn`, `SignedIntentCommitReturn`, `SignedIntentCommitError` carrying `reason: IntentAndVoucherFormsError` and `unconsumed: SignedIntentProduct` with `into_unconsumed(self) -> SignedIntentProduct`), wrapping canonical `EvmAbiCodec` bytes under `SingleUseFormDescriptor::Unscoped { secret_form: SecretFormDescriptor::IdentitySigningKey { declared_byte_length } }`.
//!   - `ClaimVoucherProduct` (`ClaimVoucherConstructorParams { pub form_descriptor: ClaimVoucherFormDescriptor, pub view: ClaimVoucherView }`, `ClaimVoucherReceiptParams { pub accepted_form: ClaimVoucherFormDescriptor }`, `ClaimVoucherProductTryNewReturn`, `ClaimVoucherProductDecodeReceiptReturn`, `ClaimVoucherCommitReturn`, `ClaimVoucherCommitError` carrying `reason: IntentAndVoucherFormsError` and `unconsumed: ClaimVoucherProduct` with `into_unconsumed(self) -> ClaimVoucherProduct`), wrapping canonical `EvmAbiCodec` bytes under `SingleUseFormDescriptor::Unscoped { secret_form: SecretFormDescriptor::PostQuantumAnchorKey { declared_byte_length } }`.
//! - Uniquely owned thread-safe error `IntentAndVoucherFormsError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw secret bytes):
//!   - Callee-error, boundary-identifier, digest, and explicit-nonce variants: `CanonicalCodec(CanonicalCodecError)`, `SecretWrapper(SecretWrapperError)`, `SingleUseWrapper(SingleUseWrapperError)`, `DeploymentIdentity(DeploymentIdentityError)`, `MerkleCommitment(MerkleCommitmentError)`, `KeyCommitment(KeyCommitmentError)`, `UnknownIdentifierName { domain: IntentAndVoucherDomain, unrecognized_name: String }`, `UnknownU8WireCode { domain: IntentAndVoucherDomain, wire_code: u8 }`, `DigestContextExceedsMaximum { actual_bytes: usize, max_bytes: usize }`, `InvalidIntentReplayKeyingMode { actual_mode: ReplayKeyingModeIdentifier }`, `IntentNonceOverflow`, `InvalidVoucherReplayKeyingMode { actual_mode: ReplayKeyingModeIdentifier }`, `ZeroVoucherNonce`, and `NonCanonicalReencoding`.
//!   - Signed-intent conformance variants: `SignedIntentFormMismatch { expected_form: SignedIntentFormDescriptor, actual_form: SignedIntentFormDescriptor }`, `ZeroChainId`, `ZeroIntentExpiry`, `ZeroEip712DomainSeparator`, `ZeroEip712StructHash`, `ZeroUnsignedIntentDigest`, `IntentCallPayloadLengthOutOfBounds { min_bytes: usize, max_bytes: usize, actual_bytes: usize }`, `NonMlDsa87PqIntentSigner { actual_scheme: SignatureSchemeId }`, `ZeroSignerKeyCommitment`, `SignatureLengthOutOfBounds { scheme_id: SignatureSchemeId, min_bytes: usize, max_bytes: usize, actual_bytes: usize }`, and `ZeroSignatureBytes { scheme_id: SignatureSchemeId }`.
//!   - Claim-voucher conformance variants: `ClaimVoucherFormMismatch { expected_form: ClaimVoucherFormDescriptor, actual_form: ClaimVoucherFormDescriptor }`, `ZeroVerifierKeyId`, `ClaimantMatchesRegistryContract`, `NonCtMerkle512ClaimSetRoot { actual_scheme_id: CommitmentSchemeId }`, `InvalidVoucherValidityWindow { issued_at_unix_seconds: u64, expires_at_unix_seconds: u64 }`, `NonMlDsa87VoucherAttestor { actual_scheme: SignatureSchemeId }`, `ZeroVoucherVerifierKeyCommitment`, `NonClassicalDualVoucherScheme { actual_scheme: SignatureSchemeId }`, `ZeroClassicalVerifierKeyId`, and `DuplicateDualVoucherKeyCommitment`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Constant-time `subtle::ConstantTimeEq`, `PartialEq`, and `Eq` on `SignedIntentProduct` and `ClaimVoucherProduct`, plus `PartialEq` and `Eq` on `SignedIntentCommitError` and `ClaimVoucherCommitError`.
//!   - Function mock `mock_signature_byte_bounds_for_scheme` (`SignatureByteBoundsForSchemeFn`) for standalone `signature_byte_bounds_for_scheme`.
//!   - Owned-object `<Type>Overrides` and `build_<type>` builders for `IntentNonceConstructorParams` + `build_intent_nonce`, `VoucherNonceConstructorParams` + `build_voucher_nonce`, `EvmSignedIntentView`, `PqSignedIntentView`, `BaseDualSignedClaimVoucherView`, `PqClaimVoucherView`, `SignedIntentConstructorParams` + `build_signed_intent_product`, `SignedIntentReceiptParams`, `SignedIntentCommitError` (`SignedIntentCommitErrorOverrides`, `build_signed_intent_commit_error`), `ClaimVoucherConstructorParams` + `build_claim_voucher_product`, `ClaimVoucherReceiptParams`, `ClaimVoucherCommitError` (`ClaimVoucherCommitErrorOverrides`, `build_claim_voucher_commit_error`), and handed-borrow `IntentVoucherKeyedDigestParams` (taking `digest_key` and `context` ahead of `IntentVoucherKeyedDigestParamsOverrides`).
//!   - Named `proptest` strategy return aliases (`SignedIntentProductStrategy = BoxedStrategy<SignedIntentProduct>`, `ClaimVoucherProductStrategy = BoxedStrategy<ClaimVoucherProduct>`), package-private `proptest` sample structs and strategy aliases (`DistinctBytes20Pair*`, `DistinctBytes64Pair*`, `VoucherValidityWindow*`, and `ClassicalSchemeSignature*`), and multi-sample seeded valid-form builders covering every closed `*FormDescriptor` variant, boundary extreme, and seeded interior range (`arb_signed_intent_product_for_form`, `arb_signed_intent_product`, `arb_claim_voucher_product_for_form`, `arb_claim_voucher_product`).
//!   - Shrinking malformed-encoding generators (`arb_malformed_signed_intent_product`, `arb_malformed_claim_voucher_product`) composing `arb_malformed_evm_abi_bytes` from [`canonical_codec::evm_abi`] with domain-invariant corruptions wrapped under valid form descriptors.
//!   - Reusable four-slot form conformance runner `run_intent_and_voucher_form_conformance(deps: &IntentVoucherConformanceDeps, params: IntentVoucherConformanceParams, payload: IntentVoucherConformancePayload) -> IntentVoucherConformanceReturn` (`Result<IntentVoucherConformanceSuccessReturn, IntentVoucherConformanceError>`, `IntentVoucherConformanceFn`), function mock `mock_run_intent_and_voucher_form_conformance`, and `<Type>Overrides` plus `build_<type>` builders for all conformance structs:
//!     - Persisted regression sample and check types: `MalformedSignedIntentSample` (`form_descriptor`, `raw_encoding`), `MalformedClaimVoucherSample` (`form_descriptor`, `raw_encoding`), cloneable `IntentVoucherProductSample` (`ValidSignedIntent(Box<SignedIntentView>)`, `MalformedSignedIntent(MalformedSignedIntentSample)`, `ValidClaimVoucher(Box<ClaimVoucherView>)`, `MalformedClaimVoucher(MalformedClaimVoucherSample)`), closed `IntentVoucherConformanceCheck` (`SignedIntentValidRoundTrip`, `SignedIntentUnsignedFrameInvariance`, `SignedIntentMalformedRefusal`, `ClaimVoucherValidRoundTrip`, `ClaimVoucherUnsignedPreimageInvariance`, `ClaimVoucherMalformedRefusal`, exposing `ALL` and `name`), and `IntentVoucherRegressionCase` (`check`, `sample`).
//!     - Conformance slot, success, and error types: `IntentVoucherConformanceDeps`, `IntentVoucherConformanceParams` (`proptest_cases`, `seed`), `IntentVoucherConformancePayload` (`regression_cases`), `IntentVoucherConformanceSuccessReturn` (`cases_verified`), and `IntentVoucherConformanceError` (`ValidSampleDecodeFailed`, `NonDeterministicReencode`, `UnsignedTranscriptMutatedBySignature`, `MalformedSampleAccepted`).
//!
//! Branches (`IntentAndVoucherDomain::name`, `IntentActionKind::name`, `IntentActionKind::requires_control_branch`, `ClaimProofClassIdentifier::name`, `ClaimProofClassIdentifier::strength_rank`, `IntentAndVoucherDomain::wire_code`, `IntentActionKind::wire_code`, `ClaimProofClassIdentifier::wire_code`):
//! - `BRANCH-IDENTIFIER-SPELLING-CODE-AND-POLICY`: Condition: any closed variant of `IntentAndVoucherDomain`, `IntentActionKind`, or `ClaimProofClassIdentifier` is queried via `name(self)`, `wire_code(self)`, `requires_control_branch(self)`, or `strength_rank(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct static lowercase snake-case `&'static str` spelling, nonzero `u8` wire code, `LC-13` control-branch boolean (`true` for `BindHandshakeKey`, `RotatePqKeyCommitment`, `AdmitDevice`, `RescopeDevice`, and `RevokeDevice`; `false` otherwise), or `PC-03` publisher-proof strength rank (`2_u8` for `Provenance`, `1_u8` for `MaintainerOauth`).
//!   Dependency: none.
//!   Outcome: returns the exact `&'static str`, `u8`, or `bool`.
//!
//! Branches (`IntentAndVoucherDomain::try_from_name`, `IntentActionKind::try_from_name`, `ClaimProofClassIdentifier::try_from_name`):
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches one spelling in the target identifier's `ALL` slice.
//!   Decision: total spelling comparison locates the unique identifier variant owning `name`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no spelling in the target identifier's `ALL` slice.
//!   Decision: spelling scan exhausts `ALL` without a match.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(IntentAndVoucherFormsError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//!
//! Branches (`IntentAndVoucherDomain::try_from_wire_code`, `IntentActionKind::try_from_wire_code`, `ClaimProofClassIdentifier::try_from_wire_code`):
//! - `BRANCH-U8-WIRE-CODE-ADMIT-KNOWN`: Condition: boundary `wire_code` equals the declared nonzero `u8` code of a variant in the target identifier's `ALL` slice.
//!   Decision: exhaustive `match` maps `wire_code` to its owning variant.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-U8-WIRE-CODE-REFUSE-UNKNOWN`: Condition: boundary `wire_code` matches no variant in the target identifier's `ALL` slice (including `0_u8` and out-of-range codes).
//!   Decision: boundary check fails closed on unrecognized `u8` wire code.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Err(IntentAndVoucherFormsError::UnknownU8WireCode { domain, wire_code })`.
//!
//! Branches (`signature_byte_bounds_for_scheme`):
//! - `BRANCH-SIGNATURE-BYTE-BOUNDS-BY-SCHEME`: Condition: caller supplies any `SignatureSchemeId` variant from [`crate::key_commitment`].
//!   Decision: exhaustive `match` maps `MlDsa87` to `4_627..=4_627`, `MlDsa65` to `3_309..=3_309`, `CompositeMlDsa87EcdsaP384Sha512` to `4_723..=4_731`, `CompositeMlDsa65EcdsaP384Sha512` to `3_405..=3_413`, `Ed25519` to `64..=64`, `Secp256k1` to `64..=65`, `EcdsaP256` to `64..=72`, and `EcdsaP384` to `96..=104`.
//!   Dependency: none.
//!   Outcome: returns the scheme's `ByteLengthBounds`.
//!
//! Branches (`IntentNonce::try_new`, `IntentNonce::counter`, `IntentNonce::replay_mode`, `IntentNonce::checked_next`):
//! - `BRANCH-INTENT-NONCE-INVALID-REPLAY-MODE`: Condition: `params.replay_mode != ReplayKeyingModeIdentifier::IntentCounter`.
//!   Decision: refuses non-intent replay-keying mode (`X33`).
//!   Dependency: none.
//!   Outcome: returns `Err(IntentAndVoucherFormsError::InvalidIntentReplayKeyingMode { actual_mode: params.replay_mode })`.
//! - `BRANCH-INTENT-NONCE-VALID`: Condition: `params.replay_mode == ReplayKeyingModeIdentifier::IntentCounter`.
//!   Decision: constructs `IntentNonce` preserving `params.counter` (`0..=u64::MAX`), with `counter(self)` returning `self.counter` and `replay_mode(self)` returning `ReplayKeyingModeIdentifier::IntentCounter`.
//!   Dependency: none.
//!   Outcome: returns `Ok(IntentNonce)`.
//! - `BRANCH-INTENT-NONCE-CHECKED-NEXT-OVERFLOW`: Condition: `self.counter == u64::MAX`.
//!   Decision: checked integer addition refuses monotonic sequence wraparound.
//!   Dependency: none.
//!   Outcome: returns `Err(IntentAndVoucherFormsError::IntentNonceOverflow)`.
//! - `BRANCH-INTENT-NONCE-CHECKED-NEXT-SUCCESS`: Condition: `self.counter < u64::MAX`.
//!   Decision: advances the monotonic account sequence counter by `1` without wraparound.
//!   Dependency: `IntentNonce::try_new`.
//!   Outcome: returns `Ok(IntentNonce)` holding `self.counter + 1`.
//!
//! Branches (`VoucherNonce::try_new`, `VoucherNonce::nonce`, `VoucherNonce::replay_mode`):
//! - `BRANCH-VOUCHER-NONCE-INVALID-REPLAY-MODE`: Condition: `params.replay_mode != ReplayKeyingModeIdentifier::VoucherIdentifier`.
//!   Decision: refuses non-voucher replay-keying mode (`X33`).
//!   Dependency: none.
//!   Outcome: returns `Err(IntentAndVoucherFormsError::InvalidVoucherReplayKeyingMode { actual_mode: params.replay_mode })`.
//! - `BRANCH-VOUCHER-NONCE-ZERO-REFUSAL`: Condition: `params.replay_mode == ReplayKeyingModeIdentifier::VoucherIdentifier` and `params.nonce == 0`.
//!   Decision: refuses uninitialized zero voucher identifier (`XA-01`, `X33`).
//!   Dependency: none.
//!   Outcome: returns `Err(IntentAndVoucherFormsError::ZeroVoucherNonce)`.
//! - `BRANCH-VOUCHER-NONCE-VALID`: Condition: `params.replay_mode == ReplayKeyingModeIdentifier::VoucherIdentifier` and `params.nonce >= 1`.
//!   Decision: constructs `VoucherNonce` preserving `params.nonce`, with `nonce(self)` returning `self.nonce` and `replay_mode(self)` returning `ReplayKeyingModeIdentifier::VoucherIdentifier`.
//!   Dependency: none.
//!   Outcome: returns `Ok(VoucherNonce)`.
//!
//! Branches (`SignedIntentFormDescriptor` and `ClaimVoucherFormDescriptor` `name`, `try_from_name`, `wire_code`, `try_from_wire_code`, `principal_form`, `schema`, plus `SignedIntentView` and `ClaimVoucherView` `form_descriptor`, `intent_nonce`, `voucher_nonce`, `verifier_key_id`):
//! - `BRANCH-FORM-DESCRIPTOR-SPELLING-CODE-AND-PROJECTION`: Condition: any closed `SignedIntentFormDescriptor` or `ClaimVoucherFormDescriptor` variant or typed view is queried for `name`, `wire_code`, `principal_form`, `form_descriptor`, `intent_nonce`, `voucher_nonce`, or `verifier_key_id`.
//!   Decision: exhaustive `match` projects each variant onto its static spelling, nonzero `u8` wire code, `PrincipalIdFormDescriptor` (`EvmBytes20` for `EvmEip712` and `BaseDualSigned`; `ProtocolBytes64` for `PqNativeMlDsa87` and `PqPureMlDsa87`), or explicit replay-keying field.
//!   Dependency: none.
//!   Outcome: returns the exact projected identifier, descriptor, or nonce value.
//! - `BRANCH-FORM-DESCRIPTOR-ADMIT-KNOWN`: Condition: boundary `name` or `wire_code` matches a declared variant of `SignedIntentFormDescriptor` or `ClaimVoucherFormDescriptor`.
//!   Decision: total spelling or wire-code comparison selects the owning descriptor variant.
//!   Dependency: `*FormDescriptor::name` or `*FormDescriptor::wire_code`.
//!   Outcome: returns `Ok(descriptor)`.
//! - `BRANCH-FORM-DESCRIPTOR-REFUSE-UNKNOWN`: Condition: boundary `name` or `wire_code` matches no variant of the target `*FormDescriptor`.
//!   Decision: boundary admission fails closed on unrecognized descriptor text or `u8` wire code.
//!   Dependency: `*FormDescriptor::name` or `*FormDescriptor::wire_code`.
//!   Outcome: returns `Err(IntentAndVoucherFormsError::UnknownIdentifierName { domain, unrecognized_name })` or `Err(IntentAndVoucherFormsError::UnknownU8WireCode { domain, wire_code })`.
//! - `BRANCH-FORM-DESCRIPTOR-SCHEMA`: Condition: any closed `SignedIntentFormDescriptor` or `ClaimVoucherFormDescriptor` variant is queried via `schema(self)`.
//!   Decision: constructs the validated `FieldFrameSchema` for the form's `32`-byte-word `EvmAbiCodec` layout.
//!   Dependency: `FieldFrameSchema::try_new` from [`canonical_codec::field_frame`].
//!   Outcome: returns `Ok(FieldFrameSchema)` matching the form's field sequence and `max_encoded_bytes` ceiling.
//!
//! Branches (`SignedIntentView::encode_unsigned_frame`):
//! - `BRANCH-SIGNED-INTENT-UNSIGNED-FRAME-INVALID-VIEW`: Condition: `self` carries `chain_id == 0`, zero `target_contract` or `acting_identity`, `expires_at_unix_seconds == 0`, zero `eip712_domain_separator` or `eip712_struct_hash` (`EvmEip712`), zero `unsigned_intent_digest` (`PqNativeMlDsa87`), or `call_payload.len()` outside `MIN_INTENT_CALL_PAYLOAD_BYTES..=MAX_INTENT_CALL_PAYLOAD_BYTES`.
//!   Decision: rejects malformed unsigned intent fields before constructing the unsigned transcript frame.
//!   Dependency: `PrincipalId::try_new` from [`crate::deployment_identity`].
//!   Outcome: returns `Err(IntentAndVoucherFormsError)` naming the violated unsigned field invariant.
//! - `BRANCH-SIGNED-INTENT-UNSIGNED-FRAME-VALID`: Condition: all unsigned fields on `self` satisfy their domain and width bounds.
//!   Decision: serializes `[Bytes(SIGNED_INTENT_DOMAIN_TAG), Uint8(self.form_descriptor().wire_code()), ...unsigned_fields]` via `EvmAbiCodec::encode_frame` excluding `signer_scheme`, `signer_key_commitment`, and `signature_bytes` so re-signing or hybrid signature mauling never changes the unsigned intent frame (`X33`).
//!   Dependency: `PrincipalId::try_new`, `FieldFrameSchema::try_new`, `FieldFrame::try_new`, and `ICanonicalWordCodec::encode_frame` on `EvmAbiCodec` from [`canonical_codec::evm_abi`].
//!   Outcome: returns `Ok(Vec<u8>)` within `MAX_UNSIGNED_INTENT_FRAME_ENCODED_BYTES`.
//!
//! Branches (`SignedIntentProduct::try_new`):
//! - `BRANCH-SIGNED-INTENT-ENCODE-FORM-MISMATCH`: Condition: `params.form_descriptor != params.view.form_descriptor()`.
//!   Decision: refuses mismatched signed-intent form descriptor and view variant ahead of field validation or ABI serialization.
//!   Dependency: `SignedIntentView::form_descriptor`.
//!   Outcome: returns `Err(IntentAndVoucherFormsError::SignedIntentFormMismatch { expected_form: params.form_descriptor, actual_form: params.view.form_descriptor() })`.
//! - `BRANCH-SIGNED-INTENT-ENCODE-UNSIGNED-FIELD-REFUSAL`: Condition: descriptor and view variant match, and `chain_id == 0`, `target_contract` or `acting_identity` is all-zero under `PrincipalId::try_new`, `expires_at_unix_seconds == 0`, `eip712_domain_separator == [0_u8; 32]` or `eip712_struct_hash == [0_u8; 32]` (`EvmEip712`), `unsigned_intent_digest == [0_u8; 64]` (`PqNativeMlDsa87`), or `call_payload.len()` lies outside `MIN_INTENT_CALL_PAYLOAD_BYTES..=MAX_INTENT_CALL_PAYLOAD_BYTES`.
//!   Decision: enforces `LC-13`, `X33`, and `XA-01` unsigned intent invariants ahead of signer checks.
//!   Dependency: `PrincipalId::try_new` from [`crate::deployment_identity`].
//!   Outcome: returns `Err(IntentAndVoucherFormsError::ZeroChainId)`, `Err(IntentAndVoucherFormsError::DeploymentIdentity(error))`, `Err(IntentAndVoucherFormsError::ZeroIntentExpiry)`, `Err(IntentAndVoucherFormsError::ZeroEip712DomainSeparator)`, `Err(IntentAndVoucherFormsError::ZeroEip712StructHash)`, `Err(IntentAndVoucherFormsError::ZeroUnsignedIntentDigest)`, or `Err(IntentAndVoucherFormsError::IntentCallPayloadLengthOutOfBounds { min_bytes, max_bytes, actual_bytes })`.
//! - `BRANCH-SIGNED-INTENT-ENCODE-SIGNER-OR-SIGNATURE-REFUSAL`: Condition: unsigned intent fields validate, and either `params.form_descriptor == SignedIntentFormDescriptor::PqNativeMlDsa87` with `!signer_scheme.has_pq_rotation_and_migration_authority()`, `signer_key_commitment == [0_u8; 64]`, `signature_bytes.len()` lies outside `signature_byte_bounds_for_scheme(signer_scheme)`, or `signature_bytes` is all-zero.
//!   Decision: enforces `ML-DSA-87`-only post-quantum account authority (`X33`), non-zero `bytes64` device-signer key commitment (`LC-13`), and exact per-scheme non-zero signature bounds (`XA-01`).
//!   Dependency: `SignatureSchemeId::has_pq_rotation_and_migration_authority` from [`crate::key_commitment`] and `signature_byte_bounds_for_scheme`.
//!   Outcome: returns `Err(IntentAndVoucherFormsError::NonMlDsa87PqIntentSigner { actual_scheme })`, `Err(IntentAndVoucherFormsError::ZeroSignerKeyCommitment)`, `Err(IntentAndVoucherFormsError::SignatureLengthOutOfBounds { scheme_id, min_bytes, max_bytes, actual_bytes })`, or `Err(IntentAndVoucherFormsError::ZeroSignatureBytes { scheme_id })`.
//! - `BRANCH-SIGNED-INTENT-ENCODE-VALID`: Condition: descriptor, unsigned call and explicit `IntentNonce` fields, signer scheme and `bytes64` key commitment, and non-zero signature bytes all hold.
//!   Decision: encodes the `12`-field (`EvmEip712`) or `11`-field (`PqNativeMlDsa87`) `FieldFrame` via `EvmAbiCodec::encode_frame` under `params.form_descriptor.schema()` and moves the canonical bytes into custody-protected `SecretWrapper` (`SecretFormDescriptor::IdentitySigningKey { declared_byte_length }`) and `SingleUseWrapper` (`SingleUseFormDescriptor::Unscoped { secret_form }`).
//!   Dependency: `FieldFrame::try_new`, `ICanonicalWordCodec::encode_frame` on `EvmAbiCodec` from [`canonical_codec::evm_abi`], `SecretWrapper::try_new` from [`boundary_wrappers::secret_wrapper`], and `SingleUseWrapper::try_new` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Ok(SignedIntentProduct)` holding private `form_descriptor` and `!Clone` `SingleUseWrapper` custody.
//!
//! Branches (`SignedIntentProduct::decode_receipt`):
//! - `BRANCH-SIGNED-INTENT-DECODE-FORM-MISMATCH`: Condition: `self.form_descriptor != params.accepted_form`.
//!   Decision: refuses unaccepted signed-intent form descriptor ahead of byte inspection without consuming `self`.
//!   Dependency: none.
//!   Outcome: returns `Err(IntentAndVoucherFormsError::SignedIntentFormMismatch { expected_form: params.accepted_form, actual_form: self.form_descriptor })`.
//! - `BRANCH-SIGNED-INTENT-DECODE-CODEC-REFUSAL`: Condition: `self.form_descriptor == params.accepted_form` and the borrowed canonical slice from `self.custody.inspect_for_receipt` fails `EvmAbiCodec::decode_frame` under `params.accepted_form.schema()` (truncation, over-limit, non-canonical static or dynamic padding/offsets, out-of-bounds lengths, or trailing bytes).
//!   Decision: delegates canonical EVM ABI word validation to `EvmAbiCodec::decode_frame` without consuming `self`.
//!   Dependency: `SingleUseWrapper::inspect_for_receipt` from [`boundary_wrappers::single_use_wrapper`] and `ICanonicalWordCodec::decode_frame` on `EvmAbiCodec` from [`canonical_codec::evm_abi`].
//!   Outcome: returns `Err(IntentAndVoucherFormsError::CanonicalCodec(error))` unchanged.
//! - `BRANCH-SIGNED-INTENT-DECODE-UNKNOWN-WIRE-CODE`: Condition: borrowed bytes decode via `EvmAbiCodec::decode_frame` and the `Uint8` `action_kind` wire code or `Uint16` `signer_scheme` wire code is unrecognized.
//!   Decision: refuses unknown action or signature-scheme wire code at the boundary without consuming `self`.
//!   Dependency: `IntentActionKind::try_from_wire_code` and `SignatureSchemeId::try_from_wire_code` from [`crate::key_commitment`].
//!   Outcome: returns `Err(IntentAndVoucherFormsError::UnknownU8WireCode { domain: IntentAndVoucherDomain::IntentAction, wire_code })` or `Err(IntentAndVoucherFormsError::KeyCommitment(error))` unchanged.
//! - `BRANCH-SIGNED-INTENT-DECODE-INVARIANT-OR-CANONICAL-REFUSAL`: Condition: wire frame decodes with recognized wire codes, and violates `chain_id >= 1`, `PrincipalId::try_new` non-zero checks, `expires_at_unix_seconds >= 1`, non-zero EIP-712 or `bytes64` unsigned digests, `ML-DSA-87`-only `PqNativeMlDsa87` signer authority (`X33`), non-zero `signer_key_commitment`, per-scheme `signature_byte_bounds_for_scheme`, non-zero `signature_bytes`, or canonical re-encoding byte equality.
//!   Decision: receipt conformance check rejects domain-invalid or non-canonical signed-intent payloads without consuming `self`.
//!   Dependency: `PrincipalId::try_new`, `IntentNonce::try_new`, `SignatureSchemeId::has_pq_rotation_and_migration_authority`, `signature_byte_bounds_for_scheme`, and `ICanonicalWordCodec::encode_frame` on `EvmAbiCodec`.
//!   Outcome: returns `Err(IntentAndVoucherFormsError)` naming the violated invariant or `NonCanonicalReencoding`.
//! - `BRANCH-SIGNED-INTENT-DECODE-VALID`: Condition: `self.form_descriptor == params.accepted_form` and all wire, `LC-13`, `X33`, `XA-01`, and canonical re-encoding checks pass.
//!   Decision: constructs the matching `SignedIntentView` variant while leaving `self` unconsumed for downstream stage or store custody commit.
//!   Dependency: `SingleUseWrapper::inspect_for_receipt`, `ICanonicalWordCodec::decode_frame` on `EvmAbiCodec`, `PrincipalId::try_new`, and `IntentNonce::try_new`.
//!   Outcome: returns `Ok(SignedIntentView::EvmEip712(...))` or `Ok(SignedIntentView::PqNativeMlDsa87(...))`.
//!
//! Branches (`ClaimVoucherView::encode_unsigned_voucher_preimage`):
//! - `BRANCH-CLAIM-VOUCHER-UNSIGNED-PREIMAGE-INVALID-VIEW`: Condition: `self` carries `chain_id == 0`, zero `registry_contract` or `claimant_identity`, `claimant_identity == registry_contract`, `verifier_key_id == [0_u8; 64]`, zero `claimant_pq_commitment`, zero `claimant_param_set_digest`, `claim_set_root.scheme_id() != CommitmentSchemeId::CtMerkle512_4kV1`, `issued_at_unix_seconds == 0`, or `expires_at_unix_seconds <= issued_at_unix_seconds`.
//!   Decision: rejects malformed unsigned `CT-CLAIM-VOUCHER-V1` fields before framing the signing preimage.
//!   Dependency: `PrincipalId::try_new` and `ParameterSetDigest::try_new` from [`crate::deployment_identity`], `PqKeyCommitment::try_new` from [`crate::key_commitment`], and `MerkleRoot::scheme_id` from [`crate::merkle_commitment`].
//!   Outcome: returns `Err(IntentAndVoucherFormsError)` naming the violated unsigned voucher invariant.
//! - `BRANCH-CLAIM-VOUCHER-UNSIGNED-PREIMAGE-VALID`: Condition: all unsigned `CT-CLAIM-VOUCHER-V1` fields on `self` satisfy their domain, commitment, and validity-window invariants.
//!   Decision: serializes `[Bytes(CLAIM_VOUCHER_SCHEMA_TAG), Uint8(self.form_descriptor().wire_code()), ...unsigned_voucher_fields]` via `EvmAbiCodec::encode_frame` over the 11 unsigned `CT-CLAIM-VOUCHER-V1` payload fields while excluding trailing verifier attestation and signature fields (`pq_verifier_scheme`, `pq_verifier_key_commitment`, `mldsa87_signature`, `classical_verifier_key_id`, `classical_verifier_scheme`, `classical_verifier_key_commitment`, and `classical_signature`) so re-signing or dual-signature mauling never alters the unsigned `CT-CLAIM-VOUCHER-V1` preimage or `(verifier_key_id, voucher_nonce)` spend identity (`PC-03`, `X33`).
//!   Dependency: `FieldFrameSchema::try_new`, `FieldFrame::try_new`, and `ICanonicalWordCodec::encode_frame` on `EvmAbiCodec` from [`canonical_codec::evm_abi`].
//!   Outcome: returns `Ok(Vec<u8>)` within `MAX_UNSIGNED_CLAIM_VOUCHER_PREIMAGE_ENCODED_BYTES`.
//!
//! Branches (`ClaimVoucherProduct::try_new`):
//! - `BRANCH-CLAIM-VOUCHER-ENCODE-FORM-MISMATCH`: Condition: `params.form_descriptor != params.view.form_descriptor()`.
//!   Decision: refuses mismatched claim-voucher form descriptor and view variant ahead of field validation or ABI serialization.
//!   Dependency: `ClaimVoucherView::form_descriptor`.
//!   Outcome: returns `Err(IntentAndVoucherFormsError::ClaimVoucherFormMismatch { expected_form: params.form_descriptor, actual_form: params.view.form_descriptor() })`.
//! - `BRANCH-CLAIM-VOUCHER-ENCODE-UNSIGNED-FIELD-REFUSAL`: Condition: descriptor and view variant match, and `chain_id == 0`, `PrincipalId::try_new` rejects zero `registry_contract` or `claimant_identity`, `claimant_identity == registry_contract`, `verifier_key_id == [0_u8; 64]`, `PqKeyCommitment::try_new` (`InitialMlDsa87Anchor`, `SignatureSchemeId::MlDsa87`) rejects zero `claimant_pq_commitment`, `ParameterSetDigest::try_new` rejects zero `claimant_param_set_digest`, `claim_set_root.scheme_id() != CommitmentSchemeId::CtMerkle512_4kV1`, `issued_at_unix_seconds == 0`, or `expires_at_unix_seconds <= issued_at_unix_seconds`.
//!   Decision: enforces `PC-03`, `X33`, and `XA-01` unsigned `CT-CLAIM-VOUCHER-V1` payload bindings ahead of signature checks.
//!   Dependency: `PrincipalId::try_new` and `ParameterSetDigest::try_new` from [`crate::deployment_identity`], `PqKeyCommitment::try_new` from [`crate::key_commitment`], and `MerkleRoot::scheme_id` from [`crate::merkle_commitment`].
//!   Outcome: returns `Err(IntentAndVoucherFormsError::ZeroChainId)`, `Err(IntentAndVoucherFormsError::DeploymentIdentity(error))`, `Err(IntentAndVoucherFormsError::ClaimantMatchesRegistryContract)`, `Err(IntentAndVoucherFormsError::ZeroVerifierKeyId)`, `Err(IntentAndVoucherFormsError::KeyCommitment(error))`, `Err(IntentAndVoucherFormsError::NonCtMerkle512ClaimSetRoot { actual_scheme_id })`, or `Err(IntentAndVoucherFormsError::InvalidVoucherValidityWindow { issued_at_unix_seconds, expires_at_unix_seconds })`.
//! - `BRANCH-CLAIM-VOUCHER-ENCODE-PQ-ATTESTOR-REFUSAL`: Condition: unsigned `CT-CLAIM-VOUCHER-V1` fields validate, and `!pq_verifier_scheme.has_pq_rotation_and_migration_authority()`, `pq_verifier_key_commitment == [0_u8; 64]`, `mldsa87_signature.len() != ML_DSA_87_SIGNATURE_BYTES`, or `mldsa87_signature` is all-zero.
//!   Decision: enforces mandatory `ML-DSA-87` (`ctx = "chaintorrent.claim-voucher.v1"`) voucher attestation on both `Base` dual-signed and post-quantum vouchers (`PC-03`, `X33`).
//!   Dependency: `SignatureSchemeId::has_pq_rotation_and_migration_authority` from [`crate::key_commitment`].
//!   Outcome: returns `Err(IntentAndVoucherFormsError::NonMlDsa87VoucherAttestor { actual_scheme })`, `Err(IntentAndVoucherFormsError::ZeroVoucherVerifierKeyCommitment)`, `Err(IntentAndVoucherFormsError::SignatureLengthOutOfBounds { scheme_id: SignatureSchemeId::MlDsa87, min_bytes: ML_DSA_87_SIGNATURE_BYTES, max_bytes: ML_DSA_87_SIGNATURE_BYTES, actual_bytes })`, or `Err(IntentAndVoucherFormsError::ZeroSignatureBytes { scheme_id: SignatureSchemeId::MlDsa87 })`.
//! - `BRANCH-CLAIM-VOUCHER-ENCODE-CLASSICAL-DUAL-REFUSAL`: Condition: `params.form_descriptor == ClaimVoucherFormDescriptor::BaseDualSigned` with valid `ML-DSA-87` attestation fields, and `classical_verifier_key_id == [0_u8; 64]`, `classical_verifier_scheme.is_post_quantum_or_hybrid()`, `classical_verifier_key_commitment == [0_u8; 64]`, `classical_verifier_key_commitment == pq_verifier_key_commitment`, `classical_signature.len()` lies outside `signature_byte_bounds_for_scheme(classical_verifier_scheme)`, or `classical_signature` is all-zero.
//!   Decision: enforces distinct classical verifier binding and signature bounds alongside the archived `ML-DSA-87` signature on `Base` (`PC-03`, `X33`, `XA-01`).
//!   Dependency: `SignatureSchemeId::is_post_quantum_or_hybrid` from [`crate::key_commitment`] and `signature_byte_bounds_for_scheme`.
//!   Outcome: returns `Err(IntentAndVoucherFormsError::ZeroClassicalVerifierKeyId)`, `Err(IntentAndVoucherFormsError::NonClassicalDualVoucherScheme { actual_scheme })`, `Err(IntentAndVoucherFormsError::ZeroVoucherVerifierKeyCommitment)`, `Err(IntentAndVoucherFormsError::DuplicateDualVoucherKeyCommitment)`, `Err(IntentAndVoucherFormsError::SignatureLengthOutOfBounds { scheme_id, min_bytes, max_bytes, actual_bytes })`, or `Err(IntentAndVoucherFormsError::ZeroSignatureBytes { scheme_id })`.
//! - `BRANCH-CLAIM-VOUCHER-ENCODE-VALID`: Condition: descriptor, `CT-CLAIM-VOUCHER-V1` unsigned payload and explicit `VoucherNonce`, mandatory `ML-DSA-87` attestation, and (under `BaseDualSigned`) classical dual-signature fields all hold.
//!   Decision: encodes the `18`-field (`BaseDualSigned`) or `14`-field (`PqPureMlDsa87`) `FieldFrame` via `EvmAbiCodec::encode_frame` under `params.form_descriptor.schema()` and moves the canonical bytes into custody-protected `SecretWrapper` (`SecretFormDescriptor::PostQuantumAnchorKey { declared_byte_length }`) and `SingleUseWrapper` (`SingleUseFormDescriptor::Unscoped { secret_form }`).
//!   Dependency: `FieldFrame::try_new`, `ICanonicalWordCodec::encode_frame` on `EvmAbiCodec` from [`canonical_codec::evm_abi`], `SecretWrapper::try_new` from [`boundary_wrappers::secret_wrapper`], and `SingleUseWrapper::try_new` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Ok(ClaimVoucherProduct)` holding private `form_descriptor` and `!Clone` `SingleUseWrapper` custody.
//!
//! Branches (`ClaimVoucherProduct::decode_receipt`):
//! - `BRANCH-CLAIM-VOUCHER-DECODE-FORM-MISMATCH`: Condition: `self.form_descriptor != params.accepted_form`.
//!   Decision: refuses unaccepted claim-voucher form descriptor ahead of byte inspection without consuming `self`.
//!   Dependency: none.
//!   Outcome: returns `Err(IntentAndVoucherFormsError::ClaimVoucherFormMismatch { expected_form: params.accepted_form, actual_form: self.form_descriptor })`.
//! - `BRANCH-CLAIM-VOUCHER-DECODE-CODEC-REFUSAL`: Condition: `self.form_descriptor == params.accepted_form` and the borrowed canonical slice from `self.custody.inspect_for_receipt` fails `EvmAbiCodec::decode_frame` under `params.accepted_form.schema()` (truncation, over-limit, non-canonical static or dynamic padding/offsets, out-of-bounds signature lengths, or trailing bytes).
//!   Decision: delegates canonical EVM ABI word validation to `EvmAbiCodec::decode_frame` without consuming `self`.
//!   Dependency: `SingleUseWrapper::inspect_for_receipt` from [`boundary_wrappers::single_use_wrapper`] and `ICanonicalWordCodec::decode_frame` on `EvmAbiCodec` from [`canonical_codec::evm_abi`].
//!   Outcome: returns `Err(IntentAndVoucherFormsError::CanonicalCodec(error))` unchanged.
//! - `BRANCH-CLAIM-VOUCHER-DECODE-UNKNOWN-WIRE-CODE`: Condition: borrowed bytes decode via `EvmAbiCodec::decode_frame` and the `Uint8` `proof_class` wire code or any `Uint16` verifier `SignatureSchemeId` wire code is unrecognized.
//!   Decision: refuses unknown proof-class or signature-scheme wire code at the boundary without consuming `self`.
//!   Dependency: `ClaimProofClassIdentifier::try_from_wire_code` and `SignatureSchemeId::try_from_wire_code` from [`crate::key_commitment`].
//!   Outcome: returns `Err(IntentAndVoucherFormsError::UnknownU8WireCode { domain: IntentAndVoucherDomain::ClaimProofClass, wire_code })` or `Err(IntentAndVoucherFormsError::KeyCommitment(error))` unchanged.
//! - `BRANCH-CLAIM-VOUCHER-DECODE-INVARIANT-OR-CANONICAL-REFUSAL`: Condition: wire frame decodes with recognized wire codes, and fails `VoucherNonce::try_new`, `PrincipalId::try_new`, `claimant_identity != registry_contract`, non-zero `verifier_key_id`, `PqKeyCommitment::try_new`, `ParameterSetDigest::try_new`, `MerkleRoot::try_new` under `CommitmentSchemeId::CtMerkle512_4kV1`, `0 < issued_at_unix_seconds < expires_at_unix_seconds`, `ML-DSA-87` attestor invariants, `BaseDualSigned` classical dual-signature invariants, or canonical re-encoding byte equality.
//!   Decision: receipt conformance check rejects domain-invalid or non-canonical claim-voucher payloads without consuming `self`.
//!   Dependency: `VoucherNonce::try_new`, `PrincipalId::try_new`, `PqKeyCommitment::try_new`, `ParameterSetDigest::try_new`, `MerkleRoot::try_new` from [`crate::merkle_commitment`], `signature_byte_bounds_for_scheme`, and `ICanonicalWordCodec::encode_frame` on `EvmAbiCodec`.
//!   Outcome: returns `Err(IntentAndVoucherFormsError)` naming the violated invariant or `NonCanonicalReencoding`.
//! - `BRANCH-CLAIM-VOUCHER-DECODE-VALID`: Condition: `self.form_descriptor == params.accepted_form` and all wire, `CT-CLAIM-VOUCHER-V1`, `PC-03`, `X33`, `XA-01`, and canonical re-encoding checks pass.
//!   Decision: constructs the matching `ClaimVoucherView` variant while leaving `self` unconsumed for downstream stage or store custody commit.
//!   Dependency: `SingleUseWrapper::inspect_for_receipt`, `ICanonicalWordCodec::decode_frame` on `EvmAbiCodec`, `VoucherNonce::try_new`, and `MerkleRoot::try_new`.
//!   Outcome: returns `Ok(ClaimVoucherView::BaseDualSigned(...))` or `Ok(ClaimVoucherView::PqPureMlDsa87(...))`.
//!
//! Branches (`SignedIntentProduct` and `ClaimVoucherProduct` `form_descriptor`, `expose_for_custody`, `commit`, `SignedIntentCommitError`, and `ClaimVoucherCommitError`):
//! - `BRANCH-PRODUCT-INSPECT-FORM-DESCRIPTOR`: Condition: `SignedIntentProduct` or `ClaimVoucherProduct` is borrowed by shared reference for pre-decode family `acceptance` or receipt checking.
//!   Decision: reads private `form_descriptor` by value without exposing private canonical bytes or consuming `self`.
//!   Dependency: none.
//!   Outcome: returns `SignedIntentFormDescriptor` or `ClaimVoucherFormDescriptor`.
//! - `BRANCH-PRODUCT-EXPOSE-FOR-CUSTODY`: Condition: `SignedIntentProduct` or `ClaimVoucherProduct` is borrowed via `expose_for_custody(&self)` for encrypted at-rest `idempotency-store-port` persistence prior to commit.
//!   Decision: delegates directly to `SingleUseWrapper::expose_for_custody` on the custody-protected inner wrapper without copying bytes or consuming `self`.
//!   Dependency: `SingleUseWrapper::expose_for_custody` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Ok(&[u8])` borrowing the private canonical encoding (or `Err(IntentAndVoucherFormsError::SingleUseWrapper(error))` if the inner custody check fails).
//! - `BRANCH-PRODUCT-COMMIT-ADMITTED`: Condition: caller invokes `commit(self, params)` with `SingleUseCommitMode::DurableStoreCustody` or `SingleUseCommitMode::OutputEmission`.
//!   Decision: delegates to `SingleUseWrapper::commit`, consuming `self` by value and zeroizing the inner `SecretWrapper` buffer upon custody transfer or stage emission.
//!   Dependency: `SingleUseWrapper::commit` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: zeroizes private canonical bytes and returns `Ok(SingleUseCommitReceipt)`.
//! - `BRANCH-PRODUCT-COMMIT-REFUSED-WITH-RECOVERY`: Condition: caller invokes `commit(self, params)` with `SingleUseCommitMode::HolderAssistedGrantEmission` on the unscoped product wrapper.
//!   Decision: `SingleUseWrapper::commit` refuses prior to consumption, and `commit` re-wraps `commit_error.into_unconsumed()` into the unconsumed `SignedIntentProduct` or `ClaimVoucherProduct` alongside `IntentAndVoucherFormsError::SingleUseWrapper(reason)`.
//!   Dependency: `SingleUseWrapper::commit` and `SingleUseCommitError::into_unconsumed` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Err(SignedIntentCommitError)` or `Err(ClaimVoucherCommitError)` preserving `unconsumed` by move.
//! - `BRANCH-PRODUCT-COMMIT-ERROR-INTO-UNCONSUMED-AND-DIAGNOSTICS`: Condition: caller extracts `into_unconsumed(self)` or formats/inspects `SignedIntentCommitError` or `ClaimVoucherCommitError` via `Debug`, `Display`, or `std::error::Error::source`.
//!   Decision: `into_unconsumed` returns `self.unconsumed` intact by move; `Debug` and `Display` render `self.reason` and `self.unconsumed`'s form-descriptor-only summary with zero raw bytes; `source` returns `Some(&self.reason)`.
//!   Dependency: `IntentAndVoucherFormsError::fmt`.
//!   Outcome: returns the unconsumed product wrapper, secret-free diagnostic text, or `Some(&self.reason)`.
//!
//! Branches (`SignedIntentProduct::keyed_digest` and `ClaimVoucherProduct::keyed_digest`):
//! - `BRANCH-PRODUCT-KEYED-DIGEST-CONTEXT-EXCEEDS-MAX`: Condition: `params.context.len() > MAX_PRODUCT_DIGEST_CONTEXT_BYTES` (`32_768`).
//!   Decision: rejects oversized caller context before prefix framing or sponge initialization without consuming `self`.
//!   Dependency: none.
//!   Outcome: returns `Err(IntentAndVoucherFormsError::DigestContextExceedsMaximum { actual_bytes: params.context.len(), max_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES })`.
//! - `BRANCH-PRODUCT-KEYED-DIGEST-WRAPPER-REFUSAL`: Condition: `params.context.len() <= MAX_PRODUCT_DIGEST_CONTEXT_BYTES` and `params.digest_key` violates `SecretWrapper::keyed_digest` key-length bounds (`empty` or `> 1_024` bytes).
//!   Decision: delegates key-bound validation through `SingleUseWrapper::keyed_digest` without exposing raw bytes or consuming `self`.
//!   Dependency: `SingleUseWrapper::keyed_digest` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Err(IntentAndVoucherFormsError::SingleUseWrapper(error))` unchanged.
//! - `BRANCH-PRODUCT-KEYED-DIGEST-SUCCESS`: Condition: `params.context.len() <= MAX_PRODUCT_DIGEST_CONTEXT_BYTES` and `params.digest_key` satisfies `SecretWrapper::keyed_digest` bounds.
//!   Decision: prefixes `[product_kind_tag, self.form_descriptor.wire_code()]` (`1_u8` for `SignedIntentProduct`, `2_u8` for `ClaimVoucherProduct`) ahead of `params.context` under `INTENT_AND_VOUCHER_KEYED_DIGEST_CUSTOMIZATION` and delegates to `SingleUseWrapper::keyed_digest` to finalize a `64`-byte `NIST SP 800-185` `KMAC256` digest without copying bytes or consuming `self`.
//!   Dependency: `SingleUseWrapper::keyed_digest` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Ok(KeyedDigest)`.
//!
//! Branches (`SignedIntentProduct` and `ClaimVoucherProduct` `Debug`, `Display`, `Drop`, and `#[cfg(any(test, feature = "test-support"))]` constant-time equality):
//! - `BRANCH-PRODUCT-DEBUG-DISPLAY-AND-DROP-ZEROIZE`: Condition: `SignedIntentProduct` or `ClaimVoucherProduct` is formatted via `Debug` or `Display`, or dropped on scope exit, consumption, or unwind.
//!   Decision: `Debug` and `Display` format only `self.form_descriptor` and `self.custody` (which renders solely its `SingleUseFormDescriptor`); `Drop` drops `self.custody`, zeroizing the inner `SecretWrapper` buffer in place before deallocation.
//!   Dependency: `SingleUseWrapper::fmt` and `SingleUseWrapper::drop` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: emits form-descriptor-only diagnostic output or leaves zero residual bytes on drop.
//! - `BRANCH-TEST-PRODUCT-CT-EQ-AND-COMMIT-ERROR-EQ`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, two `SignedIntentProduct`, `ClaimVoucherProduct`, `SignedIntentCommitError`, or `ClaimVoucherCommitError` values are compared via `ct_eq` or `PartialEq::eq`.
//!   Decision: combines constant-time `form_descriptor.wire_code()` equality with `SingleUseWrapper::ct_eq` without early data-dependent branching (and compares `reason == other.reason` alongside `unconsumed == other.unconsumed` on commit errors).
//!   Dependency: `SingleUseWrapper::ct_eq` and `SingleUseWrapper::eq` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns constant-time `subtle::Choice` or `bool`.
//!
//! Branches (`IntentAndVoucherFormsError::fmt` for `std::fmt::Display` and `IntentAndVoucherFormsError::source` for `std::error::Error`):
//! - `BRANCH-ERROR-DISPLAY-SECRET-FREE`: Condition: any `IntentAndVoucherFormsError` variant is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` renders canonical identifier spellings, wire codes, lengths, timestamps, or inner callee error messages with zero raw payload, signature, or secret bytes.
//!   Dependency: `<Identifier>::name`, `CanonicalCodecError::fmt`, `SecretWrapperError::fmt`, `SingleUseWrapperError::fmt`, `DeploymentIdentityError::fmt`, `MerkleCommitmentError::fmt`, and `KeyCommitmentError::fmt`.
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-SOURCE-DELEGATE-OR-NONE`: Condition: `IntentAndVoucherFormsError` is inspected via `std::error::Error::source`.
//!   Decision: exhaustive `match` returns `Some(inner)` on `CanonicalCodec`, `SecretWrapper`, `SingleUseWrapper`, `DeploymentIdentity`, `MerkleCommitment`, and `KeyCommitment`, and `None` on variants originating directly in `intent_and_voucher_forms`.
//!   Dependency: none.
//!   Outcome: returns `Option<&(dyn std::error::Error + 'static)>`.
//!
//! Branches (`arb_*`, `arb_malformed_*`, and `run_intent_and_voucher_form_conformance`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-PROPTEST-VALID-FORM-BUILDERS`: Condition: caller requests a `proptest` strategy for any closed `SignedIntentFormDescriptor` or `ClaimVoucherFormDescriptor` variant (or across all variants) via `arb_signed_intent_product_for_form`, `arb_signed_intent_product`, `arb_claim_voucher_product_for_form`, or `arb_claim_voucher_product`.
//!   Decision: composes deterministic boundary-extreme and seeded interior value strategies across all `IntentActionKind`, `ClaimProofClassIdentifier`, and admitted `SignatureSchemeId` variants encoded exclusively through `SignedIntentProduct::try_new` and `ClaimVoucherProduct::try_new`.
//!   Dependency: `SignedIntentProduct::try_new` and `ClaimVoucherProduct::try_new`.
//!   Outcome: returns `SignedIntentProductStrategy` or `ClaimVoucherProductStrategy` whose emitted samples all pass `decode_receipt` and preserve unsigned-frame invariance across distinct signature bytes (`X33`).
//! - `BRANCH-PROPTEST-MALFORMED-ENCODING-GENERATORS`: Condition: caller requests a malformed-encoding `proptest` strategy under a valid `SignedIntentFormDescriptor` or `ClaimVoucherFormDescriptor` via `arb_malformed_signed_intent_product` or `arb_malformed_claim_voucher_product`.
//!   Decision: composes shrinking `arb_malformed_evm_abi_bytes` wire corruptions from [`canonical_codec::evm_abi`] with domain-invariant corruptions (zero chain IDs, zero principals, claimant matching registry contract, zero `VoucherNonce`, zero EIP-712/unsigned/parameter-set/key commitments, non-`CtMerkle512_4kV1` or zero `claim_set_root`, inverted or zero validity windows, unknown wire codes, non-`ML-DSA-87` PQ signers/attestors, non-classical `BaseDualSigned` secondary schemes, duplicate dual-verifier commitments, and wrong-width or zeroed signatures) wrapped inside `SingleUseWrapper` under the target valid `*FormDescriptor`.
//!   Dependency: `arb_malformed_evm_abi_bytes` from [`canonical_codec::evm_abi`], `SecretWrapper::try_new`, and `SingleUseWrapper::try_new`.
//!   Outcome: returns `SignedIntentProductStrategy` or `ClaimVoucherProductStrategy` emitting shrinking malformed instances refused by `decode_receipt`.
//! - `BRANCH-FORM-CONFORMANCE-VIOLATION`: Condition: persisted regression replay or seeded `proptest` execution in `run_intent_and_voucher_form_conformance` encounters a valid-form sample rejected by `decode_receipt`, an unsigned frame/preimage altered by signature-byte mutation (`X33`), or a malformed-encoding sample accepted by `decode_receipt`.
//!   Decision: shrinks and persists the minimal failing case inside the package ahead of returning a typed conformance error naming the violated `IntentVoucherConformanceCheck`.
//!   Dependency: `SignedIntentProduct::try_new`, `SignedIntentProduct::decode_receipt`, `SignedIntentView::encode_unsigned_frame`, `ClaimVoucherProduct::try_new`, `ClaimVoucherProduct::decode_receipt`, `ClaimVoucherView::encode_unsigned_voucher_preimage`, `arb_*`, and `arb_malformed_*`.
//!   Outcome: returns `Err(IntentVoucherConformanceError)`.
//! - `BRANCH-FORM-CONFORMANCE-SUCCESS`: Condition: every replayed regression fixture, boundary fixture, and seeded `proptest` sample across every closed variant of `SignedIntentFormDescriptor` and `ClaimVoucherFormDescriptor` passes `decode_receipt` round-trip conformance, satisfies `X33` signature-byte-independent unsigned transcript invariance, and refuses every shrinking malformed-encoding sample in `decode_receipt`.
//!   Decision: records total verified cases across both product wrappers.
//!   Dependency: `SignedIntentProduct::try_new`, `SignedIntentProduct::decode_receipt`, `SignedIntentView::encode_unsigned_frame`, `ClaimVoucherProduct::try_new`, `ClaimVoucherProduct::decode_receipt`, `ClaimVoucherView::encode_unsigned_voucher_preimage`, `arb_*`, and `arb_malformed_*`.
//!   Outcome: returns `Ok(IntentVoucherConformanceSuccessReturn { cases_verified })`.

mod claim_voucher;
mod descriptors;
mod error_fmt;
mod identifiers;
mod interface;
mod interface_error;
mod interface_products;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_claim_voucher;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance_fixtures;
#[cfg(any(test, feature = "test-support"))]
mod mock_malformed;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest;
mod products_custody;
mod signed_intent;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_claim_voucher;
#[cfg(test)]
mod test_conformance;
#[cfg(test)]
mod test_custody_and_errors;
#[cfg(test)]
mod test_diagnostics_and_errors;
#[cfg(test)]
mod test_signed_intent;

pub use self::identifiers::signature_byte_bounds_for_scheme;

pub use self::interface::{
    CLAIM_VOUCHER_MLDSA87_SIGNING_CONTEXT, CLAIM_VOUCHER_SCHEMA_TAG, ClaimProofClassIdentifier,
    ClaimProofClassIdentifierAdmissionReturn, ClaimVoucherFormDescriptor,
    ClaimVoucherFormDescriptorAdmissionReturn, ED25519_SIGNATURE_BYTES, EIP712_HASH_BYTES,
    INTENT_AND_VOUCHER_KEYED_DIGEST_CUSTOMIZATION, IntentActionKind,
    IntentActionKindAdmissionReturn, IntentAndVoucherDomain, IntentAndVoucherDomainAdmissionReturn,
    IntentNonce, IntentNonceConstructorParams, IntentNonceTryNewReturn,
    IntentVoucherFormSchemaReturn, MAX_BASE_DUAL_CLAIM_VOUCHER_ENCODED_BYTES,
    MAX_CLASSICAL_SIGNATURE_BYTES, MAX_COMPOSITE_MLDSA65_P384_SIGNATURE_BYTES,
    MAX_COMPOSITE_MLDSA87_P384_SIGNATURE_BYTES, MAX_ECDSA_P256_SIGNATURE_BYTES,
    MAX_ECDSA_P384_SIGNATURE_BYTES, MAX_EVM_SIGNED_INTENT_ENCODED_BYTES,
    MAX_INTENT_CALL_PAYLOAD_BYTES, MAX_PQ_SIGNED_INTENT_ENCODED_BYTES,
    MAX_SECP256K1_SIGNATURE_BYTES, MAX_SIGNATURE_BYTES,
    MAX_UNSIGNED_CLAIM_VOUCHER_PREIMAGE_ENCODED_BYTES, MAX_UNSIGNED_INTENT_FRAME_ENCODED_BYTES,
    MIN_CLASSICAL_SIGNATURE_BYTES, MIN_COMPOSITE_MLDSA65_P384_SIGNATURE_BYTES,
    MIN_COMPOSITE_MLDSA87_P384_SIGNATURE_BYTES, MIN_ECDSA_P256_SIGNATURE_BYTES,
    MIN_ECDSA_P384_SIGNATURE_BYTES, MIN_INTENT_CALL_PAYLOAD_BYTES, MIN_SECP256K1_SIGNATURE_BYTES,
    MIN_SIGNATURE_BYTES, ML_DSA_65_SIGNATURE_BYTES, PQ_CLAIM_VOUCHER_ENCODED_BYTES,
    SIGNED_INTENT_DOMAIN_TAG, SignatureByteBoundsForSchemeFn, SignedIntentFormDescriptor,
    SignedIntentFormDescriptorAdmissionReturn, VoucherNonce, VoucherNonceConstructorParams,
    VoucherNonceTryNewReturn,
};
pub use self::interface_error::IntentAndVoucherFormsError;
#[cfg(any(test, feature = "test-support"))]
pub use self::interface_error::{
    ClaimVoucherProductStrategy, IntentVoucherConformanceCheck, IntentVoucherConformanceDeps,
    IntentVoucherConformanceError, IntentVoucherConformanceFn, IntentVoucherConformanceParams,
    IntentVoucherConformancePayload, IntentVoucherConformanceReturn,
    IntentVoucherConformanceSuccessReturn, IntentVoucherProductSample, IntentVoucherRegressionCase,
    MalformedClaimVoucherSample, MalformedSignedIntentSample, SignedIntentProductStrategy,
};
pub use self::interface_products::{
    BaseDualSignedClaimVoucherView, ClaimVoucherCommitError, ClaimVoucherCommitReturn,
    ClaimVoucherConstructorParams, ClaimVoucherProduct, ClaimVoucherProductDecodeReceiptReturn,
    ClaimVoucherProductTryNewReturn, ClaimVoucherReceiptParams, ClaimVoucherView,
    EvmSignedIntentView, IntentVoucherCustodyBytesReturn, IntentVoucherKeyedDigestParams,
    IntentVoucherKeyedDigestReturn, PqClaimVoucherView, PqSignedIntentView,
    SignedIntentCommitError, SignedIntentCommitReturn, SignedIntentConstructorParams,
    SignedIntentProduct, SignedIntentProductDecodeReceiptReturn, SignedIntentProductTryNewReturn,
    SignedIntentReceiptParams, SignedIntentView, UnsignedFrameEncodeReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    EvmSignedIntentViewOverrides, IntentNonceConstructorParamsOverrides,
    IntentVoucherKeyedDigestParamsOverrides, PqSignedIntentViewOverrides,
    SignedIntentCommitErrorOverrides, SignedIntentConstructorParamsOverrides,
    SignedIntentReceiptParamsOverrides, VoucherNonceConstructorParamsOverrides,
    build_evm_signed_intent_view, build_intent_nonce, build_intent_nonce_constructor_params,
    build_intent_voucher_keyed_digest_params, build_pq_signed_intent_view,
    build_signed_intent_commit_error, build_signed_intent_constructor_params,
    build_signed_intent_product, build_signed_intent_receipt_params, build_voucher_nonce,
    build_voucher_nonce_constructor_params, mock_signature_byte_bounds_for_scheme,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_claim_voucher::{
    BaseDualSignedClaimVoucherViewOverrides, ClaimVoucherCommitErrorOverrides,
    ClaimVoucherConstructorParamsOverrides, ClaimVoucherReceiptParamsOverrides,
    PqClaimVoucherViewOverrides, build_base_dual_signed_claim_voucher_view,
    build_claim_voucher_commit_error, build_claim_voucher_constructor_params,
    build_claim_voucher_product, build_claim_voucher_receipt_params, build_pq_claim_voucher_view,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_conformance::run_intent_and_voucher_form_conformance;
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_conformance_fixtures::{
    IntentVoucherConformanceDepsOverrides, IntentVoucherConformanceParamsOverrides,
    IntentVoucherConformancePayloadOverrides, IntentVoucherConformanceSuccessReturnOverrides,
    IntentVoucherRegressionCaseOverrides, MalformedClaimVoucherSampleOverrides,
    MalformedSignedIntentSampleOverrides, build_intent_voucher_conformance_deps,
    build_intent_voucher_conformance_params, build_intent_voucher_conformance_payload,
    build_intent_voucher_conformance_success_return, build_intent_voucher_regression_case,
    build_malformed_claim_voucher_sample, build_malformed_signed_intent_sample,
    mock_run_intent_and_voucher_form_conformance,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_malformed::{
    arb_malformed_claim_voucher_product, arb_malformed_signed_intent_product,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_proptest::{
    arb_claim_voucher_product, arb_claim_voucher_product_for_form, arb_signed_intent_product,
    arb_signed_intent_product_for_form,
};
