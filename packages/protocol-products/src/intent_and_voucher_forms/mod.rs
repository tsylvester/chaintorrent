//! Explicit-nonce `CAIP-2`-scoped signed intent and dual-signed claim-voucher boundary product forms over [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`canonical_codec::field_frame`], [`canonical_codec::evm_abi`], [`crate::deployment_identity`], [`crate::merkle_commitment`], and [`crate::key_commitment`].
//!
//! This shared-product folder sits in `protocol-products` with zero process-boundary dependencies and zero vendor cryptographic, RPC, or wallet runtime dependencies, owning the `CAIP-2`-scoped (`eip155:<chain_id>` `Base` `EIP-712` and `chainpq:<chain_id>` `Chain_PQ` `ct_signIntent` `512`-bit `ML-DSA-87`, `BS32@v3`) explicit-`IntentNonce` (`LC-13@v2`, `X33@v2`) signed-intent and explicit-`VoucherNonce` (`PC-03@v2`, `X33@v2`) `CT-CLAIM-VOUCHER-V1` claim-voucher boundary types exchanged across `chain-forms-port`, `chain-port`, `wallet-port`, `submission-port`, `publisher-proof-port`, `claim-verifier-port`, `idempotency-store-port`, `identity-stage-port`, `delivery-stage-port`, `publish-stage-port`, `claim-stage-port`, and composition-root packages.
//! Because replaying or duplicating a signed account intent or claim-verifier attestation voucher breaks single-nonce spend semantics (`X33@v2`), both `SignedIntentProduct` and `ClaimVoucherProduct` are move-only (`!Clone`, `!Copy`) single-use boundary products pairing a closed bounded form descriptor with a private additive-versioned canonical encoding (`1`-byte closed `IntentAndVoucherEncodingVersion` wire tag prepended ahead of a `32`-byte-word EVM ABI frame serialized via `EvmAbiCodec` from [`canonical_codec::evm_abi`] over `FieldFrameSchema` and `FieldFrame` from [`canonical_codec::field_frame`]) held inside a private `SingleUseWrapper` (`SingleUseFormDescriptor::PublicUnscoped`, `SingleUseMaterial::Public`) from [`boundary_wrappers::single_use_wrapper`].
//! Each product is constructed in production exclusively through its form encoder (`try_new`), is inspected without consumption exclusively through its borrow-decoding receipt-decoder conformance check (`decode_receipt`), exposes signature-byte-independent unsigned canonical transcript frames (`BS32@v3`, `X33@v2`, so re-signing or hybrid signature mauling never alters replay or deduplication keys), supports durable in-flight `idempotency-store-port` custody and single-commit consumption with pre-effect move recovery, and supports domain-separated `NIST SP 800-185` `KMAC256` fingerprinting producing `KeyedDigest` over `KeyedDigestParams` from [`boundary_wrappers::secret_wrapper`] without exposing private canonical bytes.
//!
//! Requirements:
//! - `BS32@v3`
//! - `LC-13@v2`
//! - `PC-03@v2`
//! - `X33@v2`
//! - `XA-01@v3`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants):
//! - Domain-separation, `CAIP-2` namespace, signature-width, payload-bound, `EvmAbiCodec` schema-ceiling, and versioned product-ceiling constants:
//!   - Shared framing and width constants reused from [`crate::deployment_identity`] and [`crate::key_commitment`]: `ENCODING_VERSION_TAG_BYTES` (`1`, single leading `u8` encoding-version discriminant ahead of every `32`-byte-word `EvmAbiCodec` frame without multi-byte endian ambiguity), `BYTES64_IDENTIFIER_BYTES` (`64`, `512`-bit digest, commitment, and `Chain_PQ` `QRVM` principal width), `EVM_PRINCIPAL_ID_BYTES` (`20`, `Base` EVM `bytes20` address width), and `ML_DSA_87_SIGNATURE_BYTES` (`4_627`, exact `FIPS 204` Category 5 signature width).
//!   - Shared digest-transcript constants reused from [`crate::deployment_identity`]: `PRODUCT_DIGEST_HEADER_BYTES` (`2`, `[product_kind_tag, form_descriptor.wire_code()]`), `PRODUCT_DIGEST_LENGTH_PREFIX_BYTES` (`4`, target-width-independent `u32` little-endian context-length prefix), and `MAX_PRODUCT_DIGEST_CONTEXT_BYTES` (`32_768`, bounding caller context to `32 KiB` so the `32_774`-byte framed context fits strictly inside `SingleUseWrapper`'s `65_535`-byte `MAX_SINGLE_USE_DIGEST_CONTEXT_BYTE_LENGTH`).
//!   - Intent domain and external-wallet RPC tags: `SIGNED_INTENT_DOMAIN_TAG` (`b"CT-SIGNED-INTENT-V1"`, `19`-byte domain prefix isolating unsigned signed-intent transcripts from claim vouchers and delivery proofs) and `CHAIN_PQ_SIGN_INTENT_WALLET_METHOD` (`"ct_signIntent"`, signing-only `WalletConnect v2` RPC method for `CAIP-2` `chainpq:<chain_id>` `512`-bit `ML-DSA-87` intents over `64`-byte principals under `BS32@v3`, keeping `EIP-1193`/`EIP-712` strictly scoped to `Base` `eip155:<chain_id>`).
//!   - Voucher schema, signing-context, and keyed-digest tags: `CLAIM_VOUCHER_SCHEMA_TAG` (`b"CT-CLAIM-VOUCHER-V1"`, `19`-byte `PC-03@v2` schema prefix isolating unsigned claim-voucher preimages from account intents), `CLAIM_VOUCHER_MLDSA87_SIGNING_CONTEXT` (`b"chaintorrent.claim-voucher.v1"`, non-empty `29`-byte `FIPS 204` `ctx` context within `FIPS 204`'s `255`-byte ceiling isolating `ML-DSA-87` voucher attestations from `Chain_PQ` transaction and rotation signatures), and `INTENT_AND_VOUCHER_KEYED_DIGEST_CUSTOMIZATION` (`b"chaintorrent.intent-and-voucher.digest.v1"`, non-empty `41`-byte `NIST SP 800-185` customization string within `SecretWrapper`'s `256`-byte ceiling isolating `intent_and_voucher_forms` `KMAC256` fingerprints).
//!   - `CAIP-2` chain-ID, `EIP-712` digest, and call-payload bounds: `MIN_CAIP2_CHAIN_ID_BYTES` (`5`) and `MAX_CAIP2_CHAIN_ID_BYTES` (`41`, exact `3 + 1 + 1` shortest and `8 + 1 + 32` longest `CAIP-2` `<namespace>:<reference>` ASCII byte lengths bounding untrusted wallet/RPC chain-ID intake prior to parsing), `EIP712_HASH_BYTES` (`32`, fixed `256`-bit `keccak256` `EIP-712` `domainSeparator` and `structHash` width on `Base`), `MIN_INTENT_CALL_PAYLOAD_BYTES` (`1`, refusing empty no-op intent calldata), and `MAX_INTENT_CALL_PAYLOAD_BYTES` (`1_572_864`, matching `Chain_PQ`'s `1.5 MiB` `txMaxSize` ceiling so worst-case atomic `(E_n, π)` post-quantum delivery-proof settlement calls fit while bounding untrusted pre-execution calldata allocation).
//!   - Per-scheme signature byte bounds (projected via standalone `const fn signature_byte_bounds_for_scheme(scheme_id: SignatureSchemeId) -> ByteLengthBounds` matching `SignatureByteBoundsForSchemeFn` (`fn(SignatureSchemeId) -> ByteLengthBounds`), bounding each scheme to its exact `FIPS 204`, `RFC 8032`, raw/recovery-ID `secp256k1`, `SEC1`/DER `ECDSA`, or `RFC 10073` composite width so truncated, padded, or wrong-scheme signatures fail closed ahead of cryptographic verification):
//!     `ML_DSA_65_SIGNATURE_BYTES` (`3_309`), `ED25519_SIGNATURE_BYTES` (`64`), `MIN_SECP256K1_SIGNATURE_BYTES` (`64`), `MAX_SECP256K1_SIGNATURE_BYTES` (`65`), `MIN_ECDSA_P256_SIGNATURE_BYTES` (`64`), `MAX_ECDSA_P256_SIGNATURE_BYTES` (`72`), `MIN_ECDSA_P384_SIGNATURE_BYTES` (`96`), `MAX_ECDSA_P384_SIGNATURE_BYTES` (`104`), `MIN_CLASSICAL_SIGNATURE_BYTES` (`64`), `MAX_CLASSICAL_SIGNATURE_BYTES` (`104`), `MIN_COMPOSITE_MLDSA87_P384_SIGNATURE_BYTES` (`4_723`), `MAX_COMPOSITE_MLDSA87_P384_SIGNATURE_BYTES` (`4_731`), `MIN_COMPOSITE_MLDSA65_P384_SIGNATURE_BYTES` (`3_405`), `MAX_COMPOSITE_MLDSA65_P384_SIGNATURE_BYTES` (`3_413`), `MIN_SIGNATURE_BYTES` (`64`), and `MAX_SIGNATURE_BYTES` (`4_731`).
//!   - Inner `EvmAbiCodec` `*_ABI_BYTES` schema ceilings and `1`-byte-version-prefixed `*_ENCODED_BYTES` wrapper ceilings (`ENCODING_VERSION_TAG_BYTES + *_ABI_BYTES`):
//!     - Signed-intent ceilings: `MAX_EVM_SIGNED_INTENT_ABI_BYTES` (`1_578_080`, exact `416`-byte `12`-field static head plus `1_572_896`-byte `call_payload` tail and `4_768`-byte `signature_bytes` tail) with `MAX_EVM_SIGNED_INTENT_ENCODED_BYTES` (`1_578_081`, `1 + 1_578_080`), `MAX_PQ_SIGNED_INTENT_ABI_BYTES` (`1_578_048`, exact `480`-byte `11`-field static head plus `1_572_896`-byte `call_payload` tail and `4_672`-byte `ML-DSA-87` `signature_bytes` tail) with `MAX_PQ_SIGNED_INTENT_ENCODED_BYTES` (`1_578_049`, `1 + 1_578_048`), and `MAX_UNSIGNED_INTENT_FRAME_ENCODED_BYTES` (`1_573_440`, bounding `CAIP-2`-bound unsigned intent frames up to `1_573_408` bytes with one `32`-byte word of alignment headroom).
//!     - Claim-voucher ceilings: `MAX_BASE_DUAL_CLAIM_VOUCHER_ABI_BYTES` (`5_632`, exact `800`-byte `18`-field static head plus `4_672`-byte `ML-DSA-87` tail and `160`-byte classical signature tail) with `MAX_BASE_DUAL_CLAIM_VOUCHER_ENCODED_BYTES` (`5_633`, `1 + 5_632`), `PQ_CLAIM_VOUCHER_ABI_BYTES` (`5_344`, exact `672`-byte `14`-field static head plus `4_672`-byte `ML-DSA-87` tail) with `PQ_CLAIM_VOUCHER_ENCODED_BYTES` (`5_345`, `1 + 5_344`), and `MAX_UNSIGNED_CLAIM_VOUCHER_PREIMAGE_ENCODED_BYTES` (`704`, bounding `13`-field unsigned `CT-CLAIM-VOUCHER-V1` preimages up to `672` bytes with one `32`-byte word of alignment headroom).
//! - Closed domain, encoding-version, `CAIP-2` namespace, intent-action, and publisher-proof-class identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` and `wire_code` order, total lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str)` (`TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (starting at `1_u8` with `0_u8` reserved and refused so zero-initialized memory, scrubbed single-use buffers, and `32`-byte ABI zero-padding bytes never alias a valid variant), and boundary wire-code admission `try_from_wire_code(wire_code: u8)` (`TryFrom<u8>`) returning its named `*AdmissionReturn` alias (`Result<<Identifier>, IntentAndVoucherFormsError>`):
//!   - `IntentAndVoucherDomain` (`IntentAndVoucherDomainAdmissionReturn`; `Domain`, `EncodingVersion`, `Caip2ChainNamespace`, `IntentAction`, `ClaimProofClass`, `SignedIntentForm`, `ClaimVoucherForm`, spellings `"domain"`, `"encoding_version"`, `"caip2_chain_namespace"`, `"intent_action"`, `"claim_proof_class"`, `"signed_intent_form"`, `"claim_voucher_form"`, wire codes `1_u8..=7_u8`) typing unknown-spelling and unknown-wire-code refusals without holding closed-set names as text.
//!   - `IntentAndVoucherEncodingVersion` (`IntentAndVoucherEncodingVersionAdmissionReturn`; `V1`, spelling `"v1"`, wire code `1_u8` under `IntentAndVoucherDomain::EncodingVersion`) identifying the additive private canonical encoding version prepended ahead of every product wrapper's `EvmAbiCodec` frame (`XA-01@v3`).
//!   - `Caip2ChainNamespace` (`Caip2ChainNamespaceAdmissionReturn`; `Eip155`, `ChainPq`, spellings `"eip155"` and `"chainpq"`, wire codes `1_u8` and `2_u8` under `IntentAndVoucherDomain::Caip2ChainNamespace`), scoping `EIP-1193`/`EIP-712` external wallet signing strictly to `Base` `eip155:<chain_id>` and `CHAIN_PQ_SIGN_INTENT_WALLET_METHOD` (`"ct_signIntent"`) `512`-bit `ML-DSA-87` signing over `64`-byte principals strictly to `chainpq:<chain_id>` (`BS32@v3`).
//!   - `IntentActionKind` (`IntentActionKindAdmissionReturn`; `BindHandshakeKey`, `RotatePqKeyCommitment`, `AdmitDevice`, `RescopeDevice`, `RevokeDevice`, `RegisterEnvelopeKeys`, `RequestGrants`, `WithdrawGrantRequests`, `Grant`, `Mint`, `Lock`, `Deliver`, `WithdrawLapsedLock`, `Replace`, `RegisterAsset`, `RegisterDeployment`, `AddSidecar`, `RegisterParameterSet`, `RetireParameterSet`, `RegisterEscrow`, `ClaimEscrow`, `TransferAuthority`, `RotateSourceKey`, `RevokeSourceKey`, `RotateVerifierKey`, `RevokeVerifierKey`, spellings `"bind_handshake_key"` through `"revoke_verifier_key"`, wire codes `1_u8..=26_u8`):
//!     Exposes `const fn requires_control_branch(self) -> bool` returning `true` solely for control-branch account mutations `BindHandshakeKey`, `RotatePqKeyCommitment`, `AdmitDevice`, `RescopeDevice`, and `RevokeDevice` (`LC-13@v2`).
//!   - `ClaimProofClassIdentifier` (`ClaimProofClassIdentifierAdmissionReturn`; `Provenance`, `MaintainerOauth`, spellings `"provenance"`, `"maintainer_oauth"`, wire codes `1_u8`, `2_u8`, plus `const fn strength_rank(self) -> u8` ordering `Provenance` (`2_u8`) strictly above `MaintainerOauth` (`1_u8`) per `PC-03@v2`).
//! - Validated `CAIP-2` chain-identifier, namespace-narrowed chain-identifier, and consuming narrowing value objects (`BS32@v3`, `XA-01@v3`) alongside explicit replay-keying value objects enforcing signature-byte-independent replay keying (`X33@v2`) over `ReplayKeyingModeIdentifier` from [`crate::key_commitment`]:
//!   - `Caip2ChainId` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`; private fields in declared order `namespace: Caip2ChainNamespace`, `chain_id: std::num::NonZeroU64`, `reference: String`, and `caip2_text: String` so derived `Ord` orders `Caip2ChainNamespace::Eip155` before `Caip2ChainNamespace::ChainPq` and then ascending numeric `std::num::NonZeroU64` `chain_id` with `reference` and `caip2_text` functionally determined, `Caip2ChainIdAdmissionReturn = Result<Caip2ChainId, IntentAndVoucherFormsError>`, `BS32@v3`):
//!     - Boundary producers: `Caip2ChainId::try_new(params: Caip2ChainIdConstructorParams) -> Caip2ChainIdAdmissionReturn` over `Caip2ChainIdConstructorParams { pub namespace: Caip2ChainNamespace, pub chain_id: u64 }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, zero production `Default`, refusing `chain_id == 0` with `Err(IntentAndVoucherFormsError::ZeroChainId)` and delegating to `Self::from_validated`) and `Caip2ChainId::try_from_caip2_text(caip2_text: &str) -> Caip2ChainIdAdmissionReturn` (`TryFrom<&str>`, enforcing `MIN_CAIP2_CHAIN_ID_BYTES..=MAX_CAIP2_CHAIN_ID_BYTES`, `CAIP-2` `[a-z0-9-]{3,8}:[-_a-zA-Z0-9]{1,32}` ASCII syntax, `Caip2ChainNamespace::try_from_name`, and canonical non-zero decimal `u64` `<reference>` without leading zeros).
//!     - Infallible producers, accessors, and narrowing: infallible `Caip2ChainId::from_validated(params: ValidatedCaip2ChainIdParams) -> Self` over `ValidatedCaip2ChainIdParams { pub namespace: Caip2ChainNamespace, pub chain_id: std::num::NonZeroU64 }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, zero production `Default`) with zero runtime checks, widenings `Eip155Caip2ChainId::into_caip2_chain_id`, `ChainPqCaip2ChainId::into_caip2_chain_id`, and `Caip2ChainIdNarrowing::into_caip2_chain_id`, `const fn namespace(&self) -> Caip2ChainNamespace`, `const fn chain_id(&self) -> u64`, `const fn nonzero_chain_id(&self) -> std::num::NonZeroU64`, `fn reference(&self) -> &str`, `fn as_caip2_text(&self) -> &str`, `Display::fmt`, and consuming `pub fn into_narrowing(self) -> Caip2ChainIdNarrowing`.
//!   - Namespace-narrowed `Eip155Caip2ChainId` and `ChainPqCaip2ChainId` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`; private `Caip2ChainId` guaranteed `Caip2ChainNamespace::Eip155` (`eip155:<chain_id>`) vs `Caip2ChainNamespace::ChainPq` (`chainpq:<chain_id>`), paired with `Eip155Caip2ChainIdAdmissionReturn = Result<Eip155Caip2ChainId, IntentAndVoucherFormsError>`, `ChainPqCaip2ChainIdAdmissionReturn = Result<ChainPqCaip2ChainId, IntentAndVoucherFormsError>`, `Eip155Caip2ChainIdConstructorParams { pub chain_id: u64 }`, `ChainPqCaip2ChainIdConstructorParams { pub chain_id: u64 }`, `ValidatedEip155Caip2ChainIdParams { pub chain_id: std::num::NonZeroU64 }`, and `ValidatedChainPqCaip2ChainIdParams { pub chain_id: std::num::NonZeroU64 }`, each params struct deriving `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash` with zero production `Default`):
//!     Constructed via boundary `try_new` (refusing `chain_id == 0` with `Err(IntentAndVoucherFormsError::ZeroChainId)` and delegating to `Self::from_validated`), infallible `from_validated` (delegating to `Caip2ChainId::from_validated` with fixed namespace and zero runtime checks), or `Caip2ChainId::into_narrowing`, and exposing `const fn namespace(&self) -> Caip2ChainNamespace`, `const fn chain_id(&self) -> u64`, `const fn nonzero_chain_id(&self) -> std::num::NonZeroU64`, `fn reference(&self) -> &str`, `fn as_caip2_text(&self) -> &str`, `const fn as_caip2_chain_id(&self) -> &Caip2ChainId`, total infallible `fn into_caip2_chain_id(self) -> Caip2ChainId`, and `Display::fmt`.
//!   - Closed consuming namespace-narrowing sum `Caip2ChainIdNarrowing` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; variants `Eip155(Eip155Caip2ChainId)` and `ChainPq(ChainPqCaip2ChainId)`), returned by `Caip2ChainId::into_narrowing(self) -> Caip2ChainIdNarrowing` via one exhaustive consuming `match` on `self.namespace` checking nothing again, exposing `const fn namespace(&self) -> Caip2ChainNamespace`, `const fn as_caip2_chain_id(&self) -> &Caip2ChainId`, and `fn into_caip2_chain_id(self) -> Caip2ChainId`.
//!   - `IntentNonce` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; private `counter: u64`, constructed exclusively via `IntentNonce::try_new(params: IntentNonceConstructorParams) -> IntentNonceTryNewReturn` over `IntentNonceConstructorParams { pub replay_mode: ReplayKeyingModeIdentifier, pub counter: u64 }` requiring `ReplayKeyingModeIdentifier::IntentCounter` and admitting `counter >= 0` (`0..=u64::MAX`) because freshly created `Base` and `Chain_PQ` accounts execute their initial state-mutating intent at `0`-indexed sequence number `0`, exposing `const fn counter(self) -> u64`, `const fn replay_mode(self) -> ReplayKeyingModeIdentifier`, and `checked_next(self) -> IntentNonceTryNewReturn` advancing via `u64::checked_add(1)` and refusing `u64::MAX` wraparound).
//!   - `VoucherNonce` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; private `nonce: u64`, constructed exclusively via `VoucherNonce::try_new(params: VoucherNonceConstructorParams) -> VoucherNonceTryNewReturn` over `VoucherNonceConstructorParams { pub replay_mode: ReplayKeyingModeIdentifier, pub nonce: u64 }` requiring `ReplayKeyingModeIdentifier::VoucherIdentifier` and `nonce >= 1` because claim-verifier attestation vouchers carry discrete `1`-indexed `(verifier_key_id, voucher_nonce)` issuance identifiers where `0` is refused to trap uninitialized or zeroed storage and calldata slots before spending an attestation (`PC-03@v2`, `X33@v2`, `XA-01@v3`), exposing `const fn nonce(self) -> u64` and `const fn replay_mode(self) -> ReplayKeyingModeIdentifier`).
//! - Closed bounded form descriptors (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` and `wire_code` order, `const fn name(self) -> &'static str`, `try_from_name(name: &str)` (`TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (`0_u8` reserved and refused), `try_from_wire_code(wire_code: u8)` (`TryFrom<u8>`), `const fn principal_form(self) -> PrincipalIdFormDescriptor` over [`crate::deployment_identity`], and `schema(self) -> IntentVoucherFormSchemaReturn` (`Result<FieldFrameSchema, IntentAndVoucherFormsError>`) over [`canonical_codec::field_frame`]:
//!   - `SignedIntentFormDescriptor` (`SignedIntentFormDescriptorAdmissionReturn`; `EvmEip712`, `PqNativeMlDsa87`, spellings `"signed_intent_evm_eip712"` and `"signed_intent_pq_native_ml_dsa_87"`, wire codes `1_u8` and `2_u8`, plus `const fn caip2_namespace(self) -> Caip2ChainNamespace` mapping `EvmEip712` to `Caip2ChainNamespace::Eip155` and `PqNativeMlDsa87` to `Caip2ChainNamespace::ChainPq` and boundary admission `admit_caip2_chain_id(self, caip2_text: &str) -> Caip2ChainIdAdmissionReturn` refusing cross-namespace `CAIP-2` chain IDs under `BS32@v3`):
//!     - `EvmEip712` schema: `[Uint64, Bytes20, Bytes20, Uint8, Uint64, Uint64, Bytes32, Bytes32, Bytes(MIN_INTENT_CALL_PAYLOAD_BYTES..=MAX_INTENT_CALL_PAYLOAD_BYTES), Uint16, Bytes64, Bytes(MIN_SIGNATURE_BYTES..=MAX_SIGNATURE_BYTES)]` with `max_encoded_bytes: MAX_EVM_SIGNED_INTENT_ABI_BYTES` (`1_578_080`), `MAX_EVM_SIGNED_INTENT_ENCODED_BYTES` (`1_578_081`) versioned product ceiling, `PrincipalIdFormDescriptor::EvmBytes20`, and `Caip2ChainNamespace::Eip155`.
//!     - `PqNativeMlDsa87` schema: `[Uint64, Bytes64, Bytes64, Uint8, Uint64, Uint64, Bytes64, Bytes(MIN_INTENT_CALL_PAYLOAD_BYTES..=MAX_INTENT_CALL_PAYLOAD_BYTES), Uint16, Bytes64, Bytes(ML_DSA_87_SIGNATURE_BYTES..=ML_DSA_87_SIGNATURE_BYTES)]` with `max_encoded_bytes: MAX_PQ_SIGNED_INTENT_ABI_BYTES` (`1_578_048`), `MAX_PQ_SIGNED_INTENT_ENCODED_BYTES` (`1_578_049`) versioned product ceiling, `PrincipalIdFormDescriptor::ProtocolBytes64`, and `Caip2ChainNamespace::ChainPq`.
//!   - `ClaimVoucherFormDescriptor` (`ClaimVoucherFormDescriptorAdmissionReturn`; `BaseDualSigned`, `PqPureMlDsa87`, spellings `"claim_voucher_base_dual_signed"` and `"claim_voucher_pq_pure_ml_dsa_87"`, wire codes `1_u8` and `2_u8`):
//!     - `BaseDualSigned` schema: `[Uint64, Bytes20, Uint64, Bytes64, Bytes20, Bytes64, Bytes64, Uint8, Bytes64, Uint64, Uint64, Uint16, Bytes64, Bytes(ML_DSA_87_SIGNATURE_BYTES..=ML_DSA_87_SIGNATURE_BYTES), Bytes64, Uint16, Bytes64, Bytes(MIN_CLASSICAL_SIGNATURE_BYTES..=MAX_CLASSICAL_SIGNATURE_BYTES)]` with `max_encoded_bytes: MAX_BASE_DUAL_CLAIM_VOUCHER_ABI_BYTES` (`5_632`), `MAX_BASE_DUAL_CLAIM_VOUCHER_ENCODED_BYTES` (`5_633`) versioned product ceiling, and `PrincipalIdFormDescriptor::EvmBytes20`.
//!     - `PqPureMlDsa87` schema: `[Uint64, Bytes64, Uint64, Bytes64, Bytes64, Bytes64, Bytes64, Uint8, Bytes64, Uint64, Uint64, Uint16, Bytes64, Bytes(ML_DSA_87_SIGNATURE_BYTES..=ML_DSA_87_SIGNATURE_BYTES)]` with `max_encoded_bytes: PQ_CLAIM_VOUCHER_ABI_BYTES` (`5_344`), `PQ_CLAIM_VOUCHER_ENCODED_BYTES` (`5_345`) versioned product ceiling, and `PrincipalIdFormDescriptor::ProtocolBytes64`.
//! - Typed views (`Clone`, `Debug`, `PartialEq`, `Eq`) exposing exact form-declared properties, `CAIP-2` chain-ID projection (`BS32@v3`), and signature-byte-independent unsigned preimage framing (`X33@v2`):
//!   - `EvmSignedIntentView { pub chain_id: u64, pub target_contract: [u8; EVM_PRINCIPAL_ID_BYTES], pub acting_identity: [u8; EVM_PRINCIPAL_ID_BYTES], pub action_kind: IntentActionKind, pub intent_nonce: IntentNonce, pub expires_at_unix_seconds: u64, pub eip712_domain_separator: [u8; EIP712_HASH_BYTES], pub eip712_struct_hash: [u8; EIP712_HASH_BYTES], pub call_payload: Vec<u8>, pub signer_scheme: SignatureSchemeId, pub signer_key_commitment: [u8; BYTES64_IDENTIFIER_BYTES], pub signature_bytes: Vec<u8> }`.
//!   - `PqSignedIntentView { pub chain_id: u64, pub target_contract: [u8; BYTES64_IDENTIFIER_BYTES], pub acting_identity: [u8; BYTES64_IDENTIFIER_BYTES], pub action_kind: IntentActionKind, pub intent_nonce: IntentNonce, pub expires_at_unix_seconds: u64, pub unsigned_intent_digest: [u8; BYTES64_IDENTIFIER_BYTES], pub call_payload: Vec<u8>, pub signer_scheme: SignatureSchemeId, pub signer_key_commitment: [u8; BYTES64_IDENTIFIER_BYTES], pub signature_bytes: Vec<u8> }`.
//!   - `SignedIntentView { EvmEip712(EvmSignedIntentView), PqNativeMlDsa87(PqSignedIntentView) }` exposing `const fn form_descriptor(&self) -> SignedIntentFormDescriptor`, `const fn intent_nonce(&self) -> IntentNonce`, `caip2_chain_id(&self) -> Caip2ChainIdAdmissionReturn` (projecting `EvmEip712` onto `eip155:<chain_id>` and `PqNativeMlDsa87` onto `chainpq:<chain_id>` per `BS32@v3`), and `encode_unsigned_frame(&self) -> UnsignedFrameEncodeReturn`:
//!     `encode_unsigned_frame` (`Result<Vec<u8>, IntentAndVoucherFormsError>`) validates `self.caip2_chain_id()` and frames `SIGNED_INTENT_DOMAIN_TAG`, `form_descriptor.wire_code()`, `caip2_chain_id.namespace().wire_code()`, and the unsigned call and `IntentNonce` fields via `EvmAbiCodec` while excluding `signer_scheme`, `signer_key_commitment`, and `signature_bytes` so re-signing or hybrid signature mauling never alters replay or deduplication keys (`BS32@v3`, `X33@v2`).
//!   - `BaseDualSignedClaimVoucherView { pub chain_id: u64, pub registry_contract: [u8; EVM_PRINCIPAL_ID_BYTES], pub voucher_nonce: VoucherNonce, pub verifier_key_id: [u8; BYTES64_IDENTIFIER_BYTES], pub claimant_identity: [u8; EVM_PRINCIPAL_ID_BYTES], pub claimant_pq_commitment: [u8; BYTES64_IDENTIFIER_BYTES], pub claimant_param_set_digest: [u8; BYTES64_IDENTIFIER_BYTES], pub proof_class: ClaimProofClassIdentifier, pub claim_set_root: MerkleRoot, pub issued_at_unix_seconds: u64, pub expires_at_unix_seconds: u64, pub pq_verifier_scheme: SignatureSchemeId, pub pq_verifier_key_commitment: [u8; BYTES64_IDENTIFIER_BYTES], pub mldsa87_signature: Vec<u8>, pub classical_verifier_key_id: [u8; BYTES64_IDENTIFIER_BYTES], pub classical_verifier_scheme: SignatureSchemeId, pub classical_verifier_key_commitment: [u8; BYTES64_IDENTIFIER_BYTES], pub classical_signature: Vec<u8> }`.
//!   - `PqClaimVoucherView { pub chain_id: u64, pub registry_contract: [u8; BYTES64_IDENTIFIER_BYTES], pub voucher_nonce: VoucherNonce, pub verifier_key_id: [u8; BYTES64_IDENTIFIER_BYTES], pub claimant_identity: [u8; BYTES64_IDENTIFIER_BYTES], pub claimant_pq_commitment: [u8; BYTES64_IDENTIFIER_BYTES], pub claimant_param_set_digest: [u8; BYTES64_IDENTIFIER_BYTES], pub proof_class: ClaimProofClassIdentifier, pub claim_set_root: MerkleRoot, pub issued_at_unix_seconds: u64, pub expires_at_unix_seconds: u64, pub pq_verifier_scheme: SignatureSchemeId, pub pq_verifier_key_commitment: [u8; BYTES64_IDENTIFIER_BYTES], pub mldsa87_signature: Vec<u8> }`.
//!   - `ClaimVoucherView { BaseDualSigned(BaseDualSignedClaimVoucherView), PqPureMlDsa87(PqClaimVoucherView) }` exposing `const fn form_descriptor(&self) -> ClaimVoucherFormDescriptor`, `const fn voucher_nonce(&self) -> VoucherNonce`, `const fn verifier_key_id(&self) -> [u8; BYTES64_IDENTIFIER_BYTES]`, and `encode_unsigned_voucher_preimage(&self) -> UnsignedFrameEncodeReturn`:
//!     `encode_unsigned_voucher_preimage` enforces `claimant_identity != registry_contract` (so an attestation voucher never names the escrow registry contract itself as beneficiary claimant, preventing self-claim authority confusion and trapped escrow entitlements) and frames `CLAIM_VOUCHER_SCHEMA_TAG`, `form_descriptor.wire_code()`, and the 11 unsigned `CT-CLAIM-VOUCHER-V1` payload fields via `EvmAbiCodec` while excluding `pq_verifier_scheme`, `pq_verifier_key_commitment`, `mldsa87_signature`, `classical_verifier_key_id`, `classical_verifier_scheme`, `classical_verifier_key_commitment`, and `classical_signature` (`PC-03@v2`, `X33@v2`).
//! - Move-only single-use boundary product wrappers (omitting `Clone` and `Copy`, never reference-shared via `Arc` or `Rc`, `Send + Sync + 'static`), each keeping `form_descriptor` and non-secret `custody: SingleUseWrapper` (`SingleUseFormDescriptor::PublicUnscoped`, `SingleUseMaterial::Public`, `CR-07@v2`) in private fields, sizing its `1`-byte `IntentAndVoucherEncodingVersion::V1`-prefixed buffer via checked `ENCODING_VERSION_TAG_BYTES.checked_add(abi_bytes.len())`, rendering only form-descriptor metadata in `Debug` and `Display`, and scrubbing inner payload buffers in place with `0_u8` on drop:
//!   - Shared wrapper operations: form encoder `try_new`, descriptor reader `form_descriptor`, non-consuming borrow-only receipt-decoder conformance check `decode_receipt`, durable-store custody borrow `expose_for_custody` returning `IntentVoucherCustodyBytesReturn<'a>` (`Result<&'a [u8], IntentAndVoucherFormsError>` on `SignedIntentProduct::expose_for_custody` and `ClaimVoucherProduct::expose_for_custody`), single-commit transition `commit` with pre-effect move recovery, and `KMAC256` fingerprinter `keyed_digest(&self, params: IntentVoucherKeyedDigestParams<'_>) -> IntentVoucherKeyedDigestReturn` (`Result<KeyedDigest, IntentAndVoucherFormsError>` over `IntentVoucherKeyedDigestParams<'a> { pub digest_key: &'a [u8], pub context: &'a [u8] }`, delegating `KeyedDigestParams` from [`boundary_wrappers::secret_wrapper`] to `SingleUseWrapper::keyed_digest` after checked `u32::try_from` and `usize::checked_add` context framing).
//!   - `SignedIntentProduct` (`SignedIntentConstructorParams { pub form_descriptor: SignedIntentFormDescriptor, pub view: SignedIntentView }`, `SignedIntentReceiptParams { pub accepted_form: SignedIntentFormDescriptor }`, `SignedIntentProductTryNewReturn`, `SignedIntentProductDecodeReceiptReturn`, `SignedIntentCommitReturn`, move-only `SignedIntentCommitError` (`Send + Sync + 'static`) carrying private `reason: IntentAndVoucherFormsError` and `unconsumed: Box<SignedIntentProduct>` with `reason(&self) -> &IntentAndVoucherFormsError`, `into_unconsumed(self) -> SignedIntentProduct`, form-descriptor-only `Debug` and `Display`, and `std::error::Error::source` returning `Some(&self.reason)`):
//!     Wraps `IntentAndVoucherEncodingVersion::V1`-prefixed `EvmAbiCodec` bytes via `SingleUseWrapper::try_new(SingleUseWrapperConstructorParams { form_descriptor: SingleUseFormDescriptor::PublicUnscoped { material_kind: PublicSingleUseMaterialKind::SignedIntent, declared_byte_length }, material: SingleUseMaterial::Public(versioned_bytes) })` from [`boundary_wrappers::single_use_wrapper`].
//!   - `ClaimVoucherProduct` (`ClaimVoucherConstructorParams { pub form_descriptor: ClaimVoucherFormDescriptor, pub view: ClaimVoucherView }`, `ClaimVoucherReceiptParams { pub accepted_form: ClaimVoucherFormDescriptor }`, `ClaimVoucherProductTryNewReturn`, `ClaimVoucherProductDecodeReceiptReturn`, `ClaimVoucherCommitReturn`, move-only `ClaimVoucherCommitError` (`Send + Sync + 'static`) carrying private `reason: IntentAndVoucherFormsError` and `unconsumed: Box<ClaimVoucherProduct>` with `reason(&self) -> &IntentAndVoucherFormsError`, `into_unconsumed(self) -> ClaimVoucherProduct`, form-descriptor-only `Debug` and `Display`, and `std::error::Error::source` returning `Some(&self.reason)`):
//!     Wraps `IntentAndVoucherEncodingVersion::V1`-prefixed `EvmAbiCodec` bytes via `SingleUseWrapper::try_new(SingleUseWrapperConstructorParams { form_descriptor: SingleUseFormDescriptor::PublicUnscoped { material_kind: PublicSingleUseMaterialKind::ClaimVoucher, declared_byte_length }, material: SingleUseMaterial::Public(versioned_bytes) })` from [`boundary_wrappers::single_use_wrapper`].
//! - Uniquely owned thread-safe error `IntentAndVoucherFormsError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw secret bytes, delegating `std::error::Error::source` solely on `CanonicalCodec`, `SingleUseWrapper`, `DeploymentIdentity`, `MerkleCommitment`, and `KeyCommitment`):
//!   - Callee-error, versioned-encoding, boundary-identifier, and `CAIP-2` variants: `CanonicalCodec(CanonicalCodecError)`, `SingleUseWrapper(SingleUseWrapperError)`, `DeploymentIdentity(DeploymentIdentityError)`, `MerkleCommitment(MerkleCommitmentError)`, `KeyCommitment(KeyCommitmentError)`, `EmptyProductEncoding`, `UnsupportedEncodingVersion { wire_code: u8 }`, `UnknownIdentifierName { domain: IntentAndVoucherDomain, unrecognized_name: String }`, `UnknownU8WireCode { domain: IntentAndVoucherDomain, wire_code: u8 }`, `InvalidCaip2ChainIdSyntax { byte_length: usize }`, `InvalidCaip2ChainReference { namespace: Caip2ChainNamespace, byte_length: usize }`, and `Caip2NamespaceMismatch { form_descriptor: SignedIntentFormDescriptor, expected_namespace: Caip2ChainNamespace, actual_namespace: Caip2ChainNamespace }`.
//!   - Digest-transcript, explicit-nonce, and canonical-reencoding variants: `DigestContextExceedsMaximum { actual_bytes: usize, max_bytes: usize }`, `DigestTranscriptLengthOverflow { context_bytes: usize }`, `InvalidIntentReplayKeyingMode { actual_mode: ReplayKeyingModeIdentifier }`, `IntentNonceOverflow`, `InvalidVoucherReplayKeyingMode { actual_mode: ReplayKeyingModeIdentifier }`, `ZeroVoucherNonce`, and `NonCanonicalReencoding`.
//!   - Signed-intent conformance variants: `SignedIntentFormMismatch { expected_form: SignedIntentFormDescriptor, actual_form: SignedIntentFormDescriptor }`, `ZeroChainId`, `ZeroIntentExpiry`, `ZeroEip712DomainSeparator`, `ZeroEip712StructHash`, `ZeroUnsignedIntentDigest`, `IntentCallPayloadLengthOutOfBounds { min_bytes: usize, max_bytes: usize, actual_bytes: usize }`, `NonMlDsa87PqIntentSigner { actual_scheme: SignatureSchemeId }`, `ZeroSignerKeyCommitment`, `SignatureLengthOutOfBounds { scheme_id: SignatureSchemeId, min_bytes: usize, max_bytes: usize, actual_bytes: usize }`, and `ZeroSignatureBytes { scheme_id: SignatureSchemeId }`.
//!   - Claim-voucher conformance variants: `ClaimVoucherFormMismatch { expected_form: ClaimVoucherFormDescriptor, actual_form: ClaimVoucherFormDescriptor }`, `ZeroVerifierKeyId`, `ClaimantMatchesRegistryContract`, `NonCtMerkle512ClaimSetRoot { actual_scheme_id: CommitmentSchemeId }`, `InvalidVoucherValidityWindow { issued_at_unix_seconds: u64, expires_at_unix_seconds: u64 }`, `NonMlDsa87VoucherAttestor { actual_scheme: SignatureSchemeId }`, `ZeroVoucherVerifierKeyCommitment`, `NonClassicalDualVoucherScheme { actual_scheme: SignatureSchemeId }`, `ZeroClassicalVerifierKeyId`, and `DuplicateDualVoucherKeyCommitment`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Constant-time `subtle::ConstantTimeEq`, `PartialEq`, and `Eq` on `SignedIntentProduct` and `ClaimVoucherProduct`, plus `PartialEq` and `Eq` on `SignedIntentCommitError` and `ClaimVoucherCommitError`.
//!   - Function mock `mock_signature_byte_bounds_for_scheme` (`SignatureByteBoundsForSchemeFn`) for standalone `signature_byte_bounds_for_scheme`.
//!   - Owned-object `<Type>Overrides` and `build_<type>` builders for `CAIP-2`, narrowed `CAIP-2`, replay-nonce, and typed-view structs: `Caip2ChainIdConstructorParams` (`Caip2ChainIdConstructorParamsOverrides`, `build_caip2_chain_id_constructor_params`, `build_caip2_chain_id`), `ValidatedCaip2ChainIdParams` (`ValidatedCaip2ChainIdParamsOverrides`, `build_validated_caip2_chain_id_params`), `Eip155Caip2ChainIdConstructorParams` (`Eip155Caip2ChainIdConstructorParamsOverrides`, `build_eip155_caip2_chain_id_constructor_params`, `build_eip155_caip2_chain_id`), `ValidatedEip155Caip2ChainIdParams` (`ValidatedEip155Caip2ChainIdParamsOverrides`, `build_validated_eip155_caip2_chain_id_params`),
//!     `ChainPqCaip2ChainIdConstructorParams` (`ChainPqCaip2ChainIdConstructorParamsOverrides`, `build_chain_pq_caip2_chain_id_constructor_params`, `build_chain_pq_caip2_chain_id`), `ValidatedChainPqCaip2ChainIdParams` (`ValidatedChainPqCaip2ChainIdParamsOverrides`, `build_validated_chain_pq_caip2_chain_id_params`), `IntentNonceConstructorParams` + `build_intent_nonce`, `VoucherNonceConstructorParams` + `build_voucher_nonce`, `EvmSignedIntentView`, `PqSignedIntentView`, `BaseDualSignedClaimVoucherView`, and `PqClaimVoucherView`.
//!   - Owned-object `<Type>Overrides` and `build_<type>` builders for product wrappers, commit errors, and digest params: `SignedIntentConstructorParams` + `build_signed_intent_product` + `build_signed_intent_product_from_custody`, `SignedIntentReceiptParams`, `SignedIntentCommitError` (`SignedIntentCommitErrorOverrides`, `build_signed_intent_commit_error`), `ClaimVoucherConstructorParams` + `build_claim_voucher_product` + `build_claim_voucher_product_from_custody`, `ClaimVoucherReceiptParams`, `ClaimVoucherCommitError` (`ClaimVoucherCommitErrorOverrides`, `build_claim_voucher_commit_error`), and handed-borrow `IntentVoucherKeyedDigestParams` (taking `digest_key` and `context` ahead of `IntentVoucherKeyedDigestParamsOverrides`).
//!   - Named `proptest` strategy return aliases (`Caip2ChainIdStrategy = BoxedStrategy<Caip2ChainId>`, `Eip155Caip2ChainIdStrategy = BoxedStrategy<Eip155Caip2ChainId>`, `ChainPqCaip2ChainIdStrategy = BoxedStrategy<ChainPqCaip2ChainId>`, `SignedIntentProductStrategy = BoxedStrategy<SignedIntentProduct>`, `ClaimVoucherProductStrategy = BoxedStrategy<ClaimVoucherProduct>`), package-private `proptest` sample structs and strategy aliases (`DistinctBytes20Pair*`, `DistinctBytes64Pair*`, `VoucherValidityWindow*`, and `ClassicalSchemeSignature*`), multi-sample `CAIP-2` chain-ID strategies (`arb_caip2_chain_id`, `arb_eip155_caip2_chain_id`, `arb_chain_pq_caip2_chain_id`), and multi-sample seeded valid-form builders covering every closed `*FormDescriptor` variant, boundary extreme, and seeded interior range (`arb_signed_intent_product_for_form`, `arb_signed_intent_product`, `arb_claim_voucher_product_for_form`, `arb_claim_voucher_product`).
//!   - Shrinking malformed-encoding generators (`arb_malformed_signed_intent_product`, `arb_malformed_claim_voucher_product`) composing empty product encodings (`1`-byte `V1` tag with `0` ABI payload bytes), unsupported `IntentAndVoucherEncodingVersion` wire codes (`0_u8`, `2_u8..=u8::MAX`), `SingleUseFormDescriptor` mismatches, `V1`-prefixed `arb_malformed_evm_abi_bytes` from [`canonical_codec::evm_abi`], and `V1`-prefixed domain-invariant corruptions wrapped under valid form descriptors.
//!   - Reusable four-slot form conformance runner `run_intent_and_voucher_form_conformance(deps: &IntentVoucherConformanceDeps, params: IntentVoucherConformanceParams, payload: IntentVoucherConformancePayload) -> IntentVoucherConformanceReturn` (`Result<IntentVoucherConformanceSuccessReturn, IntentVoucherConformanceError>`, `IntentVoucherConformanceFn`), function mock `mock_run_intent_and_voucher_form_conformance`, and `<Type>Overrides` plus `build_<type>` builders for all conformance and regression structs:
//!     - Conformance sample and check types: `MalformedSignedIntentSample` (`form_descriptor`, `raw_encoding`), `MalformedClaimVoucherSample` (`form_descriptor`, `raw_encoding`), cloneable `IntentVoucherProductSample` (`ValidSignedIntent(Box<SignedIntentView>)`, `MalformedSignedIntent(MalformedSignedIntentSample)`, `ValidClaimVoucher(Box<ClaimVoucherView>)`, `MalformedClaimVoucher(MalformedClaimVoucherSample)`), and closed `IntentVoucherConformanceCheck` (`SignedIntentValidRoundTrip`, `SignedIntentUnsignedFrameInvariance`, `SignedIntentMalformedRefusal`, `ClaimVoucherValidRoundTrip`, `ClaimVoucherUnsignedPreimageInvariance`, `ClaimVoucherMalformedRefusal`, exposing `ALL` and `name`).
//!     - Persisted conformance and fuzz regression-fixture types: `IntentVoucherRegressionCase` (`check`, `sample`) and fuzz-persisted `IntentAndVoucherFormsRegressionCase` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`; `raw_input: Vec<u8>`, `IntentAndVoucherFormsRegressionCaseOverrides`, `build_intent_and_voucher_forms_regression_case`).
//!     - Conformance slot, success, and error types: `IntentVoucherConformanceDeps`, `IntentVoucherConformanceParams` (`proptest_cases`, `seed`), `IntentVoucherConformancePayload` (`regression_cases`), `IntentVoucherConformanceSuccessReturn` (`cases_verified`), and uniquely owned thread-safe `IntentVoucherConformanceError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`: `ValidSampleDecodeFailed`, `NonDeterministicReencode`, `UnsignedTranscriptMutatedBySignature`, `MalformedSampleAccepted`).
//! - Coverage-guided fuzz target `fuzz/fuzz_targets/intent_and_voucher_forms.rs` in `packages/protocol-products/fuzz` exercising only the public and `test-support` surface across `SignedIntentProduct::decode_receipt`, `ClaimVoucherProduct::decode_receipt`, `Caip2ChainId::try_from_caip2_text`, `Eip155Caip2ChainId::try_new`, `ChainPqCaip2ChainId::try_new`, `Caip2ChainId::into_narrowing` round-trips, `SignedIntentFormDescriptor::admit_caip2_chain_id`, `IntentNonce::try_new`, `VoucherNonce::try_new`, and closed identifier and form-descriptor `try_from_name` / `try_from_wire_code` boundary admissions, seeded from `arb_malformed_signed_intent_product` and `arb_malformed_claim_voucher_product` with reduced failing inputs persisted as `IntentAndVoucherFormsRegressionCase` fixtures replayed by the unit tests (`BS32@v3`, `LC-13@v2`, `PC-03@v2`, `X33@v2`, `XA-01@v3`).
//!
//! Branches (`IntentAndVoucherDomain`, `IntentAndVoucherEncodingVersion`, `Caip2ChainNamespace`, `IntentActionKind`, and `ClaimProofClassIdentifier` `name`, `wire_code`, `requires_control_branch`, and `strength_rank`):
//! - `BRANCH-IDENTIFIER-SPELLING-CODE-AND-POLICY@v2`: Condition: any closed variant of `IntentAndVoucherDomain`, `IntentAndVoucherEncodingVersion`, `Caip2ChainNamespace`, `IntentActionKind`, or `ClaimProofClassIdentifier` is queried via `name(self)`, `wire_code(self)`, `requires_control_branch(self)`, or `strength_rank(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct static lowercase snake-case `&'static str` spelling, nonzero `u8` wire code (`0_u8` reserved), `LC-13@v2` control-branch boolean (`true` for `BindHandshakeKey`, `RotatePqKeyCommitment`, `AdmitDevice`, `RescopeDevice`, and `RevokeDevice`; `false` otherwise), or `PC-03@v2` publisher-proof strength rank (`2_u8` for `Provenance`, `1_u8` for `MaintainerOauth`).
//!   Dependency: none.
//!   Outcome: returns the exact `&'static str`, nonzero `u8`, or `bool`.
//!
//! Branches (`IntentAndVoucherDomain::try_from_name`, `IntentAndVoucherEncodingVersion::try_from_name`, `Caip2ChainNamespace::try_from_name`, `IntentActionKind::try_from_name`, `ClaimProofClassIdentifier::try_from_name`):
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME@v2`: Condition: boundary `name` matches one spelling in the target identifier's `ALL` slice.
//!   Decision: total spelling comparison locates the unique identifier variant owning `name`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME@v2`: Condition: boundary `name` matches no spelling in the target identifier's `ALL` slice.
//!   Decision: spelling scan exhausts `ALL` without a match.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(IntentAndVoucherFormsError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//!
//! Branches (`IntentAndVoucherDomain::try_from_wire_code`, `IntentAndVoucherEncodingVersion::try_from_wire_code`, `Caip2ChainNamespace::try_from_wire_code`, `IntentActionKind::try_from_wire_code`, `ClaimProofClassIdentifier::try_from_wire_code`):
//! - `BRANCH-U8-WIRE-CODE-ADMIT-KNOWN@v2`: Condition: boundary `wire_code` equals the declared nonzero `u8` code of a variant in the target identifier's `ALL` slice.
//!   Decision: exhaustive `match` maps `wire_code` to its owning variant.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-U8-WIRE-CODE-REFUSE-UNKNOWN@v2`: Condition: boundary `wire_code` matches no variant in the target identifier's `ALL` slice (including `0_u8` and out-of-range codes).
//!   Decision: boundary check fails closed on unrecognized `u8` wire code.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Err(IntentAndVoucherFormsError::UnknownU8WireCode { domain, wire_code })`.
//!
//! Branches (`Caip2ChainId::try_new`, `Caip2ChainId::from_validated`, `Caip2ChainId::try_from_caip2_text`, `Caip2ChainId::namespace`, `Caip2ChainId::chain_id`, `Caip2ChainId::nonzero_chain_id`, `Caip2ChainId::reference`, `Caip2ChainId::as_caip2_text`, `Caip2ChainId::fmt`, `Caip2ChainId::cmp`, `Caip2ChainId::partial_cmp`):
//! - `BRANCH-CAIP2-CHAIN-ID-TRY-NEW-ZERO-REFUSAL`: Condition: `params.chain_id == 0` (`std::num::NonZeroU64::new(params.chain_id)` returns `None`). Decision: refuses zero chain identifier ahead of `CAIP-2` string formatting (`BS32@v3`, `XA-01@v3`). Dependency: `std::num::NonZeroU64::new`. Outcome: returns `Err(IntentAndVoucherFormsError::ZeroChainId)`.
//! - `BRANCH-CAIP2-CHAIN-ID-TRY-NEW-VALID@v2`: Condition: `params.chain_id >= 1` (`std::num::NonZeroU64::new(params.chain_id)` returns `Some(nonzero_chain_id)`). Decision: narrows `params.chain_id` to `std::num::NonZeroU64` and delegates to `Caip2ChainId::from_validated(ValidatedCaip2ChainIdParams { namespace: params.namespace, chain_id: nonzero_chain_id })` (`BS32@v3`, `XA-01@v3`). Dependency: `std::num::NonZeroU64::new` and `Caip2ChainId::from_validated`. Outcome: returns `Ok(Caip2ChainId)` holding `params.namespace`, `nonzero_chain_id` (`chain_id(&self)` returning `params.chain_id` and `nonzero_chain_id(&self)` returning `nonzero_chain_id`), decimal `reference`, and canonical `caip2_text`.
//! - `BRANCH-CAIP2-CHAIN-ID-FROM-VALIDATED`: Condition: caller supplies `ValidatedCaip2ChainIdParams { namespace, chain_id }` carrying any closed `Caip2ChainNamespace` (`Eip155` or `ChainPq`) and `chain_id: std::num::NonZeroU64`. Decision: infallibly formats decimal `reference` without leading zeros and canonical `<namespace>:<chain_id>` ASCII `caip2_text` from `namespace.name()` and `chain_id` with zero runtime check, `unwrap`, `expect`, or `panic!` (`BS32@v3`, `XA-01@v3`).
//!   Dependency: `Caip2ChainNamespace::name`. Outcome: returns `Caip2ChainId` holding `(namespace, chain_id, reference, caip2_text)` with `namespace(&self) == namespace`, `chain_id(&self) == chain_id.get()`, `nonzero_chain_id(&self) == chain_id`, `reference(&self)` borrowing `&str`, and `as_caip2_text(&self)` (and `Display::fmt`) rendering canonical `<namespace>:<chain_id>`.
//! - `BRANCH-CAIP2-CHAIN-ID-PARSE-SYNTAX-REFUSAL`: Condition: `caip2_text.len()` lies outside `MIN_CAIP2_CHAIN_ID_BYTES..=MAX_CAIP2_CHAIN_ID_BYTES` (`5..=41`), `caip2_text` does not contain a single `':'` separator, `<namespace>` violates `3..=8` lowercase ASCII `[a-z0-9-]`, or `<reference>` violates `1..=32` ASCII `[-_a-zA-Z0-9]`. Decision: boundary `CAIP-2` grammar validator rejects malformed chain-ID text ahead of namespace or numeric admission (`BS32@v3`, `XA-01@v3`). Dependency: none. Outcome: returns `Err(IntentAndVoucherFormsError::InvalidCaip2ChainIdSyntax { byte_length: caip2_text.len() })`.
//! - `BRANCH-CAIP2-CHAIN-ID-PARSE-UNKNOWN-NAMESPACE`: Condition: `caip2_text` satisfies `CAIP-2` `<namespace>:<reference>` ASCII syntax within `5..=41` bytes and `Caip2ChainNamespace::try_from_name(namespace)` fails. Decision: refuses unadmitted `CAIP-2` namespace outside `{"eip155", "chainpq"}` (`BS32@v3`). Dependency: `Caip2ChainNamespace::try_from_name`. Outcome: returns `Err(IntentAndVoucherFormsError::UnknownIdentifierName { domain: IntentAndVoucherDomain::Caip2ChainNamespace, unrecognized_name })`.
//! - `BRANCH-CAIP2-CHAIN-ID-PARSE-INVALID-REFERENCE`: Condition: `caip2_text` carries an admitted `Caip2ChainNamespace` (`Eip155` or `ChainPq`), and `<reference>` contains non-ASCII-digit bytes, starts with `'0'` on a multi-digit string, or overflows `u64::from_str`. Decision: refuses non-canonical or overflowing decimal `<chain_id>` reference (`BS32@v3`, `XA-01@v3`). Dependency: `Caip2ChainNamespace::try_from_name`. Outcome: returns `Err(IntentAndVoucherFormsError::InvalidCaip2ChainReference { namespace, byte_length: reference.len() })`.
//! - `BRANCH-CAIP2-CHAIN-ID-PARSE-ZERO-CHAIN-ID`: Condition: `caip2_text` carries an admitted `Caip2ChainNamespace` and `<reference>` equals `"0"`. Decision: refuses zero chain ID (`BS32@v3`, `XA-01@v3`). Dependency: `Caip2ChainNamespace::try_from_name`. Outcome: returns `Err(IntentAndVoucherFormsError::ZeroChainId)`.
//! - `BRANCH-CAIP2-CHAIN-ID-PARSE-VALID-AND-PROJECTION@v2`: Condition: `caip2_text` lies within `5..=41` bytes, `<namespace>` admits `Caip2ChainNamespace::Eip155` or `Caip2ChainNamespace::ChainPq`, and `<reference>` parses as canonical decimal `chain_id >= 1` (`std::num::NonZeroU64`) without leading zeros.
//!   Decision: constructs validated `Caip2ChainId` via `Caip2ChainId::try_new` (delegating to `Caip2ChainId::from_validated`), with `namespace(&self)` returning `Caip2ChainNamespace`, `chain_id(&self)` returning `u64`, `nonzero_chain_id(&self)` returning `std::num::NonZeroU64`, `reference(&self)` borrowing `&str`, and `as_caip2_text(&self)` (and `Display::fmt`) rendering canonical `<namespace>:<chain_id>` (`BS32@v3`, `XA-01@v3`). Dependency: `Caip2ChainNamespace::try_from_name` and `Caip2ChainId::try_new`. Outcome: returns `Ok(Caip2ChainId)`.
//! - `BRANCH-CAIP2-CHAIN-ID-CANONICAL-ORDER@v2`: Condition: validated `Caip2ChainId`, `Eip155Caip2ChainId`, `ChainPqCaip2ChainId`, or `Caip2ChainIdNarrowing` values across `Caip2ChainNamespace::Eip155` and `Caip2ChainNamespace::ChainPq` and distinct `std::num::NonZeroU64` `chain_id` values (including multi-digit numeric boundaries such as `2` versus `10`) are compared via derived `PartialOrd` / `Ord` or collected into `BTreeSet`.
//!   Decision: derived lexicographic `Ord` over private `(namespace: Caip2ChainNamespace, chain_id: std::num::NonZeroU64, reference: String, caip2_text: String)` compares `Caip2ChainNamespace` first (`Eip155` at `1_u8` strictly before `ChainPq` at `2_u8`) and `chain_id: std::num::NonZeroU64` numerically second ahead of functionally determined `reference` and `caip2_text` (propagated directly to `Eip155Caip2ChainId`, `ChainPqCaip2ChainId`, and `Caip2ChainIdNarrowing`) so multi-digit chain IDs never invert under ASCII string order (`BS32@v3`).
//!   Dependency: `Caip2ChainNamespace::cmp` and `std::num::NonZeroU64::cmp`. Outcome: `Ord::cmp` returns deterministic total `std::cmp::Ordering` (`PartialOrd::partial_cmp` returns `Some(Ordering)`), `eip155:<chain_id>` identifiers sort strictly before `chainpq:<chain_id>` identifiers, same-namespace identifiers sort by ascending numeric `chain_id` (`eip155:2 < eip155:10`, `chainpq:2 < chainpq:10`), and `BTreeSet` deduplicates equal identifiers and iterates in canonical ascending order independent of insertion order.
//!
//! Branches (`Caip2ChainId::into_narrowing` and `Caip2ChainIdNarrowing::namespace`, `Caip2ChainIdNarrowing::as_caip2_chain_id`, `Caip2ChainIdNarrowing::into_caip2_chain_id`):
//! - `BRANCH-CAIP2-CHAIN-ID-NARROW-EIP155`: Condition: `self.namespace == Caip2ChainNamespace::Eip155` when `Caip2ChainId::into_narrowing(self)` is invoked (or `Caip2ChainIdNarrowing::Eip155(narrowed)` is queried via `namespace`, `as_caip2_chain_id`, or `into_caip2_chain_id`). Decision: one exhaustive consuming `match` on `self.namespace` seals `self` directly inside `Eip155Caip2ChainId` checking nothing again (`BS32@v3`, `XA-01@v3`), and `Caip2ChainIdNarrowing::Eip155` projects `Caip2ChainNamespace::Eip155`, borrows `&Caip2ChainId`, and widens infallibly back to `Caip2ChainId`.
//!   Dependency: `Eip155Caip2ChainId::as_caip2_chain_id` and `Eip155Caip2ChainId::into_caip2_chain_id`. Outcome: returns `Caip2ChainIdNarrowing::Eip155(Eip155Caip2ChainId)` preserving `chain_id`, `nonzero_chain_id`, `reference`, and `caip2_text` (`eip155:<chain_id>`), and round-trips losslessly to `Caip2ChainId`.
//! - `BRANCH-CAIP2-CHAIN-ID-NARROW-CHAIN-PQ`: Condition: `self.namespace == Caip2ChainNamespace::ChainPq` when `Caip2ChainId::into_narrowing(self)` is invoked (or `Caip2ChainIdNarrowing::ChainPq(narrowed)` is queried via `namespace`, `as_caip2_chain_id`, or `into_caip2_chain_id`). Decision: one exhaustive consuming `match` on `self.namespace` seals `self` directly inside `ChainPqCaip2ChainId` checking nothing again (`BS32@v3`, `XA-01@v3`), and `Caip2ChainIdNarrowing::ChainPq` projects `Caip2ChainNamespace::ChainPq`, borrows `&Caip2ChainId`, and widens infallibly back to `Caip2ChainId`.
//!   Dependency: `ChainPqCaip2ChainId::as_caip2_chain_id` and `ChainPqCaip2ChainId::into_caip2_chain_id`. Outcome: returns `Caip2ChainIdNarrowing::ChainPq(ChainPqCaip2ChainId)` preserving `chain_id`, `nonzero_chain_id`, `reference`, and `caip2_text` (`chainpq:<chain_id>`), and round-trips losslessly to `Caip2ChainId`.
//!
//! Branches (`Eip155Caip2ChainId` and `ChainPqCaip2ChainId` `try_new`, `from_validated`, `namespace`, `chain_id`, `nonzero_chain_id`, `reference`, `as_caip2_text`, `as_caip2_chain_id`, `into_caip2_chain_id`, and `Display::fmt`):
//! - `BRANCH-NARROWED-CAIP2-CHAIN-ID-TRY-NEW-ZERO-REFUSAL`: Condition: `params.chain_id == 0` in `Eip155Caip2ChainId::try_new` or `ChainPqCaip2ChainId::try_new` (`std::num::NonZeroU64::new(params.chain_id)` returns `None`). Decision: refuses zero chain identifier at the boundary ahead of `Caip2ChainId` construction (`BS32@v3`, `XA-01@v3`). Dependency: `std::num::NonZeroU64::new`. Outcome: returns `Err(IntentAndVoucherFormsError::ZeroChainId)`.
//! - `BRANCH-NARROWED-CAIP2-CHAIN-ID-VALID-INFALLIBLE-AND-WIDENING`: Condition: `params.chain_id >= 1` in `Eip155Caip2ChainId::try_new` or `ChainPqCaip2ChainId::try_new`, or `ValidatedEip155Caip2ChainIdParams` / `ValidatedChainPqCaip2ChainIdParams` (`chain_id: std::num::NonZeroU64`) is supplied to `Eip155Caip2ChainId::from_validated` / `ChainPqCaip2ChainId::from_validated`, or a validated `Eip155Caip2ChainId` / `ChainPqCaip2ChainId` is inspected or widened via `into_caip2_chain_id(self)`.
//!   Decision: `from_validated` delegates infallibly to `Caip2ChainId::from_validated` with fixed `Caip2ChainNamespace::Eip155` or `Caip2ChainNamespace::ChainPq` and zero runtime checks (`try_new` delegating non-zero `NonZeroU64` to `Self::from_validated`), accessors project fixed `namespace`, `chain_id`, `nonzero_chain_id`, `reference`, `as_caip2_text`, `as_caip2_chain_id`, and `Display::fmt` (`eip155:<chain_id>` or `chainpq:<chain_id>`), and `into_caip2_chain_id(self)` moves out the inner `Caip2ChainId` infallibly with zero runtime checks or reallocation (`BS32@v3`, `XA-01@v3`).
//!   Dependency: `std::num::NonZeroU64::new` and `Caip2ChainId::from_validated`. Outcome: returns `Ok(Eip155Caip2ChainId)` or `Ok(ChainPqCaip2ChainId)` from `try_new`, `Eip155Caip2ChainId` or `ChainPqCaip2ChainId` directly from `from_validated`, exact namespace-locked projections, and the widened `Caip2ChainId` from `into_caip2_chain_id`.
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
//! - `BRANCH-INTENT-NONCE-CHECKED-NEXT-OVERFLOW@v2`: Condition: `self.counter.checked_add(1)` returns `None` (`self.counter == u64::MAX`, zero bare `+`).
//!   Decision: checked `u64::checked_add` refuses monotonic sequence wraparound.
//!   Dependency: `u64::checked_add`.
//!   Outcome: returns `Err(IntentAndVoucherFormsError::IntentNonceOverflow)`.
//! - `BRANCH-INTENT-NONCE-CHECKED-NEXT-SUCCESS@v2`: Condition: `self.counter.checked_add(1)` returns `Some(next_counter)` (`self.counter < u64::MAX`, zero bare `+`).
//!   Decision: advances the monotonic account sequence counter by `1` via `u64::checked_add(1)` without wraparound.
//!   Dependency: `u64::checked_add` and `IntentNonce::try_new`.
//!   Outcome: returns `Ok(IntentNonce)` holding `next_counter`.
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
//! Branches (`SignedIntentFormDescriptor` and `ClaimVoucherFormDescriptor` `name`, `try_from_name`, `wire_code`, `try_from_wire_code`, `principal_form`, `caip2_namespace`, `admit_caip2_chain_id`, `schema`, plus `SignedIntentView` and `ClaimVoucherView` `form_descriptor`, `intent_nonce`, `caip2_chain_id`, `voucher_nonce`, `verifier_key_id`):
//! - `BRANCH-FORM-DESCRIPTOR-SPELLING-CODE-AND-PROJECTION@v2`: Condition: any closed `SignedIntentFormDescriptor` or `ClaimVoucherFormDescriptor` variant or typed view is queried for `name`, `wire_code`, `principal_form`, `caip2_namespace`, `form_descriptor`, `intent_nonce`, `voucher_nonce`, or `verifier_key_id`.
//!   Decision: exhaustive `match` projects each variant onto its static spelling, nonzero `u8` wire code, `PrincipalIdFormDescriptor` (`EvmBytes20` for `EvmEip712` and `BaseDualSigned`; `ProtocolBytes64` for `PqNativeMlDsa87` and `PqPureMlDsa87`), `Caip2ChainNamespace` (`Eip155` for `EvmEip712`; `ChainPq` for `PqNativeMlDsa87` under `BS32@v3`), or explicit replay-keying field.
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
//! - `BRANCH-FORM-DESCRIPTOR-SCHEMA@v2`: Condition: any closed `SignedIntentFormDescriptor` or `ClaimVoucherFormDescriptor` variant is queried via `schema(self)`.
//!   Decision: constructs the validated `FieldFrameSchema` for the form's `32`-byte-word `EvmAbiCodec` layout bounded by its exact inner `*_ABI_BYTES` ceiling (`MAX_EVM_SIGNED_INTENT_ABI_BYTES`, `MAX_PQ_SIGNED_INTENT_ABI_BYTES`, `MAX_BASE_DUAL_CLAIM_VOUCHER_ABI_BYTES`, or `PQ_CLAIM_VOUCHER_ABI_BYTES`).
//!   Dependency: `FieldFrameSchema::try_new` from [`canonical_codec::field_frame`].
//!   Outcome: returns `Ok(FieldFrameSchema)` matching the form's field sequence and inner `*_ABI_BYTES` ceiling.
//! - `BRANCH-SIGNED-INTENT-ADMIT-CAIP2-PARSE-REFUSAL`: Condition: `Caip2ChainId::try_from_caip2_text(caip2_text)` fails during `SignedIntentFormDescriptor::admit_caip2_chain_id(self, caip2_text)`.
//!   Decision: propagates the `CAIP-2` syntax, unknown-namespace, invalid-reference, or zero-chain-ID refusal unchanged ahead of form-namespace matching (`BS32@v3`).
//!   Dependency: `Caip2ChainId::try_from_caip2_text`.
//!   Outcome: returns `Err(IntentAndVoucherFormsError)` unchanged.
//! - `BRANCH-SIGNED-INTENT-ADMIT-CAIP2-NAMESPACE-MISMATCH`: Condition: `Caip2ChainId::try_from_caip2_text(caip2_text)` succeeds with `caip2_id.namespace() != self.caip2_namespace()`.
//!   Decision: refuses cross-namespace wallet chain ID so `EIP-1193`/`EIP-712` (`EvmEip712`) never accepts `chainpq:<chain_id>` and `ct_signIntent` (`PqNativeMlDsa87`) never accepts `eip155:<chain_id>` (`BS32@v3`).
//!   Dependency: `Caip2ChainId::try_from_caip2_text` and `SignedIntentFormDescriptor::caip2_namespace`.
//!   Outcome: returns `Err(IntentAndVoucherFormsError::Caip2NamespaceMismatch { form_descriptor: self, expected_namespace: self.caip2_namespace(), actual_namespace: caip2_id.namespace() })`.
//! - `BRANCH-SIGNED-INTENT-ADMIT-CAIP2-VALID`: Condition: `Caip2ChainId::try_from_caip2_text(caip2_text)` succeeds with `caip2_id.namespace() == self.caip2_namespace()`.
//!   Decision: admits the namespace-matched `Caip2ChainId` for `self` (`BS32@v3`).
//!   Dependency: `Caip2ChainId::try_from_caip2_text` and `SignedIntentFormDescriptor::caip2_namespace`.
//!   Outcome: returns `Ok(caip2_id)`.
//! - `BRANCH-SIGNED-INTENT-VIEW-CAIP2-ZERO-CHAIN-ID`: Condition: `SignedIntentView::caip2_chain_id(&self)` is evaluated on a view carrying `chain_id == 0`.
//!   Decision: delegates to `Caip2ChainId::try_new`, refusing zero chain ID (`BS32@v3`, `XA-01@v3`).
//!   Dependency: `SignedIntentView::form_descriptor`, `SignedIntentFormDescriptor::caip2_namespace`, and `Caip2ChainId::try_new`.
//!   Outcome: returns `Err(IntentAndVoucherFormsError::ZeroChainId)`.
//! - `BRANCH-SIGNED-INTENT-VIEW-CAIP2-VALID`: Condition: `SignedIntentView::caip2_chain_id(&self)` is evaluated on a view carrying `chain_id >= 1`.
//!   Decision: projects `(self.form_descriptor().caip2_namespace(), chain_id)` into canonical `eip155:<chain_id>` (`EvmEip712`) or `chainpq:<chain_id>` (`PqNativeMlDsa87`) via `Caip2ChainId::try_new` (`BS32@v3`).
//!   Dependency: `SignedIntentView::form_descriptor`, `SignedIntentFormDescriptor::caip2_namespace`, and `Caip2ChainId::try_new`.
//!   Outcome: returns `Ok(Caip2ChainId)`.
//!
//! Branches (`SignedIntentView::encode_unsigned_frame`):
//! - `BRANCH-SIGNED-INTENT-UNSIGNED-FRAME-INVALID-VIEW@v2`: Condition: `self.caip2_chain_id()` rejects `chain_id == 0`, or `self` carries zero `target_contract` or `acting_identity`, `expires_at_unix_seconds == 0`, zero `eip712_domain_separator` or `eip712_struct_hash` (`EvmEip712`), zero `unsigned_intent_digest` (`PqNativeMlDsa87`), or `call_payload.len()` outside `MIN_INTENT_CALL_PAYLOAD_BYTES..=MAX_INTENT_CALL_PAYLOAD_BYTES`.
//!   Decision: rejects malformed unsigned intent fields before constructing the `CAIP-2`-bound unsigned transcript frame (`BS32@v3`, `LC-13@v2`, `XA-01@v3`).
//!   Dependency: `SignedIntentView::caip2_chain_id` and `PrincipalId::try_new` from [`crate::deployment_identity`].
//!   Outcome: returns `Err(IntentAndVoucherFormsError)` naming the violated unsigned field invariant.
//! - `BRANCH-SIGNED-INTENT-UNSIGNED-FRAME-VALID@v2`: Condition: `self.caip2_chain_id()` succeeds and all unsigned fields on `self` satisfy their domain and width bounds.
//!   Decision: serializes `[Bytes(SIGNED_INTENT_DOMAIN_TAG), Uint8(self.form_descriptor().wire_code()), Uint8(caip2_chain_id.namespace().wire_code()), ...unsigned_fields]` via `EvmAbiCodec::encode_frame` binding `CAIP-2` namespace identity (`eip155` vs `chainpq`, `BS32@v3`) while excluding `signer_scheme`, `signer_key_commitment`, and `signature_bytes` so re-signing or hybrid signature mauling never changes the unsigned intent frame (`X33@v2`).
//!   Dependency: `SignedIntentView::caip2_chain_id`, `PrincipalId::try_new`, `FieldFrameSchema::try_new`, `FieldFrame::try_new`, and `ICanonicalWordCodec::encode_frame` on `EvmAbiCodec` from [`canonical_codec::evm_abi`].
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
//! - `BRANCH-SIGNED-INTENT-ENCODE-VALID@v2`: Condition: descriptor, unsigned call and explicit `IntentNonce` fields, signer scheme and `bytes64` key commitment, and non-zero signature bytes all hold.
//!   Decision: encodes the `12`-field (`EvmEip712`) or `11`-field (`PqNativeMlDsa87`) `FieldFrame` via `EvmAbiCodec::encode_frame` under `params.form_descriptor.schema()`, sizes the versioned buffer via `ENCODING_VERSION_TAG_BYTES.checked_add(abi_bytes.len())` (returning `Err(IntentAndVoucherFormsError::CanonicalCodec(CanonicalCodecError::EncodedFrameExceedsLimit { max_encoded_bytes, actual_bytes: abi_bytes.len() }))` on `usize` overflow, zero bare `+`), prepends `IntentAndVoucherEncodingVersion::V1.wire_code()` (`1_u8`), and moves `SingleUseMaterial::Public(versioned_bytes)` into `SingleUseWrapper::try_new(SingleUseWrapperConstructorParams { form_descriptor: SingleUseFormDescriptor::PublicUnscoped { material_kind: PublicSingleUseMaterialKind::SignedIntent, declared_byte_length }, material })`.
//!   Dependency: `FieldFrame::try_new`, `ICanonicalWordCodec::encode_frame` on `EvmAbiCodec` from [`canonical_codec::evm_abi`], `usize::checked_add`, `IntentAndVoucherEncodingVersion::wire_code`, and `SingleUseWrapper::try_new` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Ok(SignedIntentProduct)` holding private `form_descriptor` and `!Clone` `SingleUseWrapper` custody bounded to `MAX_EVM_SIGNED_INTENT_ENCODED_BYTES` (`1_578_081`) or `MAX_PQ_SIGNED_INTENT_ENCODED_BYTES` (`1_578_049`) bytes.
//!
//! Branches (`SignedIntentProduct::decode_receipt`):
//! - `BRANCH-SIGNED-INTENT-DECODE-FORM-MISMATCH`: Condition: `self.form_descriptor != params.accepted_form`.
//!   Decision: refuses unaccepted signed-intent form descriptor ahead of byte inspection without consuming `self`.
//!   Dependency: none.
//!   Outcome: returns `Err(IntentAndVoucherFormsError::SignedIntentFormMismatch { expected_form: params.accepted_form, actual_form: self.form_descriptor })`.
//! - `BRANCH-SIGNED-INTENT-DECODE-WRAPPER-REFUSAL`: Condition: `self.form_descriptor == params.accepted_form` and `self.custody.inspect_for_receipt(ReceiptInspectionParams { accepted_form: SingleUseFormDescriptor::PublicUnscoped { material_kind: PublicSingleUseMaterialKind::SignedIntent, declared_byte_length: self.custody.form_descriptor().declared_byte_length() } })` rejects a mismatched `SingleUseFormDescriptor` (such as a secret-backed descriptor or non-`SignedIntent` `PublicSingleUseMaterialKind`).
//!   Decision: refuses mismatched single-use wrapper descriptor ahead of version or ABI decoding without consuming `self`.
//!   Dependency: `SingleUseWrapper::form_descriptor` and `SingleUseWrapper::inspect_for_receipt` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Err(IntentAndVoucherFormsError::SingleUseWrapper(error))` unchanged.
//! - `BRANCH-SIGNED-INTENT-DECODE-EMPTY-ENCODING`: Condition: `self.form_descriptor == params.accepted_form`, `self.custody.inspect_for_receipt(...)` borrows `versioned_bytes`, and either `versioned_bytes.is_empty()` or `versioned_bytes[0]` admits `IntentAndVoucherEncodingVersion::V1` (`1_u8`) with `versioned_bytes[ENCODING_VERSION_TAG_BYTES..].is_empty()` (zero inner ABI payload bytes).
//!   Decision: refuses empty product encoding ahead of `EvmAbiCodec::decode_frame` without consuming `self`.
//!   Dependency: `SingleUseWrapper::inspect_for_receipt` and `IntentAndVoucherEncodingVersion::try_from_wire_code`.
//!   Outcome: returns `Err(IntentAndVoucherFormsError::EmptyProductEncoding)`.
//! - `BRANCH-SIGNED-INTENT-DECODE-UNSUPPORTED-VERSION`: Condition: `self.form_descriptor == params.accepted_form`, `self.custody.inspect_for_receipt(...)` borrows non-empty `versioned_bytes`, and `IntentAndVoucherEncodingVersion::try_from_wire_code(versioned_bytes[0])` fails (`0_u8` or `2_u8..=u8::MAX`).
//!   Decision: refuses unrecognized or unsupported leading encoding-version wire code ahead of `EvmAbiCodec::decode_frame` without consuming `self`.
//!   Dependency: `SingleUseWrapper::inspect_for_receipt` and `IntentAndVoucherEncodingVersion::try_from_wire_code`.
//!   Outcome: returns `Err(IntentAndVoucherFormsError::UnsupportedEncodingVersion { wire_code })`.
//! - `BRANCH-SIGNED-INTENT-DECODE-CODEC-REFUSAL@v2`: Condition: `self.form_descriptor == params.accepted_form`, `versioned_bytes[0]` is `IntentAndVoucherEncodingVersion::V1` (`1_u8`) with non-empty `&versioned_bytes[ENCODING_VERSION_TAG_BYTES..]`, and `&versioned_bytes[ENCODING_VERSION_TAG_BYTES..]` fails `EvmAbiCodec::decode_frame` under `params.accepted_form.schema()` (truncation, over-limit above `*_ABI_BYTES`, non-canonical static or dynamic padding/offsets, out-of-bounds lengths, or trailing bytes).
//!   Decision: delegates canonical EVM ABI word validation to `EvmAbiCodec::decode_frame` without consuming `self`.
//!   Dependency: `SingleUseWrapper::inspect_for_receipt`, `IntentAndVoucherEncodingVersion::try_from_wire_code`, and `ICanonicalWordCodec::decode_frame` on `EvmAbiCodec` from [`canonical_codec::evm_abi`].
//!   Outcome: returns `Err(IntentAndVoucherFormsError::CanonicalCodec(error))` unchanged.
//! - `BRANCH-SIGNED-INTENT-DECODE-UNKNOWN-WIRE-CODE@v2`: Condition: `&versioned_bytes[ENCODING_VERSION_TAG_BYTES..]` under `IntentAndVoucherEncodingVersion::V1` decodes via `EvmAbiCodec::decode_frame`, and the `Uint8` `action_kind` wire code or `Uint16` `signer_scheme` wire code is unrecognized.
//!   Decision: refuses unknown action or signature-scheme wire code at the boundary without consuming `self`.
//!   Dependency: `IntentActionKind::try_from_wire_code` and `SignatureSchemeId::try_from_wire_code` from [`crate::key_commitment`].
//!   Outcome: returns `Err(IntentAndVoucherFormsError::UnknownU8WireCode { domain: IntentAndVoucherDomain::IntentAction, wire_code })` or `Err(IntentAndVoucherFormsError::KeyCommitment(error))` unchanged.
//! - `BRANCH-SIGNED-INTENT-DECODE-INVARIANT-OR-CANONICAL-REFUSAL@v2`: Condition: `V1`-prefixed wire frame decodes with recognized wire codes, and violates `chain_id >= 1`, `PrincipalId::try_new` non-zero checks, `expires_at_unix_seconds >= 1`, non-zero EIP-712 or `bytes64` unsigned digests, `ML-DSA-87`-only `PqNativeMlDsa87` signer authority (`BS32@v3`, `X33@v2`), non-zero `signer_key_commitment`, per-scheme `signature_byte_bounds_for_scheme`, non-zero `signature_bytes`, or `V1`-prefixed canonical re-encoding byte equality (`ENCODING_VERSION_TAG_BYTES.checked_add(reencoded_abi_bytes.len())`).
//!   Decision: receipt conformance check rejects domain-invalid or non-canonical signed-intent payloads without consuming `self`.
//!   Dependency: `PrincipalId::try_new`, `IntentNonce::try_new`, `SignatureSchemeId::has_pq_rotation_and_migration_authority`, `signature_byte_bounds_for_scheme`, `usize::checked_add`, and `ICanonicalWordCodec::encode_frame` on `EvmAbiCodec`.
//!   Outcome: returns `Err(IntentAndVoucherFormsError)` naming the violated invariant or `NonCanonicalReencoding`.
//! - `BRANCH-SIGNED-INTENT-DECODE-VALID@v2`: Condition: `self.form_descriptor == params.accepted_form`, `self.custody` carries `PublicSingleUseMaterialKind::SignedIntent` with `IntentAndVoucherEncodingVersion::V1`, and all wire, `BS32@v3`, `LC-13@v2`, `X33@v2`, `XA-01@v3`, and `V1`-prefixed canonical re-encoding checks pass.
//!   Decision: constructs the matching `SignedIntentView` variant while leaving `self` unconsumed for downstream stage or store custody commit.
//!   Dependency: `SingleUseWrapper::inspect_for_receipt`, `IntentAndVoucherEncodingVersion::try_from_wire_code`, `ICanonicalWordCodec::decode_frame` on `EvmAbiCodec`, `PrincipalId::try_new`, and `IntentNonce::try_new`.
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
//! - `BRANCH-CLAIM-VOUCHER-ENCODE-VALID@v2`: Condition: descriptor, `CT-CLAIM-VOUCHER-V1` unsigned payload and explicit `VoucherNonce`, mandatory `ML-DSA-87` attestation, and (under `BaseDualSigned`) classical dual-signature fields all hold.
//!   Decision: encodes the `18`-field (`BaseDualSigned`) or `14`-field (`PqPureMlDsa87`) `FieldFrame` via `EvmAbiCodec::encode_frame` under `params.form_descriptor.schema()`, sizes the versioned buffer via `ENCODING_VERSION_TAG_BYTES.checked_add(abi_bytes.len())` (returning `Err(IntentAndVoucherFormsError::CanonicalCodec(CanonicalCodecError::EncodedFrameExceedsLimit { max_encoded_bytes, actual_bytes: abi_bytes.len() }))` on `usize` overflow, zero bare `+`), prepends `IntentAndVoucherEncodingVersion::V1.wire_code()` (`1_u8`), and moves `SingleUseMaterial::Public(versioned_bytes)` into `SingleUseWrapper::try_new(SingleUseWrapperConstructorParams { form_descriptor: SingleUseFormDescriptor::PublicUnscoped { material_kind: PublicSingleUseMaterialKind::ClaimVoucher, declared_byte_length }, material })`.
//!   Dependency: `FieldFrame::try_new`, `ICanonicalWordCodec::encode_frame` on `EvmAbiCodec` from [`canonical_codec::evm_abi`], `usize::checked_add`, `IntentAndVoucherEncodingVersion::wire_code`, and `SingleUseWrapper::try_new` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Ok(ClaimVoucherProduct)` holding private `form_descriptor` and `!Clone` `SingleUseWrapper` custody bounded to `MAX_BASE_DUAL_CLAIM_VOUCHER_ENCODED_BYTES` (`5_633`) or `PQ_CLAIM_VOUCHER_ENCODED_BYTES` (`5_345`) bytes.
//!
//! Branches (`ClaimVoucherProduct::decode_receipt`):
//! - `BRANCH-CLAIM-VOUCHER-DECODE-FORM-MISMATCH`: Condition: `self.form_descriptor != params.accepted_form`.
//!   Decision: refuses unaccepted claim-voucher form descriptor ahead of byte inspection without consuming `self`.
//!   Dependency: none.
//!   Outcome: returns `Err(IntentAndVoucherFormsError::ClaimVoucherFormMismatch { expected_form: params.accepted_form, actual_form: self.form_descriptor })`.
//! - `BRANCH-CLAIM-VOUCHER-DECODE-WRAPPER-REFUSAL`: Condition: `self.form_descriptor == params.accepted_form` and `self.custody.inspect_for_receipt(ReceiptInspectionParams { accepted_form: SingleUseFormDescriptor::PublicUnscoped { material_kind: PublicSingleUseMaterialKind::ClaimVoucher, declared_byte_length: self.custody.form_descriptor().declared_byte_length() } })` rejects a mismatched `SingleUseFormDescriptor` (such as a secret-backed descriptor or non-`ClaimVoucher` `PublicSingleUseMaterialKind`).
//!   Decision: refuses mismatched single-use wrapper descriptor ahead of version or ABI decoding without consuming `self`.
//!   Dependency: `SingleUseWrapper::form_descriptor` and `SingleUseWrapper::inspect_for_receipt` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Err(IntentAndVoucherFormsError::SingleUseWrapper(error))` unchanged.
//! - `BRANCH-CLAIM-VOUCHER-DECODE-EMPTY-ENCODING`: Condition: `self.form_descriptor == params.accepted_form`, `self.custody.inspect_for_receipt(...)` borrows `versioned_bytes`, and either `versioned_bytes.is_empty()` or `versioned_bytes[0]` admits `IntentAndVoucherEncodingVersion::V1` (`1_u8`) with `versioned_bytes[ENCODING_VERSION_TAG_BYTES..].is_empty()` (zero inner ABI payload bytes).
//!   Decision: refuses empty product encoding ahead of `EvmAbiCodec::decode_frame` without consuming `self`.
//!   Dependency: `SingleUseWrapper::inspect_for_receipt` and `IntentAndVoucherEncodingVersion::try_from_wire_code`.
//!   Outcome: returns `Err(IntentAndVoucherFormsError::EmptyProductEncoding)`.
//! - `BRANCH-CLAIM-VOUCHER-DECODE-UNSUPPORTED-VERSION`: Condition: `self.form_descriptor == params.accepted_form`, `self.custody.inspect_for_receipt(...)` borrows non-empty `versioned_bytes`, and `IntentAndVoucherEncodingVersion::try_from_wire_code(versioned_bytes[0])` fails (`0_u8` or `2_u8..=u8::MAX`).
//!   Decision: refuses unrecognized or unsupported leading encoding-version wire code ahead of `EvmAbiCodec::decode_frame` without consuming `self`.
//!   Dependency: `SingleUseWrapper::inspect_for_receipt` and `IntentAndVoucherEncodingVersion::try_from_wire_code`.
//!   Outcome: returns `Err(IntentAndVoucherFormsError::UnsupportedEncodingVersion { wire_code })`.
//! - `BRANCH-CLAIM-VOUCHER-DECODE-CODEC-REFUSAL@v2`: Condition: `self.form_descriptor == params.accepted_form`, `versioned_bytes[0]` is `IntentAndVoucherEncodingVersion::V1` (`1_u8`) with non-empty `&versioned_bytes[ENCODING_VERSION_TAG_BYTES..]`, and `&versioned_bytes[ENCODING_VERSION_TAG_BYTES..]` fails `EvmAbiCodec::decode_frame` under `params.accepted_form.schema()` (truncation, over-limit above `*_ABI_BYTES`, non-canonical static or dynamic padding/offsets, out-of-bounds signature lengths, or trailing bytes).
//!   Decision: delegates canonical EVM ABI word validation to `EvmAbiCodec::decode_frame` without consuming `self`.
//!   Dependency: `SingleUseWrapper::inspect_for_receipt`, `IntentAndVoucherEncodingVersion::try_from_wire_code`, and `ICanonicalWordCodec::decode_frame` on `EvmAbiCodec` from [`canonical_codec::evm_abi`].
//!   Outcome: returns `Err(IntentAndVoucherFormsError::CanonicalCodec(error))` unchanged.
//! - `BRANCH-CLAIM-VOUCHER-DECODE-UNKNOWN-WIRE-CODE@v2`: Condition: `&versioned_bytes[ENCODING_VERSION_TAG_BYTES..]` under `IntentAndVoucherEncodingVersion::V1` decodes via `EvmAbiCodec::decode_frame`, and the `Uint8` `proof_class` wire code or any `Uint16` verifier `SignatureSchemeId` wire code is unrecognized.
//!   Decision: refuses unknown proof-class or signature-scheme wire code at the boundary without consuming `self`.
//!   Dependency: `ClaimProofClassIdentifier::try_from_wire_code` and `SignatureSchemeId::try_from_wire_code` from [`crate::key_commitment`].
//!   Outcome: returns `Err(IntentAndVoucherFormsError::UnknownU8WireCode { domain: IntentAndVoucherDomain::ClaimProofClass, wire_code })` or `Err(IntentAndVoucherFormsError::KeyCommitment(error))` unchanged.
//! - `BRANCH-CLAIM-VOUCHER-DECODE-INVARIANT-OR-CANONICAL-REFUSAL@v2`: Condition: `V1`-prefixed wire frame decodes with recognized wire codes, and fails `VoucherNonce::try_new`, `PrincipalId::try_new`, `claimant_identity != registry_contract`, non-zero `verifier_key_id`, `PqKeyCommitment::try_new`, `ParameterSetDigest::try_new`, `MerkleRoot::try_new` under `CommitmentSchemeId::CtMerkle512_4kV1`, `0 < issued_at_unix_seconds < expires_at_unix_seconds`, `ML-DSA-87` attestor invariants, `BaseDualSigned` classical dual-signature invariants, or `V1`-prefixed canonical re-encoding byte equality (`ENCODING_VERSION_TAG_BYTES.checked_add(reencoded_abi_bytes.len())`).
//!   Decision: receipt conformance check rejects domain-invalid or non-canonical claim-voucher payloads without consuming `self`.
//!   Dependency: `VoucherNonce::try_new`, `PrincipalId::try_new`, `PqKeyCommitment::try_new`, `ParameterSetDigest::try_new`, `MerkleRoot::try_new` from [`crate::merkle_commitment`], `signature_byte_bounds_for_scheme`, `usize::checked_add`, and `ICanonicalWordCodec::encode_frame` on `EvmAbiCodec`.
//!   Outcome: returns `Err(IntentAndVoucherFormsError)` naming the violated invariant or `NonCanonicalReencoding`.
//! - `BRANCH-CLAIM-VOUCHER-DECODE-VALID@v2`: Condition: `self.form_descriptor == params.accepted_form`, `self.custody` carries `PublicSingleUseMaterialKind::ClaimVoucher` with `IntentAndVoucherEncodingVersion::V1`, and all wire, `CT-CLAIM-VOUCHER-V1`, `PC-03@v2`, `X33@v2`, `XA-01@v3`, and `V1`-prefixed canonical re-encoding checks pass.
//!   Decision: constructs the matching `ClaimVoucherView` variant while leaving `self` unconsumed for downstream stage or store custody commit.
//!   Dependency: `SingleUseWrapper::inspect_for_receipt`, `IntentAndVoucherEncodingVersion::try_from_wire_code`, `ICanonicalWordCodec::decode_frame` on `EvmAbiCodec`, `VoucherNonce::try_new`, and `MerkleRoot::try_new`.
//!   Outcome: returns `Ok(ClaimVoucherView::BaseDualSigned(...))` or `Ok(ClaimVoucherView::PqPureMlDsa87(...))`.
//!
//! Branches (`SignedIntentProduct` and `ClaimVoucherProduct` `form_descriptor`, `expose_for_custody`, `commit`, `SignedIntentCommitError`, and `ClaimVoucherCommitError`):
//! - `BRANCH-PRODUCT-INSPECT-FORM-DESCRIPTOR`: Condition: `SignedIntentProduct` or `ClaimVoucherProduct` is borrowed by shared reference for pre-decode family `acceptance` or receipt checking.
//!   Decision: reads private `form_descriptor` by value without exposing private canonical bytes or consuming `self`.
//!   Dependency: none.
//!   Outcome: returns `SignedIntentFormDescriptor` or `ClaimVoucherFormDescriptor`.
//! - `BRANCH-PRODUCT-EXPOSE-FOR-CUSTODY@v2`: Condition: `SignedIntentProduct` or `ClaimVoucherProduct` holding `SingleUsePayloadKind::Public` (or `SecretCustodyClass::CustodyProtected`) custody is borrowed via `expose_for_custody(&self)` for durable `idempotency-store-port` persistence prior to commit.
//!   Decision: delegates directly to `SingleUseWrapper::expose_for_custody` on `self.custody` without copying bytes or consuming `self`.
//!   Dependency: `SingleUseWrapper::expose_for_custody` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Ok(&[u8])` borrowing the private `1`-byte-versioned canonical encoding.
//! - `BRANCH-PRODUCT-EXPOSE-FOR-CUSTODY-REFUSED`: Condition: `self.custody` carries `SecretCustodyClass::MemoryOnly` material when `expose_for_custody(&self)` is invoked.
//!   Decision: `SingleUseWrapper::expose_for_custody` refuses persistent custody exposure without reading bytes or consuming `self`.
//!   Dependency: `SingleUseWrapper::expose_for_custody` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Err(IntentAndVoucherFormsError::SingleUseWrapper(error))` unchanged.
//! - `BRANCH-PRODUCT-COMMIT-ADMITTED@v2`: Condition: caller invokes `commit(self, params)` with `SingleUseCommitMode::DurableStoreCustody` or `SingleUseCommitMode::OutputEmission` on a `PublicUnscoped` product wrapper.
//!   Decision: delegates to `SingleUseWrapper::commit`, consuming `self` by value and scrubbing the private `SingleUseMaterial::Public` payload buffer in place with `0_u8` upon custody transfer or stage emission (`CR-07@v2`).
//!   Dependency: `SingleUseWrapper::commit` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: scrubs private canonical bytes on drop and returns `Ok(SingleUseCommitReceipt)`.
//! - `BRANCH-PRODUCT-COMMIT-REFUSED-WITH-RECOVERY@v2`: Condition: caller invokes `commit(self, params)` with `SingleUseCommitMode::HolderAssistedGrantEmission` on the `PublicUnscoped` product wrapper (or `SingleUseCommitMode::DurableStoreCustody` when `self.custody` refuses custody).
//!   Decision: `SingleUseWrapper::commit` refuses prior to consumption, and `commit` re-wraps `commit_error.into_unconsumed()` into the unconsumed `SignedIntentProduct` or `ClaimVoucherProduct` alongside `IntentAndVoucherFormsError::SingleUseWrapper(reason)`.
//!   Dependency: `SingleUseWrapper::commit` and `SingleUseCommitError::into_unconsumed` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Err(SignedIntentCommitError)` or `Err(ClaimVoucherCommitError)` preserving `unconsumed` by move.
//! - `BRANCH-PRODUCT-COMMIT-ERROR-INTO-UNCONSUMED`: Condition: caller inspects `reason(&self)` or consumes `into_unconsumed(self)` on `SignedIntentCommitError` or `ClaimVoucherCommitError`.
//!   Decision: `reason` borrows `&self.reason` and `into_unconsumed` moves out `*self.unconsumed` intact without cloning.
//!   Dependency: none.
//!   Outcome: returns `&IntentAndVoucherFormsError` or the unconsumed `SignedIntentProduct` / `ClaimVoucherProduct` by move.
//! - `BRANCH-PRODUCT-COMMIT-ERROR-DEBUG-AND-DISPLAY-DESCRIPTOR-ONLY`: Condition: `SignedIntentCommitError` or `ClaimVoucherCommitError` is formatted via `std::fmt::Debug` or `std::fmt::Display`.
//!   Decision: formats `self.reason` alongside `self.unconsumed`'s form-descriptor-only summary without reading or emitting wrapped payload bytes.
//!   Dependency: `IntentAndVoucherFormsError::fmt` and `SignedIntentProduct::fmt` / `ClaimVoucherProduct::fmt`.
//!   Outcome: writes descriptor-only diagnostic output and returns `std::fmt::Result`.
//! - `BRANCH-PRODUCT-COMMIT-ERROR-SOURCE`: Condition: `SignedIntentCommitError` or `ClaimVoucherCommitError` is queried via `std::error::Error::source`.
//!   Decision: exposes `Some(&self.reason)` without touching `self.unconsumed`.
//!   Dependency: none.
//!   Outcome: returns `Some(&self.reason)`.
//!
//! Branches (`SignedIntentProduct::keyed_digest` and `ClaimVoucherProduct::keyed_digest`):
//! - `BRANCH-PRODUCT-KEYED-DIGEST-CONTEXT-EXCEEDS-MAX`: Condition: `params.context.len() > MAX_PRODUCT_DIGEST_CONTEXT_BYTES` (`32_768`).
//!   Decision: rejects oversized caller context before prefix framing or sponge initialization without consuming `self`.
//!   Dependency: none.
//!   Outcome: returns `Err(IntentAndVoucherFormsError::DigestContextExceedsMaximum { actual_bytes: params.context.len(), max_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES })`.
//! - `BRANCH-PRODUCT-KEYED-DIGEST-TRANSCRIPT-OVERFLOW`: Condition: `params.context.len() <= MAX_PRODUCT_DIGEST_CONTEXT_BYTES`, and converting `params.context.len()` via `u32::try_from` or summing `PRODUCT_DIGEST_HEADER_BYTES`, `PRODUCT_DIGEST_LENGTH_PREFIX_BYTES`, and `params.context.len()` via `usize::checked_add` overflows `u32` or `usize` (zero numeric `as`, zero bare `+`).
//!   Decision: checked conversion and addition refuse overflowing framed-context dimensions ahead of buffer allocation without consuming `self`.
//!   Dependency: `u32::try_from` and `usize::checked_add`.
//!   Outcome: returns `Err(IntentAndVoucherFormsError::DigestTranscriptLengthOverflow { context_bytes: params.context.len() })`.
//! - `BRANCH-PRODUCT-KEYED-DIGEST-WRAPPER-REFUSAL@v2`: Condition: `params.context.len() <= MAX_PRODUCT_DIGEST_CONTEXT_BYTES`, checked `u32::try_from` and `usize::checked_add` context sizing succeed, and `params.digest_key` violates `SingleUseWrapper::keyed_digest` key-length bounds (`empty` or `> 1_024` bytes).
//!   Decision: delegates key-bound validation via `KeyedDigestParams` from [`boundary_wrappers::secret_wrapper`] through `SingleUseWrapper::keyed_digest` without exposing raw bytes or consuming `self`.
//!   Dependency: `u32::try_from`, `usize::checked_add`, and `SingleUseWrapper::keyed_digest` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Err(IntentAndVoucherFormsError::SingleUseWrapper(error))` unchanged.
//! - `BRANCH-PRODUCT-KEYED-DIGEST-SUCCESS@v2`: Condition: `params.context.len() <= MAX_PRODUCT_DIGEST_CONTEXT_BYTES`, checked `u32::try_from` and `usize::checked_add` context sizing succeed, and `params.digest_key` satisfies `SingleUseWrapper::keyed_digest` bounds.
//!   Decision: frames injective context `[product_kind_tag, self.form_descriptor.wire_code()] || context_len_u32.to_le_bytes() || params.context` (`1_u8` for `SignedIntentProduct`, `2_u8` for `ClaimVoucherProduct`) under `INTENT_AND_VOUCHER_KEYED_DIGEST_CUSTOMIZATION` in `KeyedDigestParams` from [`boundary_wrappers::secret_wrapper`] and delegates to `SingleUseWrapper::keyed_digest` to finalize a `64`-byte `NIST SP 800-185` `KMAC256` `KeyedDigest` without copying wrapped payload bytes or consuming `self`.
//!   Dependency: `u32::try_from`, `usize::checked_add`, and `SingleUseWrapper::keyed_digest` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Ok(KeyedDigest)`.
//!
//! Branches (`SignedIntentProduct` and `ClaimVoucherProduct` `Debug`, `Display`, `Drop`, and `#[cfg(any(test, feature = "test-support"))]` constant-time equality):
//! - `BRANCH-PRODUCT-DEBUG-AND-DISPLAY-DESCRIPTOR-ONLY`: Condition: `SignedIntentProduct` or `ClaimVoucherProduct` is formatted via `std::fmt::Debug` or `std::fmt::Display`.
//!   Decision: formats only `self.form_descriptor` and `self.custody` (which renders solely its `SingleUseFormDescriptor` without reading wrapped payload bytes).
//!   Dependency: `SingleUseWrapper::fmt` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: writes descriptor-only diagnostic output and returns `std::fmt::Result`.
//! - `BRANCH-PRODUCT-DROP-SCRUBS-PAYLOAD`: Condition: `SignedIntentProduct` or `ClaimVoucherProduct` drops upon `commit` consumption, scope exit, cancellation, or unwind.
//!   Decision: drops `self.custody`, scrubbing the private `SingleUseWrapper` payload buffer in place with `0_u8` prior to heap deallocation.
//!   Dependency: `SingleUseWrapper::drop` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: leaves zero residual wrapped bytes in memory after drop.
//! - `BRANCH-TEST-PRODUCT-CT-EQ-MATCH`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, two `SignedIntentProduct` or `ClaimVoucherProduct` values carry equal `form_descriptor.wire_code()` and constant-time-equal `SingleUseWrapper` custody.
//!   Decision: combines constant-time `form_descriptor.wire_code()` comparison with `SingleUseWrapper::ct_eq` without early data-dependent branching, converting `subtle::Choice` via `bool::from` in `PartialEq::eq`.
//!   Dependency: `subtle::ConstantTimeEq::ct_eq` and `SingleUseWrapper::ct_eq` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: `ct_eq` returns `subtle::Choice` `1_u8` and `PartialEq::eq` returns `true`.
//! - `BRANCH-TEST-PRODUCT-CT-EQ-MISMATCH`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, two `SignedIntentProduct` or `ClaimVoucherProduct` values differ in `form_descriptor.wire_code()` or `SingleUseWrapper` descriptor or payload bytes.
//!   Decision: combines constant-time wire-code and `SingleUseWrapper::ct_eq` checks without early data-dependent branching, converting `subtle::Choice` via `bool::from` in `PartialEq::eq`.
//!   Dependency: `subtle::ConstantTimeEq::ct_eq` and `SingleUseWrapper::ct_eq` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: `ct_eq` returns `subtle::Choice` `0_u8` and `PartialEq::eq` returns `false`.
//! - `BRANCH-TEST-COMMIT-ERROR-EQ-MATCH`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, two `SignedIntentCommitError` or `ClaimVoucherCommitError` values carry equal `reason` and constant-time-equal `unconsumed` product values.
//!   Decision: evaluates `self.reason == other.reason && self.unconsumed == other.unconsumed`.
//!   Dependency: `IntentAndVoucherFormsError::eq` and `SignedIntentProduct::eq` / `ClaimVoucherProduct::eq`.
//!   Outcome: returns `true`.
//! - `BRANCH-TEST-COMMIT-ERROR-EQ-MISMATCH`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, two `SignedIntentCommitError` or `ClaimVoucherCommitError` values differ in `reason` or `unconsumed`.
//!   Decision: evaluates `self.reason == other.reason && self.unconsumed == other.unconsumed`.
//!   Dependency: `IntentAndVoucherFormsError::eq` and `SignedIntentProduct::eq` / `ClaimVoucherProduct::eq`.
//!   Outcome: returns `false`.
//!
//! Branches (`IntentAndVoucherFormsError::fmt` for `std::fmt::Display` and `IntentAndVoucherFormsError::source` for `std::error::Error`):
//! - `BRANCH-ERROR-DISPLAY-SECRET-FREE@v2`: Condition: any `IntentAndVoucherFormsError` variant is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` renders canonical identifier spellings, encoding-version wire codes, `CAIP-2` metadata, byte lengths, timestamps, or inner callee error messages with zero raw payload, signature, or secret bytes.
//!   Dependency: `<Identifier>::name`, `CanonicalCodecError::fmt`, `SingleUseWrapperError::fmt`, `DeploymentIdentityError::fmt`, `MerkleCommitmentError::fmt`, and `KeyCommitmentError::fmt`.
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-SOURCE-DELEGATE`: Condition: `self` is `CanonicalCodec(inner)`, `SingleUseWrapper(inner)`, `DeploymentIdentity(inner)`, `MerkleCommitment(inner)`, or `KeyCommitment(inner)`.
//!   Decision: exhaustive `match` surfaces the carried callee error reference as `std::error::Error::source`.
//!   Dependency: none.
//!   Outcome: returns `Some(inner)`.
//! - `BRANCH-ERROR-SOURCE-NONE`: Condition: `self` is any versioned-encoding, boundary-identifier, `CAIP-2`, digest-transcript, explicit-nonce, signed-intent, or claim-voucher conformance `IntentAndVoucherFormsError` variant originating directly in `intent_and_voucher_forms`.
//!   Decision: exhaustive `match` identifies zero underlying callee source.
//!   Dependency: none.
//!   Outcome: returns `None`.
//!
//! Branches (`arb_caip2_chain_id`, `arb_eip155_caip2_chain_id`, `arb_chain_pq_caip2_chain_id`, `arb_*`, `arb_malformed_*`, and `run_intent_and_voucher_form_conformance`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-PROPTEST-CAIP2-CHAIN-ID-STRATEGIES`: Condition: caller requests a `proptest` strategy for `Caip2ChainId`, `Eip155Caip2ChainId`, or `ChainPqCaip2ChainId` via `arb_caip2_chain_id`, `arb_eip155_caip2_chain_id`, or `arb_chain_pq_caip2_chain_id`. Decision: composes deterministic boundary-extreme (`1`, `2`, `9`, `10`, `u64::MAX`) and seeded interior `std::num::NonZeroU64` chain-ID strategies across both `Caip2ChainNamespace::ALL` variants (`arb_caip2_chain_id`), fixed `Caip2ChainNamespace::Eip155` (`arb_eip155_caip2_chain_id`), and fixed `Caip2ChainNamespace::ChainPq` (`arb_chain_pq_caip2_chain_id`) constructed infallibly via `Caip2ChainId::from_validated`, `Eip155Caip2ChainId::from_validated`, and `ChainPqCaip2ChainId::from_validated` (`BS32@v3`, `XA-01@v3`).
//!   Dependency: `Caip2ChainId::from_validated`, `Eip155Caip2ChainId::from_validated`, and `ChainPqCaip2ChainId::from_validated`. Outcome: returns `Caip2ChainIdStrategy`, `Eip155Caip2ChainIdStrategy`, or `ChainPqCaip2ChainIdStrategy` whose emitted samples pass `Caip2ChainId::try_from_caip2_text(sample.as_caip2_text())` round-trip equality and lossless `Caip2ChainId::into_narrowing` / `into_caip2_chain_id` round-trips.
//! - `BRANCH-PROPTEST-VALID-FORM-BUILDERS@v2`: Condition: caller requests a `proptest` strategy for any closed `SignedIntentFormDescriptor` or `ClaimVoucherFormDescriptor` variant (or across all variants) via `arb_signed_intent_product_for_form`, `arb_signed_intent_product`, `arb_claim_voucher_product_for_form`, or `arb_claim_voucher_product`.
//!   Decision: composes deterministic boundary-extreme and seeded interior value strategies across all `IntentActionKind`, `ClaimProofClassIdentifier`, and admitted `SignatureSchemeId` variants encoded exclusively through `SignedIntentProduct::try_new` and `ClaimVoucherProduct::try_new` with `IntentAndVoucherEncodingVersion::V1` framing under `SingleUseFormDescriptor::PublicUnscoped`.
//!   Dependency: `SignedIntentProduct::try_new` and `ClaimVoucherProduct::try_new`.
//!   Outcome: returns `SignedIntentProductStrategy` or `ClaimVoucherProductStrategy` whose emitted samples all pass `decode_receipt`, project valid `CAIP-2` `eip155:<chain_id>` / `chainpq:<chain_id>` identifiers (`BS32@v3`), and preserve `CAIP-2`-bound unsigned-frame invariance across distinct signature bytes (`X33@v2`).
//! - `BRANCH-PROPTEST-MALFORMED-ENCODING-GENERATORS@v2`: Condition: caller requests a malformed-encoding `proptest` strategy under a valid `SignedIntentFormDescriptor` or `ClaimVoucherFormDescriptor` via `arb_malformed_signed_intent_product` or `arb_malformed_claim_voucher_product`.
//!   Decision: composes empty product encodings (`1`-byte `V1` header with `0` ABI payload bytes), unsupported `IntentAndVoucherEncodingVersion` wire codes (`0_u8`, `2_u8..=u8::MAX`), `SingleUseFormDescriptor` mismatches (wrong `PublicSingleUseMaterialKind` or secret-backed wrappers), and `V1`-prefixed shrinking `arb_malformed_evm_abi_bytes` wire corruptions from [`canonical_codec::evm_abi`];
//!   also composes `V1`-prefixed domain-invariant corruptions (zero chain IDs, zero principals, claimant matching registry contract, zero `VoucherNonce`, zero EIP-712/unsigned/parameter-set/key commitments, non-`CtMerkle512_4kV1` or zero `claim_set_root`, inverted or zero validity windows, unknown wire codes, non-`ML-DSA-87` PQ signers/attestors, non-classical `BaseDualSigned` secondary schemes, duplicate dual-verifier commitments, and wrong-width or zeroed signatures) wrapped inside `SingleUseWrapper` under the target valid `*FormDescriptor`.
//!   Dependency: `arb_malformed_evm_abi_bytes` from [`canonical_codec::evm_abi`] and `SingleUseWrapper::try_new` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `SignedIntentProductStrategy` or `ClaimVoucherProductStrategy` emitting shrinking malformed instances refused by `decode_receipt`.
//! - `BRANCH-FORM-CONFORMANCE-VIOLATION@v2`: Condition: persisted regression replay or seeded `proptest` execution in `run_intent_and_voucher_form_conformance` encounters a valid-form `V1` sample rejected by `decode_receipt`, a non-deterministic `V1`-prefixed re-encoding, a `CAIP-2`-bound unsigned frame/preimage altered by signature-byte mutation (`BS32@v3`, `X33@v2`), or an empty, unsupported-version, wrapper-mismatched, or malformed-encoding sample accepted by `decode_receipt`. Decision: shrinks and persists the minimal failing case inside the package ahead of returning a typed `IntentVoucherConformanceError` naming the violated `IntentVoucherConformanceCheck`.
//!   Dependency: `SignedIntentProduct::try_new`, `SignedIntentProduct::decode_receipt`, `SignedIntentView::encode_unsigned_frame`, `ClaimVoucherProduct::try_new`, `ClaimVoucherProduct::decode_receipt`, `ClaimVoucherView::encode_unsigned_voucher_preimage`, `arb_*`, and `arb_malformed_*`. Outcome: returns `Err(IntentVoucherConformanceError)`.
//! - `BRANCH-FORM-CONFORMANCE-SUCCESS@v2`: Condition: every replayed regression fixture, boundary fixture, and seeded `proptest` sample across every closed variant of `SignedIntentFormDescriptor` and `ClaimVoucherFormDescriptor` passes `decode_receipt` round-trip conformance, projects canonical `CAIP-2` `eip155:<chain_id>` / `chainpq:<chain_id>` identifiers (`BS32@v3`), satisfies `X33@v2` signature-byte-independent unsigned transcript invariance, and refuses every empty, unsupported-version, wrapper-mismatched, and shrinking malformed-encoding sample in `decode_receipt`.
//!   Decision: records total verified cases across both `V1`-versioned `PublicUnscoped` product wrappers. Dependency: `SignedIntentProduct::try_new`, `SignedIntentProduct::decode_receipt`, `SignedIntentView::encode_unsigned_frame`, `ClaimVoucherProduct::try_new`, `ClaimVoucherProduct::decode_receipt`, `ClaimVoucherView::encode_unsigned_voucher_preimage`, `arb_*`, and `arb_malformed_*`. Outcome: returns `Ok(IntentVoucherConformanceSuccessReturn { cases_verified })`.
//!
//! Branches (canonical closed-set ordering across all intent-and-voucher identifiers, form descriptors, and conformance checks):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set members of `IntentAndVoucherDomain`, `IntentAndVoucherEncodingVersion`, `Caip2ChainNamespace`, `IntentActionKind`, `ClaimProofClassIdentifier`, `SignedIntentFormDescriptor`, `ClaimVoucherFormDescriptor`, or `#[cfg(any(test, feature = "test-support"))]` `IntentVoucherConformanceCheck` are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`. Decision: derived `Ord` orders every closed set strictly in ascending declaration and `wire_code` order matching its `ALL` slice. Dependency: none. Outcome: `ALL` is strictly ascending under `Ord` and `wire_code`, and collecting reversed `ALL` into `BTreeSet` reproduces `ALL`.

mod claim_voucher;
mod descriptors;
mod error_fmt;
mod identifiers;
mod interface;
mod interface_caip2;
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
mod test_caip2;
#[cfg(test)]
mod test_claim_voucher;
#[cfg(test)]
mod test_conformance;
#[cfg(test)]
mod test_custody_and_errors;
#[cfg(test)]
mod test_diagnostics_and_errors;
#[cfg(test)]
mod test_form_descriptors;
#[cfg(test)]
mod test_signed_intent;

pub use self::identifiers::signature_byte_bounds_for_scheme;
pub use self::interface::{
    CHAIN_PQ_SIGN_INTENT_WALLET_METHOD, CLAIM_VOUCHER_MLDSA87_SIGNING_CONTEXT,
    CLAIM_VOUCHER_SCHEMA_TAG, Caip2ChainId, Caip2ChainIdAdmissionReturn,
    Caip2ChainIdConstructorParams, Caip2ChainIdNarrowing, Caip2ChainNamespace,
    Caip2ChainNamespaceAdmissionReturn, ChainPqCaip2ChainId, ChainPqCaip2ChainIdAdmissionReturn,
    ChainPqCaip2ChainIdConstructorParams, ClaimProofClassIdentifier,
    ClaimProofClassIdentifierAdmissionReturn, ClaimVoucherFormDescriptor,
    ClaimVoucherFormDescriptorAdmissionReturn, ED25519_SIGNATURE_BYTES, EIP712_HASH_BYTES,
    Eip155Caip2ChainId, Eip155Caip2ChainIdAdmissionReturn, Eip155Caip2ChainIdConstructorParams,
    INTENT_AND_VOUCHER_KEYED_DIGEST_CUSTOMIZATION, IntentActionKind,
    IntentActionKindAdmissionReturn, IntentAndVoucherDomain, IntentAndVoucherDomainAdmissionReturn,
    IntentAndVoucherEncodingVersion, IntentAndVoucherEncodingVersionAdmissionReturn, IntentNonce,
    IntentNonceConstructorParams, IntentNonceTryNewReturn, IntentVoucherFormSchemaReturn,
    MAX_BASE_DUAL_CLAIM_VOUCHER_ABI_BYTES, MAX_BASE_DUAL_CLAIM_VOUCHER_ENCODED_BYTES,
    MAX_CAIP2_CHAIN_ID_BYTES, MAX_CLASSICAL_SIGNATURE_BYTES,
    MAX_COMPOSITE_MLDSA65_P384_SIGNATURE_BYTES, MAX_COMPOSITE_MLDSA87_P384_SIGNATURE_BYTES,
    MAX_ECDSA_P256_SIGNATURE_BYTES, MAX_ECDSA_P384_SIGNATURE_BYTES,
    MAX_EVM_SIGNED_INTENT_ABI_BYTES, MAX_EVM_SIGNED_INTENT_ENCODED_BYTES,
    MAX_INTENT_CALL_PAYLOAD_BYTES, MAX_PQ_SIGNED_INTENT_ABI_BYTES,
    MAX_PQ_SIGNED_INTENT_ENCODED_BYTES, MAX_SECP256K1_SIGNATURE_BYTES, MAX_SIGNATURE_BYTES,
    MAX_UNSIGNED_CLAIM_VOUCHER_PREIMAGE_ENCODED_BYTES, MAX_UNSIGNED_INTENT_FRAME_ENCODED_BYTES,
    MIN_CAIP2_CHAIN_ID_BYTES, MIN_CLASSICAL_SIGNATURE_BYTES,
    MIN_COMPOSITE_MLDSA65_P384_SIGNATURE_BYTES, MIN_COMPOSITE_MLDSA87_P384_SIGNATURE_BYTES,
    MIN_ECDSA_P256_SIGNATURE_BYTES, MIN_ECDSA_P384_SIGNATURE_BYTES, MIN_INTENT_CALL_PAYLOAD_BYTES,
    MIN_SECP256K1_SIGNATURE_BYTES, MIN_SIGNATURE_BYTES, ML_DSA_65_SIGNATURE_BYTES,
    PQ_CLAIM_VOUCHER_ABI_BYTES, PQ_CLAIM_VOUCHER_ENCODED_BYTES, SIGNED_INTENT_DOMAIN_TAG,
    SignatureByteBoundsForSchemeFn, SignedIntentFormDescriptor,
    SignedIntentFormDescriptorAdmissionReturn, ValidatedCaip2ChainIdParams,
    ValidatedChainPqCaip2ChainIdParams, ValidatedEip155Caip2ChainIdParams, VoucherNonce,
    VoucherNonceConstructorParams, VoucherNonceTryNewReturn,
};
pub use self::interface_error::IntentAndVoucherFormsError;
#[cfg(any(test, feature = "test-support"))]
pub use self::interface_error::{
    Caip2ChainIdStrategy, ChainPqCaip2ChainIdStrategy, ClaimVoucherProductStrategy,
    Eip155Caip2ChainIdStrategy, IntentAndVoucherFormsRegressionCase, IntentVoucherConformanceCheck,
    IntentVoucherConformanceDeps, IntentVoucherConformanceError, IntentVoucherConformanceFn,
    IntentVoucherConformanceParams, IntentVoucherConformancePayload,
    IntentVoucherConformanceReturn, IntentVoucherConformanceSuccessReturn,
    IntentVoucherProductSample, IntentVoucherRegressionCase, MalformedClaimVoucherSample,
    MalformedSignedIntentSample, SignedIntentProductStrategy,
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
    Caip2ChainIdConstructorParamsOverrides, ChainPqCaip2ChainIdConstructorParamsOverrides,
    Eip155Caip2ChainIdConstructorParamsOverrides, EvmSignedIntentViewOverrides,
    IntentNonceConstructorParamsOverrides, IntentVoucherKeyedDigestParamsOverrides,
    PqSignedIntentViewOverrides, SignedIntentCommitErrorOverrides,
    SignedIntentConstructorParamsOverrides, SignedIntentProductOverrides,
    SignedIntentReceiptParamsOverrides, ValidatedCaip2ChainIdParamsOverrides,
    ValidatedChainPqCaip2ChainIdParamsOverrides, ValidatedEip155Caip2ChainIdParamsOverrides,
    VoucherNonceConstructorParamsOverrides, build_caip2_chain_id,
    build_caip2_chain_id_constructor_params, build_chain_pq_caip2_chain_id,
    build_chain_pq_caip2_chain_id_constructor_params, build_eip155_caip2_chain_id,
    build_eip155_caip2_chain_id_constructor_params, build_evm_signed_intent_view,
    build_intent_nonce, build_intent_nonce_constructor_params,
    build_intent_voucher_keyed_digest_params, build_pq_signed_intent_view,
    build_signed_intent_commit_error, build_signed_intent_constructor_params,
    build_signed_intent_product, build_signed_intent_product_from_custody,
    build_signed_intent_receipt_params, build_validated_caip2_chain_id_params,
    build_validated_chain_pq_caip2_chain_id_params, build_validated_eip155_caip2_chain_id_params,
    build_voucher_nonce, build_voucher_nonce_constructor_params,
    mock_signature_byte_bounds_for_scheme,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_claim_voucher::{
    BaseDualSignedClaimVoucherViewOverrides, ClaimVoucherCommitErrorOverrides,
    ClaimVoucherConstructorParamsOverrides, ClaimVoucherProductOverrides,
    ClaimVoucherReceiptParamsOverrides, PqClaimVoucherViewOverrides,
    build_base_dual_signed_claim_voucher_view, build_claim_voucher_commit_error,
    build_claim_voucher_constructor_params, build_claim_voucher_product,
    build_claim_voucher_product_from_custody, build_claim_voucher_receipt_params,
    build_pq_claim_voucher_view,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_conformance::run_intent_and_voucher_form_conformance;
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_conformance_fixtures::{
    IntentAndVoucherFormsRegressionCaseOverrides, IntentVoucherConformanceDepsOverrides,
    IntentVoucherConformanceParamsOverrides, IntentVoucherConformancePayloadOverrides,
    IntentVoucherConformanceSuccessReturnOverrides, IntentVoucherRegressionCaseOverrides,
    MalformedClaimVoucherSampleOverrides, MalformedSignedIntentSampleOverrides,
    build_intent_and_voucher_forms_regression_case, build_intent_voucher_conformance_deps,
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
    arb_caip2_chain_id, arb_chain_pq_caip2_chain_id, arb_claim_voucher_product,
    arb_claim_voucher_product_for_form, arb_eip155_caip2_chain_id, arb_signed_intent_product,
    arb_signed_intent_product_for_form,
};
