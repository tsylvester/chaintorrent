//! Multi-family deployment, single-use deployment-allocation, compatibility-suite, parameter-set digest, principal, entitlement, interval, settlement-tier, payment-asset, and content-terms boundary product forms over [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`canonical_codec::field_frame`], and [`canonical_codec::evm_abi`].
//!
//! This shared-product folder sits at the root of `protocol-products` with zero process-boundary dependencies and owns the foundational registry-assigned non-reusable `deployment_id` (`FF-04`), compatibility-suite, parameter-set digest, principal (`Base` EVM `bytes20` and first-party `Chain_PQ` `bytes64`, `LC-04@v2`), entitlement-interval, settlement-tier, `CAIP-19` payment-asset, and rights-holder or project-package content-terms boundary types exchanged across cryptographic, ledger, swarm, custody, settlement, stage, settings-catalogue, and orchestrator packages.
//! Each boundary product pairs a closed bounded form descriptor with a private additive-versioned canonical encoding (`1`-byte closed `DeploymentIdentityEncodingVersion` wire tag prepended ahead of a `32`-byte-word EVM ABI frame serialized via `EvmAbiCodec` from [`canonical_codec::evm_abi`] over `FieldFrameSchema` and `FieldFrame` from [`canonical_codec::field_frame`]), is constructed in production exclusively through its form encoder (`try_new`), is validated exclusively through its receipt-decoder conformance check (`decode_receipt`), wraps single-use registry `deployment_id` allocations inside `SingleUseWrapper` from [`boundary_wrappers::single_use_wrapper`], and supports domain-separated `NIST SP 800-185` `KMAC256` fingerprinting via `SecretWrapper::keyed_digest` from [`boundary_wrappers::secret_wrapper`] without exposing raw secret bytes or private canonical encodings.
//!
//! Requirements:
//! - `IC-05@v3`
//! - `IC-09@v2`
//! - `FF-04`
//! - `LC-04@v2`
//! - `LC-10@v2`
//! - `LI-01@v2`
//! - `XA-01@v2`
//!
//! Architectural surface and owned types:
//! - Width, length, ceiling, and domain-customization constants:
//!   - Framing and fixed identifier widths: `ENCODING_VERSION_TAG_BYTES` (`1`, single leading `u8` encoding-version discriminant ahead of every `32`-byte-word `EvmAbiCodec` frame without multi-byte endian ambiguity), `BYTES64_IDENTIFIER_BYTES` (`64`, `512`-bit digest, commitment, and `Chain_PQ` `LC-04@v2` `QRVM` identifier width), `EVM_PRINCIPAL_ID_BYTES` (`20`, `Base` EVM `bytes20` address width), `EVM_UINT256_ENTITLEMENT_ID_BYTES` (`32`, `Base` EVM big-endian `uint256` entitlement token width), `VERSIONED_SINGLE_WORD_PRODUCT_ENCODED_BYTES` (`33`, `ENCODING_VERSION_TAG_BYTES` plus one `32`-byte `EvmAbiCodec` word), and `VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES` (`65`, `ENCODING_VERSION_TAG_BYTES` plus two `32`-byte `EvmAbiCodec` words).
//!   - `CAIP-19` payment-asset bounds: `MIN_CAIP19_ASSET_TYPE_BYTES` (`11`) and `MAX_CAIP19_ASSET_TYPE_BYTES` (`179`, exact `3+1+1+1+3+1+1` shortest and `8+1+32+1+8+1+128` longest `CAIP-19` `<namespace>:<reference>/<asset_namespace>:<asset_reference>` ASCII lengths), plus `MAX_CAIP19_PAYMENT_ASSET_ABI_BYTES` (`352`, exact `128`-byte static head plus `224`-byte dynamic tail `EvmAbiCodec` ceiling) and `MAX_CAIP19_PAYMENT_ASSET_ENCODED_BYTES` (`353`, `ENCODING_VERSION_TAG_BYTES + MAX_CAIP19_PAYMENT_ASSET_ABI_BYTES`).
//!   - Content-terms bounds: `MIN_LICENSE_IDENTIFIER_BYTES` (`1`) and `MAX_LICENSE_IDENTIFIER_BYTES` (`128`, refusing empty identifiers while fitting composite `SPDX` expressions within four `32`-byte ABI words), `MIN_CONTENT_TERMS_TEXT_BYTES` (`1`) and `MAX_CONTENT_TERMS_TEXT_BYTES` (`16_384`, requiring non-empty `LI-01@v2` terms while bounding inline untrusted metadata allocation to `16 KiB` with full bodies bound via `terms_digest`), and `MAX_CONTENT_TERMS_ABI_BYTES` (`16_800`, exact `224`-byte head plus `160`-byte license tail and `16_416`-byte terms tail `EvmAbiCodec` ceiling) with `MAX_CONTENT_TERMS_ENCODED_BYTES` (`16_801`, `1 + 16_800`).
//!   - Transcript framing constants: `PRODUCT_DIGEST_HEADER_BYTES` (`2`, `[product_kind_tag, form_descriptor.wire_code()]`), `PRODUCT_DIGEST_LENGTH_PREFIX_BYTES` (`4`, target-width-independent `u32` little-endian length prefix across `32`-bit WASM and `64`-bit hosts), `MAX_PRODUCT_DIGEST_CONTEXT_BYTES` (`32_768`, bounding caller context to `32 KiB` so the worst-case `49_579`-byte transcript `2 + 4 + 32_768 + 4 + 16_801` fits strictly inside `SecretWrapper`'s `65_536`-byte `MAX_DIGEST_CONTEXT_BYTE_LENGTH` and `u32::MAX`), and `DEPLOYMENT_IDENTITY_KEYED_DIGEST_CUSTOMIZATION` (`b"chaintorrent.deployment-identity.digest.v1"`, non-empty `42`-byte `NIST SP 800-185` customization string within `SecretWrapper`'s `256`-byte ceiling isolating `deployment_identity` fingerprints).
//! - Closed domain, encoding-version, and policy identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` and `wire_code` order, total lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str) -> <Identifier>AdmissionReturn` (`Result<<Identifier>, DeploymentIdentityError>`, delegated by `TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (nonzero starting at `1_u8` with `0_u8` refused so zero-initialized or cleared memory and padding bytes never alias a valid variant), and boundary wire-code admission `try_from_wire_code(wire_code: u8) -> <Identifier>AdmissionReturn` (delegated by `TryFrom<u8>`):
//!   - `DeploymentIdentityDomain` (`DeploymentIdentityDomainAdmissionReturn`; `Domain`, `EncodingVersion`, `SettlementTier`, `PaymentAssetKind`, `ContentTermsPolicy`, `DeploymentIdForm`, `CompatibilitySuiteIdForm`, `ParameterSetDigestForm`, `PrincipalIdForm`, `EntitlementIdForm`, `IntervalIndexForm`, `PaymentAssetIdForm`, `ContentTermsForm`, spellings `"domain"`, `"encoding_version"`, and domain snake-case names, wire codes `1_u8..=13_u8`) typing unknown-spelling and unknown-wire-code refusals without holding closed-set names as text.
//!   - `DeploymentIdentityEncodingVersion` (`DeploymentIdentityEncodingVersionAdmissionReturn`; `V1`, spelling `"v1"`, wire code `1_u8` under `DeploymentIdentityDomain::EncodingVersion`) identifying the additive private canonical encoding version prepended ahead of every product wrapper's `EvmAbiCodec` frame (`XA-01@v2`).
//!   - `SettlementTierIdentifier` (`SettlementTierIdentifierAdmissionReturn`; `Included`, `Soft`, `Hard`, `Settled`, spellings `"included"`, `"soft"`, `"hard"`, `"settled"`, wire codes `1_u8..=4_u8` ordered monotonically by settlement finality depth) with `satisfies_minimum(self, minimum_tier: SettlementTierIdentifier) -> bool` for attempt-rule read gating and `Hard` credential-zeroization checks plus `validate_for_deployment_pricing(self, is_priced: bool) -> SettlementTierPricingCheckReturn` (`Result<SettlementTierIdentifier, DeploymentIdentityError>`) enforcing `Soft` or higher on priced deployments (`LC-04@v2`).
//!   - `PaymentAssetKindIdentifier` (`PaymentAssetKindIdentifierAdmissionReturn`; `Native`, `ContractAsset`, spellings `"native"`, `"contract_asset"`, wire codes `1_u8`, `2_u8`) distinguishing native chain payment assets from contract-token payment assets (`LC-10@v2`).
//!   - `ContentTermsPolicyIdentifier` (`ContentTermsPolicyIdentifierAdmissionReturn`; `RightsHolder`, `ProjectPackage`, spellings `"rights_holder_terms"`, `"project_package_terms"`, wire codes `1_u8`, `2_u8`) distinguishing general asset rights-holder content terms from project-package terms (`LI-01@v2`).
//! - Closed bounded form descriptors (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` and `wire_code` order, `const fn name(self) -> &'static str`, `try_from_name(name: &str) -> <Descriptor>AdmissionReturn` (`Result<<Descriptor>, DeploymentIdentityError>`, `TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (`0_u8` reserved and refused), `try_from_wire_code(wire_code: u8) -> <Descriptor>AdmissionReturn` (`TryFrom<u8>`), and `schema(self) -> FormDescriptorSchemaReturn` (`Result<FieldFrameSchema, DeploymentIdentityError>`) over [`canonical_codec::field_frame`]:
//!   - `DeploymentIdFormDescriptor` (`DeploymentIdFormDescriptorAdmissionReturn`; `CanonicalBytes64`, `"deployment_id_bytes64"`, wire code `1_u8`, `EvmAbiCodec` schema `[FieldDescriptor::Bytes64]` with `max_encoded_bytes: 64` and `VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES` `65`-byte versioned encoding, plus `const fn single_use_form_descriptor(self) -> SingleUseFormDescriptor` mapping `CanonicalBytes64` to `SingleUseFormDescriptor::PublicUnscoped { material_kind: PublicSingleUseMaterialKind::DeploymentId, declared_byte_length: VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES }`).
//!   - `CompatibilitySuiteIdFormDescriptor` (`CompatibilitySuiteIdFormDescriptorAdmissionReturn`; `CanonicalBytes64`, `"compatibility_suite_id_bytes64"`, wire code `1_u8`, schema `[FieldDescriptor::Bytes64]` with `max_encoded_bytes: 64` and `65`-byte versioned encoding).
//!   - `ParameterSetDigestFormDescriptor` (`ParameterSetDigestFormDescriptorAdmissionReturn`; `CanonicalBytes64`, `"parameter_set_digest_bytes64"`, wire code `1_u8`, schema `[FieldDescriptor::Bytes64]` with `max_encoded_bytes: 64` and `65`-byte versioned encoding).
//!   - `PrincipalIdFormDescriptor` (`PrincipalIdFormDescriptorAdmissionReturn`; `EvmBytes20` for `Base` EVM `20`-byte execution addresses with schema `[FieldDescriptor::Bytes20]`, `max_encoded_bytes: 32`, and `33`-byte versioned encoding; `ProtocolBytes64` for first-party `Chain_PQ` (`LC-04@v2`) `512`-bit `QRVM` post-quantum principal commitments preserving full `512`-bit collision resistance without `160`-bit truncation, with schema `[FieldDescriptor::Bytes64]`, `max_encoded_bytes: 64`, and `65`-byte versioned encoding; spellings `"principal_id_evm_bytes20"` and `"principal_id_protocol_bytes64"`, wire codes `1_u8` and `2_u8`).
//!   - `EntitlementIdFormDescriptor` (`EntitlementIdFormDescriptorAdmissionReturn`; `EvmUint256` for `Base` EVM `uint256` entitlement tokens with schema `[FieldDescriptor::Uint256]`, `max_encoded_bytes: 32`, and `33`-byte versioned encoding; `ProtocolBytes64` for `Chain_PQ` (`LC-04@v2`) `512`-bit `QRVM` entitlement identifiers with schema `[FieldDescriptor::Bytes64]`, `max_encoded_bytes: 64`, and `65`-byte versioned encoding; spellings `"entitlement_id_evm_uint256"` and `"entitlement_id_protocol_bytes64"`, wire codes `1_u8` and `2_u8`).
//!   - `IntervalIndexFormDescriptor` (`IntervalIndexFormDescriptorAdmissionReturn`; `GenesisZero` requiring `interval == 0` for mint and holder-assisted grant intervals; `PostGenesisPositive` requiring `interval >= 1` for secondary transfer intervals; `UnconstrainedU64` admitting `0..=u64::MAX`, spellings `"interval_index_genesis_zero"`, `"interval_index_post_genesis_positive"`, `"interval_index_unconstrained_u64"`, wire codes `1_u8..=3_u8`, schema `[FieldDescriptor::Uint64]` with `max_encoded_bytes: 32` and `33`-byte versioned encoding).
//!   - `PaymentAssetIdFormDescriptor` (`PaymentAssetIdFormDescriptorAdmissionReturn`; `Digest` with schema `[FieldDescriptor::Bytes64]`, `max_encoded_bytes: 64`, and `65`-byte versioned encoding; `Caip19Native` and `Caip19ContractAsset` with schema `[FieldDescriptor::Uint8, FieldDescriptor::Bytes64, FieldDescriptor::Bytes(ByteLengthBounds { min_bytes: MIN_CAIP19_ASSET_TYPE_BYTES, max_bytes: MAX_CAIP19_ASSET_TYPE_BYTES })]`, `max_encoded_bytes: MAX_CAIP19_PAYMENT_ASSET_ABI_BYTES`, and `MAX_CAIP19_PAYMENT_ASSET_ENCODED_BYTES` versioned ceiling, spellings `"payment_asset_digest_bytes64"`, `"payment_asset_caip19_native_bytes64"`, `"payment_asset_caip19_contract_asset_bytes64"`, wire codes `1_u8..=3_u8`, plus `const fn asset_kind(self) -> Option<PaymentAssetKindIdentifier>`).
//!   - `ContentTermsFormDescriptor` (`ContentTermsFormDescriptorAdmissionReturn`; `RightsHolder`, `ProjectPackage`, spellings `"content_terms_rights_holder"` and `"content_terms_project_package"`, wire codes `1_u8` and `2_u8`, `const fn policy(self) -> ContentTermsPolicyIdentifier`, schema `[FieldDescriptor::Uint8, FieldDescriptor::Bytes(ByteLengthBounds { min_bytes: MIN_LICENSE_IDENTIFIER_BYTES, max_bytes: MAX_LICENSE_IDENTIFIER_BYTES }), FieldDescriptor::Bytes64, FieldDescriptor::Bytes(ByteLengthBounds { min_bytes: MIN_CONTENT_TERMS_TEXT_BYTES, max_bytes: MAX_CONTENT_TERMS_TEXT_BYTES }), FieldDescriptor::Bool, FieldDescriptor::Bool]` with `max_encoded_bytes: MAX_CONTENT_TERMS_ABI_BYTES` and `MAX_CONTENT_TERMS_ENCODED_BYTES` versioned ceiling).
//! - Typed views and owned `Clone` boundary product wrappers (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`), each keeping `form_descriptor` and `1`-byte `DeploymentIdentityEncodingVersion::V1`-prefixed `EvmAbiCodec` `encoding: Vec<u8>` in private fields, refusing all-zero identifier/address/digest bytes (so uninitialized memory, zeroed storage slots, or burn addresses never pass as live protocol identities), exposing `try_new`, `form_descriptor`, `decode_receipt`, and `keyed_digest(&self, params: ProductKeyedDigestParams<'_>) -> ProductKeyedDigestReturn` (`Result<KeyedDigest, DeploymentIdentityError>` over `ProductKeyedDigestParams<'a> { pub secret: &'a SecretWrapper, pub digest_key: &'a [u8], pub context: &'a [u8] }`, prefixing distinct nonzero per-product tag `1_u8..=8_u8` and `form_descriptor.wire_code()` with checked `u32::try_from` length conversions and `checked_add` transcript sizing):
//!   - `DeploymentId` (`DeploymentIdView { pub bytes: [u8; BYTES64_IDENTIFIER_BYTES] }`, `DeploymentIdConstructorParams`, `DeploymentIdReceiptParams`, `DeploymentIdTryNewReturn`, `DeploymentIdDecodeReceiptReturn`), refusing `[0_u8; 64]`.
//!   - `CompatibilitySuiteId` (`CompatibilitySuiteIdView { pub bytes: [u8; BYTES64_IDENTIFIER_BYTES] }`, `CompatibilitySuiteIdConstructorParams`, `CompatibilitySuiteIdReceiptParams`, `CompatibilitySuiteIdTryNewReturn`, `CompatibilitySuiteIdDecodeReceiptReturn`), refusing `[0_u8; 64]`.
//!   - `ParameterSetDigest` (`ParameterSetDigestView { pub bytes: [u8; BYTES64_IDENTIFIER_BYTES] }`, `ParameterSetDigestConstructorParams`, `ParameterSetDigestReceiptParams`, `ParameterSetDigestTryNewReturn`, `ParameterSetDigestDecodeReceiptReturn`), refusing `[0_u8; 64]`.
//!   - `PrincipalId` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `EvmBytes20PrincipalView { pub bytes: [u8; EVM_PRINCIPAL_ID_BYTES] }`, `ProtocolBytes64PrincipalView { pub bytes: [u8; BYTES64_IDENTIFIER_BYTES] }`, `PrincipalIdView { EvmBytes20(EvmBytes20PrincipalView), ProtocolBytes64(ProtocolBytes64PrincipalView) }` with `PrincipalIdView::form_descriptor`, `PrincipalIdConstructorParams`, `PrincipalIdReceiptParams`, `PrincipalIdTryNewReturn`, `PrincipalIdDecodeReceiptReturn`), refusing `[0_u8; 20]` and `[0_u8; 64]`:
//!     Derives `PartialOrd` and `Ord` over private `(form_descriptor: PrincipalIdFormDescriptor, encoding: Vec<u8>)` (`IC-05@v3`, `LC-04@v2`) so `PrincipalId` participates directly in `BTreeSet<PrincipalId>` / `BTreeMap<PrincipalId, _>` allowlists and totally ordered scope, capability, declaration, plan-parameter, and acceptance records, ordering `PrincipalIdFormDescriptor::EvmBytes20` before `PrincipalIdFormDescriptor::ProtocolBytes64` and, within each form, ordering lexicographically by the fixed-width `1`-byte-versioned big-endian `EvmAbiCodec` principal bytes.
//!   - `EntitlementId` (`EvmUint256EntitlementView { pub bytes: [u8; EVM_UINT256_ENTITLEMENT_ID_BYTES] }`, `ProtocolBytes64EntitlementView { pub bytes: [u8; BYTES64_IDENTIFIER_BYTES] }`, `EntitlementIdView { EvmUint256(EvmUint256EntitlementView), ProtocolBytes64(ProtocolBytes64EntitlementView) }` with `EntitlementIdView::form_descriptor`, `EntitlementIdConstructorParams`, `EntitlementIdReceiptParams`, `EntitlementIdTryNewReturn`, `EntitlementIdDecodeReceiptReturn`), refusing `[0_u8; 32]` and `[0_u8; 64]`.
//!   - `IntervalIndex` (`IntervalIndexView { pub interval: u64 }`, `IntervalIndexConstructorParams`, `IntervalIndexReceiptParams`, `IntervalIndexTryNewReturn`, `IntervalIndexDecodeReceiptReturn`), enforcing `interval == 0` under `GenesisZero` and `interval >= 1` under `PostGenesisPositive`.
//!   - `PaymentAssetId` (`DigestBytes64PaymentAssetView { pub asset_id: [u8; BYTES64_IDENTIFIER_BYTES] }`, `Caip19PaymentAssetView { pub asset_kind: PaymentAssetKindIdentifier, pub asset_id: [u8; BYTES64_IDENTIFIER_BYTES], pub caip19_asset_type: String }`, `PaymentAssetIdView { Digest(DigestBytes64PaymentAssetView), Caip19Native(Caip19PaymentAssetView), Caip19ContractAsset(Caip19PaymentAssetView) }` with `PaymentAssetIdView::form_descriptor`, `PaymentAssetIdConstructorParams`, `PaymentAssetIdReceiptParams`, `PaymentAssetIdTryNewReturn`, `PaymentAssetIdDecodeReceiptReturn`), refusing `[0_u8; 64]`, `asset_kind` disagreements, and strings violating `CAIP-19` `<namespace>:<reference>/<asset_namespace>:<asset_reference>` syntax (`namespace` and `asset_namespace` `3..=8` `[a-z0-9-]`, `reference` `1..=32` `[-_a-zA-Z0-9]`, `asset_reference` `1..=128` `[-.%a-zA-Z0-9]`).
//!   - `ContentTermsProduct` (`ContentTermsView { pub policy: ContentTermsPolicyIdentifier, pub spdx_or_license_id: String, pub terms_digest: [u8; BYTES64_IDENTIFIER_BYTES], pub terms_text: String, pub obligates_entitlement_for_use: bool, pub obligates_license_per_distributed_copy: bool }`, `ContentTermsProductConstructorParams`, `ContentTermsProductReceiptParams`, `ContentTermsProductTryNewReturn`, `ContentTermsProductDecodeReceiptReturn`), refusing policy mismatches, empty/whitespace/non-printable-ASCII `spdx_or_license_id`, `[0_u8; 64]` `terms_digest`, empty/whitespace/invalid-UTF-8 `terms_text`, and `ProjectPackage` records lacking either mandatory `LI-01@v2` obligation flag.
//! - Move-only (`!Clone`, `!Copy`, `Send + Sync + 'static`, never shared via `Arc`/`Rc`) single-use boundary product `SingleUseDeploymentId` over `SingleUseWrapper` from [`boundary_wrappers::single_use_wrapper`] for registry-assigned non-reusable `deployment_id` allocations under state lock (`FF-04`):
//!   - Holds private `form_descriptor: DeploymentIdFormDescriptor` and private `wrapper: SingleUseWrapper` (`SingleUseFormDescriptor::PublicUnscoped { material_kind: PublicSingleUseMaterialKind::DeploymentId, declared_byte_length: VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES }`), constructed exclusively via `SingleUseDeploymentId::try_new(params: SingleUseDeploymentIdConstructorParams) -> SingleUseDeploymentIdTryNewReturn` (`Result<SingleUseDeploymentId, DeploymentIdentityError>`).
//!   - Exposes `form_descriptor(&self) -> DeploymentIdFormDescriptor`, `single_use_form_descriptor(&self) -> SingleUseFormDescriptor`, borrow-only `decode_receipt(&self, params: DeploymentIdReceiptParams) -> DeploymentIdDecodeReceiptReturn`, borrow-only `keyed_digest(&self, params: ProductKeyedDigestParams<'_>) -> ProductKeyedDigestReturn` (per-product tag `9_u8`), form-descriptor-only `Debug` and `Display`, and `#[cfg(any(test, feature = "test-support"))]` `subtle::ConstantTimeEq`, `PartialEq`, and `Eq`.
//!   - Consuming transition `SingleUseDeploymentId::commit(self, params: SingleUseCommitParams) -> SingleUseDeploymentIdCommitReturn` (`Result<SingleUseDeploymentIdCommitOutcome, SingleUseDeploymentIdCommitError>` over `SingleUseCommitParams` from [`boundary_wrappers::single_use_wrapper`]), returning `SingleUseDeploymentIdCommitOutcome` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`, pairing `pub commit_receipt: SingleUseCommitReceipt` and `pub deployment_id: DeploymentId`) on `SingleUseCommitMode::DurableStoreCustody` or `SingleUseCommitMode::OutputEmission`.
//!   - Pre-effect recovery error `SingleUseDeploymentIdCommitError` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`), exposing `reason(&self) -> &DeploymentIdentityError`, `into_unconsumed(self) -> SingleUseDeploymentId`, form-descriptor-only `Debug` and `Display`, `std::error::Error::source` returning `Some(&self.reason)`, and `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`.
//! - Uniquely owned thread-safe error `DeploymentIdentityError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw secret bytes):
//!   - Callee-error, versioned-encoding, and boundary-identifier variants: `CanonicalCodec(CanonicalCodecError)`, `SecretWrapper(SecretWrapperError)`, `SingleUseWrapper(SingleUseWrapperError)` (each surfaced via `Error::source`), `EmptyProductEncoding`, `UnsupportedEncodingVersion { wire_code: u8 }`, `UnknownIdentifierName { domain: DeploymentIdentityDomain, unrecognized_name: String }`, `UnknownWireCode { domain: DeploymentIdentityDomain, wire_code: u8 }`, `PricedDeploymentRequiresSoftOrHigherTier { attempted_tier: SettlementTierIdentifier }`, `DigestContextExceedsMaximum { actual_bytes: usize, max_bytes: usize }`, and `DigestTranscriptLengthOverflow { context_bytes: usize, encoding_bytes: usize }`.
//!   - Deployment, suite, parameter-set, principal, entitlement, and interval variants: `ZeroDeploymentId`, `ZeroCompatibilitySuiteId`, `ZeroParameterSetDigest`, `PrincipalIdFormMismatch { expected_form: PrincipalIdFormDescriptor, actual_form: PrincipalIdFormDescriptor }`, `ZeroPrincipalId { form_descriptor: PrincipalIdFormDescriptor }`, `EntitlementIdFormMismatch { expected_form: EntitlementIdFormDescriptor, actual_form: EntitlementIdFormDescriptor }`, `ZeroEntitlementId { form_descriptor: EntitlementIdFormDescriptor }`, `IntervalIndexFormMismatch { expected_form: IntervalIndexFormDescriptor, actual_form: IntervalIndexFormDescriptor }`, `NonZeroGenesisInterval { actual_interval: u64 }`, and `ZeroPostGenesisInterval`.
//!   - Payment-asset and content-terms variants: `PaymentAssetIdFormMismatch { expected_form: PaymentAssetIdFormDescriptor, actual_form: PaymentAssetIdFormDescriptor }`, `PaymentAssetKindMismatch { expected_kind: PaymentAssetKindIdentifier, actual_kind: PaymentAssetKindIdentifier }`, `ZeroPaymentAssetId`, `InvalidCaip19AssetType { byte_length: usize }`, `ContentTermsFormMismatch { expected_form: ContentTermsFormDescriptor, actual_form: ContentTermsFormDescriptor }`, `ContentTermsPolicyMismatch { expected_policy: ContentTermsPolicyIdentifier, actual_policy: ContentTermsPolicyIdentifier }`, `InvalidLicenseIdentifier { byte_length: usize }`, `ZeroContentTermsDigest`, `InvalidContentTermsText { byte_length: usize }`, and `ProjectContentTermsMissingObligations { obligates_entitlement_for_use: bool, obligates_license_per_distributed_copy: bool }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `Overrides` and `build_*` builders for every view struct, `*ConstructorParams`, `*ReceiptParams`, `SingleUseDeploymentIdConstructorParams`, `SingleUseDeploymentIdCommitOutcome`, `SingleUseDeploymentIdCommitError`, `ProductKeyedDigestParams` (taking handed borrows `secret`, `digest_key`, and `context` ahead of `ProductKeyedDigestParamsOverrides`), and real product instances (`build_deployment_id`, `build_single_use_deployment_id`, `build_compatibility_suite_id`, `build_parameter_set_digest`, `build_principal_id`, `build_entitlement_id`, `build_interval_index`, `build_payment_asset_id`, `build_content_terms_product`).
//!   - Multi-sample seeded `proptest` form builders covering every closed `*FormDescriptor` variant, exact parameter/payload boundary extreme, and seeded interior range (`arb_deployment_id`, `arb_single_use_deployment_id`, `arb_compatibility_suite_id`, `arb_parameter_set_digest`, `arb_principal_id_for_form`, `arb_principal_id`, `arb_entitlement_id_for_form`, `arb_entitlement_id`, `arb_interval_index_for_form`, `arb_interval_index`, `arb_payment_asset_id_for_form`, `arb_payment_asset_id`, `arb_content_terms_product_for_form`, `arb_content_terms_product`).
//!   - Shrinking malformed-encoding `proptest` generators (`arb_malformed_deployment_id`, `arb_malformed_single_use_deployment_id`, `arb_malformed_compatibility_suite_id`, `arb_malformed_parameter_set_digest`, `arb_malformed_principal_id`, `arb_malformed_entitlement_id`, `arb_malformed_interval_index`, `arb_malformed_payment_asset_id`, `arb_malformed_content_terms_product`) composing empty encodings, unsupported `DeploymentIdentityEncodingVersion` wire codes, `SingleUseFormDescriptor` mismatches, `arb_malformed_evm_abi_bytes` from [`canonical_codec::evm_abi`], and domain-invariant corruptions wrapped under valid form descriptors.
//!   - Reusable four-slot form conformance runner `run_deployment_identity_form_conformance(deps: &DeploymentIdentityConformanceDeps, params: DeploymentIdentityConformanceParams, payload: DeploymentIdentityConformancePayload) -> DeploymentIdentityConformanceReturn` (`Result<DeploymentIdentityConformanceSuccessReturn, DeploymentIdentityConformanceError>`) with persisted regression replay (`DeploymentIdentityRegressionCase` carrying closed `DeploymentIdentityProductSample` variants `DeploymentId`, `SingleUseDeploymentId`, `CompatibilitySuiteId`, `ParameterSetDigest`, `PrincipalId`, `EntitlementId`, `IntervalIndex`, `PaymentAssetId`, `ContentTerms` reconstructing `!Clone` `SingleUseDeploymentId` on each replay pass, closed `DeploymentIdentityConformanceCheck` variants `ValidRoundTrip`, `DeterministicReencode`, `MalformedRejected` with `ALL` and `name`, and `Overrides` plus `build_*` builders).
//! - Coverage-guided fuzz target `fuzz/fuzz_targets/deployment_identity.rs` in `packages/protocol-products/fuzz` exercising only the public and `test-support` surface across all nine untrusted product receipt decoders (`DeploymentId`, `SingleUseDeploymentId`, `CompatibilitySuiteId`, `ParameterSetDigest`, `PrincipalId`, `EntitlementId`, `IntervalIndex`, `PaymentAssetId`, `ContentTermsProduct`) and every closed domain, encoding-version, policy, and form-descriptor `try_from_name` / `try_from_wire_code` boundary admission, seeded from the folder's `arb_malformed_*` generators with reduced failing inputs persisted as `DeploymentIdentityRegressionCase` fixtures replayed by the unit tests (`XA-01@v2`).
//!
//! Branches (`DeploymentIdentityDomain::name`, `DeploymentIdentityEncodingVersion::name`, `SettlementTierIdentifier::name`, `PaymentAssetKindIdentifier::name`, `ContentTermsPolicyIdentifier::name`):
//! - `BRANCH-DOMAIN-IDENTIFIER-SPELLING@v2`: Condition: any closed variant of `DeploymentIdentityDomain`, `DeploymentIdentityEncodingVersion`, `SettlementTierIdentifier`, `PaymentAssetKindIdentifier`, or `ContentTermsPolicyIdentifier` (`RightsHolder`, `ProjectPackage`) is queried via `name(self)`. Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling. Dependency: none. Outcome: returns the variant's distinct static spelling.
//!
//! Branches (`DeploymentIdentityDomain::try_from_name`, `DeploymentIdentityEncodingVersion::try_from_name`, `SettlementTierIdentifier::try_from_name`, `PaymentAssetKindIdentifier::try_from_name`, `ContentTermsPolicyIdentifier::try_from_name`):
//! - `BRANCH-DOMAIN-IDENTIFIER-ADMIT-KNOWN-NAME@v2`: Condition: boundary `name` matches one spelling in the target identifier's `ALL` slice. Decision: total spelling comparison locates the unique identifier variant owning `name`. Dependency: `<Identifier>::name`. Outcome: returns `Ok(variant)`.
//! - `BRANCH-DOMAIN-IDENTIFIER-REFUSE-UNKNOWN-NAME@v2`: Condition: boundary `name` matches no spelling in the target identifier's `ALL` slice. Decision: spelling scan exhausts `ALL` without a match. Dependency: `<Identifier>::name`. Outcome: returns `Err(DeploymentIdentityError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//!
//! Branches (`DeploymentIdentityDomain::wire_code`, `DeploymentIdentityEncodingVersion::wire_code`, `SettlementTierIdentifier::wire_code`, `PaymentAssetKindIdentifier::wire_code`, `ContentTermsPolicyIdentifier::wire_code`):
//! - `BRANCH-DOMAIN-IDENTIFIER-WIRE-CODE@v2`: Condition: any closed variant of `DeploymentIdentityDomain`, `DeploymentIdentityEncodingVersion`, `SettlementTierIdentifier`, `PaymentAssetKindIdentifier`, or `ContentTermsPolicyIdentifier` is queried via `wire_code(self)`. Decision: exhaustive `match` maps each variant to its distinct nonzero `u8` wire code. Dependency: none. Outcome: returns the variant's nonzero `u8` wire code.
//!
//! Branches (`DeploymentIdentityDomain::try_from_wire_code`, `DeploymentIdentityEncodingVersion::try_from_wire_code`, `SettlementTierIdentifier::try_from_wire_code`, `PaymentAssetKindIdentifier::try_from_wire_code`, `ContentTermsPolicyIdentifier::try_from_wire_code`):
//! - `BRANCH-DOMAIN-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE@v2`: Condition: boundary `wire_code` equals the declared nonzero `u8` code of a variant in the target identifier's `ALL` slice. Decision: exhaustive `match` maps `wire_code` to its owning variant. Dependency: `<Identifier>::wire_code`. Outcome: returns `Ok(variant)`.
//! - `BRANCH-DOMAIN-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE@v2`: Condition: boundary `wire_code` matches no variant in the target identifier's `ALL` slice (including `0_u8` and out-of-range codes). Decision: wire-code check refuses unrecognized code at the boundary. Dependency: `<Identifier>::wire_code`. Outcome: returns `Err(DeploymentIdentityError::UnknownWireCode { domain, wire_code })`.
//!
//! Branches (`SettlementTierIdentifier::satisfies_minimum`):
//! - `BRANCH-SETTLEMENT-TIER-SATISFIES-MINIMUM`: Condition: `self.wire_code() >= minimum_tier.wire_code()` under the strict ordering `Included < Soft < Hard < Settled`. Decision: compares ordered tier codes as typed identifiers without text conversion. Dependency: `SettlementTierIdentifier::wire_code`. Outcome: returns `true`.
//! - `BRANCH-SETTLEMENT-TIER-BELOW-MINIMUM`: Condition: `self.wire_code() < minimum_tier.wire_code()`. Decision: detects insufficient settlement finality depth relative to `minimum_tier`. Dependency: `SettlementTierIdentifier::wire_code`. Outcome: returns `false`.
//!
//! Branches (`SettlementTierIdentifier::validate_for_deployment_pricing`):
//! - `BRANCH-SETTLEMENT-TIER-PRICED-INCLUDED-REFUSAL`: Condition: `is_priced` is `true` and `self == SettlementTierIdentifier::Included`. Decision: enforces `LC-04@v2` rule that priced deployments declare `Soft` or higher minimum settlement tier. Dependency: `SettlementTierIdentifier::satisfies_minimum`. Outcome: returns `Err(DeploymentIdentityError::PricedDeploymentRequiresSoftOrHigherTier { attempted_tier: self })`.
//! - `BRANCH-SETTLEMENT-TIER-PRICING-ADMITTED`: Condition: `is_priced` is `false` (any tier in `Included..=Settled`), or `is_priced` is `true` and `self.satisfies_minimum(SettlementTierIdentifier::Soft)`. Decision: admits the minimum settlement tier for the deployment's pricing posture. Dependency: `SettlementTierIdentifier::satisfies_minimum`. Outcome: returns `Ok(self)`.
//!
//! Branches (`*FormDescriptor::name`, `*FormDescriptor::try_from_name`, `*FormDescriptor::wire_code`, `*FormDescriptor::try_from_wire_code`, `*FormDescriptor::schema`, `DeploymentIdFormDescriptor::single_use_form_descriptor`, `PaymentAssetIdFormDescriptor::asset_kind`, `ContentTermsFormDescriptor::policy`, `PrincipalIdView::form_descriptor`, `EntitlementIdView::form_descriptor`, `PaymentAssetIdView::form_descriptor`):
//! - `BRANCH-FORM-DESCRIPTOR-SPELLING-AND-WIRE-CODE@v2`: Condition: any closed `*FormDescriptor` variant is queried for `name(self)` or `wire_code(self)`, `DeploymentIdFormDescriptor` is queried for `single_use_form_descriptor(self)`, or a multi-variant descriptor/view (`PrincipalId*`, `EntitlementId*`, `PaymentAssetId*`, `ContentTerms*`) is queried for `asset_kind`, `policy`, or `form_descriptor`. Decision: exhaustive `match` returns the variant's distinct static spelling, distinct nonzero `u8` wire code, `SingleUseFormDescriptor::PublicUnscoped`, or projected closed identifier. Dependency: none. Outcome: returns the exact `&'static str`, `u8`, `SingleUseFormDescriptor`, `Option<PaymentAssetKindIdentifier>`, `ContentTermsPolicyIdentifier`, or `*FormDescriptor`.
//! - `BRANCH-FORM-DESCRIPTOR-ADMIT-KNOWN@v2`: Condition: boundary `name` or `wire_code` matches a declared variant of the target `*FormDescriptor` (including `Digest`, `Caip19Native`, `Caip19ContractAsset`, `RightsHolder`, and `ProjectPackage`). Decision: total spelling or wire-code match selects the owning descriptor variant. Dependency: `*FormDescriptor::name` or `*FormDescriptor::wire_code`. Outcome: returns `Ok(descriptor)`.
//! - `BRANCH-FORM-DESCRIPTOR-REFUSE-UNKNOWN`: Condition: boundary `name` or `wire_code` matches no variant of the target `*FormDescriptor`. Decision: boundary admission fails closed on unrecognized descriptor text or wire code. Dependency: `*FormDescriptor::name` or `*FormDescriptor::wire_code`. Outcome: returns `Err(DeploymentIdentityError::UnknownIdentifierName { domain, unrecognized_name })` or `Err(DeploymentIdentityError::UnknownWireCode { domain, wire_code })`.
//! - `BRANCH-FORM-DESCRIPTOR-SCHEMA@v2`: Condition: any closed `*FormDescriptor` variant is queried via `schema(self)`. Decision: constructs the exact validated `FieldFrameSchema` for the form's `32`-byte-word `EvmAbiCodec` layout (`32`, `64`, `MAX_CAIP19_PAYMENT_ASSET_ABI_BYTES`, or `MAX_CONTENT_TERMS_ABI_BYTES`). Dependency: `FieldFrameSchema::try_new` from [`canonical_codec::field_frame`]. Outcome: returns `Ok(FieldFrameSchema)` matching the form's field sequence and exact `EvmAbiCodec` byte ceiling.
//!
//! Branches (`DeploymentId::try_new`, `CompatibilitySuiteId::try_new`, `ParameterSetDigest::try_new`):
//! - `BRANCH-BYTES64-PRODUCT-ENCODE-ZERO-REFUSAL`: Condition: `params.view.bytes == [0_u8; BYTES64_IDENTIFIER_BYTES]`. Decision: rejects all-zero `bytes64` identifier or digest ahead of ABI serialization. Dependency: none. Outcome: returns `Err(DeploymentIdentityError::ZeroDeploymentId)`, `Err(DeploymentIdentityError::ZeroCompatibilitySuiteId)`, or `Err(DeploymentIdentityError::ZeroParameterSetDigest)`.
//! - `BRANCH-BYTES64-PRODUCT-ENCODE-VALID@v2`: Condition: `params.view.bytes != [0_u8; BYTES64_IDENTIFIER_BYTES]`. Decision: encodes a single-field `FieldValue::Bytes64` `FieldFrame` into its `64`-byte two-word `EvmAbiCodec` frame under `params.form_descriptor.schema()` and prepends `DeploymentIdentityEncodingVersion::V1.wire_code()` (`1_u8`) to form the `65`-byte versioned encoding. Dependency: `FieldFrame::try_new` and `ICanonicalWordCodec::encode_frame` on `EvmAbiCodec` from [`canonical_codec::evm_abi`]. Outcome: returns `Ok(DeploymentId)`, `Ok(CompatibilitySuiteId)`, or `Ok(ParameterSetDigest)` holding private `form_descriptor` and versioned `encoding`.
//!
//! Branches (`DeploymentId::decode_receipt`, `CompatibilitySuiteId::decode_receipt`, `ParameterSetDigest::decode_receipt`):
//! - `BRANCH-BYTES64-PRODUCT-DECODE-EMPTY-ENCODING`: Condition: `self.encoding.is_empty()`. Decision: refuses zero-byte product buffer lacking the `1`-byte `DeploymentIdentityEncodingVersion` tag ahead of codec dispatch. Dependency: none. Outcome: returns `Err(DeploymentIdentityError::EmptyProductEncoding)`.
//! - `BRANCH-BYTES64-PRODUCT-DECODE-UNSUPPORTED-VERSION`: Condition: `!self.encoding.is_empty()` and `DeploymentIdentityEncodingVersion::try_from_wire_code(self.encoding[0])` fails. Decision: refuses unrecognized or unsupported leading encoding-version wire byte (`0_u8` or `2_u8..=u8::MAX`). Dependency: `DeploymentIdentityEncodingVersion::try_from_wire_code`. Outcome: returns `Err(DeploymentIdentityError::UnsupportedEncodingVersion { wire_code: self.encoding[0] })`.
//! - `BRANCH-BYTES64-PRODUCT-DECODE-CODEC-REFUSAL@v2`: Condition: `self.encoding[0]` is `DeploymentIdentityEncodingVersion::V1` (`1_u8`) and `&self.encoding[ENCODING_VERSION_TAG_BYTES..]` fails `EvmAbiCodec::decode_frame` under `params.accepted_form.schema()` (empty, truncated, over-limit, or trailing bytes). Decision: delegates `32`-byte-word framing validation to `EvmAbiCodec::decode_frame` ahead of domain checks. Dependency: `ICanonicalWordCodec::decode_frame` on `EvmAbiCodec` from [`canonical_codec::evm_abi`]. Outcome: returns `Err(DeploymentIdentityError::CanonicalCodec(error))` carrying `CanonicalCodecError` unchanged.
//! - `BRANCH-BYTES64-PRODUCT-DECODE-ZERO-REFUSAL@v2`: Condition: `self.encoding` carries `DeploymentIdentityEncodingVersion::V1` and `&self.encoding[ENCODING_VERSION_TAG_BYTES..]` decodes to `FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES])`. Decision: receipt conformance check refuses all-zero `bytes64` value. Dependency: `ICanonicalWordCodec::decode_frame` on `EvmAbiCodec`. Outcome: returns `Err(DeploymentIdentityError::ZeroDeploymentId)`, `Err(DeploymentIdentityError::ZeroCompatibilitySuiteId)`, or `Err(DeploymentIdentityError::ZeroParameterSetDigest)`.
//! - `BRANCH-BYTES64-PRODUCT-DECODE-VALID@v2`: Condition: `self.encoding` carries `DeploymentIdentityEncodingVersion::V1` and `&self.encoding[ENCODING_VERSION_TAG_BYTES..]` decodes canonically under `params.accepted_form.schema()` to a non-zero `64`-byte array. Decision: admits the validated `bytes64` payload into the form's typed view. Dependency: `ICanonicalWordCodec::decode_frame` on `EvmAbiCodec`. Outcome: returns `Ok(DeploymentIdView { bytes })`, `Ok(CompatibilitySuiteIdView { bytes })`, or `Ok(ParameterSetDigestView { bytes })`.
//!
//! Branches (`SingleUseDeploymentId::try_new`, `SingleUseDeploymentId::decode_receipt`, `SingleUseDeploymentId::commit`, `SingleUseDeploymentId::fmt`, `SingleUseDeploymentId::ct_eq`, `SingleUseDeploymentIdCommitError`):
//! - `BRANCH-SINGLE-USE-DEPLOYMENT-ID-ENCODE-ZERO-REFUSAL`: Condition: `params.view.bytes == [0_u8; BYTES64_IDENTIFIER_BYTES]`. Decision: rejects all-zero `bytes64` deployment allocation ahead of encoding or single-use wrapper construction. Dependency: none. Outcome: returns `Err(DeploymentIdentityError::ZeroDeploymentId)`.
//! - `BRANCH-SINGLE-USE-DEPLOYMENT-ID-ENCODE-VALID`: Condition: `params.view.bytes != [0_u8; BYTES64_IDENTIFIER_BYTES]`. Decision: encodes the `65`-byte `DeploymentIdentityEncodingVersion::V1`-prefixed `EvmAbiCodec` frame and wraps `SingleUseMaterial::Public(encoding)` via `SingleUseWrapper::try_new` under `params.form_descriptor.single_use_form_descriptor()`. Dependency: `FieldFrame::try_new`, `ICanonicalWordCodec::encode_frame` on `EvmAbiCodec`, and `SingleUseWrapper::try_new` from [`boundary_wrappers::single_use_wrapper`]. Outcome: returns `Ok(SingleUseDeploymentId)` holding private `form_descriptor` and move-only `SingleUseWrapper`.
//! - `BRANCH-SINGLE-USE-DEPLOYMENT-ID-DECODE-WRAPPER-REFUSAL`: Condition: `self.wrapper.inspect_for_receipt(ReceiptInspectionParams { accepted_form: params.accepted_form.single_use_form_descriptor() })` fails (mismatched `SingleUseScope`, payload kind, `PublicSingleUseMaterialKind`, or `declared_byte_length != VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES`). Decision: refuses single-use receipt inspection without consuming `self`. Dependency: `SingleUseWrapper::inspect_for_receipt` from [`boundary_wrappers::single_use_wrapper`]. Outcome: returns `Err(DeploymentIdentityError::SingleUseWrapper(error))` unchanged.
//! - `BRANCH-SINGLE-USE-DEPLOYMENT-ID-DECODE-UNSUPPORTED-VERSION`: Condition: `self.wrapper.inspect_for_receipt(...)` borrows the `65`-byte slice and leading byte `bytes[0]` fails `DeploymentIdentityEncodingVersion::try_from_wire_code`. Decision: refuses unrecognized product encoding version without consuming `self`. Dependency: `SingleUseWrapper::inspect_for_receipt` and `DeploymentIdentityEncodingVersion::try_from_wire_code`. Outcome: returns `Err(DeploymentIdentityError::UnsupportedEncodingVersion { wire_code: bytes[0] })`.
//! - `BRANCH-SINGLE-USE-DEPLOYMENT-ID-DECODE-ZERO-REFUSAL`: Condition: `self.wrapper.inspect_for_receipt(...)` borrows a `DeploymentIdentityEncodingVersion::V1`-prefixed `65`-byte slice whose `64`-byte `EvmAbiCodec` frame decodes to `[0_u8; BYTES64_IDENTIFIER_BYTES]`. Decision: refuses all-zero `bytes64` deployment allocation without consuming `self`. Dependency: `SingleUseWrapper::inspect_for_receipt` and `ICanonicalWordCodec::decode_frame` on `EvmAbiCodec`. Outcome: returns `Err(DeploymentIdentityError::ZeroDeploymentId)`.
//! - `BRANCH-SINGLE-USE-DEPLOYMENT-ID-DECODE-VALID`: Condition: `self.wrapper.inspect_for_receipt(...)` borrows a `DeploymentIdentityEncodingVersion::V1`-prefixed `65`-byte slice whose `64`-byte `EvmAbiCodec` frame decodes to a non-zero `64`-byte array. Decision: projects the borrowed bytes into `DeploymentIdView` without consuming `self`. Dependency: `SingleUseWrapper::inspect_for_receipt` and `ICanonicalWordCodec::decode_frame` on `EvmAbiCodec`. Outcome: returns `Ok(DeploymentIdView { bytes })`.
//! - `BRANCH-SINGLE-USE-DEPLOYMENT-ID-COMMIT-RECEIPT-REFUSAL`: Condition: `self.decode_receipt(DeploymentIdReceiptParams { accepted_form: self.form_descriptor })` fails ahead of consumption. Decision: aborts `commit` before consuming `self.wrapper` and moves `self` intact into `SingleUseDeploymentIdCommitError`. Dependency: `SingleUseDeploymentId::decode_receipt`. Outcome: returns `Err(SingleUseDeploymentIdCommitError)` preserving unconsumed `self`.
//! - `BRANCH-SINGLE-USE-DEPLOYMENT-ID-COMMIT-MODE-REFUSAL`: Condition: `self.decode_receipt(...)` succeeds and `params.mode == SingleUseCommitMode::HolderAssistedGrantEmission` (refused by `SingleUseWrapper::commit` on `SingleUseScope::Unscoped`). Decision: recovers the unconsumed `SingleUseWrapper` via `SingleUseCommitError::into_unconsumed` and wraps `DeploymentIdentityError::SingleUseWrapper(reason)` with reconstructed unconsumed `SingleUseDeploymentId`. Dependency: `SingleUseDeploymentId::decode_receipt`, `SingleUseWrapper::commit`, and `SingleUseCommitError::into_unconsumed` from [`boundary_wrappers::single_use_wrapper`]. Outcome: returns `Err(SingleUseDeploymentIdCommitError)` preserving unconsumed `self`.
//! - `BRANCH-SINGLE-USE-DEPLOYMENT-ID-COMMIT-SUCCESS`: Condition: `self.decode_receipt(...)` yields a valid `DeploymentIdView` and `params.mode` is `SingleUseCommitMode::DurableStoreCustody` or `SingleUseCommitMode::OutputEmission`. Decision: constructs the recorded `DeploymentId` via `DeploymentId::try_new` and consumes `self.wrapper` via `SingleUseWrapper::commit(params)` scrubbing wrapped bytes on drop. Dependency: `SingleUseDeploymentId::decode_receipt`, `DeploymentId::try_new`, and `SingleUseWrapper::commit` from [`boundary_wrappers::single_use_wrapper`]. Outcome: returns `Ok(SingleUseDeploymentIdCommitOutcome { commit_receipt, deployment_id })`.
//! - `BRANCH-SINGLE-USE-DEPLOYMENT-ID-DEBUG-AND-DISPLAY-DESCRIPTOR-ONLY`: Condition: `SingleUseDeploymentId` is formatted via `std::fmt::Debug` or `std::fmt::Display`. Decision: formats `self.form_descriptor` and `self.wrapper`'s form-descriptor-only summary without reading or emitting wrapped payload bytes. Dependency: `DeploymentIdFormDescriptor::name` and `SingleUseWrapper::fmt` from [`boundary_wrappers::single_use_wrapper`]. Outcome: writes descriptor-only diagnostic output and returns `std::fmt::Result`.
//! - `BRANCH-SINGLE-USE-DEPLOYMENT-ID-TEST-CT-EQ-MATCH`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, `self` and `other` have equal `DeploymentIdFormDescriptor` wire codes and constant-time-equal `SingleUseWrapper` values. Decision: combines constant-time wire-code comparison with `SingleUseWrapper::ct_eq` and converts `subtle::Choice` via `bool::from` in `PartialEq::eq`. Dependency: `DeploymentIdFormDescriptor::wire_code`, `subtle::ConstantTimeEq::ct_eq`, and `SingleUseWrapper::ct_eq`. Outcome: `ct_eq` returns `Choice` `1_u8` and `eq` returns `true`.
//! - `BRANCH-SINGLE-USE-DEPLOYMENT-ID-TEST-CT-EQ-MISMATCH`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, `self` and `other` differ in `DeploymentIdFormDescriptor` wire code or `SingleUseWrapper` descriptor or payload bytes. Decision: combines constant-time wire-code and `SingleUseWrapper::ct_eq` checks without early data-dependent branching. Dependency: `DeploymentIdFormDescriptor::wire_code`, `subtle::ConstantTimeEq::ct_eq`, and `SingleUseWrapper::ct_eq`. Outcome: `ct_eq` returns `Choice` `0_u8` and `eq` returns `false`.
//! - `BRANCH-SINGLE-USE-COMMIT-ERROR-INTO-UNCONSUMED`: Condition: caller inspects `SingleUseDeploymentIdCommitError::reason(&self)` or consumes `SingleUseDeploymentIdCommitError::into_unconsumed(self)`. Decision: `reason` borrows `&self.reason` and `into_unconsumed` moves out `self.unconsumed` intact without cloning. Dependency: none. Outcome: returns `&DeploymentIdentityError` or the unconsumed `SingleUseDeploymentId` by move.
//! - `BRANCH-SINGLE-USE-COMMIT-ERROR-DEBUG-AND-DISPLAY-DESCRIPTOR-ONLY`: Condition: `SingleUseDeploymentIdCommitError` is formatted via `std::fmt::Debug` or `std::fmt::Display`. Decision: formats `self.reason` alongside `self.unconsumed`'s descriptor-only diagnostic summary without reading wrapped payload bytes. Dependency: `DeploymentIdentityError::fmt` and `SingleUseDeploymentId::fmt`. Outcome: writes descriptor-only diagnostic output and returns `std::fmt::Result`.
//! - `BRANCH-SINGLE-USE-COMMIT-ERROR-SOURCE`: Condition: `SingleUseDeploymentIdCommitError` is queried via `std::error::Error::source`. Decision: exposes `Some(&self.reason)` without touching `self.unconsumed`. Dependency: none. Outcome: returns `Some(&self.reason)`.
//! - `BRANCH-SINGLE-USE-COMMIT-ERROR-TEST-EQ-MATCH`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, `self` and `other` carry equal `reason` and constant-time-equal `unconsumed` values. Decision: compares `self.reason == other.reason` and delegates `self.unconsumed == other.unconsumed` to `SingleUseDeploymentId::eq`. Dependency: `DeploymentIdentityError::eq` and `SingleUseDeploymentId::eq`. Outcome: returns `true`.
//! - `BRANCH-SINGLE-USE-COMMIT-ERROR-TEST-EQ-MISMATCH`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, `self` and `other` differ in `reason` or `unconsumed`. Decision: evaluates `self.reason == other.reason && self.unconsumed == other.unconsumed`. Dependency: `DeploymentIdentityError::eq` and `SingleUseDeploymentId::eq`. Outcome: returns `false`.
//!
//! Branches (`PrincipalId::try_new`):
//! - `BRANCH-PRINCIPAL-ID-ENCODE-FORM-MISMATCH`: Condition: `params.form_descriptor != params.view.form_descriptor()`. Decision: refuses mismatched descriptor and principal width before byte validation or serialization. Dependency: `PrincipalIdView::form_descriptor`. Outcome: returns `Err(DeploymentIdentityError::PrincipalIdFormMismatch { expected_form: params.form_descriptor, actual_form: params.view.form_descriptor() })`.
//! - `BRANCH-PRINCIPAL-ID-ENCODE-ZERO-REFUSAL`: Condition: `params.form_descriptor == params.view.form_descriptor()` and the principal bytes equal `[0_u8; EVM_PRINCIPAL_ID_BYTES]` (`EvmBytes20`) or `[0_u8; BYTES64_IDENTIFIER_BYTES]` (`ProtocolBytes64`). Decision: refuses zero EVM address or zero `64`-byte `Chain_PQ` protocol principal. Dependency: `PrincipalIdView::form_descriptor`. Outcome: returns `Err(DeploymentIdentityError::ZeroPrincipalId { form_descriptor: params.form_descriptor })`.
//! - `BRANCH-PRINCIPAL-ID-ENCODE-VALID@v2`: Condition: `params.form_descriptor == params.view.form_descriptor()` and principal bytes are non-zero. Decision: encodes `FieldValue::Bytes20` (`32`-byte EVM ABI word) or `FieldValue::Bytes64` (`64`-byte two-word EVM ABI frame) under `params.form_descriptor.schema()` and prepends `DeploymentIdentityEncodingVersion::V1.wire_code()` (`1_u8`). Dependency: `FieldFrame::try_new` and `ICanonicalWordCodec::encode_frame` on `EvmAbiCodec` from [`canonical_codec::evm_abi`]. Outcome: returns `Ok(PrincipalId)` holding private `form_descriptor` and `33`-byte or `65`-byte versioned `encoding`.
//!
//! Branches (`PrincipalId::decode_receipt`):
//! - `BRANCH-PRINCIPAL-ID-DECODE-FORM-MISMATCH`: Condition: `self.form_descriptor != params.accepted_form`. Decision: refuses unaccepted principal width descriptor ahead of wire decoding. Dependency: none. Outcome: returns `Err(DeploymentIdentityError::PrincipalIdFormMismatch { expected_form: params.accepted_form, actual_form: self.form_descriptor })`.
//! - `BRANCH-PRINCIPAL-ID-DECODE-EMPTY-ENCODING`: Condition: `self.form_descriptor == params.accepted_form` and `self.encoding.is_empty()`. Decision: refuses empty product encoding lacking the `1`-byte `DeploymentIdentityEncodingVersion` tag. Dependency: none. Outcome: returns `Err(DeploymentIdentityError::EmptyProductEncoding)`.
//! - `BRANCH-PRINCIPAL-ID-DECODE-UNSUPPORTED-VERSION`: Condition: `self.form_descriptor == params.accepted_form`, `!self.encoding.is_empty()`, and `DeploymentIdentityEncodingVersion::try_from_wire_code(self.encoding[0])` fails. Decision: refuses unrecognized encoding-version wire code. Dependency: `DeploymentIdentityEncodingVersion::try_from_wire_code`. Outcome: returns `Err(DeploymentIdentityError::UnsupportedEncodingVersion { wire_code: self.encoding[0] })`.
//! - `BRANCH-PRINCIPAL-ID-DECODE-CODEC-REFUSAL@v2`: Condition: `self.form_descriptor == params.accepted_form`, `self.encoding[0]` is `DeploymentIdentityEncodingVersion::V1`, and `&self.encoding[ENCODING_VERSION_TAG_BYTES..]` fails `EvmAbiCodec::decode_frame` under `params.accepted_form.schema()` (non-zero `Bytes20` right-padding `word[20..32]`, truncation, over-limit, or trailing bytes). Decision: delegates canonical EVM word decoding to `EvmAbiCodec::decode_frame`. Dependency: `ICanonicalWordCodec::decode_frame` on `EvmAbiCodec` from [`canonical_codec::evm_abi`]. Outcome: returns `Err(DeploymentIdentityError::CanonicalCodec(error))` unchanged.
//! - `BRANCH-PRINCIPAL-ID-DECODE-ZERO-REFUSAL@v2`: Condition: `self.form_descriptor == params.accepted_form`, `self.encoding[0]` is `V1`, and `&self.encoding[ENCODING_VERSION_TAG_BYTES..]` decodes to `[0_u8; EVM_PRINCIPAL_ID_BYTES]` or `[0_u8; BYTES64_IDENTIFIER_BYTES]`. Decision: receipt conformance check refuses zero principal address. Dependency: `ICanonicalWordCodec::decode_frame` on `EvmAbiCodec`. Outcome: returns `Err(DeploymentIdentityError::ZeroPrincipalId { form_descriptor: params.accepted_form })`.
//! - `BRANCH-PRINCIPAL-ID-DECODE-VALID@v2`: Condition: `self.form_descriptor == params.accepted_form`, `self.encoding[0]` is `V1`, and `&self.encoding[ENCODING_VERSION_TAG_BYTES..]` decodes canonically to non-zero `20`-byte or `64`-byte principal bytes. Decision: projects decoded bytes into the matching `PrincipalIdView` variant. Dependency: `ICanonicalWordCodec::decode_frame` on `EvmAbiCodec`. Outcome: returns `Ok(PrincipalIdView::EvmBytes20(...))` or `Ok(PrincipalIdView::ProtocolBytes64(...))`.
//!
//! Branches (`PrincipalId::cmp` and `PrincipalId::partial_cmp`):
//! - `BRANCH-PRINCIPAL-ID-CANONICAL-ORDER`: Condition: validated `PrincipalId` values across `PrincipalIdFormDescriptor::EvmBytes20` (`20`-byte `Base` principals) and `PrincipalIdFormDescriptor::ProtocolBytes64` (`64`-byte `Chain_PQ` principals) are compared via derived `PartialOrd` / `Ord` or collected into `BTreeSet<PrincipalId>` (including membership and `BTreeSet::is_subset` containment).
//!   Decision: derived lexicographic `Ord` over private `(form_descriptor, encoding)` orders `EvmBytes20` (`wire_code == 1_u8`) strictly before `ProtocolBytes64` (`wire_code == 2_u8`) and, within each form, compares canonical `1`-byte `DeploymentIdentityEncodingVersion::V1`-prefixed `EvmAbiCodec` frames whose fixed prefix and zero-padding make byte ordering identical to big-endian principal-byte ordering (`IC-05@v3`, `LC-04@v2`).
//!   Dependency: `PrincipalIdFormDescriptor::cmp` and `<[u8] as Ord>::cmp`.
//!   Outcome: `Ord::cmp` returns deterministic total `std::cmp::Ordering` (`PartialOrd::partial_cmp` returns `Some(Ordering)`), `EvmBytes20` principals sort strictly before `ProtocolBytes64` principals, same-form principals differing in principal bytes sort by big-endian byte order, and `BTreeSet<PrincipalId>` deduplicates equal principals and iterates in canonical ascending order independent of insertion order.
//!
//! Branches (`EntitlementId::try_new`):
//! - `BRANCH-ENTITLEMENT-ID-ENCODE-FORM-MISMATCH`: Condition: `params.form_descriptor != params.view.form_descriptor()`. Decision: refuses mismatched entitlement-width descriptor and view ahead of serialization. Dependency: `EntitlementIdView::form_descriptor`. Outcome: returns `Err(DeploymentIdentityError::EntitlementIdFormMismatch { expected_form: params.form_descriptor, actual_form: params.view.form_descriptor() })`.
//! - `BRANCH-ENTITLEMENT-ID-ENCODE-ZERO-REFUSAL`: Condition: `params.form_descriptor == params.view.form_descriptor()` and entitlement bytes equal `[0_u8; EVM_UINT256_ENTITLEMENT_ID_BYTES]` or `[0_u8; BYTES64_IDENTIFIER_BYTES]`. Decision: refuses uninitialized all-zero entitlement token identifier. Dependency: `EntitlementIdView::form_descriptor`. Outcome: returns `Err(DeploymentIdentityError::ZeroEntitlementId { form_descriptor: params.form_descriptor })`.
//! - `BRANCH-ENTITLEMENT-ID-ENCODE-VALID@v2`: Condition: `params.form_descriptor == params.view.form_descriptor()` and entitlement bytes are non-zero. Decision: encodes `FieldValue::Uint256` (`32`-byte big-endian EVM word) or `FieldValue::Bytes64` (`64`-byte two-word EVM frame) under `params.form_descriptor.schema()` and prepends `DeploymentIdentityEncodingVersion::V1.wire_code()` (`1_u8`). Dependency: `FieldFrame::try_new` and `ICanonicalWordCodec::encode_frame` on `EvmAbiCodec` from [`canonical_codec::evm_abi`]. Outcome: returns `Ok(EntitlementId)` holding private `form_descriptor` and `33`-byte or `65`-byte versioned `encoding`.
//!
//! Branches (`EntitlementId::decode_receipt`):
//! - `BRANCH-ENTITLEMENT-ID-DECODE-FORM-MISMATCH`: Condition: `self.form_descriptor != params.accepted_form`. Decision: refuses mismatched entitlement-width descriptor ahead of wire decoding. Dependency: none. Outcome: returns `Err(DeploymentIdentityError::EntitlementIdFormMismatch { expected_form: params.accepted_form, actual_form: self.form_descriptor })`.
//! - `BRANCH-ENTITLEMENT-ID-DECODE-EMPTY-ENCODING`: Condition: `self.form_descriptor == params.accepted_form` and `self.encoding.is_empty()`. Decision: refuses empty product encoding lacking the `1`-byte `DeploymentIdentityEncodingVersion` tag. Dependency: none. Outcome: returns `Err(DeploymentIdentityError::EmptyProductEncoding)`.
//! - `BRANCH-ENTITLEMENT-ID-DECODE-UNSUPPORTED-VERSION`: Condition: `self.form_descriptor == params.accepted_form`, `!self.encoding.is_empty()`, and `DeploymentIdentityEncodingVersion::try_from_wire_code(self.encoding[0])` fails. Decision: refuses unrecognized encoding-version wire code. Dependency: `DeploymentIdentityEncodingVersion::try_from_wire_code`. Outcome: returns `Err(DeploymentIdentityError::UnsupportedEncodingVersion { wire_code: self.encoding[0] })`.
//! - `BRANCH-ENTITLEMENT-ID-DECODE-CODEC-REFUSAL@v2`: Condition: `self.form_descriptor == params.accepted_form`, `self.encoding[0]` is `V1`, and `&self.encoding[ENCODING_VERSION_TAG_BYTES..]` fails `EvmAbiCodec::decode_frame` under `params.accepted_form.schema()`. Decision: delegates canonical EVM word validation to `EvmAbiCodec::decode_frame`. Dependency: `ICanonicalWordCodec::decode_frame` on `EvmAbiCodec` from [`canonical_codec::evm_abi`]. Outcome: returns `Err(DeploymentIdentityError::CanonicalCodec(error))` unchanged.
//! - `BRANCH-ENTITLEMENT-ID-DECODE-ZERO-REFUSAL@v2`: Condition: `self.form_descriptor == params.accepted_form`, `self.encoding[0]` is `V1`, and `&self.encoding[ENCODING_VERSION_TAG_BYTES..]` decodes to all-zero `32`-byte or `64`-byte entitlement bytes. Decision: receipt conformance check refuses all-zero entitlement identifier. Dependency: `ICanonicalWordCodec::decode_frame` on `EvmAbiCodec`. Outcome: returns `Err(DeploymentIdentityError::ZeroEntitlementId { form_descriptor: params.accepted_form })`.
//! - `BRANCH-ENTITLEMENT-ID-DECODE-VALID@v2`: Condition: `self.form_descriptor == params.accepted_form`, `self.encoding[0]` is `V1`, and `&self.encoding[ENCODING_VERSION_TAG_BYTES..]` decodes canonically to non-zero `32`-byte or `64`-byte entitlement bytes. Decision: returns the typed `EntitlementIdView` matching `params.accepted_form`. Dependency: `ICanonicalWordCodec::decode_frame` on `EvmAbiCodec`. Outcome: returns `Ok(EntitlementIdView::EvmUint256(...))` or `Ok(EntitlementIdView::ProtocolBytes64(...))`.
//!
//! Branches (`IntervalIndex::try_new`):
//! - `BRANCH-INTERVAL-INDEX-ENCODE-NONZERO-GENESIS-REFUSAL`: Condition: `params.form_descriptor == IntervalIndexFormDescriptor::GenesisZero` and `params.view.interval != 0`. Decision: refuses non-zero interval under genesis mint/grant form. Dependency: none. Outcome: returns `Err(DeploymentIdentityError::NonZeroGenesisInterval { actual_interval: params.view.interval })`.
//! - `BRANCH-INTERVAL-INDEX-ENCODE-ZERO-POST-GENESIS-REFUSAL`: Condition: `params.form_descriptor == IntervalIndexFormDescriptor::PostGenesisPositive` and `params.view.interval == 0`. Decision: refuses zero interval under post-genesis secondary-transfer form. Dependency: none. Outcome: returns `Err(DeploymentIdentityError::ZeroPostGenesisInterval)`.
//! - `BRANCH-INTERVAL-INDEX-ENCODE-VALID@v2`: Condition: `params.view.interval` satisfies `params.form_descriptor` (`0` for `GenesisZero`, `>= 1` for `PostGenesisPositive`, or any `u64` for `UnconstrainedU64`). Decision: encodes `FieldValue::Uint64(params.view.interval)` as a `32`-byte EVM ABI word and prepends `DeploymentIdentityEncodingVersion::V1.wire_code()` (`1_u8`). Dependency: `FieldFrame::try_new` and `ICanonicalWordCodec::encode_frame` on `EvmAbiCodec` from [`canonical_codec::evm_abi`]. Outcome: returns `Ok(IntervalIndex)` holding private `form_descriptor` and `33`-byte versioned `encoding`.
//!
//! Branches (`IntervalIndex::decode_receipt`):
//! - `BRANCH-INTERVAL-INDEX-DECODE-FORM-MISMATCH`: Condition: `self.form_descriptor != params.accepted_form`. Decision: refuses mismatched interval form descriptor ahead of wire decoding. Dependency: none. Outcome: returns `Err(DeploymentIdentityError::IntervalIndexFormMismatch { expected_form: params.accepted_form, actual_form: self.form_descriptor })`.
//! - `BRANCH-INTERVAL-INDEX-DECODE-EMPTY-ENCODING`: Condition: `self.form_descriptor == params.accepted_form` and `self.encoding.is_empty()`. Decision: refuses empty product encoding lacking the `1`-byte `DeploymentIdentityEncodingVersion` tag. Dependency: none. Outcome: returns `Err(DeploymentIdentityError::EmptyProductEncoding)`.
//! - `BRANCH-INTERVAL-INDEX-DECODE-UNSUPPORTED-VERSION`: Condition: `self.form_descriptor == params.accepted_form`, `!self.encoding.is_empty()`, and `DeploymentIdentityEncodingVersion::try_from_wire_code(self.encoding[0])` fails. Decision: refuses unrecognized encoding-version wire code. Dependency: `DeploymentIdentityEncodingVersion::try_from_wire_code`. Outcome: returns `Err(DeploymentIdentityError::UnsupportedEncodingVersion { wire_code: self.encoding[0] })`.
//! - `BRANCH-INTERVAL-INDEX-DECODE-CODEC-REFUSAL@v2`: Condition: `self.form_descriptor == params.accepted_form`, `self.encoding[0]` is `V1`, and `&self.encoding[ENCODING_VERSION_TAG_BYTES..]` fails `EvmAbiCodec::decode_frame` (non-zero upper `24` padding bytes `word[0..24]`, truncation, over-limit, or trailing bytes). Decision: delegates canonical `Uint64` EVM word decoding to `EvmAbiCodec::decode_frame`. Dependency: `ICanonicalWordCodec::decode_frame` on `EvmAbiCodec` from [`canonical_codec::evm_abi`]. Outcome: returns `Err(DeploymentIdentityError::CanonicalCodec(error))` unchanged.
//! - `BRANCH-INTERVAL-INDEX-DECODE-NONZERO-GENESIS-REFUSAL@v2`: Condition: `params.accepted_form == IntervalIndexFormDescriptor::GenesisZero`, `self.encoding[0]` is `V1`, and decoded `interval != 0`. Decision: receipt conformance check refuses non-zero genesis interval. Dependency: `ICanonicalWordCodec::decode_frame` on `EvmAbiCodec`. Outcome: returns `Err(DeploymentIdentityError::NonZeroGenesisInterval { actual_interval: interval })`.
//! - `BRANCH-INTERVAL-INDEX-DECODE-ZERO-POST-GENESIS-REFUSAL@v2`: Condition: `params.accepted_form == IntervalIndexFormDescriptor::PostGenesisPositive`, `self.encoding[0]` is `V1`, and decoded `interval == 0`. Decision: receipt conformance check refuses zero post-genesis transfer interval. Dependency: `ICanonicalWordCodec::decode_frame` on `EvmAbiCodec`. Outcome: returns `Err(DeploymentIdentityError::ZeroPostGenesisInterval)`.
//! - `BRANCH-INTERVAL-INDEX-DECODE-VALID@v2`: Condition: `self.form_descriptor == params.accepted_form`, `self.encoding[0]` is `V1`, and decoded `interval` satisfies `params.accepted_form`. Decision: constructs `IntervalIndexView { interval }`. Dependency: `ICanonicalWordCodec::decode_frame` on `EvmAbiCodec`. Outcome: returns `Ok(IntervalIndexView { interval })`.
//!
//! Branches (`PaymentAssetId::try_new`):
//! - `BRANCH-PAYMENT-ASSET-ID-ENCODE-FORM-MISMATCH@v2`: Condition: `params.form_descriptor != params.view.form_descriptor()` across `{ Digest, Caip19Native, Caip19ContractAsset }`. Decision: refuses mismatched payment-asset form descriptor and view variant ahead of validation. Dependency: `PaymentAssetIdView::form_descriptor`. Outcome: returns `Err(DeploymentIdentityError::PaymentAssetIdFormMismatch { expected_form: params.form_descriptor, actual_form: params.view.form_descriptor() })`.
//! - `BRANCH-PAYMENT-ASSET-ID-ENCODE-KIND-MISMATCH@v2`: Condition: `params.form_descriptor` is `Caip19Native` or `Caip19ContractAsset` matching `params.view`'s outer variant, and `caip19_view.asset_kind` disagrees with `params.form_descriptor.asset_kind()`. Decision: refuses `PaymentAssetKindIdentifier` disagreement between the descriptor and inner view field. Dependency: `PaymentAssetIdFormDescriptor::asset_kind`. Outcome: returns `Err(DeploymentIdentityError::PaymentAssetKindMismatch { expected_kind, actual_kind })`.
//! - `BRANCH-PAYMENT-ASSET-ID-ENCODE-ZERO-REFUSAL@v2`: Condition: descriptor and `asset_kind` match across `{ Digest, Caip19Native, Caip19ContractAsset }`, and `asset_id == [0_u8; BYTES64_IDENTIFIER_BYTES]`. Decision: refuses all-zero `bytes64` payment-asset identifier (`LC-10@v2`). Dependency: none. Outcome: returns `Err(DeploymentIdentityError::ZeroPaymentAssetId)`.
//! - `BRANCH-PAYMENT-ASSET-ID-ENCODE-INVALID-CAIP19-REFUSAL@v2`: Condition: `params.form_descriptor` is `Caip19Native` or `Caip19ContractAsset` with non-zero `asset_id`, and `caip19_asset_type` violates `[MIN_CAIP19_ASSET_TYPE_BYTES, MAX_CAIP19_ASSET_TYPE_BYTES]` or `CAIP-19` `<namespace>:<reference>/<asset_namespace>:<asset_reference>` ASCII syntax. Decision: boundary `CAIP-19` grammar validator rejects malformed asset-type text ahead of serialization. Dependency: none. Outcome: returns `Err(DeploymentIdentityError::InvalidCaip19AssetType { byte_length: caip19_asset_type.len() })`.
//! - `BRANCH-PAYMENT-ASSET-ID-ENCODE-VALID@v2`: Condition: descriptor (`Digest`, `Caip19Native`, or `Caip19ContractAsset`), `asset_kind`, non-zero `asset_id`, and (for `CAIP-19`-bound forms) `CAIP-19` syntax all hold. Decision: encodes `[FieldValue::Bytes64(asset_id)]` or `[FieldValue::Uint8(asset_kind.wire_code()), FieldValue::Bytes64(asset_id), FieldValue::Bytes(caip19_asset_type.into_bytes())]` via `EvmAbiCodec::encode_frame` under `params.form_descriptor.schema()` and prepends `DeploymentIdentityEncodingVersion::V1.wire_code()` (`1_u8`). Dependency: `FieldFrame::try_new` and `ICanonicalWordCodec::encode_frame` on `EvmAbiCodec` from [`canonical_codec::evm_abi`]. Outcome: returns `Ok(PaymentAssetId)` holding private `form_descriptor` and versioned `encoding` bounded to `65` or `MAX_CAIP19_PAYMENT_ASSET_ENCODED_BYTES` (`353`) bytes.
//!
//! Branches (`PaymentAssetId::decode_receipt`):
//! - `BRANCH-PAYMENT-ASSET-ID-DECODE-FORM-MISMATCH@v2`: Condition: `self.form_descriptor != params.accepted_form` across `{ Digest, Caip19Native, Caip19ContractAsset }`. Decision: refuses mismatched payment-asset form descriptor ahead of wire decoding. Dependency: none. Outcome: returns `Err(DeploymentIdentityError::PaymentAssetIdFormMismatch { expected_form: params.accepted_form, actual_form: self.form_descriptor })`.
//! - `BRANCH-PAYMENT-ASSET-ID-DECODE-EMPTY-ENCODING`: Condition: `self.form_descriptor == params.accepted_form` and `self.encoding.is_empty()`. Decision: refuses empty product encoding lacking the `1`-byte `DeploymentIdentityEncodingVersion` tag. Dependency: none. Outcome: returns `Err(DeploymentIdentityError::EmptyProductEncoding)`.
//! - `BRANCH-PAYMENT-ASSET-ID-DECODE-UNSUPPORTED-VERSION`: Condition: `self.form_descriptor == params.accepted_form`, `!self.encoding.is_empty()`, and `DeploymentIdentityEncodingVersion::try_from_wire_code(self.encoding[0])` fails. Decision: refuses unrecognized encoding-version wire code. Dependency: `DeploymentIdentityEncodingVersion::try_from_wire_code`. Outcome: returns `Err(DeploymentIdentityError::UnsupportedEncodingVersion { wire_code: self.encoding[0] })`.
//! - `BRANCH-PAYMENT-ASSET-ID-DECODE-CODEC-REFUSAL@v2`: Condition: `self.form_descriptor == params.accepted_form`, `self.encoding[0]` is `V1`, and `&self.encoding[ENCODING_VERSION_TAG_BYTES..]` fails `EvmAbiCodec::decode_frame` under `params.accepted_form.schema()` (non-canonical static padding, dynamic offset/length/padding violations, out-of-bounds byte length, truncation, or trailing bytes). Decision: delegates canonical EVM ABI decoding to `EvmAbiCodec::decode_frame`. Dependency: `ICanonicalWordCodec::decode_frame` on `EvmAbiCodec` from [`canonical_codec::evm_abi`]. Outcome: returns `Err(DeploymentIdentityError::CanonicalCodec(error))` unchanged.
//! - `BRANCH-PAYMENT-ASSET-ID-DECODE-UNKNOWN-KIND-WIRE-CODE@v2`: Condition: `params.accepted_form` is `Caip19Native` or `Caip19ContractAsset`, `self.encoding[0]` is `V1`, and decoded `Uint8` wire code is not a valid `PaymentAssetKindIdentifier` code. Decision: refuses unrecognized wire code via `PaymentAssetKindIdentifier::try_from_wire_code`. Dependency: `PaymentAssetKindIdentifier::try_from_wire_code`. Outcome: returns `Err(DeploymentIdentityError::UnknownWireCode { domain: DeploymentIdentityDomain::PaymentAssetKind, wire_code })`.
//! - `BRANCH-PAYMENT-ASSET-ID-DECODE-KIND-MISMATCH@v2`: Condition: `params.accepted_form` is `Caip19Native` or `Caip19ContractAsset`, `self.encoding[0]` is `V1`, and decoded `PaymentAssetKindIdentifier` disagrees with `params.accepted_form.asset_kind()`. Decision: refuses wire-encoded asset kind contradicting the accepted form descriptor. Dependency: `PaymentAssetIdFormDescriptor::asset_kind`. Outcome: returns `Err(DeploymentIdentityError::PaymentAssetKindMismatch { expected_kind, actual_kind })`.
//! - `BRANCH-PAYMENT-ASSET-ID-DECODE-ZERO-REFUSAL@v2`: Condition: `V1`-prefixed wire frame decodes under `params.accepted_form` (with valid `asset_kind` where present) and `asset_id == [0_u8; BYTES64_IDENTIFIER_BYTES]`. Decision: receipt conformance check refuses all-zero `bytes64` payment-asset identifier. Dependency: none. Outcome: returns `Err(DeploymentIdentityError::ZeroPaymentAssetId)`.
//! - `BRANCH-PAYMENT-ASSET-ID-DECODE-INVALID-CAIP19-REFUSAL@v2`: Condition: `params.accepted_form` is `Caip19Native` or `Caip19ContractAsset` with `V1` encoding, valid `asset_kind`, and non-zero `asset_id`, and decoded dynamic `Bytes` slice is invalid UTF-8 or violates `CAIP-19` `<namespace>:<reference>/<asset_namespace>:<asset_reference>` syntax. Decision: receipt conformance check rejects malformed `CAIP-19` asset-type payload. Dependency: none. Outcome: returns `Err(DeploymentIdentityError::InvalidCaip19AssetType { byte_length })`.
//! - `BRANCH-PAYMENT-ASSET-ID-DECODE-VALID@v2`: Condition: `self.form_descriptor == params.accepted_form`, `self.encoding[0]` is `V1`, and all wire and `CAIP-19` conformance checks succeed. Decision: constructs the matching `PaymentAssetIdView` variant (`Digest`, `Caip19Native`, or `Caip19ContractAsset`). Dependency: `ICanonicalWordCodec::decode_frame` on `EvmAbiCodec`. Outcome: returns `Ok(PaymentAssetIdView)`.
//!
//! Branches (`ContentTermsProduct::try_new`):
//! - `BRANCH-CONTENT-TERMS-ENCODE-POLICY-MISMATCH@v2`: Condition: `params.form_descriptor.policy() != params.view.policy` across `{ RightsHolder, ProjectPackage }`. Decision: refuses `ContentTermsPolicyIdentifier` disagreement between descriptor and view ahead of payload checks. Dependency: `ContentTermsFormDescriptor::policy`. Outcome: returns `Err(DeploymentIdentityError::ContentTermsPolicyMismatch { expected_policy: params.form_descriptor.policy(), actual_policy: params.view.policy })`.
//! - `BRANCH-CONTENT-TERMS-ENCODE-INVALID-LICENSE-ID@v2`: Condition: policies match across `{ RightsHolder, ProjectPackage }`, and `params.view.spdx_or_license_id` has byte length outside `MIN_LICENSE_IDENTIFIER_BYTES..=MAX_LICENSE_IDENTIFIER_BYTES`, trims to empty, or contains bytes outside printable ASCII (`0x21..=0x7E` plus internal `0x20`). Decision: refuses missing, oversized, whitespace-only, or control-character license identifier (`LI-01@v2`, `XA-01@v2`). Dependency: none. Outcome: returns `Err(DeploymentIdentityError::InvalidLicenseIdentifier { byte_length: params.view.spdx_or_license_id.len() })`.
//! - `BRANCH-CONTENT-TERMS-ENCODE-ZERO-DIGEST-REFUSAL@v2`: Condition: policies and `spdx_or_license_id` are valid, and `params.view.terms_digest == [0_u8; BYTES64_IDENTIFIER_BYTES]`. Decision: refuses all-zero `bytes64` content-terms digest. Dependency: none. Outcome: returns `Err(DeploymentIdentityError::ZeroContentTermsDigest)`.
//! - `BRANCH-CONTENT-TERMS-ENCODE-INVALID-TERMS-TEXT@v2`: Condition: policies, `spdx_or_license_id`, and `terms_digest` are valid, and `params.view.terms_text` has byte length outside `MIN_CONTENT_TERMS_TEXT_BYTES..=MAX_CONTENT_TERMS_TEXT_BYTES` or trims to empty. Decision: refuses empty, whitespace-only, or oversized rights-holder content-terms text (`LI-01@v2`). Dependency: none. Outcome: returns `Err(DeploymentIdentityError::InvalidContentTermsText { byte_length: params.view.terms_text.len() })`.
//! - `BRANCH-CONTENT-TERMS-ENCODE-MISSING-PROJECT-OBLIGATIONS@v2`: Condition: `params.form_descriptor == ContentTermsFormDescriptor::ProjectPackage`, preceding fields are valid, and `!params.view.obligates_entitlement_for_use || !params.view.obligates_license_per_distributed_copy`. Decision: enforces `LI-01@v2` mandate that project-owned packages obligate both an entitlement for use and a license per copy sold or bundled. Dependency: none. Outcome: returns `Err(DeploymentIdentityError::ProjectContentTermsMissingObligations { obligates_entitlement_for_use: params.view.obligates_entitlement_for_use, obligates_license_per_distributed_copy: params.view.obligates_license_per_distributed_copy })`.
//! - `BRANCH-CONTENT-TERMS-ENCODE-VALID@v2`: Condition: policy (`RightsHolder` or `ProjectPackage`), license identifier, non-zero `terms_digest`, non-empty `terms_text`, and policy obligation rules all hold. Decision: encodes `[Uint8(policy.wire_code()), Bytes(spdx_or_license_id), Bytes64(terms_digest), Bytes(terms_text), Bool(obligates_entitlement_for_use), Bool(obligates_license_per_distributed_copy)]` via `EvmAbiCodec::encode_frame` under `params.form_descriptor.schema()` and prepends `DeploymentIdentityEncodingVersion::V1.wire_code()` (`1_u8`). Dependency: `FieldFrame::try_new` and `ICanonicalWordCodec::encode_frame` on `EvmAbiCodec` from [`canonical_codec::evm_abi`]. Outcome: returns `Ok(ContentTermsProduct)` holding private `form_descriptor` and versioned `encoding` bounded to `MAX_CONTENT_TERMS_ENCODED_BYTES` (`16_801`) bytes.
//!
//! Branches (`ContentTermsProduct::decode_receipt`):
//! - `BRANCH-CONTENT-TERMS-DECODE-FORM-MISMATCH@v2`: Condition: `self.form_descriptor != params.accepted_form` across `{ RightsHolder, ProjectPackage }`. Decision: refuses mismatched content-terms form descriptor ahead of wire decoding. Dependency: none. Outcome: returns `Err(DeploymentIdentityError::ContentTermsFormMismatch { expected_form: params.accepted_form, actual_form: self.form_descriptor })`.
//! - `BRANCH-CONTENT-TERMS-DECODE-EMPTY-ENCODING`: Condition: `self.form_descriptor == params.accepted_form` and `self.encoding.is_empty()`. Decision: refuses empty product encoding lacking the `1`-byte `DeploymentIdentityEncodingVersion` tag. Dependency: none. Outcome: returns `Err(DeploymentIdentityError::EmptyProductEncoding)`.
//! - `BRANCH-CONTENT-TERMS-DECODE-UNSUPPORTED-VERSION`: Condition: `self.form_descriptor == params.accepted_form`, `!self.encoding.is_empty()`, and `DeploymentIdentityEncodingVersion::try_from_wire_code(self.encoding[0])` fails. Decision: refuses unrecognized encoding-version wire code. Dependency: `DeploymentIdentityEncodingVersion::try_from_wire_code`. Outcome: returns `Err(DeploymentIdentityError::UnsupportedEncodingVersion { wire_code: self.encoding[0] })`.
//! - `BRANCH-CONTENT-TERMS-DECODE-CODEC-REFUSAL@v2`: Condition: `self.form_descriptor == params.accepted_form`, `self.encoding[0]` is `V1`, and `&self.encoding[ENCODING_VERSION_TAG_BYTES..]` fails `EvmAbiCodec::decode_frame` under `params.accepted_form.schema()` (truncation, over-limit, non-canonical bool/uint8/dynamic words, out-of-bounds byte lengths, or trailing bytes). Decision: delegates canonical EVM ABI decoding to `EvmAbiCodec::decode_frame`. Dependency: `ICanonicalWordCodec::decode_frame` on `EvmAbiCodec` from [`canonical_codec::evm_abi`]. Outcome: returns `Err(DeploymentIdentityError::CanonicalCodec(error))` unchanged.
//! - `BRANCH-CONTENT-TERMS-DECODE-UNKNOWN-POLICY-WIRE-CODE@v2`: Condition: `self.encoding[0]` is `V1`, `&self.encoding[ENCODING_VERSION_TAG_BYTES..]` decodes via `EvmAbiCodec::decode_frame`, and field `0` carries an unrecognized `u8` policy wire code. Decision: refuses unknown policy code via `ContentTermsPolicyIdentifier::try_from_wire_code`. Dependency: `ContentTermsPolicyIdentifier::try_from_wire_code`. Outcome: returns `Err(DeploymentIdentityError::UnknownWireCode { domain: DeploymentIdentityDomain::ContentTermsPolicy, wire_code })`.
//! - `BRANCH-CONTENT-TERMS-DECODE-POLICY-MISMATCH@v2`: Condition: `V1` frame decodes and `ContentTermsPolicyIdentifier` disagrees with `params.accepted_form.policy()`. Decision: refuses wire policy contradicting the accepted form descriptor. Dependency: `ContentTermsFormDescriptor::policy`. Outcome: returns `Err(DeploymentIdentityError::ContentTermsPolicyMismatch { expected_policy: params.accepted_form.policy(), actual_policy })`.
//! - `BRANCH-CONTENT-TERMS-DECODE-INVALID-LICENSE-ID@v2`: Condition: `V1` decoded policy matches, and field `1` (`spdx_or_license_id` bytes) is invalid UTF-8, trims to empty, or contains bytes outside printable ASCII (`0x21..=0x7E` plus internal `0x20`). Decision: receipt conformance check rejects malformed license identifier. Dependency: none. Outcome: returns `Err(DeploymentIdentityError::InvalidLicenseIdentifier { byte_length })`.
//! - `BRANCH-CONTENT-TERMS-DECODE-ZERO-DIGEST-REFUSAL@v2`: Condition: `V1` policy and `spdx_or_license_id` validate, and field `2` equals `[0_u8; BYTES64_IDENTIFIER_BYTES]`. Decision: receipt conformance check rejects all-zero `terms_digest`. Dependency: none. Outcome: returns `Err(DeploymentIdentityError::ZeroContentTermsDigest)`.
//! - `BRANCH-CONTENT-TERMS-DECODE-INVALID-TERMS-TEXT@v2`: Condition: `V1` policy, `spdx_or_license_id`, and `terms_digest` validate, and field `3` (`terms_text` bytes) is invalid UTF-8 or trims to empty. Decision: receipt conformance check rejects invalid or whitespace-only rights-holder terms text (`LI-01@v2`). Dependency: none. Outcome: returns `Err(DeploymentIdentityError::InvalidContentTermsText { byte_length })`.
//! - `BRANCH-CONTENT-TERMS-DECODE-MISSING-PROJECT-OBLIGATIONS@v2`: Condition: `params.accepted_form == ContentTermsFormDescriptor::ProjectPackage`, preceding `V1` fields validate, and `!obligates_entitlement_for_use || !obligates_license_per_distributed_copy`. Decision: receipt conformance check enforces mandatory project-package `LI-01@v2` obligation flags. Dependency: none. Outcome: returns `Err(DeploymentIdentityError::ProjectContentTermsMissingObligations { obligates_entitlement_for_use, obligates_license_per_distributed_copy })`.
//! - `BRANCH-CONTENT-TERMS-DECODE-VALID@v2`: Condition: `self.form_descriptor == params.accepted_form`, `self.encoding[0]` is `V1`, and all wire and `LI-01@v2` conformance checks pass. Decision: constructs `ContentTermsView` over the validated fields. Dependency: `ICanonicalWordCodec::decode_frame` on `EvmAbiCodec`. Outcome: returns `Ok(ContentTermsView)`.
//!
//! Branches (`DeploymentId::form_descriptor`, `SingleUseDeploymentId::form_descriptor`, `SingleUseDeploymentId::single_use_form_descriptor`, `CompatibilitySuiteId::form_descriptor`, `ParameterSetDigest::form_descriptor`, `PrincipalId::form_descriptor`, `EntitlementId::form_descriptor`, `IntervalIndex::form_descriptor`, `PaymentAssetId::form_descriptor`, `ContentTermsProduct::form_descriptor`):
//! - `BRANCH-PRODUCT-INSPECT-FORM-DESCRIPTOR@v2`: Condition: any owned product wrapper (including move-only `SingleUseDeploymentId`) is borrowed by shared reference for pre-decode family `acceptance` or receipt checking. Decision: reads private `form_descriptor` (or `self.wrapper.form_descriptor()` on `single_use_form_descriptor`) by value without consuming `self` or exposing private `encoding` bytes. Dependency: `SingleUseWrapper::form_descriptor` on `SingleUseDeploymentId::single_use_form_descriptor`. Outcome: returns the wrapper's closed `*FormDescriptor` or `SingleUseFormDescriptor`.
//!
//! Branches (`DeploymentId::keyed_digest`, `SingleUseDeploymentId::keyed_digest`, `CompatibilitySuiteId::keyed_digest`, `ParameterSetDigest::keyed_digest`, `PrincipalId::keyed_digest`, `EntitlementId::keyed_digest`, `IntervalIndex::keyed_digest`, `PaymentAssetId::keyed_digest`, `ContentTermsProduct::keyed_digest`):
//! - `BRANCH-PRODUCT-KEYED-DIGEST-CONTEXT-EXCEEDS-MAX@v2`: Condition: `params.context.len() > MAX_PRODUCT_DIGEST_CONTEXT_BYTES` (`32_768`) on any of the nine product wrappers. Decision: rejects oversized caller context before assembling the domain-separated transcript buffer without consuming `self`. Dependency: none. Outcome: returns `Err(DeploymentIdentityError::DigestContextExceedsMaximum { actual_bytes: params.context.len(), max_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES })`.
//! - `BRANCH-PRODUCT-KEYED-DIGEST-TRANSCRIPT-OVERFLOW`: Condition: checked transcript-length framing converts `params.context.len()` or `encoded_bytes.len()` via `u32::try_from` or sums `PRODUCT_DIGEST_HEADER_BYTES`, `PRODUCT_DIGEST_LENGTH_PREFIX_BYTES`, `context_bytes`, `PRODUCT_DIGEST_LENGTH_PREFIX_BYTES`, and `encoding_bytes` via `usize::checked_add`, and any conversion or addition overflows `u32` or `usize` (zero numeric `as`, zero bare `+`). Decision: checked conversion and addition refuse overflowing transcript dimensions ahead of buffer allocation. Dependency: `u32::try_from` and `usize::checked_add`. Outcome: returns `Err(DeploymentIdentityError::DigestTranscriptLengthOverflow { context_bytes, encoding_bytes })`.
//! - `BRANCH-PRODUCT-KEYED-DIGEST-SECRET-WRAPPER-REFUSAL@v2`: Condition: `params.context.len() <= MAX_PRODUCT_DIGEST_CONTEXT_BYTES`, checked transcript sizing succeeds, and `params.secret.keyed_digest(...)` rejects `params.digest_key` (empty or exceeding `MAX_DIGEST_KEY_BYTE_LENGTH`). Decision: delegates `KMAC256` key-bound validation to `SecretWrapper::keyed_digest` without reading raw secret bytes or consuming `self`. Dependency: `SecretWrapper::keyed_digest` from [`boundary_wrappers::secret_wrapper`]. Outcome: returns `Err(DeploymentIdentityError::SecretWrapper(error))` carrying `SecretWrapperError` unchanged.
//! - `BRANCH-PRODUCT-KEYED-DIGEST-SUCCESS@v2`: Condition: `params.context.len() <= MAX_PRODUCT_DIGEST_CONTEXT_BYTES`, checked `u32::try_from` and `checked_add` transcript sizing succeed, and `params.digest_key` satisfies `SecretWrapper::keyed_digest` bounds. Decision: frames injective transcript `[product_kind_tag, self.form_descriptor.wire_code()] || context_len_u32.to_le_bytes() || params.context || encoding_len_u32.to_le_bytes() || encoded_bytes` (`product_kind_tag` in `1_u8..=9_u8`, borrowing `SingleUseWrapper::expose_secret_bytes` on `SingleUseDeploymentId`) under `DEPLOYMENT_IDENTITY_KEYED_DIGEST_CUSTOMIZATION` and computes a `64`-byte `NIST SP 800-185` `KMAC256` digest without exposing raw secret bytes or private `encoding` bytes. Dependency: `SingleUseWrapper::expose_secret_bytes` from [`boundary_wrappers::single_use_wrapper`] and `SecretWrapper::keyed_digest` from [`boundary_wrappers::secret_wrapper`]. Outcome: returns `Ok(KeyedDigest)`.
//!
//! Branches (`DeploymentIdentityError::fmt` for `std::fmt::Display` and `DeploymentIdentityError::source` for `std::error::Error`):
//! - `BRANCH-ERROR-DISPLAY-SECRET-FREE@v2`: Condition: any `DeploymentIdentityError` variant is formatted via `std::fmt::Display`. Decision: exhaustive `match` renders canonical identifier spellings, wire codes, lengths, or inner `CanonicalCodecError`, `SecretWrapperError`, or `SingleUseWrapperError` messages with zero raw payload or secret bytes. Dependency: `<Identifier>::name`, `CanonicalCodecError::fmt`, `SecretWrapperError::fmt`, and `SingleUseWrapperError::fmt`. Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-SOURCE-DELEGATE`: Condition: `self` is `DeploymentIdentityError::CanonicalCodec(inner)`, `DeploymentIdentityError::SecretWrapper(inner)`, or `DeploymentIdentityError::SingleUseWrapper(inner)`. Decision: exhaustive `match` surfaces the carried callee error reference as `std::error::Error::source`. Dependency: none. Outcome: returns `Some(inner)`.
//! - `BRANCH-ERROR-SOURCE-NONE`: Condition: `self` is any domain, versioned-encoding, transcript-overflow, or form-conformance `DeploymentIdentityError` variant originating directly in `deployment_identity`. Decision: exhaustive `match` identifies zero underlying callee source. Dependency: none. Outcome: returns `None`.
//!
//! Branches (`arb_*`, `arb_malformed_*`, and `run_deployment_identity_form_conformance`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-PROPTEST-VALID-FORM-BUILDERS@v2`: Condition: caller requests a `proptest` strategy for any closed `*FormDescriptor` variant (or across all variants) of `DeploymentId`, `SingleUseDeploymentId`, `CompatibilitySuiteId`, `ParameterSetDigest`, `PrincipalId`, `EntitlementId`, `IntervalIndex`, `PaymentAssetId`, or `ContentTermsProduct`. Decision: composes deterministic boundary-extreme and seeded interior value strategies encoded exclusively through each product's `try_new` form encoder with `DeploymentIdentityEncodingVersion::V1` framing. Dependency: `<Product>::try_new`. Outcome: returns `BoxedStrategy<<Product>>` whose emitted samples all pass `decode_receipt` (and `commit` on `SingleUseDeploymentId`).
//! - `BRANCH-PROPTEST-MALFORMED-ENCODING-GENERATORS@v2`: Condition: caller requests a malformed-encoding `proptest` strategy under a valid `*FormDescriptor` for any of the nine product wrappers. Decision: composes empty encodings, unsupported `DeploymentIdentityEncodingVersion` wire codes (`0_u8`, `2_u8..=u8::MAX`), `SingleUseFormDescriptor` mismatches on `SingleUseDeploymentId`, `V1`-prefixed shrinking `arb_malformed_evm_abi_bytes` wire corruptions from [`canonical_codec::evm_abi`], and domain-invariant corruptions (all-zero identifiers/digests, invalid `GenesisZero`/`PostGenesisPositive` intervals, unknown or mismatched `u8` wire codes, malformed `CAIP-19` strings, invalid UTF-8 or whitespace-only license/terms strings, and missing `ProjectPackage` obligations). Dependency: `arb_malformed_evm_abi_bytes` from [`canonical_codec::evm_abi`]. Outcome: returns `BoxedStrategy<<Product>>` emitting shrinking malformed instances refused by `decode_receipt`.
//! - `BRANCH-FORM-CONFORMANCE-VIOLATION@v2`: Condition: persisted regression replay or seeded `proptest` execution in `run_deployment_identity_form_conformance` across all nine product wrappers encounters a valid-form sample rejected by `decode_receipt`, a non-deterministic re-encoding, or a malformed-encoding sample accepted by `decode_receipt`. Decision: shrinks and persists the minimal failing `DeploymentIdentityRegressionCase` ahead of returning a typed conformance error naming the violated `DeploymentIdentityConformanceCheck`. Dependency: `<Product>::try_new`, `<Product>::decode_receipt`, `arb_*`, and `arb_malformed_*`. Outcome: returns `Err(DeploymentIdentityConformanceError)`.
//! - `BRANCH-FORM-CONFORMANCE-SUCCESS@v2`: Condition: every replayed regression fixture, boundary fixture, and seeded `proptest` sample across every closed `*FormDescriptor` variant of all nine product wrappers passes `decode_receipt` round-trip conformance (and `SingleUseDeploymentId::commit` custody/emission conformance) and every shrinking malformed-encoding sample fails `decode_receipt`. Decision: records total verified cases across all product forms. Dependency: `<Product>::try_new`, `<Product>::decode_receipt`, `SingleUseDeploymentId::commit`, `arb_*`, and `arb_malformed_*`. Outcome: returns `Ok(DeploymentIdentityConformanceSuccessReturn { cases_verified })`.
//!
//! Branches (canonical closed-set ordering across all domain, encoding-version, policy, form-descriptor, and conformance-check closed sets):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set members of `DeploymentIdentityDomain`, `DeploymentIdentityEncodingVersion`, `SettlementTierIdentifier`, `PaymentAssetKindIdentifier`, `ContentTermsPolicyIdentifier`, all eight `*FormDescriptor` enums, or `#[cfg(any(test, feature = "test-support"))]` `DeploymentIdentityConformanceCheck` are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`. Decision: derived `Ord` orders every closed set strictly in ascending declaration and `wire_code` order matching its `ALL` slice. Dependency: none. Outcome: `ALL` is strictly ascending under `Ord` and `wire_code`, and collecting reversed `ALL` into `BTreeSet` reproduces `ALL` in exact order.

mod descriptors;
mod descriptors_entitlement_and_terms;
mod error_fmt;
mod interface;
mod interface_single_use;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_assets_and_terms;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance_fixtures;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance_runner;
#[cfg(any(test, feature = "test-support"))]
mod mock_malformed;
#[cfg(any(test, feature = "test-support"))]
mod mock_malformed_assets;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest;
mod products;
mod products_assets_and_terms;
mod single_use;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_assets_and_terms;
#[cfg(test)]
mod test_conformance;
#[cfg(test)]
mod test_content_terms;
#[cfg(test)]
mod test_form_descriptors;
#[cfg(test)]
mod test_identifiers;
#[cfg(test)]
mod test_interval;
#[cfg(test)]
mod test_principal_order;
#[cfg(test)]
mod test_single_use;

pub use self::interface::{
    BYTES64_IDENTIFIER_BYTES, Caip19PaymentAssetView, CompatibilitySuiteId,
    CompatibilitySuiteIdConstructorParams, CompatibilitySuiteIdDecodeReceiptReturn,
    CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdFormDescriptorAdmissionReturn,
    CompatibilitySuiteIdReceiptParams, CompatibilitySuiteIdTryNewReturn, CompatibilitySuiteIdView,
    ContentTermsFormDescriptor, ContentTermsFormDescriptorAdmissionReturn,
    ContentTermsPolicyIdentifier, ContentTermsPolicyIdentifierAdmissionReturn, ContentTermsProduct,
    ContentTermsProductConstructorParams, ContentTermsProductDecodeReceiptReturn,
    ContentTermsProductReceiptParams, ContentTermsProductTryNewReturn, ContentTermsView,
    DEPLOYMENT_IDENTITY_KEYED_DIGEST_CUSTOMIZATION, DeploymentId, DeploymentIdConstructorParams,
    DeploymentIdDecodeReceiptReturn, DeploymentIdFormDescriptor,
    DeploymentIdFormDescriptorAdmissionReturn, DeploymentIdReceiptParams, DeploymentIdTryNewReturn,
    DeploymentIdView, DeploymentIdentityDomain, DeploymentIdentityDomainAdmissionReturn,
    DeploymentIdentityEncodingVersion, DeploymentIdentityEncodingVersionAdmissionReturn,
    DeploymentIdentityError, DigestBytes64PaymentAssetView, ENCODING_VERSION_TAG_BYTES,
    EVM_PRINCIPAL_ID_BYTES, EVM_UINT256_ENTITLEMENT_ID_BYTES, EntitlementId,
    EntitlementIdConstructorParams, EntitlementIdDecodeReceiptReturn, EntitlementIdFormDescriptor,
    EntitlementIdFormDescriptorAdmissionReturn, EntitlementIdReceiptParams,
    EntitlementIdTryNewReturn, EntitlementIdView, EvmBytes20PrincipalView,
    EvmUint256EntitlementView, FormDescriptorSchemaReturn, IntervalIndex,
    IntervalIndexConstructorParams, IntervalIndexDecodeReceiptReturn, IntervalIndexFormDescriptor,
    IntervalIndexFormDescriptorAdmissionReturn, IntervalIndexReceiptParams,
    IntervalIndexTryNewReturn, IntervalIndexView, MAX_CAIP19_ASSET_TYPE_BYTES,
    MAX_CAIP19_PAYMENT_ASSET_ABI_BYTES, MAX_CAIP19_PAYMENT_ASSET_ENCODED_BYTES,
    MAX_CONTENT_TERMS_ABI_BYTES, MAX_CONTENT_TERMS_ENCODED_BYTES, MAX_CONTENT_TERMS_TEXT_BYTES,
    MAX_LICENSE_IDENTIFIER_BYTES, MAX_PRODUCT_DIGEST_CONTEXT_BYTES, MIN_CAIP19_ASSET_TYPE_BYTES,
    MIN_CONTENT_TERMS_TEXT_BYTES, MIN_LICENSE_IDENTIFIER_BYTES, PRODUCT_DIGEST_HEADER_BYTES,
    PRODUCT_DIGEST_LENGTH_PREFIX_BYTES, ParameterSetDigest, ParameterSetDigestConstructorParams,
    ParameterSetDigestDecodeReceiptReturn, ParameterSetDigestFormDescriptor,
    ParameterSetDigestFormDescriptorAdmissionReturn, ParameterSetDigestReceiptParams,
    ParameterSetDigestTryNewReturn, ParameterSetDigestView, PaymentAssetId,
    PaymentAssetIdConstructorParams, PaymentAssetIdDecodeReceiptReturn,
    PaymentAssetIdFormDescriptor, PaymentAssetIdFormDescriptorAdmissionReturn,
    PaymentAssetIdReceiptParams, PaymentAssetIdTryNewReturn, PaymentAssetIdView,
    PaymentAssetKindIdentifier, PaymentAssetKindIdentifierAdmissionReturn, PrincipalId,
    PrincipalIdConstructorParams, PrincipalIdDecodeReceiptReturn, PrincipalIdFormDescriptor,
    PrincipalIdFormDescriptorAdmissionReturn, PrincipalIdReceiptParams, PrincipalIdTryNewReturn,
    PrincipalIdView, ProductKeyedDigestParams, ProductKeyedDigestReturn,
    ProtocolBytes64EntitlementView, ProtocolBytes64PrincipalView, SettlementTierIdentifier,
    SettlementTierIdentifierAdmissionReturn, SettlementTierPricingCheckReturn,
    SingleUseDeploymentId, SingleUseDeploymentIdCommitError, SingleUseDeploymentIdCommitOutcome,
    SingleUseDeploymentIdCommitReturn, SingleUseDeploymentIdConstructorParams,
    SingleUseDeploymentIdTryNewReturn, VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES,
    VERSIONED_SINGLE_WORD_PRODUCT_ENCODED_BYTES,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    CompatibilitySuiteIdConstructorParamsOverrides, CompatibilitySuiteIdReceiptParamsOverrides,
    CompatibilitySuiteIdViewOverrides, DeploymentIdConstructorParamsOverrides,
    DeploymentIdReceiptParamsOverrides, DeploymentIdViewOverrides,
    EntitlementIdConstructorParamsOverrides, EntitlementIdReceiptParamsOverrides,
    EvmBytes20PrincipalViewOverrides, EvmUint256EntitlementViewOverrides,
    IntervalIndexConstructorParamsOverrides, IntervalIndexReceiptParamsOverrides,
    IntervalIndexViewOverrides, ParameterSetDigestConstructorParamsOverrides,
    ParameterSetDigestReceiptParamsOverrides, ParameterSetDigestViewOverrides,
    PrincipalIdConstructorParamsOverrides, PrincipalIdReceiptParamsOverrides,
    ProtocolBytes64EntitlementViewOverrides, ProtocolBytes64PrincipalViewOverrides,
    build_compatibility_suite_id, build_compatibility_suite_id_constructor_params,
    build_compatibility_suite_id_receipt_params, build_compatibility_suite_id_view,
    build_deployment_id, build_deployment_id_constructor_params,
    build_deployment_id_receipt_params, build_deployment_id_view, build_entitlement_id,
    build_entitlement_id_constructor_params, build_entitlement_id_receipt_params,
    build_evm_bytes20_principal_view, build_evm_uint256_entitlement_view, build_interval_index,
    build_interval_index_constructor_params, build_interval_index_receipt_params,
    build_interval_index_view, build_parameter_set_digest,
    build_parameter_set_digest_constructor_params, build_parameter_set_digest_receipt_params,
    build_parameter_set_digest_view, build_principal_id, build_principal_id_constructor_params,
    build_principal_id_receipt_params, build_protocol_bytes64_entitlement_view,
    build_protocol_bytes64_principal_view,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_assets_and_terms::{
    Caip19PaymentAssetViewOverrides, ContentTermsProductConstructorParamsOverrides,
    ContentTermsProductReceiptParamsOverrides, ContentTermsViewOverrides,
    DigestBytes64PaymentAssetViewOverrides, PaymentAssetIdConstructorParamsOverrides,
    PaymentAssetIdReceiptParamsOverrides, ProductKeyedDigestParamsOverrides,
    SingleUseDeploymentIdCommitErrorOverrides, SingleUseDeploymentIdCommitOutcomeOverrides,
    SingleUseDeploymentIdConstructorParamsOverrides, build_caip19_payment_asset_view,
    build_content_terms_product, build_content_terms_product_constructor_params,
    build_content_terms_product_receipt_params, build_content_terms_view,
    build_digest_bytes64_payment_asset_view, build_payment_asset_id,
    build_payment_asset_id_constructor_params, build_payment_asset_id_receipt_params,
    build_product_keyed_digest_params, build_single_use_deployment_id,
    build_single_use_deployment_id_commit_error, build_single_use_deployment_id_commit_outcome,
    build_single_use_deployment_id_constructor_params,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_conformance::{
    DeploymentIdentityConformanceCheck, DeploymentIdentityConformanceDeps,
    DeploymentIdentityConformanceError, DeploymentIdentityConformanceParams,
    DeploymentIdentityConformancePayload, DeploymentIdentityConformanceReturn,
    DeploymentIdentityConformanceSuccessReturn, DeploymentIdentityProductSample,
    DeploymentIdentityRegressionCase,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_conformance_fixtures::{
    DeploymentIdentityConformanceDepsOverrides, DeploymentIdentityConformanceParamsOverrides,
    DeploymentIdentityConformancePayloadOverrides,
    DeploymentIdentityConformanceSuccessReturnOverrides, DeploymentIdentityRegressionCaseOverrides,
    build_deployment_identity_conformance_deps, build_deployment_identity_conformance_params,
    build_deployment_identity_conformance_payload,
    build_deployment_identity_conformance_success_return,
    build_deployment_identity_regression_case,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_conformance_runner::run_deployment_identity_form_conformance;
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_malformed::{
    arb_malformed_compatibility_suite_id, arb_malformed_deployment_id,
    arb_malformed_entitlement_id, arb_malformed_interval_index, arb_malformed_parameter_set_digest,
    arb_malformed_principal_id, arb_malformed_single_use_deployment_id,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_malformed_assets::{
    arb_malformed_content_terms_product, arb_malformed_payment_asset_id,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_proptest::{
    arb_compatibility_suite_id, arb_content_terms_product, arb_content_terms_product_for_form,
    arb_deployment_id, arb_entitlement_id, arb_entitlement_id_for_form, arb_interval_index,
    arb_interval_index_for_form, arb_parameter_set_digest, arb_payment_asset_id,
    arb_payment_asset_id_for_form, arb_principal_id, arb_principal_id_for_form,
    arb_single_use_deployment_id,
};

use self::interface::InternalAdmissionReturn;

fn admit_by_name<T: Copy>(
    all: &[T],
    name_of: fn(T) -> &'static str,
    domain: DeploymentIdentityDomain,
    candidate: &str,
) -> InternalAdmissionReturn<T> {
    for variant in all {
        if name_of(*variant) == candidate {
            return Ok(*variant);
        }
    }
    Err(DeploymentIdentityError::UnknownIdentifierName {
        domain,
        unrecognized_name: candidate.to_owned(),
    })
}

fn admit_by_wire_code<T: Copy>(
    all: &[T],
    code_of: fn(T) -> u8,
    domain: DeploymentIdentityDomain,
    wire_code: u8,
) -> InternalAdmissionReturn<T> {
    for variant in all {
        if code_of(*variant) == wire_code {
            return Ok(*variant);
        }
    }
    Err(DeploymentIdentityError::UnknownWireCode { domain, wire_code })
}

impl DeploymentIdentityDomain {
    /// Complete ordered slice of all thirteen closed [`DeploymentIdentityDomain`] variants.
    pub const ALL: [Self; 13] = [
        Self::Domain,
        Self::EncodingVersion,
        Self::SettlementTier,
        Self::PaymentAssetKind,
        Self::ContentTermsPolicy,
        Self::DeploymentIdForm,
        Self::CompatibilitySuiteIdForm,
        Self::ParameterSetDigestForm,
        Self::PrincipalIdForm,
        Self::EntitlementIdForm,
        Self::IntervalIndexForm,
        Self::PaymentAssetIdForm,
        Self::ContentTermsForm,
    ];

    /// Total canonical lowercase snake-case spelling for this closed domain identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::EncodingVersion => "encoding_version",
            Self::SettlementTier => "settlement_tier",
            Self::PaymentAssetKind => "payment_asset_kind",
            Self::ContentTermsPolicy => "content_terms_policy",
            Self::DeploymentIdForm => "deployment_id_form",
            Self::CompatibilitySuiteIdForm => "compatibility_suite_id_form",
            Self::ParameterSetDigestForm => "parameter_set_digest_form",
            Self::PrincipalIdForm => "principal_id_form",
            Self::EntitlementIdForm => "entitlement_id_form",
            Self::IntervalIndexForm => "interval_index_form",
            Self::PaymentAssetIdForm => "payment_asset_id_form",
            Self::ContentTermsForm => "content_terms_form",
        }
    }

    /// Admits boundary text into its owning [`DeploymentIdentityDomain`] variant.
    pub fn try_from_name(name: &str) -> DeploymentIdentityDomainAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, Self::Domain, name)
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=13_u8`) for this domain identifier.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1,
            Self::EncodingVersion => 2,
            Self::SettlementTier => 3,
            Self::PaymentAssetKind => 4,
            Self::ContentTermsPolicy => 5,
            Self::DeploymentIdForm => 6,
            Self::CompatibilitySuiteIdForm => 7,
            Self::ParameterSetDigestForm => 8,
            Self::PrincipalIdForm => 9,
            Self::EntitlementIdForm => 10,
            Self::IntervalIndexForm => 11,
            Self::PaymentAssetIdForm => 12,
            Self::ContentTermsForm => 13,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`DeploymentIdentityDomain`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> DeploymentIdentityDomainAdmissionReturn {
        admit_by_wire_code(&Self::ALL, Self::wire_code, Self::Domain, wire_code)
    }
}

impl TryFrom<&str> for DeploymentIdentityDomain {
    type Error = DeploymentIdentityError;

    fn try_from(value: &str) -> DeploymentIdentityDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for DeploymentIdentityDomain {
    type Error = DeploymentIdentityError;

    fn try_from(value: u8) -> DeploymentIdentityDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
