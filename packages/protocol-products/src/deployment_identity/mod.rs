//! Multi-family deployment, compatibility-suite, parameter-set digest, principal, entitlement, interval, settlement-tier, payment-asset, and content-terms boundary product forms over [`boundary_wrappers::secret_wrapper`], [`canonical_codec::field_frame`], and [`canonical_codec::evm_abi`].
//!
//! This shared-product folder sits at the root of `protocol-products` with zero process-boundary dependencies and owns the foundational deployment-identity, principal, entitlement-interval, settlement-tier, `CAIP-19` payment-asset, and `LI-01` rights-holder content-terms boundary types exchanged across cryptographic, ledger, swarm, custody, settlement, stage, settings-catalogue, and orchestrator packages.
//! Each boundary product pairs a closed bounded form descriptor with a private canonical `32`-byte-word EVM ABI encoding produced via `EvmAbiCodec` from [`canonical_codec::evm_abi`] over `FieldFrameSchema` and `FieldFrame` from [`canonical_codec::field_frame`], is constructed in production exclusively through its form encoder (`try_new`), is read exclusively through its receipt-decoder conformance check (`decode_receipt`), and supports domain-separated `NIST SP 800-185` `KMAC256` fingerprinting via `SecretWrapper::keyed_digest` from [`boundary_wrappers::secret_wrapper`] without exposing raw secret bytes or private canonical encodings.
//!
//! Requirements:
//! - `IC-05`
//! - `IC-09`
//! - `LC-04`
//! - `LC-10`
//! - `LI-01`
//! - `XA-01`
//!
//! Architectural surface and owned types:
//! - Width, length, and domain-customization constants: `BYTES64_IDENTIFIER_BYTES` (`64`), `EVM_PRINCIPAL_ID_BYTES` (`20`), `EVM_UINT256_ENTITLEMENT_ID_BYTES` (`32`), `MIN_CAIP19_ASSET_TYPE_BYTES` (`11`), `MAX_CAIP19_ASSET_TYPE_BYTES` (`179`), `MAX_CAIP19_PAYMENT_ASSET_ENCODED_BYTES` (`352`), `MIN_LICENSE_IDENTIFIER_BYTES` (`1`), `MAX_LICENSE_IDENTIFIER_BYTES` (`128`), `MIN_CONTENT_TERMS_TEXT_BYTES` (`1`), `MAX_CONTENT_TERMS_TEXT_BYTES` (`16_384`), `MAX_CONTENT_TERMS_ENCODED_BYTES` (`16_832`), `MAX_PRODUCT_DIGEST_CONTEXT_BYTES` (`32_768`), and `DEPLOYMENT_IDENTITY_KEYED_DIGEST_CUSTOMIZATION` (`b"chaintorrent.deployment-identity.digest.v1"`).
//! - Closed domain and policy identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`), each exposing `ALL`, total lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str) -> <Identifier>AdmissionReturn` (`Result<<Identifier>, DeploymentIdentityError>`, delegated by `TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8`, and boundary wire-code admission `try_from_wire_code(wire_code: u8) -> <Identifier>AdmissionReturn` (delegated by `TryFrom<u8>`):
//!   - `DeploymentIdentityDomain` (`DeploymentIdentityDomainAdmissionReturn`; `Domain`, `SettlementTier`, `PaymentAssetKind`, `ContentTermsPolicy`, `DeploymentIdForm`, `CompatibilitySuiteIdForm`, `ParameterSetDigestForm`, `PrincipalIdForm`, `EntitlementIdForm`, `IntervalIndexForm`, `PaymentAssetIdForm`, `ContentTermsForm`, wire codes `1_u8..=12_u8`) typing unknown-spelling and unknown-wire-code refusals without holding closed-set names as text.
//!   - `SettlementTierIdentifier` (`SettlementTierIdentifierAdmissionReturn`; `Included`, `Soft`, `Hard`, `Settled`, also `PartialOrd`, `Ord`, spellings `"included"`, `"soft"`, `"hard"`, `"settled"`, wire codes `1_u8..=4_u8`) with `satisfies_minimum(self, minimum_tier: SettlementTierIdentifier) -> bool` for attempt-rule read gating and `Hard` credential-zeroization checks plus `validate_for_deployment_pricing(self, is_priced: bool) -> SettlementTierPricingCheckReturn` (`Result<SettlementTierIdentifier, DeploymentIdentityError>`) enforcing `Soft` or higher on priced deployments (`LC-04`).
//!   - `PaymentAssetKindIdentifier` (`PaymentAssetKindIdentifierAdmissionReturn`; `Native`, `ContractAsset`, spellings `"native"`, `"contract_asset"`, wire codes `1_u8`, `2_u8`) distinguishing native chain payment assets from contract-token payment assets (`LC-10`).
//!   - `ContentTermsPolicyIdentifier` (`ContentTermsPolicyIdentifierAdmissionReturn`; `RightsHolderTerms`, `ProjectPackageTerms`, spellings `"rights_holder_terms"`, `"project_package_terms"`, wire codes `1_u8`, `2_u8`) distinguishing general asset rights-holder content terms from project-package terms (`LI-01`).
//! - Closed bounded form descriptors (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`), each exposing `ALL`, `const fn name(self) -> &'static str`, `try_from_name(name: &str) -> <Descriptor>AdmissionReturn` (`Result<<Descriptor>, DeploymentIdentityError>`, `TryFrom<&str>`), `const fn wire_code(self) -> u8`, `try_from_wire_code(wire_code: u8) -> <Descriptor>AdmissionReturn` (`TryFrom<u8>`), and `schema(self) -> FormDescriptorSchemaReturn` (`Result<FieldFrameSchema, DeploymentIdentityError>`) over [`canonical_codec::field_frame`]:
//!   - `DeploymentIdFormDescriptor` (`DeploymentIdFormDescriptorAdmissionReturn`; `CanonicalBytes64`, `"deployment_id_bytes64"`, wire code `1_u8`, schema `[FieldDescriptor::Bytes64]` with `max_encoded_bytes: 64`).
//!   - `CompatibilitySuiteIdFormDescriptor` (`CompatibilitySuiteIdFormDescriptorAdmissionReturn`; `CanonicalBytes64`, `"compatibility_suite_id_bytes64"`, wire code `1_u8`, schema `[FieldDescriptor::Bytes64]` with `max_encoded_bytes: 64`).
//!   - `ParameterSetDigestFormDescriptor` (`ParameterSetDigestFormDescriptorAdmissionReturn`; `CanonicalBytes64`, `"parameter_set_digest_bytes64"`, wire code `1_u8`, schema `[FieldDescriptor::Bytes64]` with `max_encoded_bytes: 64`).
//!   - `PrincipalIdFormDescriptor` (`PrincipalIdFormDescriptorAdmissionReturn`; `EvmBytes20` with schema `[FieldDescriptor::Bytes20]` and `max_encoded_bytes: 32`; `ProtocolBytes64` with schema `[FieldDescriptor::Bytes64]` and `max_encoded_bytes: 64`, spellings `"principal_id_evm_bytes20"` and `"principal_id_protocol_bytes64"`, wire codes `1_u8` and `2_u8`).
//!   - `EntitlementIdFormDescriptor` (`EntitlementIdFormDescriptorAdmissionReturn`; `EvmUint256` with schema `[FieldDescriptor::Uint256]` and `max_encoded_bytes: 32`; `ProtocolBytes64` with schema `[FieldDescriptor::Bytes64]` and `max_encoded_bytes: 64`, spellings `"entitlement_id_evm_uint256"` and `"entitlement_id_protocol_bytes64"`, wire codes `1_u8` and `2_u8`).
//!   - `IntervalIndexFormDescriptor` (`IntervalIndexFormDescriptorAdmissionReturn`; `GenesisZero` requiring `interval == 0` for mint and holder-assisted grant intervals; `PostGenesisPositive` requiring `interval >= 1` for secondary transfer intervals; `UnconstrainedU64` admitting `0..=u64::MAX`, spellings `"interval_index_genesis_zero"`, `"interval_index_post_genesis_positive"`, `"interval_index_unconstrained_u64"`, wire codes `1_u8..=3_u8`, schema `[FieldDescriptor::Uint64]` with `max_encoded_bytes: 32`).
//!   - `PaymentAssetIdFormDescriptor` (`PaymentAssetIdFormDescriptorAdmissionReturn`; `DigestBytes64` with schema `[FieldDescriptor::Bytes64]` and `max_encoded_bytes: 64`; `Caip19NativeBytes64` and `Caip19ContractAssetBytes64` with schema `[FieldDescriptor::Uint8, FieldDescriptor::Bytes64, FieldDescriptor::Bytes(ByteLengthBounds { min_bytes: MIN_CAIP19_ASSET_TYPE_BYTES, max_bytes: MAX_CAIP19_ASSET_TYPE_BYTES })]` and `max_encoded_bytes: MAX_CAIP19_PAYMENT_ASSET_ENCODED_BYTES`, spellings `"payment_asset_digest_bytes64"`, `"payment_asset_caip19_native_bytes64"`, `"payment_asset_caip19_contract_asset_bytes64"`, wire codes `1_u8..=3_u8`, plus `const fn asset_kind(self) -> Option<PaymentAssetKindIdentifier>`).
//!   - `ContentTermsFormDescriptor` (`ContentTermsFormDescriptorAdmissionReturn`; `RightsHolderTerms`, `ProjectPackageTerms`, spellings `"content_terms_rights_holder"` and `"content_terms_project_package"`, wire codes `1_u8` and `2_u8`, `const fn policy(self) -> ContentTermsPolicyIdentifier`, schema `[FieldDescriptor::Uint8, FieldDescriptor::Bytes(ByteLengthBounds { min_bytes: MIN_LICENSE_IDENTIFIER_BYTES, max_bytes: MAX_LICENSE_IDENTIFIER_BYTES }), FieldDescriptor::Bytes64, FieldDescriptor::Bytes(ByteLengthBounds { min_bytes: MIN_CONTENT_TERMS_TEXT_BYTES, max_bytes: MAX_CONTENT_TERMS_TEXT_BYTES }), FieldDescriptor::Bool, FieldDescriptor::Bool]` with `max_encoded_bytes: MAX_CONTENT_TERMS_ENCODED_BYTES`).
//! - Typed views and owned boundary product wrappers (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`), each wrapper keeping `form_descriptor` and canonical `EvmAbiCodec` `encoding: Vec<u8>` in private fields, exposing form encoder `try_new`, pre-decode descriptor reader `form_descriptor`, receipt-decoder conformance check `decode_receipt`, and `KMAC256` fingerprinter `keyed_digest(&self, params: ProductKeyedDigestParams<'_>) -> ProductKeyedDigestReturn` (`Result<KeyedDigest, DeploymentIdentityError>` over `ProductKeyedDigestParams<'a> { pub secret: &'a SecretWrapper, pub digest_key: &'a [u8], pub context: &'a [u8] }`, prefixing a distinct per-product tag `1_u8..=8_u8` and `form_descriptor.wire_code()`):
//!   - `DeploymentId` (`DeploymentIdView { pub bytes: [u8; BYTES64_IDENTIFIER_BYTES] }`, `DeploymentIdConstructorParams`, `DeploymentIdReceiptParams`, `DeploymentIdTryNewReturn`, `DeploymentIdDecodeReceiptReturn`), refusing `[0_u8; 64]`.
//!   - `CompatibilitySuiteId` (`CompatibilitySuiteIdView { pub bytes: [u8; BYTES64_IDENTIFIER_BYTES] }`, `CompatibilitySuiteIdConstructorParams`, `CompatibilitySuiteIdReceiptParams`, `CompatibilitySuiteIdTryNewReturn`, `CompatibilitySuiteIdDecodeReceiptReturn`), refusing `[0_u8; 64]`.
//!   - `ParameterSetDigest` (`ParameterSetDigestView { pub bytes: [u8; BYTES64_IDENTIFIER_BYTES] }`, `ParameterSetDigestConstructorParams`, `ParameterSetDigestReceiptParams`, `ParameterSetDigestTryNewReturn`, `ParameterSetDigestDecodeReceiptReturn`), refusing `[0_u8; 64]`.
//!   - `PrincipalId` (`EvmBytes20PrincipalView { pub bytes: [u8; EVM_PRINCIPAL_ID_BYTES] }`, `ProtocolBytes64PrincipalView { pub bytes: [u8; BYTES64_IDENTIFIER_BYTES] }`, `PrincipalIdView { EvmBytes20(EvmBytes20PrincipalView), ProtocolBytes64(ProtocolBytes64PrincipalView) }` with `PrincipalIdView::form_descriptor`, `PrincipalIdConstructorParams`, `PrincipalIdReceiptParams`, `PrincipalIdTryNewReturn`, `PrincipalIdDecodeReceiptReturn`), refusing `[0_u8; 20]` and `[0_u8; 64]`.
//!   - `EntitlementId` (`EvmUint256EntitlementView { pub bytes: [u8; EVM_UINT256_ENTITLEMENT_ID_BYTES] }`, `ProtocolBytes64EntitlementView { pub bytes: [u8; BYTES64_IDENTIFIER_BYTES] }`, `EntitlementIdView { EvmUint256(EvmUint256EntitlementView), ProtocolBytes64(ProtocolBytes64EntitlementView) }` with `EntitlementIdView::form_descriptor`, `EntitlementIdConstructorParams`, `EntitlementIdReceiptParams`, `EntitlementIdTryNewReturn`, `EntitlementIdDecodeReceiptReturn`), refusing `[0_u8; 32]` and `[0_u8; 64]`.
//!   - `IntervalIndex` (`IntervalIndexView { pub interval: u64 }`, `IntervalIndexConstructorParams`, `IntervalIndexReceiptParams`, `IntervalIndexTryNewReturn`, `IntervalIndexDecodeReceiptReturn`), enforcing `interval == 0` under `GenesisZero` and `interval >= 1` under `PostGenesisPositive`.
//!   - `PaymentAssetId` (`DigestBytes64PaymentAssetView { pub asset_id: [u8; BYTES64_IDENTIFIER_BYTES] }`, `Caip19PaymentAssetView { pub asset_kind: PaymentAssetKindIdentifier, pub asset_id: [u8; BYTES64_IDENTIFIER_BYTES], pub caip19_asset_type: String }`, `PaymentAssetIdView { DigestBytes64(DigestBytes64PaymentAssetView), Caip19NativeBytes64(Caip19PaymentAssetView), Caip19ContractAssetBytes64(Caip19PaymentAssetView) }` with `PaymentAssetIdView::form_descriptor`, `PaymentAssetIdConstructorParams`, `PaymentAssetIdReceiptParams`, `PaymentAssetIdTryNewReturn`, `PaymentAssetIdDecodeReceiptReturn`), refusing `[0_u8; 64]`, `asset_kind` disagreements, and strings violating `CAIP-19` `<namespace>:<reference>/<asset_namespace>:<asset_reference>` syntax (`namespace` and `asset_namespace` `3..=8` `[a-z0-9-]`, `reference` `1..=32` `[-_a-zA-Z0-9]`, `asset_reference` `1..=128` `[-.%a-zA-Z0-9]`).
//!   - `ContentTermsProduct` (`ContentTermsView { pub policy: ContentTermsPolicyIdentifier, pub spdx_or_license_id: String, pub terms_digest: [u8; BYTES64_IDENTIFIER_BYTES], pub terms_text: String, pub obligates_entitlement_for_use: bool, pub obligates_license_per_distributed_copy: bool }`, `ContentTermsProductConstructorParams`, `ContentTermsProductReceiptParams`, `ContentTermsProductTryNewReturn`, `ContentTermsProductDecodeReceiptReturn`), refusing policy mismatches, empty/whitespace/non-printable-ASCII `spdx_or_license_id`, `[0_u8; 64]` `terms_digest`, empty/whitespace/invalid-UTF-8 `terms_text`, and `ProjectPackageTerms` records lacking either mandatory `LI-01` obligation flag.
//! - Uniquely owned thread-safe error `DeploymentIdentityError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw secret bytes):
//!   - Callee-error and boundary-identifier variants: `CanonicalCodec(CanonicalCodecError)`, `SecretWrapper(SecretWrapperError)`, `UnknownIdentifierName { domain: DeploymentIdentityDomain, unrecognized_name: String }`, `UnknownWireCode { domain: DeploymentIdentityDomain, wire_code: u8 }`, `PricedDeploymentRequiresSoftOrHigherTier { attempted_tier: SettlementTierIdentifier }`, and `DigestContextExceedsMaximum { actual_bytes: usize, max_bytes: usize }`.
//!   - Deployment, suite, parameter-set, principal, entitlement, and interval variants: `ZeroDeploymentId`, `ZeroCompatibilitySuiteId`, `ZeroParameterSetDigest`, `PrincipalIdFormMismatch { expected_form: PrincipalIdFormDescriptor, actual_form: PrincipalIdFormDescriptor }`, `ZeroPrincipalId { form_descriptor: PrincipalIdFormDescriptor }`, `EntitlementIdFormMismatch { expected_form: EntitlementIdFormDescriptor, actual_form: EntitlementIdFormDescriptor }`, `ZeroEntitlementId { form_descriptor: EntitlementIdFormDescriptor }`, `IntervalIndexFormMismatch { expected_form: IntervalIndexFormDescriptor, actual_form: IntervalIndexFormDescriptor }`, `NonZeroGenesisInterval { actual_interval: u64 }`, and `ZeroPostGenesisInterval`.
//!   - Payment-asset and content-terms variants: `PaymentAssetIdFormMismatch { expected_form: PaymentAssetIdFormDescriptor, actual_form: PaymentAssetIdFormDescriptor }`, `PaymentAssetKindMismatch { expected_kind: PaymentAssetKindIdentifier, actual_kind: PaymentAssetKindIdentifier }`, `ZeroPaymentAssetId`, `InvalidCaip19AssetType { byte_length: usize }`, `ContentTermsFormMismatch { expected_form: ContentTermsFormDescriptor, actual_form: ContentTermsFormDescriptor }`, `ContentTermsPolicyMismatch { expected_policy: ContentTermsPolicyIdentifier, actual_policy: ContentTermsPolicyIdentifier }`, `InvalidLicenseIdentifier { byte_length: usize }`, `ZeroContentTermsDigest`, `InvalidContentTermsText { byte_length: usize }`, and `ProjectContentTermsMissingObligations { obligates_entitlement_for_use: bool, obligates_license_per_distributed_copy: bool }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `Overrides` and `build_*` builders for every view struct, `*ConstructorParams`, `*ReceiptParams`, `ProductKeyedDigestParams` (taking handed borrows `secret`, `digest_key`, and `context` ahead of `ProductKeyedDigestParamsOverrides`), and real product instances (`build_deployment_id`, `build_compatibility_suite_id`, `build_parameter_set_digest`, `build_principal_id`, `build_entitlement_id`, `build_interval_index`, `build_payment_asset_id`, `build_content_terms_product`).
//!   - Multi-sample seeded `proptest` form builders covering every closed `*FormDescriptor` variant, exact parameter/payload boundary extreme, and seeded interior range (`arb_deployment_id`, `arb_compatibility_suite_id`, `arb_parameter_set_digest`, `arb_principal_id_for_form`, `arb_principal_id`, `arb_entitlement_id_for_form`, `arb_entitlement_id`, `arb_interval_index_for_form`, `arb_interval_index`, `arb_payment_asset_id_for_form`, `arb_payment_asset_id`, `arb_content_terms_product_for_form`, `arb_content_terms_product`).
//!   - Shrinking malformed-encoding `proptest` generators (`arb_malformed_deployment_id`, `arb_malformed_compatibility_suite_id`, `arb_malformed_parameter_set_digest`, `arb_malformed_principal_id`, `arb_malformed_entitlement_id`, `arb_malformed_interval_index`, `arb_malformed_payment_asset_id`, `arb_malformed_content_terms_product`) composing `arb_malformed_evm_abi_bytes` from [`canonical_codec::evm_abi`] with domain-invariant corruptions wrapped under valid form descriptors.
//!   - Reusable four-slot form conformance runner `run_deployment_identity_form_conformance(deps: &DeploymentIdentityConformanceDeps, params: DeploymentIdentityConformanceParams, payload: DeploymentIdentityConformancePayload) -> DeploymentIdentityConformanceReturn` (`Result<DeploymentIdentityConformanceSuccessReturn, DeploymentIdentityConformanceError>`) with persisted regression replay (`DeploymentIdentityRegressionCase` carrying closed `DeploymentIdentityProductSample` enum, closed `DeploymentIdentityConformanceCheck` with `ALL` and `name`, and `Overrides` plus `build_*` builders for all conformance structs).
//!
//! Branches (`DeploymentIdentityDomain::name`, `SettlementTierIdentifier::name`, `PaymentAssetKindIdentifier::name`, `ContentTermsPolicyIdentifier::name`):
//! - `BRANCH-DOMAIN-IDENTIFIER-SPELLING`: Condition: any closed variant of `DeploymentIdentityDomain`, `SettlementTierIdentifier`, `PaymentAssetKindIdentifier`, or `ContentTermsPolicyIdentifier` is queried via `name(self)`. Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling. Dependency: none. Outcome: returns the variant's distinct static spelling.
//!
//! Branches (`DeploymentIdentityDomain::try_from_name`, `SettlementTierIdentifier::try_from_name`, `PaymentAssetKindIdentifier::try_from_name`, `ContentTermsPolicyIdentifier::try_from_name`):
//! - `BRANCH-DOMAIN-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches one spelling in the target identifier's `ALL` slice. Decision: total spelling comparison locates the unique identifier variant owning `name`. Dependency: `<Identifier>::name`. Outcome: returns `Ok(variant)`.
//! - `BRANCH-DOMAIN-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no spelling in the target identifier's `ALL` slice. Decision: spelling scan exhausts `ALL` without a match. Dependency: `<Identifier>::name`. Outcome: returns `Err(DeploymentIdentityError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//!
//! Branches (`DeploymentIdentityDomain::wire_code`, `SettlementTierIdentifier::wire_code`, `PaymentAssetKindIdentifier::wire_code`, `ContentTermsPolicyIdentifier::wire_code`):
//! - `BRANCH-DOMAIN-IDENTIFIER-WIRE-CODE`: Condition: any closed variant of `DeploymentIdentityDomain`, `SettlementTierIdentifier`, `PaymentAssetKindIdentifier`, or `ContentTermsPolicyIdentifier` is queried via `wire_code(self)`. Decision: exhaustive `match` maps each variant to its distinct nonzero `u8` wire code. Dependency: none. Outcome: returns the variant's nonzero `u8` wire code.
//!
//! Branches (`DeploymentIdentityDomain::try_from_wire_code`, `SettlementTierIdentifier::try_from_wire_code`, `PaymentAssetKindIdentifier::try_from_wire_code`, `ContentTermsPolicyIdentifier::try_from_wire_code`):
//! - `BRANCH-DOMAIN-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`: Condition: boundary `wire_code` equals the declared nonzero `u8` code of a variant in the target identifier's `ALL` slice. Decision: exhaustive `match` maps `wire_code` to its owning variant. Dependency: `<Identifier>::wire_code`. Outcome: returns `Ok(variant)`.
//! - `BRANCH-DOMAIN-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`: Condition: boundary `wire_code` matches no variant in the target identifier's `ALL` slice (including `0_u8` and out-of-range codes). Decision: wire-code check refuses unrecognized code at the boundary. Dependency: `<Identifier>::wire_code`. Outcome: returns `Err(DeploymentIdentityError::UnknownWireCode { domain, wire_code })`.
//!
//! Branches (`SettlementTierIdentifier::satisfies_minimum`):
//! - `BRANCH-SETTLEMENT-TIER-SATISFIES-MINIMUM`: Condition: `self.wire_code() >= minimum_tier.wire_code()` under the strict ordering `Included < Soft < Hard < Settled`. Decision: compares ordered tier codes as typed identifiers without text conversion. Dependency: `SettlementTierIdentifier::wire_code`. Outcome: returns `true`.
//! - `BRANCH-SETTLEMENT-TIER-BELOW-MINIMUM`: Condition: `self.wire_code() < minimum_tier.wire_code()`. Decision: detects insufficient settlement finality depth relative to `minimum_tier`. Dependency: `SettlementTierIdentifier::wire_code`. Outcome: returns `false`.
//!
//! Branches (`SettlementTierIdentifier::validate_for_deployment_pricing`):
//! - `BRANCH-SETTLEMENT-TIER-PRICED-INCLUDED-REFUSAL`: Condition: `is_priced` is `true` and `self == SettlementTierIdentifier::Included`. Decision: enforces `LC-04` rule that priced deployments declare `Soft` or higher minimum settlement tier. Dependency: `SettlementTierIdentifier::satisfies_minimum`. Outcome: returns `Err(DeploymentIdentityError::PricedDeploymentRequiresSoftOrHigherTier { attempted_tier: self })`.
//! - `BRANCH-SETTLEMENT-TIER-PRICING-ADMITTED`: Condition: `is_priced` is `false` (any tier in `Included..=Settled`), or `is_priced` is `true` and `self.satisfies_minimum(SettlementTierIdentifier::Soft)`. Decision: admits the minimum settlement tier for the deployment's pricing posture. Dependency: `SettlementTierIdentifier::satisfies_minimum`. Outcome: returns `Ok(self)`.
//!
//! Branches (`*FormDescriptor::name`, `*FormDescriptor::try_from_name`, `*FormDescriptor::wire_code`, `*FormDescriptor::try_from_wire_code`, `*FormDescriptor::schema`, `PaymentAssetIdFormDescriptor::asset_kind`, `ContentTermsFormDescriptor::policy`, `PrincipalIdView::form_descriptor`, `EntitlementIdView::form_descriptor`, `PaymentAssetIdView::form_descriptor`):
//! - `BRANCH-FORM-DESCRIPTOR-SPELLING-AND-WIRE-CODE`: Condition: any closed `*FormDescriptor` variant is queried for `name(self)` or `wire_code(self)`, or a multi-variant descriptor/view is queried for `asset_kind`, `policy`, or `form_descriptor`. Decision: exhaustive `match` returns the variant's distinct static spelling, distinct nonzero `u8` wire code, or projected closed identifier. Dependency: none. Outcome: returns the exact `&'static str`, `u8`, `Option<PaymentAssetKindIdentifier>`, `ContentTermsPolicyIdentifier`, or `*FormDescriptor`.
//! - `BRANCH-FORM-DESCRIPTOR-ADMIT-KNOWN`: Condition: boundary `name` or `wire_code` matches a declared variant of the target `*FormDescriptor`. Decision: total spelling or wire-code match selects the owning descriptor variant. Dependency: `*FormDescriptor::name` or `*FormDescriptor::wire_code`. Outcome: returns `Ok(descriptor)`.
//! - `BRANCH-FORM-DESCRIPTOR-REFUSE-UNKNOWN`: Condition: boundary `name` or `wire_code` matches no variant of the target `*FormDescriptor`. Decision: boundary admission fails closed on unrecognized descriptor text or wire code. Dependency: `*FormDescriptor::name` or `*FormDescriptor::wire_code`. Outcome: returns `Err(DeploymentIdentityError::UnknownIdentifierName { domain, unrecognized_name })` or `Err(DeploymentIdentityError::UnknownWireCode { domain, wire_code })`.
//! - `BRANCH-FORM-DESCRIPTOR-SCHEMA`: Condition: any closed `*FormDescriptor` variant is queried via `schema(self)`. Decision: constructs the exact validated `FieldFrameSchema` for the form's `32`-byte-word `EvmAbiCodec` layout. Dependency: `FieldFrameSchema::try_new` from [`canonical_codec::field_frame`]. Outcome: returns `Ok(FieldFrameSchema)` matching the form's field sequence and `max_encoded_bytes` ceiling.
//!
//! Branches (`DeploymentId::try_new`, `CompatibilitySuiteId::try_new`, `ParameterSetDigest::try_new`):
//! - `BRANCH-BYTES64-PRODUCT-ENCODE-ZERO-REFUSAL`: Condition: `params.view.bytes == [0_u8; BYTES64_IDENTIFIER_BYTES]`. Decision: rejects all-zero `bytes64` identifier or digest ahead of ABI serialization. Dependency: none. Outcome: returns `Err(DeploymentIdentityError::ZeroDeploymentId)`, `Err(DeploymentIdentityError::ZeroCompatibilitySuiteId)`, or `Err(DeploymentIdentityError::ZeroParameterSetDigest)`.
//! - `BRANCH-BYTES64-PRODUCT-ENCODE-VALID`: Condition: `params.view.bytes != [0_u8; BYTES64_IDENTIFIER_BYTES]`. Decision: constructs a single-field `FieldValue::Bytes64` `FieldFrame` and serializes its `64`-byte two-word canonical EVM ABI slice under `params.form_descriptor.schema()`. Dependency: `FieldFrame::try_new` and `ICanonicalWordCodec::encode_frame` on `EvmAbiCodec` from [`canonical_codec::evm_abi`]. Outcome: returns `Ok(DeploymentId)`, `Ok(CompatibilitySuiteId)`, or `Ok(ParameterSetDigest)` holding private `form_descriptor` and `encoding`.
//!
//! Branches (`DeploymentId::decode_receipt`, `CompatibilitySuiteId::decode_receipt`, `ParameterSetDigest::decode_receipt`):
//! - `BRANCH-BYTES64-PRODUCT-DECODE-CODEC-REFUSAL`: Condition: `self.encoding` fails `EvmAbiCodec::decode_frame` under `params.accepted_form.schema()` (empty, truncated, over-limit, or trailing bytes). Decision: delegates wire framing validation to `EvmAbiCodec::decode_frame` ahead of domain checks. Dependency: `ICanonicalWordCodec::decode_frame` on `EvmAbiCodec` from [`canonical_codec::evm_abi`]. Outcome: returns `Err(DeploymentIdentityError::CanonicalCodec(error))` carrying `CanonicalCodecError` unchanged.
//! - `BRANCH-BYTES64-PRODUCT-DECODE-ZERO-REFUSAL`: Condition: `self.encoding` decodes to `FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES])`. Decision: receipt conformance check refuses all-zero `bytes64` value. Dependency: `ICanonicalWordCodec::decode_frame` on `EvmAbiCodec`. Outcome: returns `Err(DeploymentIdentityError::ZeroDeploymentId)`, `Err(DeploymentIdentityError::ZeroCompatibilitySuiteId)`, or `Err(DeploymentIdentityError::ZeroParameterSetDigest)`.
//! - `BRANCH-BYTES64-PRODUCT-DECODE-VALID`: Condition: `self.encoding` decodes canonically under `params.accepted_form.schema()` to a non-zero `64`-byte array. Decision: admits the validated `bytes64` payload into the form's typed view. Dependency: `ICanonicalWordCodec::decode_frame` on `EvmAbiCodec`. Outcome: returns `Ok(DeploymentIdView { bytes })`, `Ok(CompatibilitySuiteIdView { bytes })`, or `Ok(ParameterSetDigestView { bytes })`.
//!
//! Branches (`PrincipalId::try_new`):
//! - `BRANCH-PRINCIPAL-ID-ENCODE-FORM-MISMATCH`: Condition: `params.form_descriptor != params.view.form_descriptor()`. Decision: refuses mismatched descriptor and principal width before byte validation or serialization. Dependency: `PrincipalIdView::form_descriptor`. Outcome: returns `Err(DeploymentIdentityError::PrincipalIdFormMismatch { expected_form: params.form_descriptor, actual_form: params.view.form_descriptor() })`.
//! - `BRANCH-PRINCIPAL-ID-ENCODE-ZERO-REFUSAL`: Condition: `params.form_descriptor == params.view.form_descriptor()` and the principal bytes equal `[0_u8; EVM_PRINCIPAL_ID_BYTES]` (`EvmBytes20`) or `[0_u8; BYTES64_IDENTIFIER_BYTES]` (`ProtocolBytes64`). Decision: refuses zero EVM address or zero `64`-byte protocol principal. Dependency: `PrincipalIdView::form_descriptor`. Outcome: returns `Err(DeploymentIdentityError::ZeroPrincipalId { form_descriptor: params.form_descriptor })`.
//! - `BRANCH-PRINCIPAL-ID-ENCODE-VALID`: Condition: `params.form_descriptor == params.view.form_descriptor()` and principal bytes are non-zero. Decision: encodes `FieldValue::Bytes20` (left-aligned right-zero-padded `32`-byte EVM ABI word) or `FieldValue::Bytes64` (`64`-byte two-word EVM ABI slice) under `params.form_descriptor.schema()`. Dependency: `FieldFrame::try_new` and `ICanonicalWordCodec::encode_frame` on `EvmAbiCodec` from [`canonical_codec::evm_abi`]. Outcome: returns `Ok(PrincipalId)` holding private `form_descriptor` and `encoding`.
//!
//! Branches (`PrincipalId::decode_receipt`):
//! - `BRANCH-PRINCIPAL-ID-DECODE-FORM-MISMATCH`: Condition: `self.form_descriptor != params.accepted_form`. Decision: refuses unaccepted principal width descriptor ahead of wire decoding. Dependency: none. Outcome: returns `Err(DeploymentIdentityError::PrincipalIdFormMismatch { expected_form: params.accepted_form, actual_form: self.form_descriptor })`.
//! - `BRANCH-PRINCIPAL-ID-DECODE-CODEC-REFUSAL`: Condition: `self.form_descriptor == params.accepted_form` and `self.encoding` fails `EvmAbiCodec::decode_frame` under `params.accepted_form.schema()` (including non-zero right-padding bytes `word[20..32]` on `Bytes20`, truncation, over-limit, or trailing bytes). Decision: delegates canonical EVM word decoding to `EvmAbiCodec::decode_frame`. Dependency: `ICanonicalWordCodec::decode_frame` on `EvmAbiCodec` from [`canonical_codec::evm_abi`]. Outcome: returns `Err(DeploymentIdentityError::CanonicalCodec(error))` unchanged.
//! - `BRANCH-PRINCIPAL-ID-DECODE-ZERO-REFUSAL`: Condition: `self.form_descriptor == params.accepted_form` and `self.encoding` decodes to `[0_u8; EVM_PRINCIPAL_ID_BYTES]` or `[0_u8; BYTES64_IDENTIFIER_BYTES]`. Decision: receipt conformance check refuses zero principal address. Dependency: `ICanonicalWordCodec::decode_frame` on `EvmAbiCodec`. Outcome: returns `Err(DeploymentIdentityError::ZeroPrincipalId { form_descriptor: params.accepted_form })`.
//! - `BRANCH-PRINCIPAL-ID-DECODE-VALID`: Condition: `self.form_descriptor == params.accepted_form` and `self.encoding` decodes canonically to non-zero `20`-byte or `64`-byte principal bytes. Decision: projects decoded bytes into the matching `PrincipalIdView` variant. Dependency: `ICanonicalWordCodec::decode_frame` on `EvmAbiCodec`. Outcome: returns `Ok(PrincipalIdView::EvmBytes20(...))` or `Ok(PrincipalIdView::ProtocolBytes64(...))`.
//!
//! Branches (`EntitlementId::try_new`):
//! - `BRANCH-ENTITLEMENT-ID-ENCODE-FORM-MISMATCH`: Condition: `params.form_descriptor != params.view.form_descriptor()`. Decision: refuses mismatched entitlement-width descriptor and view ahead of serialization. Dependency: `EntitlementIdView::form_descriptor`. Outcome: returns `Err(DeploymentIdentityError::EntitlementIdFormMismatch { expected_form: params.form_descriptor, actual_form: params.view.form_descriptor() })`.
//! - `BRANCH-ENTITLEMENT-ID-ENCODE-ZERO-REFUSAL`: Condition: `params.form_descriptor == params.view.form_descriptor()` and entitlement bytes equal `[0_u8; EVM_UINT256_ENTITLEMENT_ID_BYTES]` or `[0_u8; BYTES64_IDENTIFIER_BYTES]`. Decision: refuses uninitialized all-zero entitlement token identifier. Dependency: `EntitlementIdView::form_descriptor`. Outcome: returns `Err(DeploymentIdentityError::ZeroEntitlementId { form_descriptor: params.form_descriptor })`.
//! - `BRANCH-ENTITLEMENT-ID-ENCODE-VALID`: Condition: `params.form_descriptor == params.view.form_descriptor()` and entitlement bytes are non-zero. Decision: encodes `FieldValue::Uint256` (`32`-byte big-endian EVM word) or `FieldValue::Bytes64` (`64`-byte two-word EVM slice) under `params.form_descriptor.schema()`. Dependency: `FieldFrame::try_new` and `ICanonicalWordCodec::encode_frame` on `EvmAbiCodec` from [`canonical_codec::evm_abi`]. Outcome: returns `Ok(EntitlementId)` holding private `form_descriptor` and `encoding`.
//!
//! Branches (`EntitlementId::decode_receipt`):
//! - `BRANCH-ENTITLEMENT-ID-DECODE-FORM-MISMATCH`: Condition: `self.form_descriptor != params.accepted_form`. Decision: refuses mismatched entitlement-width descriptor ahead of wire decoding. Dependency: none. Outcome: returns `Err(DeploymentIdentityError::EntitlementIdFormMismatch { expected_form: params.accepted_form, actual_form: self.form_descriptor })`.
//! - `BRANCH-ENTITLEMENT-ID-DECODE-CODEC-REFUSAL`: Condition: `self.form_descriptor == params.accepted_form` and `self.encoding` fails `EvmAbiCodec::decode_frame` under `params.accepted_form.schema()`. Decision: delegates canonical EVM word validation to `EvmAbiCodec::decode_frame`. Dependency: `ICanonicalWordCodec::decode_frame` on `EvmAbiCodec` from [`canonical_codec::evm_abi`]. Outcome: returns `Err(DeploymentIdentityError::CanonicalCodec(error))` unchanged.
//! - `BRANCH-ENTITLEMENT-ID-DECODE-ZERO-REFUSAL`: Condition: `self.form_descriptor == params.accepted_form` and `self.encoding` decodes to all-zero `32`-byte or `64`-byte entitlement bytes. Decision: receipt conformance check refuses all-zero entitlement identifier. Dependency: `ICanonicalWordCodec::decode_frame` on `EvmAbiCodec`. Outcome: returns `Err(DeploymentIdentityError::ZeroEntitlementId { form_descriptor: params.accepted_form })`.
//! - `BRANCH-ENTITLEMENT-ID-DECODE-VALID`: Condition: `self.form_descriptor == params.accepted_form` and `self.encoding` decodes canonically to non-zero `32`-byte or `64`-byte entitlement bytes. Decision: returns the typed `EntitlementIdView` matching `params.accepted_form`. Dependency: `ICanonicalWordCodec::decode_frame` on `EvmAbiCodec`. Outcome: returns `Ok(EntitlementIdView::EvmUint256(...))` or `Ok(EntitlementIdView::ProtocolBytes64(...))`.
//!
//! Branches (`IntervalIndex::try_new`):
//! - `BRANCH-INTERVAL-INDEX-ENCODE-NONZERO-GENESIS-REFUSAL`: Condition: `params.form_descriptor == IntervalIndexFormDescriptor::GenesisZero` and `params.view.interval != 0`. Decision: refuses non-zero interval under genesis mint/grant form. Dependency: none. Outcome: returns `Err(DeploymentIdentityError::NonZeroGenesisInterval { actual_interval: params.view.interval })`.
//! - `BRANCH-INTERVAL-INDEX-ENCODE-ZERO-POST-GENESIS-REFUSAL`: Condition: `params.form_descriptor == IntervalIndexFormDescriptor::PostGenesisPositive` and `params.view.interval == 0`. Decision: refuses zero interval under post-genesis secondary-transfer form. Dependency: none. Outcome: returns `Err(DeploymentIdentityError::ZeroPostGenesisInterval)`.
//! - `BRANCH-INTERVAL-INDEX-ENCODE-VALID`: Condition: `params.view.interval` satisfies `params.form_descriptor` (`0` for `GenesisZero`, `>= 1` for `PostGenesisPositive`, or any `u64` for `UnconstrainedU64`). Decision: encodes `FieldValue::Uint64(params.view.interval)` as a canonical `32`-byte right-aligned zero-padded EVM ABI word. Dependency: `FieldFrame::try_new` and `ICanonicalWordCodec::encode_frame` on `EvmAbiCodec` from [`canonical_codec::evm_abi`]. Outcome: returns `Ok(IntervalIndex)` holding private `form_descriptor` and `encoding`.
//!
//! Branches (`IntervalIndex::decode_receipt`):
//! - `BRANCH-INTERVAL-INDEX-DECODE-FORM-MISMATCH`: Condition: `self.form_descriptor != params.accepted_form`. Decision: refuses mismatched interval form descriptor ahead of wire decoding. Dependency: none. Outcome: returns `Err(DeploymentIdentityError::IntervalIndexFormMismatch { expected_form: params.accepted_form, actual_form: self.form_descriptor })`.
//! - `BRANCH-INTERVAL-INDEX-DECODE-CODEC-REFUSAL`: Condition: `self.form_descriptor == params.accepted_form` and `self.encoding` fails `EvmAbiCodec::decode_frame` (including non-zero upper `24` padding bytes `word[0..24]`, truncation, over-limit, or trailing bytes). Decision: delegates canonical `Uint64` EVM word decoding to `EvmAbiCodec::decode_frame`. Dependency: `ICanonicalWordCodec::decode_frame` on `EvmAbiCodec` from [`canonical_codec::evm_abi`]. Outcome: returns `Err(DeploymentIdentityError::CanonicalCodec(error))` unchanged.
//! - `BRANCH-INTERVAL-INDEX-DECODE-NONZERO-GENESIS-REFUSAL`: Condition: `params.accepted_form == IntervalIndexFormDescriptor::GenesisZero` and decoded `interval != 0`. Decision: receipt conformance check refuses non-zero genesis interval. Dependency: `ICanonicalWordCodec::decode_frame` on `EvmAbiCodec`. Outcome: returns `Err(DeploymentIdentityError::NonZeroGenesisInterval { actual_interval: interval })`.
//! - `BRANCH-INTERVAL-INDEX-DECODE-ZERO-POST-GENESIS-REFUSAL`: Condition: `params.accepted_form == IntervalIndexFormDescriptor::PostGenesisPositive` and decoded `interval == 0`. Decision: receipt conformance check refuses zero post-genesis transfer interval. Dependency: `ICanonicalWordCodec::decode_frame` on `EvmAbiCodec`. Outcome: returns `Err(DeploymentIdentityError::ZeroPostGenesisInterval)`.
//! - `BRANCH-INTERVAL-INDEX-DECODE-VALID`: Condition: `self.form_descriptor == params.accepted_form` and decoded `interval` satisfies `params.accepted_form`. Decision: constructs `IntervalIndexView { interval }`. Dependency: `ICanonicalWordCodec::decode_frame` on `EvmAbiCodec`. Outcome: returns `Ok(IntervalIndexView { interval })`.
//!
//! Branches (`PaymentAssetId::try_new`):
//! - `BRANCH-PAYMENT-ASSET-ID-ENCODE-FORM-MISMATCH`: Condition: `params.form_descriptor != params.view.form_descriptor()`. Decision: refuses mismatched payment-asset form descriptor and view variant ahead of validation. Dependency: `PaymentAssetIdView::form_descriptor`. Outcome: returns `Err(DeploymentIdentityError::PaymentAssetIdFormMismatch { expected_form: params.form_descriptor, actual_form: params.view.form_descriptor() })`.
//! - `BRANCH-PAYMENT-ASSET-ID-ENCODE-KIND-MISMATCH`: Condition: `params.form_descriptor` is `Caip19NativeBytes64` or `Caip19ContractAssetBytes64` matching `params.view`'s outer variant, and `caip19_view.asset_kind` disagrees with `params.form_descriptor.asset_kind()`. Decision: refuses `PaymentAssetKindIdentifier` disagreement between the descriptor and inner view field. Dependency: `PaymentAssetIdFormDescriptor::asset_kind`. Outcome: returns `Err(DeploymentIdentityError::PaymentAssetKindMismatch { expected_kind, actual_kind })`.
//! - `BRANCH-PAYMENT-ASSET-ID-ENCODE-ZERO-REFUSAL`: Condition: descriptor and `asset_kind` match, and `asset_id == [0_u8; BYTES64_IDENTIFIER_BYTES]`. Decision: refuses all-zero `bytes64` payment-asset identifier (`LC-10`). Dependency: none. Outcome: returns `Err(DeploymentIdentityError::ZeroPaymentAssetId)`.
//! - `BRANCH-PAYMENT-ASSET-ID-ENCODE-INVALID-CAIP19-REFUSAL`: Condition: `params.form_descriptor` is `Caip19NativeBytes64` or `Caip19ContractAssetBytes64` with non-zero `asset_id`, and `caip19_asset_type` violates `[MIN_CAIP19_ASSET_TYPE_BYTES, MAX_CAIP19_ASSET_TYPE_BYTES]` or `CAIP-19` `<namespace>:<reference>/<asset_namespace>:<asset_reference>` ASCII syntax. Decision: boundary `CAIP-19` grammar validator rejects malformed asset-type text ahead of serialization. Dependency: none. Outcome: returns `Err(DeploymentIdentityError::InvalidCaip19AssetType { byte_length: caip19_asset_type.len() })`.
//! - `BRANCH-PAYMENT-ASSET-ID-ENCODE-VALID`: Condition: descriptor, `asset_kind`, non-zero `asset_id`, and (for `CAIP-19`-bound forms) `CAIP-19` syntax all hold. Decision: encodes `[FieldValue::Bytes64(asset_id)]` or `[FieldValue::Uint8(asset_kind.wire_code()), FieldValue::Bytes64(asset_id), FieldValue::Bytes(caip19_asset_type.into_bytes())]` via `EvmAbiCodec::encode_frame` under `params.form_descriptor.schema()`. Dependency: `FieldFrame::try_new` and `ICanonicalWordCodec::encode_frame` on `EvmAbiCodec` from [`canonical_codec::evm_abi`]. Outcome: returns `Ok(PaymentAssetId)` holding private `form_descriptor` and `encoding`.
//!
//! Branches (`PaymentAssetId::decode_receipt`):
//! - `BRANCH-PAYMENT-ASSET-ID-DECODE-FORM-MISMATCH`: Condition: `self.form_descriptor != params.accepted_form`. Decision: refuses mismatched payment-asset form descriptor ahead of wire decoding. Dependency: none. Outcome: returns `Err(DeploymentIdentityError::PaymentAssetIdFormMismatch { expected_form: params.accepted_form, actual_form: self.form_descriptor })`.
//! - `BRANCH-PAYMENT-ASSET-ID-DECODE-CODEC-REFUSAL`: Condition: `self.form_descriptor == params.accepted_form` and `self.encoding` fails `EvmAbiCodec::decode_frame` under `params.accepted_form.schema()` (including non-canonical static padding, dynamic offset/length/padding violations, out-of-bounds byte length, truncation, or trailing bytes). Decision: delegates canonical EVM ABI decoding to `EvmAbiCodec::decode_frame`. Dependency: `ICanonicalWordCodec::decode_frame` on `EvmAbiCodec` from [`canonical_codec::evm_abi`]. Outcome: returns `Err(DeploymentIdentityError::CanonicalCodec(error))` unchanged.
//! - `BRANCH-PAYMENT-ASSET-ID-DECODE-UNKNOWN-KIND-WIRE-CODE`: Condition: `params.accepted_form` is `Caip19NativeBytes64` or `Caip19ContractAssetBytes64` and decoded `Uint8` wire code is not a valid `PaymentAssetKindIdentifier` code. Decision: refuses unrecognized wire code via `PaymentAssetKindIdentifier::try_from_wire_code`. Dependency: `PaymentAssetKindIdentifier::try_from_wire_code`. Outcome: returns `Err(DeploymentIdentityError::UnknownWireCode { domain: DeploymentIdentityDomain::PaymentAssetKind, wire_code })`.
//! - `BRANCH-PAYMENT-ASSET-ID-DECODE-KIND-MISMATCH`: Condition: `params.accepted_form` is `Caip19NativeBytes64` or `Caip19ContractAssetBytes64` and decoded `PaymentAssetKindIdentifier` disagrees with `params.accepted_form.asset_kind()`. Decision: refuses wire-encoded asset kind contradicting the accepted form descriptor. Dependency: `PaymentAssetIdFormDescriptor::asset_kind`. Outcome: returns `Err(DeploymentIdentityError::PaymentAssetKindMismatch { expected_kind, actual_kind })`.
//! - `BRANCH-PAYMENT-ASSET-ID-DECODE-ZERO-REFUSAL`: Condition: wire frame decodes under `params.accepted_form` (with valid `asset_kind` where present) and `asset_id == [0_u8; BYTES64_IDENTIFIER_BYTES]`. Decision: receipt conformance check refuses all-zero `bytes64` payment-asset identifier. Dependency: none. Outcome: returns `Err(DeploymentIdentityError::ZeroPaymentAssetId)`.
//! - `BRANCH-PAYMENT-ASSET-ID-DECODE-INVALID-CAIP19-REFUSAL`: Condition: `params.accepted_form` is `Caip19NativeBytes64` or `Caip19ContractAssetBytes64` with valid `asset_kind` and non-zero `asset_id`, and decoded dynamic `Bytes` slice is invalid UTF-8 or violates `CAIP-19` `<namespace>:<reference>/<asset_namespace>:<asset_reference>` syntax. Decision: receipt conformance check rejects malformed `CAIP-19` asset-type payload. Dependency: none. Outcome: returns `Err(DeploymentIdentityError::InvalidCaip19AssetType { byte_length })`.
//! - `BRANCH-PAYMENT-ASSET-ID-DECODE-VALID`: Condition: `self.form_descriptor == params.accepted_form` and all wire and `CAIP-19` conformance checks succeed. Decision: constructs the matching `PaymentAssetIdView` variant. Dependency: `ICanonicalWordCodec::decode_frame` on `EvmAbiCodec`. Outcome: returns `Ok(PaymentAssetIdView)`.
//!
//! Branches (`ContentTermsProduct::try_new`):
//! - `BRANCH-CONTENT-TERMS-ENCODE-POLICY-MISMATCH`: Condition: `params.form_descriptor.policy() != params.view.policy`. Decision: refuses `ContentTermsPolicyIdentifier` disagreement between descriptor and view ahead of payload checks. Dependency: `ContentTermsFormDescriptor::policy`. Outcome: returns `Err(DeploymentIdentityError::ContentTermsPolicyMismatch { expected_policy: params.form_descriptor.policy(), actual_policy: params.view.policy })`.
//! - `BRANCH-CONTENT-TERMS-ENCODE-INVALID-LICENSE-ID`: Condition: policies match, and `params.view.spdx_or_license_id` has byte length outside `MIN_LICENSE_IDENTIFIER_BYTES..=MAX_LICENSE_IDENTIFIER_BYTES`, trims to empty, or contains bytes outside printable ASCII (`0x21..=0x7E` plus internal `0x20`). Decision: refuses missing, oversized, whitespace-only, or control-character license identifier (`LI-01`, `XA-01`). Dependency: none. Outcome: returns `Err(DeploymentIdentityError::InvalidLicenseIdentifier { byte_length: params.view.spdx_or_license_id.len() })`.
//! - `BRANCH-CONTENT-TERMS-ENCODE-ZERO-DIGEST-REFUSAL`: Condition: policies and `spdx_or_license_id` are valid, and `params.view.terms_digest == [0_u8; BYTES64_IDENTIFIER_BYTES]`. Decision: refuses all-zero `bytes64` content-terms digest. Dependency: none. Outcome: returns `Err(DeploymentIdentityError::ZeroContentTermsDigest)`.
//! - `BRANCH-CONTENT-TERMS-ENCODE-INVALID-TERMS-TEXT`: Condition: policies, `spdx_or_license_id`, and `terms_digest` are valid, and `params.view.terms_text` has byte length outside `MIN_CONTENT_TERMS_TEXT_BYTES..=MAX_CONTENT_TERMS_TEXT_BYTES` or trims to empty. Decision: refuses empty, whitespace-only, or oversized rights-holder content-terms text (`LI-01`). Dependency: none. Outcome: returns `Err(DeploymentIdentityError::InvalidContentTermsText { byte_length: params.view.terms_text.len() })`.
//! - `BRANCH-CONTENT-TERMS-ENCODE-MISSING-PROJECT-OBLIGATIONS`: Condition: `params.form_descriptor == ContentTermsFormDescriptor::ProjectPackageTerms`, preceding fields are valid, and `!params.view.obligates_entitlement_for_use || !params.view.obligates_license_per_distributed_copy`. Decision: enforces `LI-01` mandate that project-owned packages obligate both an entitlement for use and a license per copy sold or bundled. Dependency: none. Outcome: returns `Err(DeploymentIdentityError::ProjectContentTermsMissingObligations { obligates_entitlement_for_use: params.view.obligates_entitlement_for_use, obligates_license_per_distributed_copy: params.view.obligates_license_per_distributed_copy })`.
//! - `BRANCH-CONTENT-TERMS-ENCODE-VALID`: Condition: policy, license identifier, non-zero `terms_digest`, non-empty `terms_text`, and policy obligation rules all hold. Decision: encodes `[Uint8(policy.wire_code()), Bytes(spdx_or_license_id), Bytes64(terms_digest), Bytes(terms_text), Bool(obligates_entitlement_for_use), Bool(obligates_license_per_distributed_copy)]` via `EvmAbiCodec::encode_frame` under `params.form_descriptor.schema()`. Dependency: `FieldFrame::try_new` and `ICanonicalWordCodec::encode_frame` on `EvmAbiCodec` from [`canonical_codec::evm_abi`]. Outcome: returns `Ok(ContentTermsProduct)` holding private `form_descriptor` and `encoding`.
//!
//! Branches (`ContentTermsProduct::decode_receipt`):
//! - `BRANCH-CONTENT-TERMS-DECODE-FORM-MISMATCH`: Condition: `self.form_descriptor != params.accepted_form`. Decision: refuses mismatched content-terms form descriptor ahead of wire decoding. Dependency: none. Outcome: returns `Err(DeploymentIdentityError::ContentTermsFormMismatch { expected_form: params.accepted_form, actual_form: self.form_descriptor })`.
//! - `BRANCH-CONTENT-TERMS-DECODE-CODEC-REFUSAL`: Condition: `self.form_descriptor == params.accepted_form` and `self.encoding` fails `EvmAbiCodec::decode_frame` under `params.accepted_form.schema()` (truncation, over-limit, non-canonical bool/uint8/dynamic words, out-of-bounds byte lengths, or trailing bytes). Decision: delegates canonical EVM ABI decoding to `EvmAbiCodec::decode_frame`. Dependency: `ICanonicalWordCodec::decode_frame` on `EvmAbiCodec` from [`canonical_codec::evm_abi`]. Outcome: returns `Err(DeploymentIdentityError::CanonicalCodec(error))` unchanged.
//! - `BRANCH-CONTENT-TERMS-DECODE-UNKNOWN-POLICY-WIRE-CODE`: Condition: `self.encoding` decodes via `EvmAbiCodec::decode_frame` and field `0` carries an unrecognized `u8` policy wire code. Decision: refuses unknown policy code via `ContentTermsPolicyIdentifier::try_from_wire_code`. Dependency: `ContentTermsPolicyIdentifier::try_from_wire_code`. Outcome: returns `Err(DeploymentIdentityError::UnknownWireCode { domain: DeploymentIdentityDomain::ContentTermsPolicy, wire_code })`.
//! - `BRANCH-CONTENT-TERMS-DECODE-POLICY-MISMATCH`: Condition: decoded `ContentTermsPolicyIdentifier` disagrees with `params.accepted_form.policy()`. Decision: refuses wire policy contradicting the accepted form descriptor. Dependency: `ContentTermsFormDescriptor::policy`. Outcome: returns `Err(DeploymentIdentityError::ContentTermsPolicyMismatch { expected_policy: params.accepted_form.policy(), actual_policy })`.
//! - `BRANCH-CONTENT-TERMS-DECODE-INVALID-LICENSE-ID`: Condition: decoded policy matches, and field `1` (`spdx_or_license_id` bytes) is invalid UTF-8, trims to empty, or contains bytes outside printable ASCII (`0x21..=0x7E` plus internal `0x20`). Decision: receipt conformance check rejects malformed license identifier. Dependency: none. Outcome: returns `Err(DeploymentIdentityError::InvalidLicenseIdentifier { byte_length })`.
//! - `BRANCH-CONTENT-TERMS-DECODE-ZERO-DIGEST-REFUSAL`: Condition: policy and `spdx_or_license_id` validate, and field `2` equals `[0_u8; BYTES64_IDENTIFIER_BYTES]`. Decision: receipt conformance check rejects all-zero `terms_digest`. Dependency: none. Outcome: returns `Err(DeploymentIdentityError::ZeroContentTermsDigest)`.
//! - `BRANCH-CONTENT-TERMS-DECODE-INVALID-TERMS-TEXT`: Condition: policy, `spdx_or_license_id`, and `terms_digest` validate, and field `3` (`terms_text` bytes) is invalid UTF-8 or trims to empty. Decision: receipt conformance check rejects invalid or whitespace-only rights-holder terms text (`LI-01`). Dependency: none. Outcome: returns `Err(DeploymentIdentityError::InvalidContentTermsText { byte_length })`.
//! - `BRANCH-CONTENT-TERMS-DECODE-MISSING-PROJECT-OBLIGATIONS`: Condition: `params.accepted_form == ContentTermsFormDescriptor::ProjectPackageTerms`, preceding fields validate, and `!obligates_entitlement_for_use || !obligates_license_per_distributed_copy`. Decision: receipt conformance check enforces mandatory project-package `LI-01` obligation flags. Dependency: none. Outcome: returns `Err(DeploymentIdentityError::ProjectContentTermsMissingObligations { obligates_entitlement_for_use, obligates_license_per_distributed_copy })`.
//! - `BRANCH-CONTENT-TERMS-DECODE-VALID`: Condition: `self.form_descriptor == params.accepted_form` and all wire and `LI-01` conformance checks pass. Decision: constructs `ContentTermsView` over the validated fields. Dependency: `ICanonicalWordCodec::decode_frame` on `EvmAbiCodec`. Outcome: returns `Ok(ContentTermsView)`.
//!
//! Branches (`DeploymentId::form_descriptor`, `CompatibilitySuiteId::form_descriptor`, `ParameterSetDigest::form_descriptor`, `PrincipalId::form_descriptor`, `EntitlementId::form_descriptor`, `IntervalIndex::form_descriptor`, `PaymentAssetId::form_descriptor`, `ContentTermsProduct::form_descriptor`):
//! - `BRANCH-PRODUCT-INSPECT-FORM-DESCRIPTOR`: Condition: any owned product wrapper is borrowed by shared reference for pre-decode family `acceptance` or receipt checking. Decision: reads private `form_descriptor` by value without exposing private `encoding` bytes. Dependency: none. Outcome: returns the wrapper's closed `*FormDescriptor`.
//!
//! Branches (`DeploymentId::keyed_digest`, `CompatibilitySuiteId::keyed_digest`, `ParameterSetDigest::keyed_digest`, `PrincipalId::keyed_digest`, `EntitlementId::keyed_digest`, `IntervalIndex::keyed_digest`, `PaymentAssetId::keyed_digest`, `ContentTermsProduct::keyed_digest`):
//! - `BRANCH-PRODUCT-KEYED-DIGEST-CONTEXT-EXCEEDS-MAX`: Condition: `params.context.len() > MAX_PRODUCT_DIGEST_CONTEXT_BYTES` (`32_768`). Decision: rejects oversized caller context before assembling the domain-separated transcript buffer. Dependency: none. Outcome: returns `Err(DeploymentIdentityError::DigestContextExceedsMaximum { actual_bytes: params.context.len(), max_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES })`.
//! - `BRANCH-PRODUCT-KEYED-DIGEST-SECRET-WRAPPER-REFUSAL`: Condition: `params.context.len() <= MAX_PRODUCT_DIGEST_CONTEXT_BYTES` and `params.secret.keyed_digest(...)` rejects `params.digest_key` (empty or exceeding `MAX_DIGEST_KEY_BYTE_LENGTH`). Decision: delegates `KMAC256` key-bound validation to `SecretWrapper::keyed_digest` without reading raw secret bytes. Dependency: `SecretWrapper::keyed_digest` from [`boundary_wrappers::secret_wrapper`]. Outcome: returns `Err(DeploymentIdentityError::SecretWrapper(error))` carrying `SecretWrapperError` unchanged.
//! - `BRANCH-PRODUCT-KEYED-DIGEST-SUCCESS`: Condition: `params.context.len() <= MAX_PRODUCT_DIGEST_CONTEXT_BYTES` and `params.digest_key` satisfies `SecretWrapper::keyed_digest` bounds. Decision: frames injective transcript `[product_kind_tag, self.form_descriptor.wire_code()] || u32le(params.context.len()) || params.context || u32le(self.encoding.len()) || self.encoding` under `DEPLOYMENT_IDENTITY_KEYED_DIGEST_CUSTOMIZATION` and computes a `64`-byte `NIST SP 800-185` `KMAC256` digest without exposing raw secret bytes or private `encoding` bytes. Dependency: `SecretWrapper::keyed_digest` from [`boundary_wrappers::secret_wrapper`]. Outcome: returns `Ok(KeyedDigest)`.
//!
//! Branches (`DeploymentIdentityError::fmt` for `std::fmt::Display`):
//! - `BRANCH-ERROR-DISPLAY-SECRET-FREE`: Condition: any `DeploymentIdentityError` variant is formatted via `std::fmt::Display`. Decision: exhaustive `match` renders canonical identifier spellings, wire codes, lengths, or inner `CanonicalCodecError`/`SecretWrapperError` messages with zero raw payload or secret bytes. Dependency: `<Identifier>::name`, `CanonicalCodecError::fmt`, and `SecretWrapperError::fmt`. Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//!
//! Branches (`arb_*`, `arb_malformed_*`, and `run_deployment_identity_form_conformance`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-PROPTEST-VALID-FORM-BUILDERS`: Condition: caller requests a `proptest` strategy for any closed `*FormDescriptor` variant (or across all variants) of `DeploymentId`, `CompatibilitySuiteId`, `ParameterSetDigest`, `PrincipalId`, `EntitlementId`, `IntervalIndex`, `PaymentAssetId`, or `ContentTermsProduct`. Decision: composes deterministic boundary-extreme and seeded interior value strategies encoded exclusively through each product's `try_new` form encoder. Dependency: `<Product>::try_new`. Outcome: returns `BoxedStrategy<<Product>>` whose emitted samples all pass `decode_receipt`.
//! - `BRANCH-PROPTEST-MALFORMED-ENCODING-GENERATORS`: Condition: caller requests a malformed-encoding `proptest` strategy under a valid `*FormDescriptor` for any of the eight product wrappers. Decision: composes shrinking `arb_malformed_evm_abi_bytes` wire corruptions from [`canonical_codec::evm_abi`] with domain-invariant corruptions (all-zero identifiers/digests, invalid `GenesisZero`/`PostGenesisPositive` intervals, unknown or mismatched `u8` wire codes, malformed `CAIP-19` strings, invalid UTF-8 or whitespace-only license/terms strings, and missing `ProjectPackageTerms` obligations) wrapped under the target valid `*FormDescriptor`. Dependency: `arb_malformed_evm_abi_bytes` from [`canonical_codec::evm_abi`]. Outcome: returns `BoxedStrategy<<Product>>` emitting shrinking malformed instances refused by `decode_receipt`.
//! - `BRANCH-FORM-CONFORMANCE-VIOLATION`: Condition: persisted regression replay or seeded `proptest` execution in `run_deployment_identity_form_conformance` encounters a valid-form sample rejected by `decode_receipt`, a non-deterministic re-encoding, or a malformed-encoding sample accepted by `decode_receipt`. Decision: shrinks and persists the minimal failing case inside the package ahead of returning a typed conformance error naming the violated `DeploymentIdentityConformanceCheck`. Dependency: `<Product>::try_new`, `<Product>::decode_receipt`, `arb_*`, and `arb_malformed_*`. Outcome: returns `Err(DeploymentIdentityConformanceError)`.
//! - `BRANCH-FORM-CONFORMANCE-SUCCESS`: Condition: every replayed regression fixture, boundary fixture, and seeded `proptest` sample across every closed `*FormDescriptor` variant of all eight product wrappers passes `decode_receipt` round-trip conformance and every shrinking malformed-encoding sample fails `decode_receipt`. Decision: records total verified cases across all product forms. Dependency: `<Product>::try_new`, `<Product>::decode_receipt`, `arb_*`, and `arb_malformed_*`. Outcome: returns `Ok(DeploymentIdentityConformanceSuccessReturn { cases_verified })`.

mod descriptors;
mod descriptors_entitlement_and_terms;
mod error_fmt;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_assets_and_terms;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance_fixtures;
#[cfg(any(test, feature = "test-support"))]
mod mock_malformed;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest;
mod products;
mod products_assets_and_terms;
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
    DeploymentIdentityError, DigestBytes64PaymentAssetView, EVM_PRINCIPAL_ID_BYTES,
    EVM_UINT256_ENTITLEMENT_ID_BYTES, EntitlementId, EntitlementIdConstructorParams,
    EntitlementIdDecodeReceiptReturn, EntitlementIdFormDescriptor,
    EntitlementIdFormDescriptorAdmissionReturn, EntitlementIdReceiptParams,
    EntitlementIdTryNewReturn, EntitlementIdView, EvmBytes20PrincipalView,
    EvmUint256EntitlementView, FormDescriptorSchemaReturn, IntervalIndex,
    IntervalIndexConstructorParams, IntervalIndexDecodeReceiptReturn, IntervalIndexFormDescriptor,
    IntervalIndexFormDescriptorAdmissionReturn, IntervalIndexReceiptParams,
    IntervalIndexTryNewReturn, IntervalIndexView, MAX_CAIP19_ASSET_TYPE_BYTES,
    MAX_CAIP19_PAYMENT_ASSET_ENCODED_BYTES, MAX_CONTENT_TERMS_ENCODED_BYTES,
    MAX_CONTENT_TERMS_TEXT_BYTES, MAX_LICENSE_IDENTIFIER_BYTES, MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
    MIN_CAIP19_ASSET_TYPE_BYTES, MIN_CONTENT_TERMS_TEXT_BYTES, MIN_LICENSE_IDENTIFIER_BYTES,
    ParameterSetDigest, ParameterSetDigestConstructorParams, ParameterSetDigestDecodeReceiptReturn,
    ParameterSetDigestFormDescriptor, ParameterSetDigestFormDescriptorAdmissionReturn,
    ParameterSetDigestReceiptParams, ParameterSetDigestTryNewReturn, ParameterSetDigestView,
    PaymentAssetId, PaymentAssetIdConstructorParams, PaymentAssetIdDecodeReceiptReturn,
    PaymentAssetIdFormDescriptor, PaymentAssetIdFormDescriptorAdmissionReturn,
    PaymentAssetIdReceiptParams, PaymentAssetIdTryNewReturn, PaymentAssetIdView,
    PaymentAssetKindIdentifier, PaymentAssetKindIdentifierAdmissionReturn, PrincipalId,
    PrincipalIdConstructorParams, PrincipalIdDecodeReceiptReturn, PrincipalIdFormDescriptor,
    PrincipalIdFormDescriptorAdmissionReturn, PrincipalIdReceiptParams, PrincipalIdTryNewReturn,
    PrincipalIdView, ProductKeyedDigestParams, ProductKeyedDigestReturn,
    ProtocolBytes64EntitlementView, ProtocolBytes64PrincipalView, SettlementTierIdentifier,
    SettlementTierIdentifierAdmissionReturn, SettlementTierPricingCheckReturn,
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
    build_caip19_payment_asset_view, build_content_terms_product,
    build_content_terms_product_constructor_params, build_content_terms_product_receipt_params,
    build_content_terms_view, build_digest_bytes64_payment_asset_view, build_payment_asset_id,
    build_payment_asset_id_constructor_params, build_payment_asset_id_receipt_params,
    build_product_keyed_digest_params,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_conformance::{
    DeploymentIdentityConformanceCheck, DeploymentIdentityConformanceDeps,
    DeploymentIdentityConformanceError, DeploymentIdentityConformanceParams,
    DeploymentIdentityConformancePayload, DeploymentIdentityConformanceReturn,
    DeploymentIdentityConformanceSuccessReturn, DeploymentIdentityProductSample,
    DeploymentIdentityRegressionCase, run_deployment_identity_form_conformance,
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
pub use self::mock_malformed::{
    arb_malformed_compatibility_suite_id, arb_malformed_content_terms_product,
    arb_malformed_deployment_id, arb_malformed_entitlement_id, arb_malformed_interval_index,
    arb_malformed_parameter_set_digest, arb_malformed_payment_asset_id, arb_malformed_principal_id,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_proptest::{
    arb_compatibility_suite_id, arb_content_terms_product, arb_content_terms_product_for_form,
    arb_deployment_id, arb_entitlement_id, arb_entitlement_id_for_form, arb_interval_index,
    arb_interval_index_for_form, arb_parameter_set_digest, arb_payment_asset_id,
    arb_payment_asset_id_for_form, arb_principal_id, arb_principal_id_for_form,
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
    /// Complete ordered slice of all twelve closed [`DeploymentIdentityDomain`] variants.
    pub const ALL: [Self; 12] = [
        Self::Domain,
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

    /// Distinct nonzero `u8` wire code (`1_u8..=12_u8`) for this domain identifier.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1,
            Self::SettlementTier => 2,
            Self::PaymentAssetKind => 3,
            Self::ContentTermsPolicy => 4,
            Self::DeploymentIdForm => 5,
            Self::CompatibilitySuiteIdForm => 6,
            Self::ParameterSetDigestForm => 7,
            Self::PrincipalIdForm => 8,
            Self::EntitlementIdForm => 9,
            Self::IntervalIndexForm => 10,
            Self::PaymentAssetIdForm => 11,
            Self::ContentTermsForm => 12,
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

impl SettlementTierIdentifier {
    /// Complete ordered slice of all four closed [`SettlementTierIdentifier`] variants.
    pub const ALL: [Self; 4] = [Self::Included, Self::Soft, Self::Hard, Self::Settled];

    /// Total canonical lowercase snake-case spelling for this settlement finality tier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Included => "included",
            Self::Soft => "soft",
            Self::Hard => "hard",
            Self::Settled => "settled",
        }
    }

    /// Admits boundary text into its owning [`SettlementTierIdentifier`] variant.
    pub fn try_from_name(name: &str) -> SettlementTierIdentifierAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            DeploymentIdentityDomain::SettlementTier,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=4_u8`) matching `Included < Soft < Hard < Settled`.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Included => 1,
            Self::Soft => 2,
            Self::Hard => 3,
            Self::Settled => 4,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`SettlementTierIdentifier`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> SettlementTierIdentifierAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            DeploymentIdentityDomain::SettlementTier,
            wire_code,
        )
    }

    /// Checks whether `self` meets or exceeds `minimum_tier` under `Included < Soft < Hard < Settled`.
    #[must_use]
    pub const fn satisfies_minimum(self, minimum_tier: Self) -> bool {
        self.wire_code() >= minimum_tier.wire_code()
    }

    /// Enforces the `LC-04` rule that priced deployments declare at least [`SettlementTierIdentifier::Soft`].
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: LC-04, BRANCH-SETTLEMENT-TIER-PRICED-INCLUDED-REFUSAL, BRANCH-SETTLEMENT-TIER-PRICING-ADMITTED
    /// // Contract: priced deployments refuse SettlementTierIdentifier::Included and admit Soft or higher tiers.
    /// // Arrange: SettlementTierIdentifier::Included and SettlementTierIdentifier::Soft under is_priced = true.
    /// // Act: validate both tiers with validate_for_deployment_pricing(true).
    /// // Assert: Included fails with PricedDeploymentRequiresSoftOrHigherTier and Soft succeeds with Ok(Soft).
    /// use protocol_products::deployment_identity::{
    ///     DeploymentIdentityError, SettlementTierIdentifier,
    /// };
    ///
    /// // Arrange
    /// let included = SettlementTierIdentifier::Included;
    /// let soft = SettlementTierIdentifier::Soft;
    ///
    /// // Act
    /// let refused = included.validate_for_deployment_pricing(true);
    /// let admitted = soft.validate_for_deployment_pricing(true);
    ///
    /// // Assert
    /// assert_eq!(
    ///     refused,
    ///     Err(DeploymentIdentityError::PricedDeploymentRequiresSoftOrHigherTier {
    ///         attempted_tier: SettlementTierIdentifier::Included,
    ///     })
    /// );
    /// assert_eq!(admitted, Ok(SettlementTierIdentifier::Soft));
    /// ```
    pub fn validate_for_deployment_pricing(
        self,
        is_priced: bool,
    ) -> SettlementTierPricingCheckReturn {
        if is_priced && !self.satisfies_minimum(Self::Soft) {
            return Err(
                DeploymentIdentityError::PricedDeploymentRequiresSoftOrHigherTier {
                    attempted_tier: self,
                },
            );
        }
        Ok(self)
    }
}

impl TryFrom<&str> for SettlementTierIdentifier {
    type Error = DeploymentIdentityError;

    fn try_from(value: &str) -> SettlementTierIdentifierAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SettlementTierIdentifier {
    type Error = DeploymentIdentityError;

    fn try_from(value: u8) -> SettlementTierIdentifierAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
