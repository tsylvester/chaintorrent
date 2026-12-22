//! Concrete-independent `PublishStageDisposition`, `PublishStageRefusalDetail`, and thread-safe `PublishStageError` carrying opaque member sources and returning unconsumed single-use publisher issuance and key inputs by move on pre-effect refusal (`PC-01` to `PC-03`, `CR-05`, `LC-03`, `LI-01`, `XA-04`) over [`crate::declaration`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//!
//! This folder of the write-path irreversible in-process application plan-stage package `publish-stage-port` owns the single concrete-independent family error surface shared across `publish-stage-port/{port,call,reconcile}`, `concrete-publish-stage`, `plan-orchestrator`, and driving composition roots, with zero concrete-specific variants, zero `Arc` or `Rc` sharing, zero raw secret material in diagnostics or stored outcome records, and zero leaked concrete, adapter, algebraic, or vendor types.
//!
//! Requirements:
//! - `CR-05`
//! - `LC-03`
//! - `LI-01`
//! - `PC-01`
//! - `PC-02`
//! - `PC-03`
//! - `XA-04`
//!
//! Architectural surface and owned types (with zero shared variant prefix or suffix across every closed enum):
//! - Named opaque-source and error-reference aliases in `interface.rs` (eliminating inline trait-object and nested-generic signatures): `BoxedMemberError` (`Box<dyn std::error::Error + Send + Sync + 'static>`, uniquely owned with zero `Arc` or `Rc`), `DynSendSyncErrorRef<'a>` (`&'a (dyn std::error::Error + Send + Sync + 'static)`), and `DynErrorSourceRef<'a>` (`&'a (dyn std::error::Error + 'static)`).
//! - Closed concrete-independent domain, disposition, capability, recovery, refusal-kind, rejection-reason, and single-use-input-kind identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each declaring `ALL` in strictly ascending derived `Ord` order, total lowercase snake-case `const fn name(self) -> &'static str`, and boundary text admission `try_from_name(name: &str) -> <Identifier>AdmissionReturn` (`Result<Self, PublishStageErrorValidationError>`, delegated by `TryFrom<&str>`):
//!   - `PublishStageErrorDomain` (`Domain`, `Disposition`, `FailedCapability`, `RecoveryAction`, `RefusalDetailKind`, `ClaimVoucherRejectionReason`, `KeyHierarchyRejectionReason`, `ContentTermsRejectionReason`, `SingleUseInputKind`; `ALL: [Self; 9]`; canonical snake-case spellings `"domain"` through `"single_use_input_kind"`; admission return `PublishStageErrorDomainAdmissionReturn`) typing unknown-spelling refusals without holding closed-set names as text.
//!   - `PublishStageDisposition` (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, `AmbiguousInFlightFailure`; `ALL: [Self; 4]`; spellings `"value_refusal"`, `"pre_effect_failure"`, `"settled_post_effect_failure"`, `"ambiguous_in_flight_failure"`; admission return `PublishStageDispositionAdmissionReturn`), exposing `const fn permits_single_use_recovery(self) -> bool` returning `true` solely on `ValueRefusal` and `PreEffectFailure` so unconsumed single-use publisher issuance and key inputs return by move only when no irreversible effect is in flight or settled (`PC-01` to `PC-03`, `CR-05`).
//!   - `PublishStageFailedCapability` (`FamilyDispatch`, `ReceiptValidation`, `PublisherAuthorityVerification`, `PublisherKeyDerivation`, `CatalogPolicyAdmission`, `ContentTermsBinding`, `EscrowClosureBootstrap`, `MetadataAndSidecarRegistration`, `DynamicPricingAndMinting`, `IdempotencyCustody`; `ALL: [Self; 10]`; canonical snake-case spellings; admission return `PublishStageFailedCapabilityAdmissionReturn`) identifying the concrete-independent publish-stage capability that failed without naming any concrete or adapter (`XA-04`, `PC-01` to `PC-03`, `CR-05`, `LC-03`, `LI-01`).
//!   - `PublishStageRecoveryAction` (`AlignPlanDeclarationAndRetry`, `ObtainValidPublisherAuthorityProof`, `VerifyPublisherDerivationSeedAndSuite`, `SelectAdmittedCatalogPolicyOrChainPq`, `AttachCompliantContentTermsAndRetry`, `SubmitEscrowDeploymentWithoutPublisherRights`, `ProvideFreshClaimVoucherAndNonce`, `RegisterDayOnePqKeyCommitmentAndRetry`, `ReconcileInFlightPublicationLease`, `InspectMemberDiagnosticsAndEscalate`; `ALL: [Self; 10]`; canonical snake-case spellings; admission return `PublishStageRecoveryActionAdmissionReturn`), exposing total `const fn guidance_message(self) -> &'static str` emitting a secret-free actionable recovery instruction that never suggests bypassing publisher authority proofs, `LC-03` catalog guards, `LI-01` content terms, `CR-05` key derivation, `PC-03` voucher verification, or idempotency custody (`XA-04`).
//!   - `PublishStageRefusalDetailKind` (`ReceiptFormRefusal`, `UnselectedIdentifier`, `ReplayedFailure`, `LiveLeaseConflict`, `KeyPayloadMismatch`, `AlreadyClaimedSingleUseOutput`, `PublisherAuthorityRejected`, `MissingDayOnePqKeyCommitment`, `DeploymentMetadataRegistrationRefused`, `EscrowPublisherRightsForbidden`, `EscrowMaintainerCommitmentForbidden`, `UpstreamAttestationRefused`, `ClaimVoucherRejected`, `KeyDerivationPolicyRefused`, `CatalogPolicyRefused`, `ContentTermsRejected`; `ALL: [Self; 16]`; canonical snake-case spellings; admission return `PublishStageRefusalDetailKindAdmissionReturn`) classifying every closed family-level refusal detail arm for validation errors without carrying heap-owned refusal payloads.
//!   - `ClaimVoucherRejectionReason` (`InvalidSignature`, `NonceAlreadySpent`, `ExpiredOrNotYetValid`, `BindingTargetMismatch`, `InsufficientProofStrength`; `ALL: [Self; 5]`; canonical snake-case spellings; admission return `ClaimVoucherRejectionReasonAdmissionReturn`) classifying `PC-03` `CT-CLAIM-VOUCHER-V1` signature, explicit `voucher_nonce` spend, validity-window, target-binding, and proof-strength refusals.
//!   - `KeyHierarchyRejectionReason` (`LineagePostureConflict`, `MissingDerivationSeed`, `UnexpectedDerivationSeed`, `DisallowedKdfForSuite`, `NonUniqueDeploymentAllocation`; `ALL: [Self; 5]`; canonical snake-case spellings; admission return `KeyHierarchyRejectionReasonAdmissionReturn`) classifying `CR-05` explicit-publisher Option H1 `KMAC256` hierarchy versus First Finder cryptographic-random lineage, derivation-seed, legacy classical `BLAKE3` suite-confinement, and non-reusable `deployment_id` refusals.
//!   - `ContentTermsRejectionReason` (`AbsentTermsRecord`, `PolicyIncompatibleWithTier`, `MissingProjectEntitlementObligation`, `MissingProjectDistributionLicenseObligation`; `ALL: [Self; 4]`; canonical snake-case spellings; admission return `ContentTermsRejectionReasonAdmissionReturn`) classifying `LI-01` absent content-terms, tier-policy mismatch, and missing project-package entitlement or per-copy distribution license obligation refusals.
//!   - `PublishStageSingleUseInputKind` (`DeploymentAllocation`, `IssuanceSecret`, `EncapsulatedKey`, `PieceGroupKey`, `WrapCoins`, `SignedIntent`, `ClaimVoucher`, `RawSingleUse`; `ALL: [Self; 8]`; canonical snake-case spellings; admission return `PublishStageSingleUseInputKindAdmissionReturn`), exposing `const fn slot_role(self) -> PublishStageInputSlotRole` mapping each kind onto its owning [`crate::declaration`] input slot (`DeploymentAllocation`, `CredentialAndSidecar` for `IssuanceSecret`/`EncapsulatedKey`/`PieceGroupKey`, `EnvelopeAndDelivery` for `WrapCoins`, `SignedIntentAndLocators` for `SignedIntent`, `PublisherAuthorityProof` for `ClaimVoucher`, and `PublisherDerivationSecret` for `RawSingleUse`).
//! - Compile-time narrowed disposition subsets (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; each declaring `ALL` in strictly ascending derived `Ord` order, total lowercase snake-case `const fn name(self) -> &'static str`, and total widening `const fn to_disposition(self) -> PublishStageDisposition`) making invalid disposition/cause/single-use pairings unrepresentable on infallible constructors:
//!   - `PublishStagePreEffectDisposition` (`ValueRefusal`, `PreEffectFailure`; `ALL: [Self; 2]`; spellings `"value_refusal"`, `"pre_effect_failure"`; widens to `PublishStageDisposition::{ValueRefusal, PreEffectFailure}`), admitting by-move single-use input recovery.
//!   - `PublishStagePostEffectDisposition` (`SettledPostEffect`, `AmbiguousInFlight`; `ALL: [Self; 2]`; spellings `"settled_post_effect_failure"`, `"ambiguous_in_flight_failure"`; widens to `PublishStageDisposition::{SettledPostEffectFailure, AmbiguousInFlightFailure}`), forbidding carried single-use inputs.
//!   - `PublishStageSettledOrValueDisposition` (`ValueRefusal`, `SettledPostEffect`; `ALL: [Self; 2]`; spellings `"value_refusal"`, `"settled_post_effect_failure"`; widens to `PublishStageDisposition::{ValueRefusal, SettledPostEffectFailure}`), governing `ReplayedFailure` and `AlreadyClaimedSingleUseOutput` with zero carried single-use inputs.
//! - Closed single-use input form descriptor and move-only single-use input carrier for pre-effect move recovery:
//!   - `PublishStageSingleUseInputForm` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`): enumerates `DeploymentAllocation(DeploymentIdFormDescriptor)` over [`protocol_products::deployment_identity`], `IssuanceSecret(IssuanceSecretFormDescriptor)` over [`protocol_products::credential_forms`], `EncapsulatedKey(EncapsulatedKeyFormDescriptor)` and `PieceGroupKey(PieceGroupKeyFormDescriptor)` over [`protocol_products::capsule_and_key_forms`], `WrapCoins(WrapCoinsFormDescriptor)` over [`protocol_products::envelope_and_pop_forms`], `SignedIntent(SignedIntentFormDescriptor)` and `ClaimVoucher(ClaimVoucherFormDescriptor)` over [`protocol_products::intent_and_voucher_forms`], and `RawSingleUse(SingleUseFormDescriptor)` over [`boundary_wrappers::single_use_wrapper`].
//!     Exposes `const fn kind(self) -> PublishStageSingleUseInputKind` and `const fn slot_role(self) -> PublishStageInputSlotRole`; derived `Ord` orders variants in `PublishStageSingleUseInputKind::ALL` order then by each inner descriptor's derived `Ord`, and `Display` renders `<kind.name()>(<inner_descriptor>)` from non-secret descriptor metadata alone.
//!   - `PublishStageSingleUseInput` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug` and `Display`, zero `Arc` or `Rc`): enumerates `DeploymentAllocation(SingleUseDeploymentId)`, `IssuanceSecret(IssuanceSecretProduct)`, `EncapsulatedKey(SingleUseEncapsulatedKeyProduct)`, `PieceGroupKey(SingleUsePieceGroupKeyProduct)`, `WrapCoins(WrapCoinsProduct)`, `SignedIntent(SignedIntentProduct)`, `ClaimVoucher(ClaimVoucherProduct)`, and `RawSingleUse(SingleUseWrapper)`.
//!     Exposes non-consuming `fn input_form(&self) -> PublishStageSingleUseInputForm`, `const fn kind(&self) -> PublishStageSingleUseInputKind`, and `const fn slot_role(&self) -> PublishStageInputSlotRole`; under `#[cfg(any(test, feature = "test-support"))]`, implements `subtle::ConstantTimeEq`, `PartialEq`, and `Eq` delegating across matching variants to each carried wrapper's constant-time equality (`Choice::from(0_u8)` across distinct variants).
//! - Closed concrete-independent family refusal detail:
//!   - `PublishStageRefusalDetail` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `Send + Sync + 'static`): enumerates the standard family-level refusals (`ReceiptFormRefusal { expected_slot: PublishStageInputSlotRole }`, `UnselectedIdentifier { identifier: PublishStageIdentifier }`, `ReplayedFailure { outcome: ObservedSettlementOutcome }` over `ObservedSettlementOutcome` from [`boundary_wrappers::idempotency_primitives`] carrying strictly data-only outside-service settlement facts with zero stored errors or error codes, `LiveLeaseConflict`, `KeyPayloadMismatch`, and `AlreadyClaimedSingleUseOutput`).
//!     Also enumerates explicit-publisher, escrow, and voucher protocol refusals (`PublisherAuthorityRejected { proof_class: Option<ClaimProofClassIdentifier> }`, `MissingDayOnePqKeyCommitment { chain_namespace: Caip2ChainNamespace }`, and `DeploymentMetadataRegistrationRefused { slot: PublishStageInputSlotRole }` per `PC-01`; `EscrowPublisherRightsForbidden { operation: PublishStageOperationKind, pricing_tier: CatalogPricingTier }`, `EscrowMaintainerCommitmentForbidden`, and `UpstreamAttestationRefused { presence: UpstreamAttestationPresence }` per `PC-02`; and `ClaimVoucherRejected { voucher_form: ClaimVoucherFormDescriptor, proof_class: ClaimProofClassIdentifier, reason: ClaimVoucherRejectionReason }` per `PC-03`).
//!     Also enumerates derivation, catalog-policy, and content-terms refusals (`KeyDerivationPolicyRefused { lineage: KeyDerivationLineage, kdf_suite: SuiteKdfIdentifier, reason: KeyHierarchyRejectionReason }` per `CR-05`; `CatalogPolicyRefused { chain_namespace: Caip2ChainNamespace, pricing_tier: CatalogPricingTier, disclosure_mode: PlaintextRootDisclosureMode, statement_form: CompatibilityStatementFormDescriptor }` per `LC-03`; and `ContentTermsRejected { pricing_tier: CatalogPricingTier, content_terms_form: Option<ContentTermsFormDescriptor>, reason: ContentTermsRejectionReason }` per `LI-01`).
//!     Exposes `const fn kind(&self) -> PublishStageRefusalDetailKind` and `const fn admits_disposition(&self, disposition: PublishStageDisposition) -> bool`.
//!   - Narrowed refusal-detail unions for infallible construction (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `Send + Sync + 'static`), each exposing `const fn kind(&self) -> PublishStageRefusalDetailKind` and total widening `fn into_refusal_detail(self) -> PublishStageRefusalDetail`:
//!     - `PublishStagePreEffectRefusalDetail`: enumerates the `14` pre-effect-admitting variants (`ReceiptFormRefusal`, `UnselectedIdentifier`, `LiveLeaseConflict`, `KeyPayloadMismatch`, `PublisherAuthorityRejected`, `MissingDayOnePqKeyCommitment`, `DeploymentMetadataRegistrationRefused`, `EscrowPublisherRightsForbidden`, `EscrowMaintainerCommitmentForbidden`, `UpstreamAttestationRefused`, `ClaimVoucherRejected`, `KeyDerivationPolicyRefused`, `CatalogPolicyRefused`, `ContentTermsRejected`) carrying identical fields to `PublishStageRefusalDetail`.
//!     - `PublishStageSettledRefusalDetail`: enumerates the `2` settled/replay variants (`ReplayedFailure { outcome: ObservedSettlementOutcome }`, `AlreadyClaimedSingleUseOutput`) that never carry single-use inputs.
//!   - Closed move-only boundary cause union `PublishStageErrorCause` (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`, `Debug`, `Display`, `PartialEq`, `Eq` comparing `Refusal(a) == Refusal(b)`, `MemberSource(_) == MemberSource(_)` as `true`, and cross-variant pairs as `false`): enumerates `Refusal(PublishStageRefusalDetail)` and `MemberSource(BoxedMemberError)`.
//! - Thread-safe, uniquely owned, move-only family error `PublishStageError` (`!Clone`, `!Copy`, `Send + Sync + 'static`, `Debug`, `Display`, `std::error::Error`, `PartialEq`, `Eq`; zero `Arc` or `Rc`, zero concrete variants, zero raw secret bytes in `Debug` or `Display`):
//!   - Holds private `disposition: PublishStageDisposition`, `operation: PublishStageOperationKind`, `failed_capability: PublishStageFailedCapability`, `recovery_action: PublishStageRecoveryAction`, private `cause: PublishStageErrorCause`, and ordered `unconsumed_single_use_inputs: Vec<PublishStageSingleUseInput>` (ordered 1-to-1 by caller input slot order; identical `PublishStageSingleUseInputForm` values may repeat across distinct carried inputs such as multiple piece-group keys or dependency-closure deployment allocations; preserves every caller-owned moved input verbatim without an artificial count cap so refusing an oversized batch or a full closure batch plus root inputs never drops unconsumed single-use inputs).
//!   - Constructed from typed in-process state exclusively via five infallible constructors returning `Self` whose parameter structs omit `Clone`, `Copy`, and production `Default`, implement form-descriptor-only `Debug` and `Display`, and encode every disposition/cause/single-use invariant by type (so every legal `PublishStageError` state is reachable without fallible construction and every illegal state is unrepresentable):
//!     - `PublishStageError::from_pre_effect_refusal(params: PreEffectRefusalErrorParams) -> Self` (`PreEffectRefusalErrorParams { pub disposition: PublishStagePreEffectDisposition, pub operation: PublishStageOperationKind, pub failed_capability: PublishStageFailedCapability, pub recovery_action: PublishStageRecoveryAction, pub detail: PublishStagePreEffectRefusalDetail, pub unconsumed_single_use_inputs: Vec<PublishStageSingleUseInput> }`).
//!     - `PublishStageError::from_settled_refusal(params: SettledRefusalErrorParams) -> Self` (`SettledRefusalErrorParams { pub disposition: PublishStageSettledOrValueDisposition, pub operation: PublishStageOperationKind, pub failed_capability: PublishStageFailedCapability, pub recovery_action: PublishStageRecoveryAction, pub detail: PublishStageSettledRefusalDetail }`, omitting `unconsumed_single_use_inputs` by type).
//!     - `PublishStageError::from_ambiguous_live_lease_conflict(params: AmbiguousLiveLeaseConflictErrorParams) -> Self` (`AmbiguousLiveLeaseConflictErrorParams { pub operation: PublishStageOperationKind, pub failed_capability: PublishStageFailedCapability, pub recovery_action: PublishStageRecoveryAction }`, fixing `disposition` to `PublishStageDisposition::AmbiguousInFlightFailure`, `detail` to `PublishStageRefusalDetail::LiveLeaseConflict`, and omitting `unconsumed_single_use_inputs` by type).
//!     - `PublishStageError::from_pre_effect_member_source(params: PreEffectMemberErrorParams) -> Self` (`PreEffectMemberErrorParams { pub disposition: PublishStagePreEffectDisposition, pub operation: PublishStageOperationKind, pub failed_capability: PublishStageFailedCapability, pub recovery_action: PublishStageRecoveryAction, pub source: BoxedMemberError, pub unconsumed_single_use_inputs: Vec<PublishStageSingleUseInput> }`).
//!     - `PublishStageError::from_post_effect_member_source(params: PostEffectMemberErrorParams) -> Self` (`PostEffectMemberErrorParams { pub disposition: PublishStagePostEffectDisposition, pub operation: PublishStageOperationKind, pub failed_capability: PublishStageFailedCapability, pub recovery_action: PublishStageRecoveryAction, pub source: BoxedMemberError }`, omitting `unconsumed_single_use_inputs` by type).
//!   - Constructed from unvalidated boundary parameters via `PublishStageError::try_new(params: PublishStageErrorConstructorParams) -> PublishStageErrorBuildReturn` (`Result<PublishStageError, PublishStageErrorBuildError>` over move-only `PublishStageErrorConstructorParams { pub disposition: PublishStageDisposition, pub operation: PublishStageOperationKind, pub failed_capability: PublishStageFailedCapability, pub recovery_action: PublishStageRecoveryAction, pub cause: PublishStageErrorCause, pub unconsumed_single_use_inputs: Vec<PublishStageSingleUseInput> }` omitting `Clone`, `Copy`, and production `Default` with form-descriptor-only `Debug` and `Display`).
//!   - Exposes `disposition`, `operation`, `failed_capability`, `recovery_action`, `refusal_detail(&self) -> Option<&PublishStageRefusalDetail>`, `has_member_source(&self) -> bool`, `member_source(&self) -> Option<DynSendSyncErrorRef<'_>>`, `downcast_member_source<E: std::error::Error + Send + Sync + 'static>(&self) -> Option<&E>`, `unconsumed_single_use_input_forms(&self) -> Vec<PublishStageSingleUseInputForm>`, `unconsumed_single_use_input_count(&self) -> usize`, and consuming by-value move extractor `into_unconsumed_single_use_inputs(self) -> Vec<PublishStageSingleUseInput>`.
//!   - Implements `std::error::Error::source(&self) -> Option<DynErrorSourceRef<'_>>` returning `Some(source.as_ref())` on `MemberSource` and `None` on `Refusal`, implements unconditional outer `PartialEq` and `Eq` over `disposition`, `operation`, `failed_capability`, `recovery_action`, cause arm (`Refusal(a) == Refusal(b)` or both `MemberSource`), and pairwise ordered `PublishStageSingleUseInputForm` equality across carried single-use inputs (ignoring opaque member-source identity; tests additionally downcast member sources and extract returned single-use inputs for constant-time wrapper equality), and renders `disposition`, `operation`, `failed_capability`, `recovery_action` with `guidance_message`, cause summary, and form-descriptor-only single-use metadata in `Display` and `Debug` (`XA-04`).
//! - Validation and move-preserving construction errors (`Send + Sync + 'static`, zero `Arc` or `Rc`, secret-free):
//!   - `PublishStageErrorValidationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`) enumerating `UnknownIdentifierName { domain: PublishStageErrorDomain, unrecognized_name: String }`, `IncompatibleDispositionForRefusalDetail { disposition: PublishStageDisposition, detail_kind: PublishStageRefusalDetailKind }`, and `SingleUseInputsForbiddenForDispositionOrDetail { disposition: PublishStageDisposition, detail_kind: Option<PublishStageRefusalDetailKind> }`.
//!   - `PublishStageErrorBuildError` (move-only `!Clone`, `!Copy`, form-descriptor-only `Debug` and `Display`, `std::error::Error` with `source(&self) -> Option<DynErrorSourceRef<'_>>` returning `Some(&self.reason)`, unconditional `PartialEq` and `Eq` over `reason`, `has_returned_source`, and ordered `unconsumed_single_use_input_forms`): holds private `reason: PublishStageErrorValidationError`, `unconsumed_single_use_inputs: Vec<PublishStageSingleUseInput>`, and `returned_source: Option<BoxedMemberError>`.
//!     Constructed infallibly via `PublishStageErrorBuildError::from_parts(params: PublishStageErrorBuildErrorParts) -> Self` (`PublishStageErrorBuildErrorParts { pub reason: PublishStageErrorValidationError, pub unconsumed_single_use_inputs: Vec<PublishStageSingleUseInput>, pub returned_source: Option<BoxedMemberError> }`, move-only `!Clone`, `!Copy`, form-descriptor-only `Debug` and `Display`), and exposes `reason`, `unconsumed_single_use_input_forms(&self) -> Vec<PublishStageSingleUseInputForm>`, `has_returned_source`, `downcast_returned_source<E: std::error::Error + Send + Sync + 'static>(&self) -> Option<&E>`, `into_unconsumed_single_use_inputs(self) -> Vec<PublishStageSingleUseInput>`, and `into_parts(self) -> PublishStageErrorBuildErrorParts` so a refused error construction never drops moved single-use publisher issuance or key inputs or opaque sources (`CR-05`, `PC-01` to `PC-03`).
//! - Behind `#[cfg(any(test, feature = "test-support"))]`: owned-object `<Type>Overrides` and `build_<type>` builders for `PublishStageErrorConstructorParams`, `PreEffectRefusalErrorParams`, `SettledRefusalErrorParams`, `AmbiguousLiveLeaseConflictErrorParams`, `PreEffectMemberErrorParams` and `PostEffectMemberErrorParams` (taking handed `BoxedMemberError` ahead of `overrides`), `PublishStageError` (via `build_publish_stage_refusal_error` taking `PreEffectRefusalErrorParamsOverrides` and `build_publish_stage_member_error` taking handed `BoxedMemberError` ahead of `PreEffectMemberErrorParamsOverrides`), `PublishStageErrorBuildErrorParts`, and `PublishStageErrorBuildError` (with zero enum builders for closed enums and zero concrete or adapter fixture types).
//!
//! Branches (closed-set canonical `Ord` and `ALL` ordering across `PublishStageErrorDomain`, `PublishStageDisposition`, `PublishStageFailedCapability`, `PublishStageRecoveryAction`, `PublishStageRefusalDetailKind`, `ClaimVoucherRejectionReason`, `KeyHierarchyRejectionReason`, `ContentTermsRejectionReason`, `PublishStageSingleUseInputKind`, `PublishStagePreEffectDisposition`, `PublishStagePostEffectDisposition`, `PublishStageSettledOrValueDisposition`, and `PublishStageSingleUseInputForm`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ALL` on every parameterless closed identifier and narrowed disposition enum in this folder is inspected across adjacent pairs and `BTreeSet` insertion, and `PublishStageSingleUseInputForm` values are compared across distinct variants and distinct inner descriptor values.
//!   Decision: derived `Ord` ranks every unit closed enum in strictly ascending `ALL` order without hand-written `Ord` implementations and orders `PublishStageSingleUseInputForm` by variant in `PublishStageSingleUseInputKind::ALL` order then by each inner descriptor's derived `Ord`.
//!   Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically and `PublishStageSingleUseInputForm` orders deterministically across every variant and inner descriptor.
//!
//! Branches (`name` across all 9 closed unit identifier enums):
//! - `BRANCH-IDENTIFIER-SPELLING`: Condition: any closed variant of `PublishStageErrorDomain`, `PublishStageDisposition`, `PublishStageFailedCapability`, `PublishStageRecoveryAction`, `PublishStageRefusalDetailKind`, `ClaimVoucherRejectionReason`, `KeyHierarchyRejectionReason`, `ContentTermsRejectionReason`, or `PublishStageSingleUseInputKind` is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct static `&'static str` spelling.
//!
//! Branches (`try_from_name` and `TryFrom<&str>` across all 9 closed unit identifier enums):
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches one spelling in the target identifier enum's `ALL` slice.
//!   Decision: total spelling comparison locates the unique variant owning `name`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no spelling in the target identifier enum's `ALL` slice.
//!   Decision: spelling scan exhausts `ALL` without a match and refuses the unrecognized text fail-closed.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(PublishStageErrorValidationError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//!
//! Branches (`PublishStageDisposition::permits_single_use_recovery`):
//! - `BRANCH-DISPOSITION-PERMITS-SINGLE-USE-RECOVERY`: Condition: `self` equals `PublishStageDisposition::ValueRefusal` or `PublishStageDisposition::PreEffectFailure`.
//!   Decision: exhaustive `match` admits move recovery of unconsumed single-use publisher issuance and key inputs because no irreversible effect entered in-flight custody or settled (`PC-01` to `PC-03`, `CR-05`).
//!   Dependency: none.
//!   Outcome: returns `true`.
//! - `BRANCH-DISPOSITION-FORBIDS-SINGLE-USE-RECOVERY`: Condition: `self` equals `PublishStageDisposition::SettledPostEffectFailure` or `PublishStageDisposition::AmbiguousInFlightFailure`.
//!   Decision: exhaustive `match` forbids carrying single-use publisher inputs after an irreversible publication effect settled or while unsettled in flight.
//!   Dependency: none.
//!   Outcome: returns `false`.
//!
//! Branches (`PublishStageRecoveryAction::guidance_message`):
//! - `BRANCH-RECOVERY-ACTION-SAFE-GUIDANCE`: Condition: `self` is any closed `PublishStageRecoveryAction` variant.
//!   Decision: exhaustive `match` projects each variant onto its concrete-independent, secret-free, actionable safe recovery guidance string that never recommends bypassing publisher authority proofs, `LC-03` catalog guards, `LI-01` content terms, `CR-05` key derivation, `PC-03` voucher verification, or idempotency custody (`XA-04`).
//!   Dependency: none.
//!   Outcome: returns the variant's non-empty static `&'static str` recovery guidance.
//!
//! Branches (`PublishStageSingleUseInputKind::slot_role`, `PublishStageSingleUseInputForm::kind`, `PublishStageSingleUseInputForm::slot_role`, and `PublishStageSingleUseInputForm::fmt`):
//! - `BRANCH-SINGLE-USE-INPUT-FORM-PROJECTIONS`: Condition: any closed variant of `PublishStageSingleUseInputKind` or `PublishStageSingleUseInputForm` is queried via `slot_role`, `kind`, or formatted via `Display::fmt`.
//!   Decision: exhaustive `match` maps each variant onto its owning [`crate::declaration`] `PublishStageInputSlotRole`, its matching `PublishStageSingleUseInputKind`, or `<kind.name()>(<inner_descriptor>)` using only non-secret descriptor metadata.
//!   Dependency: `PublishStageSingleUseInputKind::name`, inner form descriptor `name` / `Display::fmt`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: returns the exact `PublishStageInputSlotRole` or `PublishStageSingleUseInputKind`, or writes secret-free descriptor text.
//!
//! Branches (`PublishStageSingleUseInput::input_form`, `kind`, `slot_role`, and `#[cfg(any(test, feature = "test-support"))]` `ConstantTimeEq` / `PartialEq`):
//! - `BRANCH-SINGLE-USE-INPUT-INSPECT`: Condition: any `PublishStageSingleUseInput` variant is borrowed via `input_form(&self)`, `kind(&self)`, or `slot_role(&self)`.
//!   Decision: exhaustive `match` borrows only the carried wrapper's closed form descriptor without copying or exposing secret or single-use payload bytes (`CR-05`, `PC-01` to `PC-03`).
//!   Dependency: carried wrapper `form_descriptor` accessors and `PublishStageSingleUseInputKind::slot_role`.
//!   Outcome: returns the exact `PublishStageSingleUseInputForm`, `PublishStageSingleUseInputKind`, or `PublishStageInputSlotRole`.
//! - `BRANCH-SINGLE-USE-INPUT-CT-EQ-SAME-VARIANT`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, two `PublishStageSingleUseInput` values holding the same variant are compared via `ct_eq` or `PartialEq::eq`.
//!   Decision: delegates directly to the inner single-use product or `SingleUseWrapper` `subtle::ConstantTimeEq::ct_eq` implementation.
//!   Dependency: `subtle::ConstantTimeEq::ct_eq`.
//!   Outcome: returns `Choice::from(1_u8)` (`true`) iff both form descriptor and carried bytes match in constant time, and `Choice::from(0_u8)` (`false`) otherwise.
//! - `BRANCH-SINGLE-USE-INPUT-CT-EQ-DISTINCT-VARIANT`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, two `PublishStageSingleUseInput` values holding distinct variants are compared via `ct_eq` or `PartialEq::eq`.
//!   Decision: rejects cross-variant comparison without exposing payload bytes.
//!   Dependency: none.
//!   Outcome: returns `Choice::from(0_u8)` (`false`).
//!
//! Branches (`PublishStageRefusalDetail::kind` and `PublishStageRefusalDetail::admits_disposition`):
//! - `BRANCH-REFUSAL-DETAIL-KIND`: Condition: `self` is any closed `PublishStageRefusalDetail` variant.
//!   Decision: exhaustive `match` projects each variant onto its matching `PublishStageRefusalDetailKind` identifier.
//!   Dependency: none.
//!   Outcome: returns the matching `PublishStageRefusalDetailKind`.
//! - `BRANCH-REFUSAL-DETAIL-ADMITS-PRE-EFFECT-ONLY`: Condition: `self` is `ReceiptFormRefusal`, `UnselectedIdentifier`, `KeyPayloadMismatch`, `PublisherAuthorityRejected`, `MissingDayOnePqKeyCommitment`, `DeploymentMetadataRegistrationRefused`, `EscrowPublisherRightsForbidden`, `EscrowMaintainerCommitmentForbidden`, `UpstreamAttestationRefused`, `ClaimVoucherRejected`, `KeyDerivationPolicyRefused`, `CatalogPolicyRefused`, or `ContentTermsRejected`.
//!   Decision: exhaustive `match` admits `ValueRefusal` and `PreEffectFailure` and refuses `SettledPostEffectFailure` and `AmbiguousInFlightFailure` because these family and protocol refusals occur before an irreversible effect enters custody or settles (`PC-01` to `PC-03`, `CR-05`, `LC-03`, `LI-01`).
//!   Dependency: `PublishStageDisposition::permits_single_use_recovery`.
//!   Outcome: returns `true` for `ValueRefusal` and `PreEffectFailure`, and `false` for `SettledPostEffectFailure` and `AmbiguousInFlightFailure`.
//! - `BRANCH-REFUSAL-DETAIL-ADMITS-SETTLED-OR-VALUE-REFUSAL`: Condition: `self` is `ReplayedFailure` or `AlreadyClaimedSingleUseOutput`.
//!   Decision: exhaustive `match` admits `ValueRefusal` and `SettledPostEffectFailure` and refuses `PreEffectFailure` and `AmbiguousInFlightFailure`.
//!   Dependency: none.
//!   Outcome: returns `true` for `ValueRefusal` and `SettledPostEffectFailure`, and `false` for `PreEffectFailure` and `AmbiguousInFlightFailure`.
//! - `BRANCH-REFUSAL-DETAIL-ADMITS-LIVE-LEASE-CONFLICT`: Condition: `self` is `LiveLeaseConflict`.
//!   Decision: exhaustive `match` admits `ValueRefusal`, `PreEffectFailure`, and `AmbiguousInFlightFailure` and refuses `SettledPostEffectFailure`.
//!   Dependency: none.
//!   Outcome: returns `true` for `ValueRefusal`, `PreEffectFailure`, and `AmbiguousInFlightFailure`, and `false` for `SettledPostEffectFailure`.
//!
//! Branches (`PublishStagePreEffectDisposition`, `PublishStagePostEffectDisposition`, and `PublishStageSettledOrValueDisposition` `name` and `to_disposition`, plus `PublishStagePreEffectRefusalDetail` and `PublishStageSettledRefusalDetail` `kind` and `into_refusal_detail`):
//! - `BRANCH-NARROWED-DISPOSITION-PROJECTIONS`: Condition: any closed variant of `PublishStagePreEffectDisposition`, `PublishStagePostEffectDisposition`, or `PublishStageSettledOrValueDisposition` is queried via `name(self)` or widened via `to_disposition(self)`.
//!   Decision: exhaustive `match` widens each narrowed variant onto its matching `PublishStageDisposition` and projects its canonical snake-case `&'static str` spelling.
//!   Dependency: `PublishStageDisposition::name`.
//!   Outcome: returns the exact `PublishStageDisposition` or canonical `&'static str` spelling.
//! - `BRANCH-NARROWED-REFUSAL-DETAIL-PROJECTIONS`: Condition: any variant of `PublishStagePreEffectRefusalDetail` or `PublishStageSettledRefusalDetail` is queried via `kind(&self)` or widened via `into_refusal_detail(self)`.
//!   Decision: exhaustive `match` projects each narrowed refusal detail onto its `PublishStageRefusalDetailKind` or widens it verbatim into `PublishStageRefusalDetail` without checking anything again.
//!   Dependency: none.
//!   Outcome: returns the matching `PublishStageRefusalDetailKind` or widened `PublishStageRefusalDetail`.
//!
//! Branches (`PublishStageError` infallible constructors: `from_pre_effect_refusal`, `from_settled_refusal`, `from_ambiguous_live_lease_conflict`, `from_pre_effect_member_source`, and `from_post_effect_member_source`):
//! - `BRANCH-ERROR-FROM-PRE-EFFECT-REFUSAL`: Condition: caller supplies `PreEffectRefusalErrorParams` pairing `PublishStagePreEffectDisposition`, `PublishStagePreEffectRefusalDetail`, and any moved `Vec<PublishStageSingleUseInput>`.
//!   Decision: widens `params.disposition` and `params.detail` via exhaustive total mappings and constructs `PublishStageError` with zero run-time checks while preserving all moved `unconsumed_single_use_inputs` in caller encounter order (`PC-01` to `PC-03`, `CR-05`, `LC-03`, `LI-01`, `XA-04`).
//!   Dependency: `PublishStagePreEffectDisposition::to_disposition` and `PublishStagePreEffectRefusalDetail::into_refusal_detail`.
//!   Outcome: returns uniquely owned, thread-safe `PublishStageError`.
//! - `BRANCH-ERROR-FROM-SETTLED-REFUSAL`: Condition: caller supplies `SettledRefusalErrorParams` pairing `PublishStageSettledOrValueDisposition` and `PublishStageSettledRefusalDetail` (`ReplayedFailure` or `AlreadyClaimedSingleUseOutput`).
//!   Decision: widens `params.disposition` and `params.detail` via exhaustive total mappings and constructs `PublishStageError` carrying `Vec::new()` single-use inputs with zero run-time checks (`XA-04`).
//!   Dependency: `PublishStageSettledOrValueDisposition::to_disposition` and `PublishStageSettledRefusalDetail::into_refusal_detail`.
//!   Outcome: returns uniquely owned, thread-safe `PublishStageError` with zero single-use inputs.
//! - `BRANCH-ERROR-FROM-AMBIGUOUS-LIVE-LEASE-CONFLICT`: Condition: caller supplies `AmbiguousLiveLeaseConflictErrorParams`.
//!   Decision: binds `PublishStageDisposition::AmbiguousInFlightFailure`, `PublishStageRefusalDetail::LiveLeaseConflict`, and `Vec::new()` single-use inputs with zero run-time checks (`XA-04`).
//!   Dependency: none.
//!   Outcome: returns uniquely owned, thread-safe `PublishStageError` with zero single-use inputs.
//! - `BRANCH-ERROR-FROM-PRE-EFFECT-MEMBER-SOURCE`: Condition: caller supplies `PreEffectMemberErrorParams` pairing `PublishStagePreEffectDisposition`, `BoxedMemberError`, and any moved `Vec<PublishStageSingleUseInput>`.
//!   Decision: widens `params.disposition` and wraps `params.source` unchanged inside `PublishStageErrorCause::MemberSource` while preserving all moved `unconsumed_single_use_inputs` in caller encounter order with zero run-time checks (`XA-04`, `CR-05`, `PC-01` to `PC-03`).
//!   Dependency: `PublishStagePreEffectDisposition::to_disposition`.
//!   Outcome: returns uniquely owned, thread-safe `PublishStageError`.
//! - `BRANCH-ERROR-FROM-POST-EFFECT-MEMBER-SOURCE`: Condition: caller supplies `PostEffectMemberErrorParams` pairing `PublishStagePostEffectDisposition` and `BoxedMemberError`.
//!   Decision: widens `params.disposition` and wraps `params.source` unchanged inside `PublishStageErrorCause::MemberSource` with `Vec::new()` single-use inputs and zero run-time checks (`XA-04`).
//!   Dependency: `PublishStagePostEffectDisposition::to_disposition`.
//!   Outcome: returns uniquely owned, thread-safe `PublishStageError` with zero single-use inputs.
//!
//! Branches (`PublishStageError::try_new`):
//! - `BRANCH-ERROR-TRY-NEW-INCOMPATIBLE-DISPOSITION`: Condition: `params.cause` is `PublishStageErrorCause::Refusal(detail)` and `!detail.admits_disposition(params.disposition)`.
//!   Decision: refuses incompatible `(disposition, detail)` pairing before constructing `PublishStageError` and preserves `params.unconsumed_single_use_inputs` by move (`PC-01` to `PC-03`, `CR-05`, `LC-03`, `LI-01`).
//!   Dependency: `PublishStageRefusalDetail::admits_disposition`, `PublishStageRefusalDetail::kind`, and `PublishStageErrorBuildError::from_parts`.
//!   Outcome: returns `Err(PublishStageErrorBuildError)` holding `IncompatibleDispositionForRefusalDetail { disposition: params.disposition, detail_kind: detail.kind() }`, moved `params.unconsumed_single_use_inputs`, and `returned_source: None`.
//! - `BRANCH-ERROR-TRY-NEW-SINGLE-USE-FORBIDDEN`: Condition: disposition admission passes, `!params.unconsumed_single_use_inputs.is_empty()`, and either `matches!(params.cause, PublishStageErrorCause::Refusal(PublishStageRefusalDetail::ReplayedFailure { .. } | PublishStageRefusalDetail::AlreadyClaimedSingleUseOutput))` or `!params.disposition.permits_single_use_recovery()`.
//!   Decision: enforces that `ReplayedFailure`, `AlreadyClaimedSingleUseOutput`, `SettledPostEffectFailure`, and `AmbiguousInFlightFailure` never carry single-use inputs (having returned them on initial refusal or held them in durable store custody), returning moved `params.unconsumed_single_use_inputs` and any `Some(source)` unchanged inside `PublishStageErrorBuildError`.
//!   Dependency: `PublishStageDisposition::permits_single_use_recovery`, `PublishStageRefusalDetail::kind`, and `PublishStageErrorBuildError::from_parts`.
//!   Outcome: returns `Err(PublishStageErrorBuildError)` holding `SingleUseInputsForbiddenForDispositionOrDetail { disposition: params.disposition, detail_kind }` (`Some(detail.kind())` on `Refusal`, `None` on `MemberSource`), moved `params.unconsumed_single_use_inputs`, and `returned_source` (`None` on `Refusal`, `Some(source)` on `MemberSource`).
//! - `BRANCH-ERROR-TRY-NEW-VALID-REFUSAL`: Condition: `params.cause` is `PublishStageErrorCause::Refusal(detail)`, `detail.admits_disposition(params.disposition)` holds, and single-use inputs are empty whenever forbidden.
//!   Decision: constructs uniquely owned, thread-safe, move-only `PublishStageError` carrying `detail`, `params.operation`, `params.failed_capability`, `params.recovery_action`, and all moved `params.unconsumed_single_use_inputs` in caller encounter order (`PC-01` to `PC-03`, `CR-05`, `LC-03`, `LI-01`, `XA-04`).
//!   Dependency: none.
//!   Outcome: returns `Ok(PublishStageError)`.
//! - `BRANCH-ERROR-TRY-NEW-VALID-MEMBER-SOURCE`: Condition: `params.cause` is `PublishStageErrorCause::MemberSource(source)` and single-use inputs are empty whenever `!params.disposition.permits_single_use_recovery()`.
//!   Decision: wraps `source` unchanged as a uniquely owned opaque `BoxedMemberError` alongside `params.disposition`, `params.operation`, `params.failed_capability`, `params.recovery_action`, and all moved `params.unconsumed_single_use_inputs` in caller encounter order (`XA-04`, `CR-05`, `PC-01` to `PC-03`).
//!   Dependency: none.
//!   Outcome: returns `Ok(PublishStageError)`.
//!
//! Branches (`PublishStageError` cause inspection, `downcast_member_source`, and `std::error::Error::source`):
//! - `BRANCH-ERROR-INSPECT-REFUSAL-CAUSE`: Condition: `PublishStageError` carries a family-level `PublishStageRefusalDetail`.
//!   Decision: exposes the refusal detail by reference and reports absence of any opaque member source across `refusal_detail`, `has_member_source`, `member_source`, `downcast_member_source::<E>`, and `std::error::Error::source`.
//!   Dependency: none.
//!   Outcome: `refusal_detail()` returns `Some(&PublishStageRefusalDetail)`, `has_member_source()` returns `false`, and `member_source()`, `downcast_member_source::<E>()`, and `Error::source()` each return `None`.
//! - `BRANCH-ERROR-INSPECT-MEMBER-SOURCE-MATCH`: Condition: `PublishStageError` carries an opaque member source whose concrete type equals `E`.
//!   Decision: exposes the opaque source by reference and recovers `&E` via `std::error::Error::downcast_ref::<E>` without altering or cloning the source.
//!   Dependency: `std::error::Error::downcast_ref`.
//!   Outcome: `refusal_detail()` returns `None`, `has_member_source()` returns `true`, `member_source()` and `Error::source()` return `Some(source.as_ref())`, and `downcast_member_source::<E>()` returns `Some(&E)`.
//! - `BRANCH-ERROR-INSPECT-MEMBER-SOURCE-MISMATCH`: Condition: `PublishStageError` carries an opaque member source whose concrete type differs from `E`.
//!   Decision: `downcast_ref::<E>` fails to match while preserving opaque source exposure through `member_source()` and `Error::source()`.
//!   Dependency: `std::error::Error::downcast_ref`.
//!   Outcome: `downcast_member_source::<E>()` returns `None` while `has_member_source()` returns `true` and `member_source()` and `Error::source()` return `Some(source.as_ref())`.
//!
//! Branches (`PublishStageError` single-use inspection and move recovery: `unconsumed_single_use_input_forms`, `unconsumed_single_use_input_count`, and `into_unconsumed_single_use_inputs`):
//! - `BRANCH-SINGLE-USE-RECOVERY-NON-EMPTY`: Condition: `PublishStageError` was constructed on `ValueRefusal` or `PreEffectFailure` with one or more `PublishStageSingleUseInput` values.
//!   Decision: borrows each carried input's `PublishStageSingleUseInputForm` without copying or exposing secret or single-use payload bytes and moves the exact ordered `Vec<PublishStageSingleUseInput>` out on `into_unconsumed_single_use_inputs(self)` (`PC-01` to `PC-03`, `CR-05`).
//!   Dependency: `PublishStageSingleUseInput::input_form`.
//!   Outcome: `unconsumed_single_use_input_forms()` returns the ordered `Vec<PublishStageSingleUseInputForm>`, `unconsumed_single_use_input_count()` returns the input count, and `into_unconsumed_single_use_inputs(self)` returns the exact unconsumed `Vec<PublishStageSingleUseInput>` by move.
//! - `BRANCH-SINGLE-USE-RECOVERY-EMPTY`: Condition: `PublishStageError` carries zero unconsumed single-use inputs (including `ReplayedFailure`, `AlreadyClaimedSingleUseOutput`, `SettledPostEffectFailure`, and `AmbiguousInFlightFailure`).
//!   Decision: reports zero carried single-use inputs and yields an empty vector on extraction.
//!   Dependency: none.
//!   Outcome: `unconsumed_single_use_input_forms()` returns `Vec::new()`, `unconsumed_single_use_input_count()` returns `0`, and `into_unconsumed_single_use_inputs(self)` returns `Vec::new()`.
//!
//! Branches (`PublishStageError` and `PublishStageErrorCause` outer equality, secret-free `Debug`/`Display`, and `PublishStageErrorBuildError` recovery and outer equality):
//! - `BRANCH-ERROR-OUTER-EQUALITY-REFUSAL`: Condition: two `PublishStageError` values are compared via `PartialEq::eq` where at least one carries a `PublishStageRefusalDetail`.
//!   Decision: compares `disposition`, `operation`, `failed_capability`, `recovery_action`, `PublishStageRefusalDetail` equality, and pairwise ordered `PublishStageSingleUseInputForm` equality across carried single-use inputs (always `false` when one holds `Refusal` and the other holds `MemberSource`).
//!   Dependency: `PartialEq::eq` and `PublishStageSingleUseInput::input_form`.
//!   Outcome: returns `true` iff every compared outer field, refusal detail, and ordered single-use input form matches.
//! - `BRANCH-ERROR-OUTER-EQUALITY-MEMBER-SOURCE`: Condition: two `PublishStageError` values carrying opaque member sources are compared via `PartialEq::eq`.
//!   Decision: compares `disposition`, `operation`, `failed_capability`, `recovery_action`, and pairwise ordered `PublishStageSingleUseInputForm` equality across carried single-use inputs while ignoring opaque member-source identity.
//!   Dependency: `PartialEq::eq` and `PublishStageSingleUseInput::input_form`.
//!   Outcome: returns `true` iff every outer field and ordered single-use input form matches.
//! - `BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE`: Condition: `PublishStageError`, `PublishStageRefusalDetail`, `PublishStagePreEffectRefusalDetail`, `PublishStageSettledRefusalDetail`, `PublishStageErrorCause`, `PublishStageSingleUseInput`, `PublishStageErrorConstructorParams`, `PreEffectRefusalErrorParams`, `SettledRefusalErrorParams`, `AmbiguousLiveLeaseConflictErrorParams`, `PreEffectMemberErrorParams`, `PostEffectMemberErrorParams`, `PublishStageErrorValidationError`, `PublishStageErrorBuildErrorParts`, or `PublishStageErrorBuildError` is formatted via `std::fmt::Debug` or `std::fmt::Display`.
//!   Decision: renders concrete-independent `disposition.name()`, `operation.name()`, `failed_capability.name()`, `recovery_action.name()`, `recovery_action.guidance_message()`, cause metadata, and form-descriptor-only summaries for any carried single-use inputs, never reading or formatting raw secret bytes and never suggesting insecure bypasses (`XA-04`, `PC-01` to `PC-03`, `CR-05`, `LC-03`, `LI-01`).
//!   Dependency: `PublishStageDisposition::name`, `PublishStageOperationKind::name`, `PublishStageFailedCapability::name`, `PublishStageRecoveryAction::name`, `PublishStageRecoveryAction::guidance_message`, `PublishStageSingleUseInput::input_form`, and `std::fmt::Formatter`.
//!   Outcome: writes secret-free concrete-independent diagnostic text and returns `std::fmt::Result`.
//! - `BRANCH-BUILD-ERROR-RECOVERY`: Condition: `PublishStageErrorBuildError` is constructed via `from_parts`, inspected via `reason`, `unconsumed_single_use_input_forms`, `has_returned_source`, `downcast_returned_source::<E>`, `std::error::Error::source`, or consumed via `into_unconsumed_single_use_inputs` or `into_parts`.
//!   Decision: maps `PublishStageErrorBuildErrorParts` directly into private fields with zero run-time checks, exposes `reason` by reference and via `Error::source()`, downcasts any returned opaque source by reference without altering it, and returns moved `unconsumed_single_use_inputs` (and optional `returned_source`) intact (`CR-05`, `PC-01` to `PC-03`).
//!   Dependency: `PublishStageSingleUseInput::input_form` and `std::error::Error::downcast_ref`.
//!   Outcome: preserves validation reason, opaque source recovery, and unconsumed single-use inputs by move across every construction refusal.
//! - `BRANCH-BUILD-ERROR-OUTER-EQUALITY`: Condition: two `PublishStageErrorBuildError` values are compared via `PartialEq::eq`.
//!   Decision: compares `reason`, `has_returned_source()`, and pairwise ordered `PublishStageSingleUseInputForm` equality across carried `unconsumed_single_use_inputs` while ignoring opaque `returned_source` identity.
//!   Dependency: `PartialEq::eq` and `PublishStageSingleUseInput::input_form`.
//!   Outcome: returns `true` iff `reason`, `has_returned_source()`, and ordered single-use input forms match.

mod error_fmt;
mod family_error;
mod identifiers;
mod interface;
mod interface_error;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod single_use_and_refusal;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_error_construction;
#[cfg(test)]
mod test_error_formatting;
#[cfg(test)]
mod test_error_inspection_and_recovery;
#[cfg(test)]
mod test_error_validation;
#[cfg(test)]
mod test_narrowed_refusal;
#[cfg(test)]
mod test_single_use_and_refusal;

pub use self::interface::{
    AmbiguousLiveLeaseConflictErrorParams, BoxedMemberError, ClaimVoucherRejectionReason,
    ClaimVoucherRejectionReasonAdmissionReturn, ContentTermsRejectionReason,
    ContentTermsRejectionReasonAdmissionReturn, DynErrorSourceRef, DynSendSyncErrorRef,
    KeyHierarchyRejectionReason, KeyHierarchyRejectionReasonAdmissionReturn,
    PostEffectMemberErrorParams, PreEffectMemberErrorParams, PreEffectRefusalErrorParams,
    PublishStageDisposition, PublishStageDispositionAdmissionReturn, PublishStageError,
    PublishStageErrorBuildError, PublishStageErrorBuildErrorParts, PublishStageErrorBuildReturn,
    PublishStageErrorCause, PublishStageErrorConstructorParams, PublishStageErrorDomain,
    PublishStageErrorDomainAdmissionReturn, PublishStageErrorValidationError,
    PublishStageFailedCapability, PublishStageFailedCapabilityAdmissionReturn,
    PublishStagePostEffectDisposition, PublishStagePreEffectDisposition,
    PublishStagePreEffectRefusalDetail, PublishStageRecoveryAction,
    PublishStageRecoveryActionAdmissionReturn, PublishStageRefusalDetail,
    PublishStageRefusalDetailKind, PublishStageRefusalDetailKindAdmissionReturn,
    PublishStageSettledOrValueDisposition, PublishStageSettledRefusalDetail,
    PublishStageSingleUseInput, PublishStageSingleUseInputForm, PublishStageSingleUseInputKind,
    PublishStageSingleUseInputKindAdmissionReturn, SettledRefusalErrorParams,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    AmbiguousLiveLeaseConflictErrorParamsOverrides, PostEffectMemberErrorParamsOverrides,
    PreEffectMemberErrorParamsOverrides, PreEffectRefusalErrorParamsOverrides,
    PublishStageErrorBuildErrorOverrides, PublishStageErrorBuildErrorPartsOverrides,
    PublishStageErrorConstructorParamsOverrides, SettledRefusalErrorParamsOverrides,
    build_ambiguous_live_lease_conflict_error_params, build_post_effect_member_error_params,
    build_pre_effect_member_error_params, build_pre_effect_refusal_error_params,
    build_publish_stage_error_build_error, build_publish_stage_error_build_error_parts,
    build_publish_stage_error_constructor_params, build_publish_stage_member_error,
    build_publish_stage_refusal_error, build_settled_refusal_error_params,
};
