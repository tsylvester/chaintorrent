//! Static `IdentityStageMemberDeclaration`, deterministic per-operation finality and output-form provenance projections, and settings-bounded plan admission for `concrete-identity-stage` (`IdentityStageIdentifier::AccountLifecycle`).
//!
//! Cross-references:
//! - Intra-package: [`crate::settings`]
//! - Shared products: [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::intent_and_voucher_forms`], [`protocol_products::compatibility_suite`]
//! - Owning family port: [`identity_stage_port::declaration`]
//!
//! This pre-fold declaration folder sits directly above [`crate::settings`] in the in-process `concrete-identity-stage` package with zero sibling-concrete, peer-stage, OS/outside-service, or vendor-type dependencies, and measures and reports zero durations.
//! Every member declaration set, finality classification, output-form provenance bundle, and settings-policy check is computed strictly from static declarations, validated `IdentityStageSettings`, and validated `IdentityStagePlanParameters` with zero runtime payload reads.
//! Policy refusals surface through the folder's own uniquely owned, secret-free `AccountLifecycleDeclarationError` — distinct from `IdentityStageError` and `IdentityStageSettingsError` — while static declaration and output-bundle construction delegates invariant sealing to [`identity_stage_port::declaration`].
//!
//! Requirements:
//! - `IC-05`
//! - `IW-01`
//! - `IW-02`
//! - `IW-03`
//! - `IW-04`
//! - `IW-05`
//! - `IW-06`
//! - `IW-07`
//! - `EC-04`
//! - `LC-13`
//! - `X33`
//!
//! Architectural surface — static declaration constants and admitted form sets:
//! - Fixed member identity and exact set-cardinality constants for `IdentityStageIdentifier::AccountLifecycle` from [`identity_stage_port::declaration`]:
//!   - `ACCOUNT_LIFECYCLE_IDENTIFIER: IdentityStageIdentifier = IdentityStageIdentifier::AccountLifecycle` (`"account_lifecycle"`).
//!   - `ACCOUNT_LIFECYCLE_OPERATION_COUNT: usize = 11` (all `11` closed `IdentityStageOperationKind::ALL` variants: `BindIdentity`, `RegisterEnvelopeKeys`, `RotatePqKeyCommitment`, `CoordinateQ17gPairing`, `AdmitDevice`, `RescopeDevice`, `RevokeDevice`, `PurgeRevokedDeviceLocalState`, `UpgradeCustodyInPlace`, `RecoverIdentity`, `RotateAuthority`).
//!   - `ACCOUNT_LIFECYCLE_CHAIN_FORM_COUNT: usize = 2` (`SuiteChainFormsIdentifier::Evm` and `SuiteChainFormsIdentifier::ChainPq` from [`protocol_products::compatibility_suite`]) and `ACCOUNT_LIFECYCLE_INTENT_FORM_COUNT: usize = 2` (`SignedIntentFormDescriptor::EvmEip712` and `SignedIntentFormDescriptor::PqNativeMlDsa87` from [`protocol_products::intent_and_voucher_forms`]).
//!   - `ACCOUNT_LIFECYCLE_HANDSHAKE_FORM_COUNT: usize = 2` with `ACCOUNT_LIFECYCLE_ACCEPTED_HANDSHAKE_FORMS: [HandshakeKeyCommitmentFormDescriptor; 2] = [HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake, HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake]` from [`protocol_products::key_commitment`] (excluding `AnySchemeSigner` so non-handshake chain/ingest signers are never admitted for `IW-03` identity binding).
//!   - `ACCOUNT_LIFECYCLE_PQ_COMMITMENT_FORM_COUNT: usize = 2` (`InitialMlDsa87Anchor`, `RotationGuardedMlDsa87`) and `ACCOUNT_LIFECYCLE_DID_ANCHOR_FORM_COUNT: usize = 3` (`OnChainJcsDigest`, `W3cCidRfc9964AkpProfile`, `W3cCidMultikeyDocument`) from [`protocol_products::key_commitment`].
//!   - `ACCOUNT_LIFECYCLE_RECIPIENT_ENVELOPE_FORM_COUNT: usize = 5` with `ACCOUNT_LIFECYCLE_ACCEPTED_RECIPIENT_PUBLIC_KEY_FORMS: [EnvelopePublicKeyFormDescriptor; 5]` (`ModuleLweCat5Recipient`, `ElGamalBls12_381Recipient`, `ElGamalBn254Recipient`, `AlternativeDDualRecipient`, `ModuleLweCat3Recipient`) and `ACCOUNT_LIFECYCLE_ACCEPTED_RECIPIENT_POP_FORMS: [PopStatementFormDescriptor; 5]` (`MlweCat5T1ShortKeyPop`, `SchnorrBls12_381Pop`, `SchnorrBn254Pop`, `AlternativeDDualPop`, `MlweCat3T1ShortKeyPop`) from [`protocol_products::envelope_and_pop_forms`], aligned with `CredentialForm` and `O(1)` sidecar parameter sets across [`protocol_products::credential_forms`] and [`protocol_products::capsule_and_key_forms`] while strictly excluding `Q17g` pairwise algebras from recipient delivery slots.
//!   - `ACCOUNT_LIFECYCLE_PAIRWISE_ENVELOPE_FORM_COUNT: usize = 2` with `ACCOUNT_LIFECYCLE_ACCEPTED_PAIRWISE_PUBLIC_KEY_FORMS: [EnvelopePublicKeyFormDescriptor; 2]` (`MlKem1024PairwiseEphemeral`, `MlKem1024P384PairwiseEphemeral`), `ACCOUNT_LIFECYCLE_ACCEPTED_PAIRWISE_POP_FORMS: [PopStatementFormDescriptor; 2]` (`MlKem1024PairwiseDeviceBinding`, `MlKem1024P384PairwiseDeviceBinding`), and `ACCOUNT_LIFECYCLE_ACCEPTED_PAIRWISE_WRAP_COINS_FORMS: [WrapCoinsFormDescriptor; 2]` (`MlKem1024PairwiseSecretSync`, `MlKem1024P384PairwiseSecretSync`) from [`protocol_products::envelope_and_pop_forms`], strictly excluding recipient delivery algebras from `Q17g` reader-pairing slots (`IW-05`, `X33`).
//!   - `ACCOUNT_LIFECYCLE_SIGNING_ORIGIN_COUNT: usize = 3` (`LocalCustodyKey`, `ExternalWalletEip1193`, `ExternalWalletWalletConnect`; `IW-07`), `ACCOUNT_LIFECYCLE_DEVICE_ROLE_COUNT: usize = 2` (`Root`, `Reader`; `IW-05`, `LC-13`), `ACCOUNT_LIFECYCLE_CUSTODY_CAPABILITY_COUNT: usize = 11` (all `IdentityCustodyCapability::ALL` covering `IW-02` custody capabilities and `SecretMaterialKind` custody separation from [`boundary_wrappers::secret_wrapper`]), and `ACCOUNT_LIFECYCLE_SUBMISSION_MODE_COUNT: usize = 3` (`PaymasterSponsored`, `RelayerSubmitted`, `SelfFunded`; `LC-13`).
//!   - `ACCOUNT_LIFECYCLE_INNER_FAMILY_COUNT: usize = 8` (all `IdentityStageInnerFamilySelection::ALL`: `Custody`, `PairingStage`, `Wallet`, `Identity`, `Chain`, `Submission`, `IdempotencyStore`, `AtRestCipher`) and `ACCOUNT_LIFECYCLE_CROSS_SLOT_RELATION_COUNT: usize = 8` (all `IdentityStageCrossSlotRelation::ALL`: `PrincipalMatchesChainForms`, `SignedIntentMatchesChainAndAction`, `EnvelopeKeyDisjointFromWalletKey`, `PopMatchesEnvelopePublicKeyAndPrincipal`, `PqRotationSignedByExistingMlDsa87Anchor`, `PairwiseWrapCoinsMatchPairwiseEnvelopeForm`, `AuthorityRotationPreservesParameterSetAndAssetBinding`, `RevokedDevicePurgeMatchesStateViewDevice`).
//!
//! Architectural surface — declaration constructors, settings-bounded plan admission, types, and test builders:
//! - Static finality classifier:
//!   - `pub const fn account_lifecycle_side_effect_for_operation(operation: IdentityStageOperationKind) -> IdentityStageSideEffectDeclaration`: assigns mandatory `IdentityStageFinalityDeclaration::Compensable(CompensableRefusalProfile::RefusesAfterOwnEffect)` with `IdentityStageCrashRepetitionBehavior::DeduplicatedByServiceIdentity` to `UpgradeCustodyInPlace` (`IW-02`, `IW-04`, requiring finalizer retirement and rollback compensation when post-write verification fails), and assigns `IdentityStageFinalityDeclaration::Resumable { can_refuse_after_admission: true }` with `IdentityStageCrashRepetitionBehavior::DeduplicatedByServiceIdentity` to the remaining `10` operations (resumed by `ExecutionStageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`] and deduplicated by explicit nonce, presence confirmation via [`boundary_wrappers::single_use_wrapper`], or custody checkpoint).
//! - Static member declaration and output-form provenance builders:
//!   - `AccountLifecycleMemberDeclarationReturn = Result<IdentityStageMemberDeclaration, IdentityStageDeclarationError>` and `pub fn account_lifecycle_member_declaration() -> AccountLifecycleMemberDeclarationReturn` assembling the complete `IdentityStageMemberDeclarationConstructorParams` from the declared constants and `account_lifecycle_side_effect_for_operation` and sealing via `IdentityStageMemberDeclaration::try_new`.
//!   - `AccountLifecycleOutputFormBundleReturn = Result<IdentityStageOutputFormBundle, IdentityStageDeclarationError>` and `pub fn account_lifecycle_output_form_bundle(plan_params: &IdentityStagePlanParameters) -> AccountLifecycleOutputFormBundleReturn` computing the deterministic `IdentityStageOutputFormBundle` (operation kind, `IdentityStageOutputFormDescriptor`, `PrincipalIdFormDescriptor` from [`protocol_products::deployment_identity`], and exact non-empty `IdentityStageFieldInheritance` provenance links) strictly from `plan_params` without reading runtime payloads (`IC-05`, `IW-06`).
//! - Settings-bounded plan admission (bridging validated `IdentityStageSettings` from [`crate::settings`] with validated `IdentityStagePlanParameters` from [`identity_stage_port::declaration`]):
//!   - `AccountLifecyclePlanAdmissionParams<'a> { pub settings: &'a IdentityStageSettings, pub plan_params: &'a IdentityStagePlanParameters }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, zero production `Default`).
//!   - `AccountLifecycleAdmittedPlan { pub operation_kind: IdentityStageOperationKind, pub side_effect_declaration: IdentityStageSideEffectDeclaration }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, zero production `Default`).
//!   - `AccountLifecyclePlanAdmissionReturn = Result<AccountLifecycleAdmittedPlan, AccountLifecycleDeclarationError>` and `pub fn admit_plan_parameters_for_settings(params: AccountLifecyclePlanAdmissionParams<'_>) -> AccountLifecyclePlanAdmissionReturn` enforcing `EC-04` revocation-view age and minimum settlement-tier bounds and `IW-02` custody-adapter target version window bounds ahead of stage execution.
//! - Secret-free, uniquely owned, thread-safe policy refusal `AccountLifecycleDeclarationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, `source(&self)` returning `None` across all leaf variants):
//!   - `RevocationViewAgeExceedsSettingsCeiling { requested_seconds: u32, settings_max_seconds: u32 }`
//!   - `RevocationTierBelowSettingsMinimum { requested_tier: SettlementTierIdentifier, settings_minimum_tier: SettlementTierIdentifier }`
//!   - `CustodyUpgradeTargetOutOfSettingsWindow { target_version: u32, min_version: u32, max_target_version: u32 }`
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `<Type>Overrides` and `build_<type>` builders for `AccountLifecyclePlanAdmissionParams` (`AccountLifecyclePlanAdmissionParamsOverrides` and `build_account_lifecycle_plan_admission_params` taking handed `&'a IdentityStageSettings` and `&'a IdentityStagePlanParameters` ahead of `overrides`) and `AccountLifecycleAdmittedPlan` (`AccountLifecycleAdmittedPlanOverrides` and `build_account_lifecycle_admitted_plan`), reusing upstream builders from [`crate::settings`] and [`identity_stage_port::declaration`].
//!
//! Branches (`account_lifecycle_side_effect_for_operation`):
//! - `BRANCH-SIDE-EFFECT-UPGRADE-CUSTODY-COMPENSABLE`: Condition: `operation == IdentityStageOperationKind::UpgradeCustodyInPlace`.
//!   Decision: exhaustive `match` assigns mandatory `IdentityStageFinalityDeclaration::Compensable(CompensableRefusalProfile::RefusesAfterOwnEffect)` with `IdentityStageCrashRepetitionBehavior::DeduplicatedByServiceIdentity` so `IW-02`/`IW-04` in-place custody upgrades always require finalizer retirement and rollback compensation.
//!   Dependency: none.
//!   Outcome: returns `IdentityStageSideEffectDeclaration::Irreversible(IdentityStageIrreversibleEffectDeclaration { finality: IdentityStageFinalityDeclaration::Compensable(CompensableRefusalProfile::RefusesAfterOwnEffect), crash_repetition: IdentityStageCrashRepetitionBehavior::DeduplicatedByServiceIdentity })`.
//! - `BRANCH-SIDE-EFFECT-RESUMABLE-OPERATIONS`: Condition: `operation` is any of the remaining `10` closed `IdentityStageOperationKind` variants (`BindIdentity`, `RegisterEnvelopeKeys`, `RotatePqKeyCommitment`, `CoordinateQ17gPairing`, `AdmitDevice`, `RescopeDevice`, `RevokeDevice`, `PurgeRevokedDeviceLocalState`, `RecoverIdentity`, or `RotateAuthority`).
//!   Decision: exhaustive `match` assigns `IdentityStageFinalityDeclaration::Resumable { can_refuse_after_admission: true }` with `IdentityStageCrashRepetitionBehavior::DeduplicatedByServiceIdentity` so interrupted executions resume by `ExecutionStageIdempotencyKey` and deduplicate via explicit nonce or custody identity (`IW-01`, `IW-03`, `IW-05`, `IW-06`, `IW-07`, `EC-04`, `LC-13`, `X33`).
//!   Dependency: none.
//!   Outcome: returns `IdentityStageSideEffectDeclaration::Irreversible(IdentityStageIrreversibleEffectDeclaration { finality: IdentityStageFinalityDeclaration::Resumable { can_refuse_after_admission: true }, crash_repetition: IdentityStageCrashRepetitionBehavior::DeduplicatedByServiceIdentity })`.
//!
//! Branches (`account_lifecycle_member_declaration`):
//! - `BRANCH-ACCOUNT-LIFECYCLE-DECLARATION-CONSTRUCT`: Condition: `account_lifecycle_member_declaration()` is invoked to assemble the static pre-fold member declaration for `IdentityStageIdentifier::AccountLifecycle`.
//!   Decision: populates all `17` non-empty `BTreeSet` fields (`11` operations, `2` chain forms, `2` intent forms, `2` handshake forms excluding `AnySchemeSigner`, `2` PQ commitment forms, `3` DID anchor forms, `5` recipient envelope public-key forms, `5` recipient PoP forms, `2` `Q17g` pairwise public-key forms, `2` `Q17g` pairwise PoP forms, `2` `Q17g` pairwise wrap-coins forms, `3` signing origins, `2` device roles, `11` custody capabilities, `3` submission modes, `8` inner family selections, `8` cross-slot relations) and maps every admitted operation via `account_lifecycle_side_effect_for_operation` into `operation_side_effects`, then seals the declaration via `IdentityStageMemberDeclaration::try_new`.
//!   Dependency: `account_lifecycle_side_effect_for_operation` and `IdentityStageMemberDeclaration::try_new` from [`identity_stage_port::declaration`].
//!   Outcome: returns `Ok(IdentityStageMemberDeclaration)` bound to `IdentityStageIdentifier::AccountLifecycle`.
//!
//! Branches (`account_lifecycle_output_form_bundle`):
//! - `BRANCH-OUTPUT-BUNDLE-BIND-IDENTITY`: Condition: `plan_params.operation_kind() == IdentityStageOperationKind::BindIdentity`.
//!   Decision: pairs `IdentityStageOutputFormDescriptor::BoundIdentity` and `plan_params.expected_principal_form()` with provenance links `{(PrincipalForm, Principal), (HandshakeKeyCommitmentForm, HandshakeKeyCommitment), (PqKeyCommitmentForm, PqKeyCommitment), (DidDocumentAnchorForm, DidDocumentAnchor)}` and seals via `IdentityStageOutputFormBundle::try_new` (`IW-01`, `IW-03`, `IC-05`).
//!   Dependency: `IdentityStagePlanParameters::operation_kind`, `IdentityStagePlanParameters::expected_principal_form`, `IdentityStageOutputFormDescriptor::from_operation_kind`, and `IdentityStageOutputFormBundle::try_new`.
//!   Outcome: returns `Ok(IdentityStageOutputFormBundle)` for `BindIdentity`.
//! - `BRANCH-OUTPUT-BUNDLE-REGISTER-ENVELOPE-KEYS`: Condition: `plan_params.operation_kind() == IdentityStageOperationKind::RegisterEnvelopeKeys`.
//!   Decision: pairs `RegisteredEnvelopeKeys` and `plan_params.expected_principal_form()` with provenance links `{(PrincipalForm, Principal), (EnvelopePublicKeyForm, EnvelopePublicKey)}` and seals via `IdentityStageOutputFormBundle::try_new` (`IW-01`, `IW-03`, `IC-05`).
//!   Dependency: `IdentityStagePlanParameters::operation_kind`, `IdentityStagePlanParameters::expected_principal_form`, `IdentityStageOutputFormDescriptor::from_operation_kind`, and `IdentityStageOutputFormBundle::try_new`.
//!   Outcome: returns `Ok(IdentityStageOutputFormBundle)` for `RegisterEnvelopeKeys`.
//! - `BRANCH-OUTPUT-BUNDLE-RECOVER-IDENTITY`: Condition: `plan_params.operation_kind() == IdentityStageOperationKind::RecoverIdentity`.
//!   Decision: pairs `RecoveredIdentity` and `plan_params.expected_principal_form()` with provenance links `{(PrincipalForm, Principal), (PqKeyCommitmentForm, PqKeyCommitment), (EnvelopePublicKeyForm, EnvelopePublicKey)}` and seals via `IdentityStageOutputFormBundle::try_new` (`IW-04`, `IW-05`, `IC-05`).
//!   Dependency: `IdentityStagePlanParameters::operation_kind`, `IdentityStagePlanParameters::expected_principal_form`, `IdentityStageOutputFormDescriptor::from_operation_kind`, and `IdentityStageOutputFormBundle::try_new`.
//!   Outcome: returns `Ok(IdentityStageOutputFormBundle)` for `RecoverIdentity`.
//! - `BRANCH-OUTPUT-BUNDLE-ROTATE-PQ-COMMITMENT`: Condition: `plan_params.operation_kind() == IdentityStageOperationKind::RotatePqKeyCommitment`.
//!   Decision: pairs `RotatedPqKeyCommitment` and `plan_params.expected_principal_form()` with provenance links `{(PrincipalForm, Principal), (PqKeyCommitmentForm, PqKeyCommitment)}` and seals via `IdentityStageOutputFormBundle::try_new` (`X33`).
//!   Dependency: `IdentityStagePlanParameters::operation_kind`, `IdentityStagePlanParameters::expected_principal_form`, `IdentityStageOutputFormDescriptor::from_operation_kind`, and `IdentityStageOutputFormBundle::try_new`.
//!   Outcome: returns `Ok(IdentityStageOutputFormBundle)` for `RotatePqKeyCommitment`.
//! - `BRANCH-OUTPUT-BUNDLE-COORDINATE-Q17G-PAIRING`: Condition: `plan_params.operation_kind() == IdentityStageOperationKind::CoordinateQ17gPairing`.
//!   Decision: pairs `PairedReaderEnvelopeSync` and `plan_params.expected_principal_form()` with provenance links `{(PrincipalForm, Principal), (PairwiseSyncEnvelopeForm, EnvelopePublicKey), (PairwiseSyncEnvelopeForm, RecipientEnvelopeSecret), (PairwiseSyncEnvelopeForm, PairwiseWrapCoins)}` and seals via `IdentityStageOutputFormBundle::try_new` (`IC-05`, `IW-04`, `IW-05`, `X33`).
//!   Dependency: `IdentityStagePlanParameters::operation_kind`, `IdentityStagePlanParameters::expected_principal_form`, `IdentityStageOutputFormDescriptor::from_operation_kind`, and `IdentityStageOutputFormBundle::try_new`.
//!   Outcome: returns `Ok(IdentityStageOutputFormBundle)` for `CoordinateQ17gPairing`.
//! - `BRANCH-OUTPUT-BUNDLE-DEVICE-MUTATIONS`: Condition: `plan_params.operation_kind()` is `AdmitDevice`, `RescopeDevice`, or `RevokeDevice`.
//!   Decision: pairs `AdmittedDevice`, `RescopedDevice`, or `RevokedDevice` and `plan_params.expected_principal_form()` with provenance links `{(PrincipalForm, Principal), (DeviceKeyCommitmentForm, DeviceKeyCommitment)}` and seals via `IdentityStageOutputFormBundle::try_new` (`IW-05`, `LC-13`, `X33`).
//!   Dependency: `IdentityStagePlanParameters::operation_kind`, `IdentityStagePlanParameters::expected_principal_form`, `IdentityStageOutputFormDescriptor::from_operation_kind`, and `IdentityStageOutputFormBundle::try_new`.
//!   Outcome: returns `Ok(IdentityStageOutputFormBundle)` for `AdmitDevice`, `RescopeDevice`, or `RevokeDevice`.
//! - `BRANCH-OUTPUT-BUNDLE-PURGE-REVOKED-DEVICE`: Condition: `plan_params.operation_kind() == IdentityStageOperationKind::PurgeRevokedDeviceLocalState`.
//!   Decision: pairs `PurgedRevokedDevice` and `plan_params.expected_principal_form()` with provenance links `{(PrincipalForm, Principal), (DeviceKeyCommitmentForm, DeviceKeyCommitment), (PurgedLocalStateForm, RevocationStateView)}` and seals via `IdentityStageOutputFormBundle::try_new` (`IC-05`, `EC-04`, `IW-04`, `IW-05`).
//!   Dependency: `IdentityStagePlanParameters::operation_kind`, `IdentityStagePlanParameters::expected_principal_form`, `IdentityStageOutputFormDescriptor::from_operation_kind`, and `IdentityStageOutputFormBundle::try_new`.
//!   Outcome: returns `Ok(IdentityStageOutputFormBundle)` for `PurgeRevokedDeviceLocalState`.
//! - `BRANCH-OUTPUT-BUNDLE-UPGRADE-CUSTODY`: Condition: `plan_params.operation_kind() == IdentityStageOperationKind::UpgradeCustodyInPlace`.
//!   Decision: pairs `UpgradedCustody` and `plan_params.expected_principal_form()` with provenance links `{(PrincipalForm, Principal), (CustodyUpgradeReceiptForm, CustodySecret)}` and seals via `IdentityStageOutputFormBundle::try_new` (`IW-02`, `IW-04`).
//!   Dependency: `IdentityStagePlanParameters::operation_kind`, `IdentityStagePlanParameters::expected_principal_form`, `IdentityStageOutputFormDescriptor::from_operation_kind`, and `IdentityStageOutputFormBundle::try_new`.
//!   Outcome: returns `Ok(IdentityStageOutputFormBundle)` for `UpgradeCustodyInPlace`.
//! - `BRANCH-OUTPUT-BUNDLE-ROTATE-AUTHORITY`: Condition: `plan_params.operation_kind() == IdentityStageOperationKind::RotateAuthority`.
//!   Decision: pairs `RotatedAuthority` and `plan_params.expected_principal_form()` with provenance links `{(PrincipalForm, SuccessorPrincipal), (PqKeyCommitmentForm, PqKeyCommitment), (PreservedParameterSetForm, PreservedParameterSet), (PreservedSuiteForm, PreservedSuite), (PreservedDeploymentForm, PreservedDeployment)}` and seals via `IdentityStageOutputFormBundle::try_new` (`IW-06`, `IC-05`).
//!   Dependency: `IdentityStagePlanParameters::operation_kind`, `IdentityStagePlanParameters::expected_principal_form`, `IdentityStageOutputFormDescriptor::from_operation_kind`, and `IdentityStageOutputFormBundle::try_new`.
//!   Outcome: returns `Ok(IdentityStageOutputFormBundle)` for `RotateAuthority`.
//!
//! Branches (`admit_plan_parameters_for_settings`):
//! - `BRANCH-ADMIT-PLAN-PURGE-VIEW-AGE-EXCEEDS-SETTINGS`: Condition: `params.plan_params.operation_params()` is `IdentityStageOperationPlanParams::PurgeRevokedDeviceLocalState(purge)` and `purge.max_view_age_seconds > params.settings.max_revocation_view_age_seconds()`.
//!   Decision: refuses a revoked-device purge plan whose freshness window exceeds the configured `EC-04` settings ceiling ahead of tier evaluation.
//!   Dependency: `IdentityStagePlanParameters::operation_params` and `IdentityStageSettings::max_revocation_view_age_seconds`.
//!   Outcome: returns `Err(AccountLifecycleDeclarationError::RevocationViewAgeExceedsSettingsCeiling { requested_seconds: purge.max_view_age_seconds, settings_max_seconds: params.settings.max_revocation_view_age_seconds() })`.
//! - `BRANCH-ADMIT-PLAN-PURGE-TIER-BELOW-SETTINGS`: Condition: `params.plan_params.operation_params()` is `IdentityStageOperationPlanParams::PurgeRevokedDeviceLocalState(purge)`, `purge.max_view_age_seconds <= params.settings.max_revocation_view_age_seconds()`, and `!purge.minimum_revocation_tier.satisfies_minimum(params.settings.minimum_revocation_tier())`.
//!   Decision: refuses a revoked-device purge plan whose minimum settlement tier falls below the configured `EC-04` settings floor.
//!   Dependency: `IdentityStageSettings::minimum_revocation_tier` and `SettlementTierIdentifier::satisfies_minimum` from [`protocol_products::deployment_identity`].
//!   Outcome: returns `Err(AccountLifecycleDeclarationError::RevocationTierBelowSettingsMinimum { requested_tier: purge.minimum_revocation_tier, settings_minimum_tier: params.settings.minimum_revocation_tier() })`.
//! - `BRANCH-ADMIT-PLAN-CUSTODY-UPGRADE-TARGET-OUT-OF-WINDOW`: Condition: `params.plan_params.operation_params()` is `IdentityStageOperationPlanParams::UpgradeCustodyInPlace(upgrade)` and (`upgrade.target_adapter_version <= params.settings.min_custody_adapter_version()` or `upgrade.target_adapter_version > params.settings.max_target_custody_adapter_version()`).
//!   Decision: refuses an `IW-02` in-place custody upgrade plan whose target adapter version does not advance above `min_custody_adapter_version` or exceeds `max_target_custody_adapter_version` in `params.settings`.
//!   Dependency: `IdentityStageSettings::min_custody_adapter_version` and `IdentityStageSettings::max_target_custody_adapter_version`.
//!   Outcome: returns `Err(AccountLifecycleDeclarationError::CustodyUpgradeTargetOutOfSettingsWindow { target_version: upgrade.target_adapter_version, min_version: params.settings.min_custody_adapter_version(), max_target_version: params.settings.max_target_custody_adapter_version() })`.
//! - `BRANCH-ADMIT-PLAN-VALID`: Condition: `PurgeRevokedDeviceLocalState` satisfies both `max_revocation_view_age_seconds` and `minimum_revocation_tier` settings bounds, `UpgradeCustodyInPlace` satisfies `min_custody_adapter_version < target_adapter_version <= max_target_custody_adapter_version`, or `params.plan_params.operation_params()` selects any of the remaining `9` operations (`BindIdentity`, `RegisterEnvelopeKeys`, `RotatePqKeyCommitment`, `CoordinateQ17gPairing`, `AdmitDevice`, `RescopeDevice`, `RevokeDevice`, `RecoverIdentity`, or `RotateAuthority`).
//!   Decision: binds `operation_kind = params.plan_params.operation_kind()` to its static `IdentityStageSideEffectDeclaration` via `account_lifecycle_side_effect_for_operation`.
//!   Dependency: `IdentityStagePlanParameters::operation_kind` and `account_lifecycle_side_effect_for_operation`.
//!   Outcome: returns `Ok(AccountLifecycleAdmittedPlan { operation_kind, side_effect_declaration })`.
//!
//! Branches (`AccountLifecycleDeclarationError::fmt` for `std::fmt::Display` and `AccountLifecycleDeclarationError::source` for `std::error::Error`):
//! - `BRANCH-DECLARATION-ERROR-DISPLAY-AND-SOURCE`: Condition: any variant of `AccountLifecycleDeclarationError` (`RevocationViewAgeExceedsSettingsCeiling`, `RevocationTierBelowSettingsMinimum`, or `CustodyUpgradeTargetOutOfSettingsWindow`) is formatted via `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` formats a secret-free diagnostic message from numeric bounds or `SettlementTierIdentifier::name()` alone, and `source(&self)` returns `None` for every leaf policy-refusal variant.
//!   Dependency: `SettlementTierIdentifier::name` from [`protocol_products::deployment_identity`] and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic message returning `std::fmt::Result` on `fmt`, and returns `None` on `source`.

mod declaration_impl;
mod error_fmt;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod output_bundle;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_admission;
#[cfg(test)]
mod test_output_bundles;

pub use self::declaration_impl::{
    account_lifecycle_member_declaration, account_lifecycle_side_effect_for_operation,
    admit_plan_parameters_for_settings,
};
pub use self::interface::{
    ACCOUNT_LIFECYCLE_ACCEPTED_HANDSHAKE_FORMS, ACCOUNT_LIFECYCLE_ACCEPTED_PAIRWISE_POP_FORMS,
    ACCOUNT_LIFECYCLE_ACCEPTED_PAIRWISE_PUBLIC_KEY_FORMS,
    ACCOUNT_LIFECYCLE_ACCEPTED_PAIRWISE_WRAP_COINS_FORMS,
    ACCOUNT_LIFECYCLE_ACCEPTED_RECIPIENT_POP_FORMS,
    ACCOUNT_LIFECYCLE_ACCEPTED_RECIPIENT_PUBLIC_KEY_FORMS, ACCOUNT_LIFECYCLE_CHAIN_FORM_COUNT,
    ACCOUNT_LIFECYCLE_CROSS_SLOT_RELATION_COUNT, ACCOUNT_LIFECYCLE_CUSTODY_CAPABILITY_COUNT,
    ACCOUNT_LIFECYCLE_DEVICE_ROLE_COUNT, ACCOUNT_LIFECYCLE_DID_ANCHOR_FORM_COUNT,
    ACCOUNT_LIFECYCLE_HANDSHAKE_FORM_COUNT, ACCOUNT_LIFECYCLE_IDENTIFIER,
    ACCOUNT_LIFECYCLE_INNER_FAMILY_COUNT, ACCOUNT_LIFECYCLE_INTENT_FORM_COUNT,
    ACCOUNT_LIFECYCLE_OPERATION_COUNT, ACCOUNT_LIFECYCLE_PAIRWISE_ENVELOPE_FORM_COUNT,
    ACCOUNT_LIFECYCLE_PQ_COMMITMENT_FORM_COUNT, ACCOUNT_LIFECYCLE_RECIPIENT_ENVELOPE_FORM_COUNT,
    ACCOUNT_LIFECYCLE_SIGNING_ORIGIN_COUNT, ACCOUNT_LIFECYCLE_SUBMISSION_MODE_COUNT,
    AccountLifecycleAdmittedPlan, AccountLifecycleDeclarationError,
    AccountLifecycleMemberDeclarationReturn, AccountLifecycleOutputFormBundleReturn,
    AccountLifecyclePlanAdmissionParams, AccountLifecyclePlanAdmissionReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    AccountLifecycleAdmittedPlanOverrides, AccountLifecyclePlanAdmissionParamsOverrides,
    build_account_lifecycle_admitted_plan, build_account_lifecycle_plan_admission_params,
};
pub use self::output_bundle::account_lifecycle_output_form_bundle;
