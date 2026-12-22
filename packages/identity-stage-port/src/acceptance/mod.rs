//! Identity-stage scheme, `ML-DSA-87` rotation guard (`X33`), device-role, custody-capability, and finality acceptance function over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//!
//! This family-acceptance folder owns the single pure acceptance function (`admit_identity_stage_composition`) for `identity-stage-port`, invoked both during the pre-run DAG fold over declared forms and plan parameters (`IC-05`) and on receipt by `call` or a concrete ahead of payload decoding.
//! It reads closed form descriptors, validated plan parameters, and static member declarations alone with zero runtime payload reads, zero process-boundary dependencies, zero secret exposure, and zero concrete, adapter, or vendor types, returning either the computed `IdentityStageOutputFormBundle` (with explicit input-slot provenance links) or a distinct pre-run `IdentityStageCompositionRefusal` directly with no per-function return wrapper.
//! Irreversible identity-stage operations require `IdentityStageInnerFamilySelection::IdempotencyStore` (enforcing lease-fenced store custody), explicit crash-repetition admission when `MayRepeatAfterCrash` is declared, and `Compensable` finality on in-place custody upgrades (`IW-02`, `IW-04`).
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
//! Architectural surface — acceptance signature, composition refusal, and test builders:
//! - Acceptance input struct `IdentityStageAcceptanceParams<'a>` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, zero production `Default`) holding `pub declaration: &'a IdentityStageMemberDeclaration`, `pub plan_params: &'a IdentityStagePlanParameters`, and `pub input_forms: IdentityStageInputFormBundle` from [`crate::declaration`]; borrows `declaration` and `plan_params` to avoid cloning `BTreeSet` and `BTreeMap` member tables on every pre-fold stage check and receipt check while passing `Copy` `input_forms` by value.
//! - Named return alias `pub type IdentityStageAcceptanceReturn = Result<IdentityStageOutputFormBundle, IdentityStageCompositionRefusal>` and function-pointer alias `pub type AdmitIdentityStageCompositionFn = for<'a> fn(IdentityStageAcceptanceParams<'a>) -> IdentityStageAcceptanceReturn`, returning the computed `IdentityStageOutputFormBundle` or `IdentityStageCompositionRefusal` directly with zero per-function return wrapper.
//! - Exported pure acceptance function `pub fn admit_identity_stage_composition(params: IdentityStageAcceptanceParams<'_>) -> IdentityStageAcceptanceReturn`, deterministic over closed form descriptors, validated plan parameters, and static member declarations with zero runtime payload inspection and zero side effects.
//! - Distinct pre-run composition refusal `IdentityStageCompositionRefusal` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero raw secret bytes, zero closed-set names held as text; separate from runtime `IdentityStageError` and `IdentityStageDeclarationError`):
//!   - Operation, member-declaration, role, and capability refusals: `OperationInputFormMismatch { plan_operation: IdentityStageOperationKind, input_operation: IdentityStageOperationKind }`, `OperationNotAccepted { operation: IdentityStageOperationKind }`, `ChainFormsNotAccepted { chain_forms: SuiteChainFormsIdentifier }`, `SigningOriginNotAccepted { signing_origin: IdentitySigningOrigin }`, `DeviceRoleNotAccepted { role: IdentityDeviceRole }`, `RequiredCustodyCapabilityOmitted { operation: IdentityStageOperationKind, capability: IdentityCustodyCapability }`, and `CustodyCapabilityNotAccepted { capability: IdentityCustodyCapability }`.
//!   - Finality, crash-repetition, inner-family, and cross-slot-relation refusals: `IrreversibleSideEffectRequired { operation: IdentityStageOperationKind }`, `CompensableFinalityRequired { operation: IdentityStageOperationKind, actual_finality_mode: IdentityStageFinalityMode }`, `CrashRepetitionNotAdmitted { operation: IdentityStageOperationKind }`, `MissingInnerFamilySelection { operation: IdentityStageOperationKind, inner_family: IdentityStageInnerFamilySelection }`, and `MissingCrossSlotRelation { operation: IdentityStageOperationKind, relation: IdentityStageCrossSlotRelation }`.
//!   - Submission-mode, principal, and signed-intent refusals: `SubmissionModeNotAccepted { submission_mode: IdentitySubmissionMode }`, `PrincipalFormMismatch { slot: IdentityStageInputSlot, expected_form: PrincipalIdFormDescriptor, actual_form: PrincipalIdFormDescriptor }`, `SignedIntentFormMismatch { expected_form: SignedIntentFormDescriptor, actual_form: SignedIntentFormDescriptor }`, and `SignedIntentFormNotAccepted { form: SignedIntentFormDescriptor }`.
//!   - Handshake and device key-commitment refusals: `HandshakeFormMismatch { slot: IdentityStageInputSlot, expected_form: HandshakeKeyCommitmentFormDescriptor, actual_form: HandshakeKeyCommitmentFormDescriptor }`, `HandshakeFormDisallowedForChainForms { slot: IdentityStageInputSlot, chain_forms: SuiteChainFormsIdentifier, form: HandshakeKeyCommitmentFormDescriptor }`, `DeviceKeyFormDisallowsTargetScheme { form: HandshakeKeyCommitmentFormDescriptor, target_scheme: SignatureSchemeId }`, and `HandshakeFormNotAccepted { slot: IdentityStageInputSlot, form: HandshakeKeyCommitmentFormDescriptor }`.
//!   - `ML-DSA-87` rotation-guard and DID-anchor refusals: `PqKeyCommitmentFormMismatch { expected_form: PqKeyCommitmentFormDescriptor, actual_form: PqKeyCommitmentFormDescriptor }`, `PqKeyCommitmentFormNotAccepted { form: PqKeyCommitmentFormDescriptor }`, `DidDocumentAnchorFormMismatch { expected_form: DidDocumentAnchorFormDescriptor, actual_form: DidDocumentAnchorFormDescriptor }`, and `DidDocumentAnchorFormNotAccepted { form: DidDocumentAnchorFormDescriptor }`.
//!   - Envelope, PoP, and compatibility-statement refusals: `EnvelopePublicKeyFormMismatch { expected_form: EnvelopePublicKeyFormDescriptor, actual_form: EnvelopePublicKeyFormDescriptor }`, `EnvelopePublicKeyFormNotAccepted { form: EnvelopePublicKeyFormDescriptor }`, `PopStatementFormMismatch { expected_form: PopStatementFormDescriptor, actual_form: PopStatementFormDescriptor }`, `PopStatementFormNotAccepted { form: PopStatementFormDescriptor }`, and `CompatibilityStatementFormMismatch { expected_form: CompatibilityStatementFormDescriptor, actual_form: CompatibilityStatementFormDescriptor }`.
//!   - `Q17g` pairing, revocation-tier, and custody-upgrade refusals: `RecipientEnvelopeSecretFormMismatch { expected_form: EnvelopeSecretKeyFormDescriptor, actual_form: EnvelopeSecretKeyFormDescriptor }`, `PairwiseWrapCoinsFormMismatch { expected_form: WrapCoinsFormDescriptor, actual_form: WrapCoinsFormDescriptor }`, `PairwiseWrapCoinsFormNotAccepted { form: WrapCoinsFormDescriptor }`, `PresenceConfirmationFormInvalid { actual_form: SingleUseFormDescriptor }`, `RevocationStateViewTierInsufficient { minimum_tier: SettlementTierIdentifier, actual_tier: SettlementTierIdentifier }`, `MemoryOnlySecretForbiddenInCustodyUpgrade { material_kind: SecretMaterialKind }`, and `CustodySecretKindNotDeclaredForUpgrade { material_kind: SecretMaterialKind }`.
//!   - Upstream bundle-construction error propagation: `Declaration(IdentityStageDeclarationError)`, surfacing any error returned by `IdentityStageOutputFormBundle::try_new` intact via `std::error::Error::source` without panicking.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - `IdentityStageAcceptanceParamsOverrides` (`#[derive(Default)]`; `pub input_forms: Option<IdentityStageInputFormBundle>`) and `build_identity_stage_acceptance_params<'a>(declaration: &'a IdentityStageMemberDeclaration, plan_params: &'a IdentityStagePlanParameters, overrides: IdentityStageAcceptanceParamsOverrides) -> IdentityStageAcceptanceParams<'a>`, taking the handed `declaration` and `plan_params` borrows in field order and defaulting `input_forms` to a matching `IdentityStageInputFormBundle` constructed from `plan_params` using builders from [`crate::declaration`].
//!   - Production-typed function mock `mock_admit_identity_stage_composition(_params: IdentityStageAcceptanceParams<'_>) -> IdentityStageAcceptanceReturn` matching `AdmitIdentityStageCompositionFn` with identical signature and zero extra parameters, option bags, or call-recording state, returning `Ok(build_identity_stage_output_form_bundle(Default::default()))` via [`crate::declaration`].
//!
//! Branches (`admit_identity_stage_composition` — operation, member-declaration, role, capability, finality, inner-family, and cross-slot-relation refusals):
//! - `BRANCH-ACCEPTANCE-OPERATION-INPUT-MISMATCH`: Condition: `params.input_forms.operation_kind() != params.plan_params.operation_kind()`.
//!   Decision: refuses mismatched operation plan parameters and input form bundle ahead of member-table and slot-descriptor checks (`IC-05`).
//!   Dependency: `IdentityStageInputFormBundle::operation_kind` and `IdentityStagePlanParameters::operation_kind`.
//!   Outcome: returns `Err(IdentityStageCompositionRefusal::OperationInputFormMismatch { plan_operation, input_operation })`.
//! - `BRANCH-ACCEPTANCE-OPERATION-NOT-ACCEPTED`: Condition: `operation` is absent from `params.declaration.accepted_operations()` or `params.declaration.side_effect_declaration_for(operation)` is `None`.
//!   Decision: refuses an operation outside the member declaration's admitted operation set (`IC-05`).
//!   Dependency: `IdentityStageMemberDeclaration::accepted_operations` and `IdentityStageMemberDeclaration::side_effect_declaration_for`.
//!   Outcome: returns `Err(IdentityStageCompositionRefusal::OperationNotAccepted { operation })`.
//! - `BRANCH-ACCEPTANCE-CHAIN-FORMS-NOT-ACCEPTED`: Condition: `params.plan_params.chain_forms()` is absent from `params.declaration.accepted_chain_forms()`.
//!   Decision: refuses an `Evm` or `ChainPq` chain-forms selection not admitted by the member declaration (`IC-05`, `LC-13`).
//!   Dependency: `IdentityStagePlanParameters::chain_forms` and `IdentityStageMemberDeclaration::accepted_chain_forms`.
//!   Outcome: returns `Err(IdentityStageCompositionRefusal::ChainFormsNotAccepted { chain_forms })`.
//! - `BRANCH-ACCEPTANCE-SIGNING-ORIGIN-NOT-ACCEPTED`: Condition: `params.plan_params.signing_origin()` is absent from `params.declaration.accepted_signing_origins()`.
//!   Decision: refuses a local custody or external wallet signing origin not admitted by the member declaration (`IC-05`, `IW-07`).
//!   Dependency: `IdentityStagePlanParameters::signing_origin` and `IdentityStageMemberDeclaration::accepted_signing_origins`.
//!   Outcome: returns `Err(IdentityStageCompositionRefusal::SigningOriginNotAccepted { signing_origin })`.
//! - `BRANCH-ACCEPTANCE-DEVICE-ROLE-NOT-ACCEPTED`: Condition: `params.plan_params.acting_device_role()` is absent from `params.declaration.accepted_device_roles()`, or `CoordinateQ17gPairing`, `AdmitDevice`, `RescopeDevice`, or `RevokeDevice` names a `target_device_role` absent from `params.declaration.accepted_device_roles()`.
//!   Decision: refuses an unadmitted acting or target device role before slot validation (`IC-05`, `IW-05`, `LC-13`).
//!   Dependency: `IdentityStagePlanParameters::acting_device_role`, `IdentityStagePlanParameters::operation_params`, and `IdentityStageMemberDeclaration::accepted_device_roles`.
//!   Outcome: returns `Err(IdentityStageCompositionRefusal::DeviceRoleNotAccepted { role })`.
//! - `BRANCH-ACCEPTANCE-REQUIRED-CUSTODY-CAPABILITY-OMITTED`: Condition: `params.plan_params.required_custody_capabilities()` omits a mandatory `IW-02` capability for `(operation, signing_origin, operation_params)`, scanned in canonical `IdentityCustodyCapability::ALL` ascending `Ord` order:
//!   `Signing` on `BindIdentity`, `RotatePqKeyCommitment`, and any `LocalCustodyKey` intent-bearing operation; `ExternalKeyProtection` on any external-wallet intent-bearing operation; `EnvelopeKey` on `RegisterEnvelopeKeys`, `CoordinateQ17gPairing`, `PurgeRevokedDeviceLocalState`, `UpgradeCustodyInPlace`, and `RecoverIdentity`; `MultiDevice` and `DeviceRole` on `CoordinateQ17gPairing`, `AdmitDevice`, `RescopeDevice`, and `RevokeDevice`; `DeviceRole` on `PurgeRevokedDeviceLocalState` and root-requiring `RecoverIdentity`; `DeviceAdmission` on `AdmitDevice`, `RescopeDevice`, and `RevokeDevice`; `UserPresence` on `CoordinateQ17gPairing`; `InPlaceUpgrade` on `UpgradeCustodyInPlace`; and `Recovery` on `RecoverIdentity`.
//!   Decision: refuses under-declared stage custody requirements so every operation requires the `IW-02` custody capabilities it exercises (`IW-01`, `IW-02`, `IW-04`, `IW-05`, `IW-07`).
//!   Dependency: `IdentityStagePlanParameters::required_custody_capabilities`, `IdentitySigningOrigin::is_external_wallet`, and `IdentityRecoveryMode::requires_root_device_role`.
//!   Outcome: returns `Err(IdentityStageCompositionRefusal::RequiredCustodyCapabilityOmitted { operation, capability })` naming the earliest missing capability in canonical `Ord` order.
//! - `BRANCH-ACCEPTANCE-CUSTODY-CAPABILITY-NOT-ACCEPTED`: Condition: some `capability` in `params.plan_params.required_custody_capabilities()` is absent from `params.declaration.accepted_custody_capabilities()`.
//!   Decision: iterates `required_custody_capabilities` in canonical `BTreeSet` ascending `Ord` order and refuses the earliest capability not accepted by the member declaration (`IC-05`, `IW-02`).
//!   Dependency: `IdentityStagePlanParameters::required_custody_capabilities` and `IdentityStageMemberDeclaration::accepted_custody_capabilities`.
//!   Outcome: returns `Err(IdentityStageCompositionRefusal::CustodyCapabilityNotAccepted { capability })`.
//! - `BRANCH-ACCEPTANCE-IRREVERSIBLE-SIDE-EFFECT-REQUIRED`: Condition: `operation` is a state-mutating operation (`BindIdentity`, `RegisterEnvelopeKeys`, `RotatePqKeyCommitment`, `AdmitDevice`, `RescopeDevice`, `RevokeDevice`, `PurgeRevokedDeviceLocalState`, `UpgradeCustodyInPlace`, or `RotateAuthority`) and `side_effect.performs_irreversible_effect()` is `false`.
//!   Decision: refuses a non-irreversible declaration on an on-chain mutation, local purge, or custody upgrade so lease-fenced saga custody is enforced (`IC-05`, `IW-02`, `IW-03`, `EC-04`, `LC-13`).
//!   Dependency: `IdentityStageSideEffectDeclaration::performs_irreversible_effect`.
//!   Outcome: returns `Err(IdentityStageCompositionRefusal::IrreversibleSideEffectRequired { operation })`.
//! - `BRANCH-ACCEPTANCE-COMPENSABLE-FINALITY-REQUIRED`: Condition: `operation == IdentityStageOperationKind::UpgradeCustodyInPlace` and the irreversible finality declaration has `!finality.requires_finalizer_and_compensation()` (`Terminal` or `Resumable`).
//!   Decision: mandates `Compensable` finality on `UpgradeCustodyInPlace` so interrupted or tampered custody rewraps preserve the prior blob until verification succeeds and compensate cleanly (`IW-02`, `IW-04`).
//!   Dependency: `IdentityStageFinalityDeclaration::requires_finalizer_and_compensation` and `IdentityStageFinalityDeclaration::finality_mode`.
//!   Outcome: returns `Err(IdentityStageCompositionRefusal::CompensableFinalityRequired { operation, actual_finality_mode })`.
//! - `BRANCH-ACCEPTANCE-CRASH-REPETITION-NOT-ADMITTED`: Condition: `side_effect.crash_repetition()` is `Some(IdentityStageCrashRepetitionBehavior::MayRepeatAfterCrash)` while `!params.plan_params.admit_crash_repetition()`.
//!   Decision: refuses crash-repeatable irreversible execution unless explicitly admitted by stage plan parameters (`IC-05`).
//!   Dependency: `IdentityStageSideEffectDeclaration::crash_repetition` and `IdentityStagePlanParameters::admit_crash_repetition`.
//!   Outcome: returns `Err(IdentityStageCompositionRefusal::CrashRepetitionNotAdmitted { operation })`.
//! - `BRANCH-ACCEPTANCE-MISSING-INNER-FAMILY-SELECTION`: Condition: `params.declaration.inner_family_selections()` omits a required `IdentityStageInnerFamilySelection` for `(operation, signing_origin, side_effect)`, scanned in canonical `IdentityStageInnerFamilySelection::ALL` ascending `Ord` order (`Custody` on every operation; `PairingStage` on `CoordinateQ17gPairing`; `Wallet` whenever `signing_origin.is_external_wallet()`; `Identity` on `BindIdentity` and `RotateAuthority`; `Chain` on every operation other than `CoordinateQ17gPairing`; `Submission` on every intent-bearing operation; `IdempotencyStore` whenever `side_effect.performs_irreversible_effect()`; and `AtRestCipher` on `UpgradeCustodyInPlace` plus whenever `side_effect.performs_irreversible_effect()` on `CoordinateQ17gPairing` or `RecoverIdentity`).
//!   Decision: refuses incomplete member collaborator declarations so every operation declares its required inner ports, lease-fenced store custody, and at-rest secret encryption (`IC-05`, `IW-01`..`IW-07`, `EC-04`, `LC-13`).
//!   Dependency: `IdentityStageMemberDeclaration::inner_family_selections`, `IdentitySigningOrigin::is_external_wallet`, and `IdentityStageSideEffectDeclaration::performs_irreversible_effect`.
//!   Outcome: returns `Err(IdentityStageCompositionRefusal::MissingInnerFamilySelection { operation, inner_family })` naming the earliest missing selection in canonical `Ord` order.
//! - `BRANCH-ACCEPTANCE-MISSING-CROSS-SLOT-RELATION`: Condition: `params.declaration.required_cross_slot_relations()` omits a mandatory `IdentityStageCrossSlotRelation` for `operation`, scanned in canonical `IdentityStageCrossSlotRelation::ALL` ascending `Ord` order (`PrincipalMatchesChainForms` on every operation; `SignedIntentMatchesChainAndAction` on every intent-bearing operation; `EnvelopeKeyDisjointFromWalletKey` on `RegisterEnvelopeKeys`; `PopMatchesEnvelopePublicKeyAndPrincipal` on `RegisterEnvelopeKeys` and `CoordinateQ17gPairing`; `PqRotationSignedByExistingMlDsa87Anchor` on `RotatePqKeyCommitment`; `PairwiseWrapCoinsMatchPairwiseEnvelopeForm` on `CoordinateQ17gPairing`; `AuthorityRotationPreservesParameterSetAndAssetBinding` on `RotateAuthority`; and `RevokedDevicePurgeMatchesStateViewDevice` on `PurgeRevokedDeviceLocalState`).
//!   Decision: refuses member declarations omitting required cross-slot provenance or cryptographic guard relations (`IC-05`, `IW-01`, `IW-03`, `IW-05`, `IW-06`, `IW-07`, `EC-04`, `LC-13`, `X33`).
//!   Dependency: `IdentityStageMemberDeclaration::required_cross_slot_relations` and `IdentityStagePlanParameters::expected_signed_intent_form`.
//!   Outcome: returns `Err(IdentityStageCompositionRefusal::MissingCrossSlotRelation { operation, relation })` naming the earliest missing relation in canonical `Ord` order.
//!
//! Branches (`admit_identity_stage_composition` — submission-mode and input-slot descriptor refusals):
//! - `BRANCH-ACCEPTANCE-SUBMISSION-MODE-NOT-ACCEPTED`: Condition: an intent-bearing operation (`BindIdentity`, `RegisterEnvelopeKeys`, `RotatePqKeyCommitment`, `AdmitDevice`, `RescopeDevice`, `RevokeDevice`, or `RotateAuthority`) names a `submission_mode` (`PaymasterSponsored`, `RelayerSubmitted`, or `SelfFunded`) absent from `params.declaration.accepted_submission_modes()`.
//!   Decision: refuses unadmitted submission routing while preserving a single signed-intent form across paymaster-sponsored, relayer-submitted, and self-funded paths (`IC-05`, `LC-13`).
//!   Dependency: `IdentityStageMemberDeclaration::accepted_submission_modes`.
//!   Outcome: returns `Err(IdentityStageCompositionRefusal::SubmissionModeNotAccepted { submission_mode })`.
//! - `BRANCH-ACCEPTANCE-PRINCIPAL-FORM-MISMATCH`: Condition: the `Principal` slot on any operation, or the `SuccessorPrincipal` slot on `RotateAuthority`, disagrees with `params.plan_params.expected_principal_form()` (`EvmBytes20` on `Evm`; `ProtocolBytes64` on `ChainPq`).
//!   Decision: enforces principal-width alignment with the selected chain forms and refuses cross-chain principal substitution (`IC-05`, `IW-05`, `IW-06`, `LC-13`).
//!   Dependency: `IdentityStagePlanParameters::expected_principal_form`.
//!   Outcome: returns `Err(IdentityStageCompositionRefusal::PrincipalFormMismatch { slot, expected_form, actual_form })`.
//! - `BRANCH-ACCEPTANCE-SIGNED-INTENT-FORM-MISMATCH`: Condition: the `SignedIntent` slot on an intent-bearing operation disagrees with `params.plan_params.expected_signed_intent_form()` (`EvmEip712` on `Evm`; `PqNativeMlDsa87` on `ChainPq`).
//!   Decision: enforces signed-intent form alignment with chain forms and signing origin (`IC-05`, `IW-07`, `LC-13`).
//!   Dependency: `IdentityStagePlanParameters::expected_signed_intent_form`.
//!   Outcome: returns `Err(IdentityStageCompositionRefusal::SignedIntentFormMismatch { expected_form, actual_form })`.
//! - `BRANCH-ACCEPTANCE-SIGNED-INTENT-FORM-NOT-ACCEPTED`: Condition: the `SignedIntent` slot matches `expected_signed_intent_form()` but is absent from `params.declaration.accepted_intent_forms()`.
//!   Decision: refuses an intent form not admitted by the member declaration (`IC-05`, `LC-13`).
//!   Dependency: `IdentityStageMemberDeclaration::accepted_intent_forms`.
//!   Outcome: returns `Err(IdentityStageCompositionRefusal::SignedIntentFormNotAccepted { form })`.
//! - `BRANCH-ACCEPTANCE-HANDSHAKE-FORM-MISMATCH`: Condition: on `BindIdentity`, the `HandshakeKeyCommitment` slot disagrees with `bind_params.handshake_form`.
//!   Decision: refuses a handshake key-commitment slot form differing from the planned binding form (`IC-05`, `IW-03`).
//!   Dependency: none.
//!   Outcome: returns `Err(IdentityStageCompositionRefusal::HandshakeFormMismatch { slot: IdentityStageInputSlot::HandshakeKeyCommitment, expected_form, actual_form })`.
//! - `BRANCH-ACCEPTANCE-HANDSHAKE-FORM-DISALLOWED-FOR-CHAIN`: Condition: on `AdmitDevice`, `RescopeDevice`, `RevokeDevice`, or `PurgeRevokedDeviceLocalState` with `chain_forms == SuiteChainFormsIdentifier::ChainPq`, the `DeviceKeyCommitment` slot (`device_key_commitment_form`) is not `HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake`.
//!   Decision: excludes classical launch-stage and arbitrary-signer forms from `ChainPq` device registries and revoked-device local purges (`IW-05`, `EC-04`, `LC-13`, `X33`).
//!   Dependency: `IdentityStagePlanParameters::chain_forms`.
//!   Outcome: returns `Err(IdentityStageCompositionRefusal::HandshakeFormDisallowedForChainForms { slot: IdentityStageInputSlot::DeviceKeyCommitment, chain_forms, form })`.
//! - `BRANCH-ACCEPTANCE-DEVICE-KEY-FORM-DISALLOWS-SCHEME`: Condition: on `AdmitDevice`, `RescopeDevice`, or `RevokeDevice`, `!device_key_commitment_form.admits_scheme(target_device_scheme)`.
//!   Decision: verifies that the `DeviceKeyCommitment` slot form admits the planned `(scheme_id, key_commitment)` device signer (`LC-13`, `X33`).
//!   Dependency: `HandshakeKeyCommitmentFormDescriptor::admits_scheme`.
//!   Outcome: returns `Err(IdentityStageCompositionRefusal::DeviceKeyFormDisallowsTargetScheme { form, target_scheme })`.
//! - `BRANCH-ACCEPTANCE-HANDSHAKE-FORM-NOT-ACCEPTED`: Condition: the `HandshakeKeyCommitment` slot (`handshake_form` on `BindIdentity`) or `DeviceKeyCommitment` slot (`device_key_commitment_form` on `AdmitDevice`, `RescopeDevice`, `RevokeDevice`, or `PurgeRevokedDeviceLocalState`) is absent from `params.declaration.accepted_handshake_forms()`.
//!   Decision: refuses a handshake or device key-commitment form outside the member declaration's admitted set (`IC-05`, `IW-03`, `EC-04`, `LC-13`).
//!   Dependency: `IdentityStageMemberDeclaration::accepted_handshake_forms`.
//!   Outcome: returns `Err(IdentityStageCompositionRefusal::HandshakeFormNotAccepted { slot, form })`.
//! - `BRANCH-ACCEPTANCE-PQ-KEY-COMMITMENT-FORM-MISMATCH`: Condition: on `BindIdentity`, `pq_key_commitment_form` is not `PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor`; on `RotatePqKeyCommitment`, `next_pq_key_commitment_form` is not `PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87` (while `current_pq_key_commitment_form` admits either `InitialMlDsa87Anchor` or `RotationGuardedMlDsa87`); or on `RotateAuthority`, `successor_pq_key_commitment_form` disagrees with `rotate_params.successor_pq_form`.
//!   Decision: mandates Day-1 initial `ML-DSA-87` anchors on binding (`IW-03`), strictly enforces `ML-DSA-87` self-signed rotation calldata (`RotationGuardedMlDsa87`, zero `secp256k1` rotation authority) on `next_pq_key_commitment_form` of `RotatePqKeyCommitment` while allowing either an initial or previously rotated anchor on `current_pq_key_commitment_form` (`X33`), and enforces planned successor PQ anchor form on authority rotation (`IW-06`).
//!   Dependency: none.
//!   Outcome: returns `Err(IdentityStageCompositionRefusal::PqKeyCommitmentFormMismatch { expected_form, actual_form })`.
//! - `BRANCH-ACCEPTANCE-PQ-KEY-COMMITMENT-FORM-NOT-ACCEPTED`: Condition: `pq_key_commitment_form` (on `BindIdentity` or `RecoverIdentity`), `current_pq_key_commitment_form` or `next_pq_key_commitment_form` (checked in that order on `RotatePqKeyCommitment` after `next_pq_key_commitment_form` satisfies `RotationGuardedMlDsa87`), or `successor_pq_key_commitment_form` (on `RotateAuthority`) is absent from `params.declaration.accepted_pq_commitment_forms()`.
//!   Decision: refuses any post-quantum key-commitment form not admitted by the member declaration (`IC-05`, `IW-03`, `X33`).
//!   Dependency: `IdentityStageMemberDeclaration::accepted_pq_commitment_forms`.
//!   Outcome: returns `Err(IdentityStageCompositionRefusal::PqKeyCommitmentFormNotAccepted { form })`.
//! - `BRANCH-ACCEPTANCE-DID-ANCHOR-FORM-MISMATCH`: Condition: on `BindIdentity`, the `DidDocumentAnchor` slot disagrees with `bind_params.did_anchor_form`.
//!   Decision: refuses a DID-document anchor form disagreeing with the planned `W3C CID v1.0` / `RFC 9964` `AKP` or on-chain JCS digest binding form (`IW-03`).
//!   Dependency: none.
//!   Outcome: returns `Err(IdentityStageCompositionRefusal::DidDocumentAnchorFormMismatch { expected_form, actual_form })`.
//! - `BRANCH-ACCEPTANCE-DID-ANCHOR-FORM-NOT-ACCEPTED`: Condition: on `BindIdentity`, the `DidDocumentAnchor` slot matches `bind_params.did_anchor_form` but is absent from `params.declaration.accepted_did_anchor_forms()`.
//!   Decision: refuses a DID-document anchor form not admitted by the member declaration (`IC-05`, `IW-03`).
//!   Dependency: `IdentityStageMemberDeclaration::accepted_did_anchor_forms`.
//!   Outcome: returns `Err(IdentityStageCompositionRefusal::DidDocumentAnchorFormNotAccepted { form })`.
//! - `BRANCH-ACCEPTANCE-ENVELOPE-PUBLIC-KEY-FORM-MISMATCH`: Condition: the `EnvelopePublicKey` slot disagrees with `EnvelopePublicKeyFormDescriptor::from_algebra(reg_params.envelope_algebra)` on `RegisterEnvelopeKeys` (`envelope_public_key_form`), `EnvelopePublicKeyFormDescriptor::from_algebra(pairing_params.pairwise_algebra)` on `CoordinateQ17gPairing` (`pairwise_public_key_form`), or `EnvelopePublicKeyFormDescriptor::from_algebra(recover_params.recipient_envelope_algebra)` on `RecoverIdentity` (`recipient_envelope_public_key_form`).
//!   Decision: segregates recipient delivery envelope keys from `Q17g` pairwise ephemeral keys and matches each slot to its planned envelope algebra (`IW-01`, `IW-03`, `IW-05`).
//!   Dependency: `EnvelopePublicKeyFormDescriptor::from_algebra`.
//!   Outcome: returns `Err(IdentityStageCompositionRefusal::EnvelopePublicKeyFormMismatch { expected_form, actual_form })`.
//! - `BRANCH-ACCEPTANCE-ENVELOPE-PUBLIC-KEY-FORM-NOT-ACCEPTED`: Condition: the `EnvelopePublicKey` slot on `RegisterEnvelopeKeys` (`envelope_public_key_form`) or `RecoverIdentity` (`recipient_envelope_public_key_form`), or the planned recipient algebra form `EnvelopePublicKeyFormDescriptor::from_algebra(upgrade_params.recipient_envelope_algebra)` on `UpgradeCustodyInPlace`, is absent from `params.declaration.accepted_recipient_envelope_public_key_forms()`; or the `EnvelopePublicKey` slot on `CoordinateQ17gPairing` (`pairwise_public_key_form`) is absent from `params.declaration.accepted_pairwise_public_key_forms()`.
//!   Decision: refuses an envelope public-key form not admitted by the member declaration's corresponding recipient or pairwise set (`IC-05`, `IW-02`, `IW-03`, `IW-05`).
//!   Dependency: `EnvelopePublicKeyFormDescriptor::from_algebra`, `IdentityStageMemberDeclaration::accepted_recipient_envelope_public_key_forms`, and `IdentityStageMemberDeclaration::accepted_pairwise_public_key_forms`.
//!   Outcome: returns `Err(IdentityStageCompositionRefusal::EnvelopePublicKeyFormNotAccepted { form })`.
//! - `BRANCH-ACCEPTANCE-POP-STATEMENT-FORM-MISMATCH`: Condition: the `PopStatement` slot disagrees with `PopStatementFormDescriptor::from_algebra(envelope_algebra)` on `RegisterEnvelopeKeys` or `from_algebra(pairwise_algebra)` on `CoordinateQ17gPairing`.
//!   Decision: requires the proof-of-possession or pairwise device-binding statement form to match the planned envelope algebra (`IW-03`, `IW-05`).
//!   Dependency: `PopStatementFormDescriptor::from_algebra`.
//!   Outcome: returns `Err(IdentityStageCompositionRefusal::PopStatementFormMismatch { expected_form, actual_form })`.
//! - `BRANCH-ACCEPTANCE-POP-STATEMENT-FORM-NOT-ACCEPTED`: Condition: the `PopStatement` slot is absent from `params.declaration.accepted_recipient_pop_forms()` (on `RegisterEnvelopeKeys`) or `params.declaration.accepted_pairwise_pop_forms()` (on `CoordinateQ17gPairing`).
//!   Decision: refuses a proof-of-possession form not admitted by the member declaration's corresponding recipient or pairwise set (`IC-05`, `IW-03`, `IW-05`).
//!   Dependency: `IdentityStageMemberDeclaration::accepted_recipient_pop_forms` and `IdentityStageMemberDeclaration::accepted_pairwise_pop_forms`.
//!   Outcome: returns `Err(IdentityStageCompositionRefusal::PopStatementFormNotAccepted { form })`.
//! - `BRANCH-ACCEPTANCE-COMPATIBILITY-STATEMENT-FORM-MISMATCH`: Condition: on `RegisterEnvelopeKeys`, the `CompatibilityStatement` slot disagrees with `CompatibilityStatementFormDescriptor::from_capability_choice(reg_params.credential_form.capability_choice())`.
//!   Decision: binds envelope-key registration to the compatibility statement form matching the planned credential capability choice (`IC-05`, `IW-01`, `IW-03`).
//!   Dependency: `CredentialForm::capability_choice` and `CompatibilityStatementFormDescriptor::from_capability_choice`.
//!   Outcome: returns `Err(IdentityStageCompositionRefusal::CompatibilityStatementFormMismatch { expected_form, actual_form })`.
//! - `BRANCH-ACCEPTANCE-RECIPIENT-ENVELOPE-SECRET-FORM-MISMATCH`: Condition: on `CoordinateQ17gPairing`, the `RecipientEnvelopeSecret` slot disagrees with `EnvelopeSecretKeyFormDescriptor::from_algebra(pairing_params.recipient_envelope_algebra)`.
//!   Decision: confines `Q17g` pairwise wrap strictly to the planned custody-protected recipient delivery secret form, refusing `holder_seed`, wrong-algebra secrets, and memory-only `dk_pair` ephemera (`IW-04`, `IW-05`).
//!   Dependency: `EnvelopeSecretKeyFormDescriptor::from_algebra`.
//!   Outcome: returns `Err(IdentityStageCompositionRefusal::RecipientEnvelopeSecretFormMismatch { expected_form, actual_form })`.
//! - `BRANCH-ACCEPTANCE-PAIRWISE-WRAP-COINS-FORM-MISMATCH`: Condition: on `CoordinateQ17gPairing`, the `PairwiseWrapCoins` slot disagrees with the hedged `Q17g` pairwise wrap-coins form for `pairing_params.pairwise_algebra` (`MlKem1024PairwiseSecretSync` for `MlKem1024Pairwise`, `MlKem1024P384PairwiseSecretSync` for `MlKem1024P384Pairwise`).
//!   Decision: enforces hedged `ML-KEM-1024` / `MLKEM1024-P384` pairwise coin `m` form alignment ahead of `Q17g` execution (`IW-05`, `X33`).
//!   Dependency: none.
//!   Outcome: returns `Err(IdentityStageCompositionRefusal::PairwiseWrapCoinsFormMismatch { expected_form, actual_form })`.
//! - `BRANCH-ACCEPTANCE-PAIRWISE-WRAP-COINS-FORM-NOT-ACCEPTED`: Condition: on `CoordinateQ17gPairing`, the `PairwiseWrapCoins` slot matches the planned pairwise algebra but is absent from `params.declaration.accepted_pairwise_wrap_coins_forms()`.
//!   Decision: refuses a pairwise wrap-coins form not admitted by the member declaration (`IC-05`, `IW-05`, `X33`).
//!   Dependency: `IdentityStageMemberDeclaration::accepted_pairwise_wrap_coins_forms`.
//!   Outcome: returns `Err(IdentityStageCompositionRefusal::PairwiseWrapCoinsFormNotAccepted { form })`.
//! - `BRANCH-ACCEPTANCE-PRESENCE-CONFIRMATION-FORM-INVALID`: Condition: on `CoordinateQ17gPairing`, the `PresenceConfirmation` slot is not `SingleUseFormDescriptor::PublicUnscoped { material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce, declared_byte_length }` with `declared_byte_length` within `[MIN_SINGLE_USE_BYTE_LENGTH, MAX_SINGLE_USE_BYTE_LENGTH]`.
//!   Decision: requires a valid bounded `XA-02` `PresenceConfirmationNonce` single-use form for `Q17g` reader pairing (`IW-05`).
//!   Dependency: none.
//!   Outcome: returns `Err(IdentityStageCompositionRefusal::PresenceConfirmationFormInvalid { actual_form })`.
//! - `BRANCH-ACCEPTANCE-REVOCATION-TIER-INSUFFICIENT`: Condition: on `PurgeRevokedDeviceLocalState`, `!revocation_tier.satisfies_minimum(purge_params.minimum_revocation_tier)`.
//!   Decision: refuses local purge triggered by a state view shallower than the deployment's declared minimum settlement tier (`EC-04`).
//!   Dependency: `SettlementTierIdentifier::satisfies_minimum`.
//!   Outcome: returns `Err(IdentityStageCompositionRefusal::RevocationStateViewTierInsufficient { minimum_tier, actual_tier })`.
//! - `BRANCH-ACCEPTANCE-MEMORY-ONLY-CUSTODY-SECRET-FORBIDDEN`: Condition: on `UpgradeCustodyInPlace`, `custody_secret_form.custody_class() == SecretCustodyClass::MemoryOnly`.
//!   Decision: refuses memory-only secret kinds (including `DecryptedCredential`, `PieceGroupKey`, and `EphemeralPairingSecret`) from entering persistent custody rewrap (`IW-04`).
//!   Dependency: `SecretFormDescriptor::custody_class` and `SecretFormDescriptor::material_kind`.
//!   Outcome: returns `Err(IdentityStageCompositionRefusal::MemoryOnlySecretForbiddenInCustodyUpgrade { material_kind })`.
//! - `BRANCH-ACCEPTANCE-CUSTODY-SECRET-KIND-NOT-DECLARED`: Condition: on `UpgradeCustodyInPlace`, `custody_secret_form.custody_class() == SecretCustodyClass::CustodyProtected` and `!upgrade_params.protected_secret_kinds.contains(&custody_secret_form.material_kind())`.
//!   Decision: refuses custody rewrap of a secret material kind omitted from the stage's planned `protected_secret_kinds` set (`IW-02`, `IW-04`).
//!   Dependency: `SecretFormDescriptor::custody_class` and `SecretFormDescriptor::material_kind`.
//!   Outcome: returns `Err(IdentityStageCompositionRefusal::CustodySecretKindNotDeclaredForUpgrade { material_kind })`.
//!
//! Branches (`admit_identity_stage_composition` — valid admission and output form-bundle emission):
//! - `BRANCH-ACCEPTANCE-ADMIT-BIND-IDENTITY`: Condition: all member-declaration, capability, irreversible-finality, inner-family, cross-slot-relation, `Principal`, `SignedIntent`, `HandshakeKeyCommitment`, `InitialMlDsa87Anchor`, and `DidDocumentAnchor` checks succeed for `BindIdentity`.
//!   Decision: builds `IdentityStageOutputFormBundle` with `IdentityStageOutputFormDescriptor::BoundIdentity`, `expected_principal_form()`, and `inherited_fields` `{(PrincipalForm, Principal), (HandshakeKeyCommitmentForm, HandshakeKeyCommitment), (PqKeyCommitmentForm, PqKeyCommitment), (DidDocumentAnchorForm, DidDocumentAnchor)}` (`IC-05`, `IW-01`, `IW-03`, `IW-07`, `LC-13`).
//!   Dependency: `IdentityStageOutputFormBundle::try_new`.
//!   Outcome: returns `Ok(IdentityStageOutputFormBundle)` or surfaces any `IdentityStageDeclarationError` via `Err(IdentityStageCompositionRefusal::Declaration(_))`.
//! - `BRANCH-ACCEPTANCE-ADMIT-REGISTER-ENVELOPE-KEYS`: Condition: all member-declaration, capability, irreversible-finality, inner-family, cross-slot-relation (`EnvelopeKeyDisjointFromWalletKey`, `PopMatchesEnvelopePublicKeyAndPrincipal`), `Principal`, `SignedIntent`, recipient `EnvelopePublicKey`, recipient `PopStatement`, and `CompatibilityStatement` checks succeed for `RegisterEnvelopeKeys`.
//!   Decision: builds `IdentityStageOutputFormBundle` with `IdentityStageOutputFormDescriptor::RegisteredEnvelopeKeys`, `expected_principal_form()`, and `inherited_fields` `{(PrincipalForm, Principal), (EnvelopePublicKeyForm, EnvelopePublicKey)}` (`IC-05`, `IW-01`, `IW-03`, `IW-07`, `LC-13`).
//!   Dependency: `IdentityStageOutputFormBundle::try_new`.
//!   Outcome: returns `Ok(IdentityStageOutputFormBundle)` or surfaces any `IdentityStageDeclarationError` via `Err(IdentityStageCompositionRefusal::Declaration(_))`.
//! - `BRANCH-ACCEPTANCE-ADMIT-ROTATE-PQ-COMMITMENT`: Condition: all member-declaration, capability, irreversible-finality, inner-family, cross-slot-relation (`PqRotationSignedByExistingMlDsa87Anchor`), `Principal`, `SignedIntent`, accepted `current_pq_key_commitment_form`, and accepted `next_pq_key_commitment_form` (`PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87`) checks succeed for `RotatePqKeyCommitment` under `ReplayKeyingModeIdentifier::RotationCounter`.
//!   Decision: builds `IdentityStageOutputFormBundle` with `IdentityStageOutputFormDescriptor::RotatedPqKeyCommitment`, `expected_principal_form()`, and `inherited_fields` `{(PrincipalForm, Principal), (PqKeyCommitmentForm, PqKeyCommitment)}` (`IC-05`, `IW-03`, `LC-13`, `X33`).
//!   Dependency: `IdentityStageOutputFormBundle::try_new`.
//!   Outcome: returns `Ok(IdentityStageOutputFormBundle)` or surfaces any `IdentityStageDeclarationError` via `Err(IdentityStageCompositionRefusal::Declaration(_))`.
//! - `BRANCH-ACCEPTANCE-ADMIT-COORDINATE-Q17G-PAIRING`: Condition: all member-declaration, capability, finality, inner-family (`Custody`, `PairingStage`, plus `IdempotencyStore` and `AtRestCipher` when irreversible), cross-slot-relation, `Principal`, pairwise `EnvelopePublicKey`, pairwise `PopStatement`, custody-protected `RecipientEnvelopeSecret`, hedged `PairwiseWrapCoins`, and `PresenceConfirmationNonce` checks succeed for `CoordinateQ17gPairing`.
//!   Decision: builds `IdentityStageOutputFormBundle` with `IdentityStageOutputFormDescriptor::PairedReaderEnvelopeSync`, `expected_principal_form()`, and `inherited_fields` `{(PrincipalForm, Principal), (PairwiseSyncEnvelopeForm, EnvelopePublicKey), (PairwiseSyncEnvelopeForm, RecipientEnvelopeSecret), (PairwiseSyncEnvelopeForm, PairwiseWrapCoins)}` (`IC-05`, `IW-04`, `IW-05`, `X33`).
//!   Dependency: `IdentityStageOutputFormBundle::try_new`.
//!   Outcome: returns `Ok(IdentityStageOutputFormBundle)` or surfaces any `IdentityStageDeclarationError` via `Err(IdentityStageCompositionRefusal::Declaration(_))`.
//! - `BRANCH-ACCEPTANCE-ADMIT-DEVICE-MUTATION`: Condition: all member-declaration, `Root` acting-role, admitted `target_device_role`, capability, irreversible-finality, inner-family, cross-slot-relation, `Principal`, `SignedIntent`, and scheme-admitting `DeviceKeyCommitment` checks succeed for `AdmitDevice`, `RescopeDevice`, or `RevokeDevice`.
//!   Decision: builds `IdentityStageOutputFormBundle` with `IdentityStageOutputFormDescriptor::from_operation_kind(operation)` (`AdmittedDevice`, `RescopedDevice`, or `RevokedDevice`), `expected_principal_form()`, and `inherited_fields` `{(PrincipalForm, Principal), (DeviceKeyCommitmentForm, DeviceKeyCommitment)}` (`IC-05`, `IW-05`, `LC-13`, `X33`).
//!   Dependency: `IdentityStageOutputFormDescriptor::from_operation_kind` and `IdentityStageOutputFormBundle::try_new`.
//!   Outcome: returns `Ok(IdentityStageOutputFormBundle)` or surfaces any `IdentityStageDeclarationError` via `Err(IdentityStageCompositionRefusal::Declaration(_))`.
//! - `BRANCH-ACCEPTANCE-ADMIT-PURGE-REVOKED-DEVICE`: Condition: all member-declaration, capability, irreversible-finality, inner-family, cross-slot-relation (`RevokedDevicePurgeMatchesStateViewDevice`), `Principal`, `DeviceKeyCommitment`, and minimum-tier `RevocationStateView` checks succeed for `PurgeRevokedDeviceLocalState`.
//!   Decision: builds `IdentityStageOutputFormBundle` with `IdentityStageOutputFormDescriptor::PurgedRevokedDevice`, `expected_principal_form()`, and `inherited_fields` `{(PrincipalForm, Principal), (DeviceKeyCommitmentForm, DeviceKeyCommitment), (PurgedLocalStateForm, RevocationStateView)}` (`IC-05`, `EC-04`, `IW-04`, `IW-05`).
//!   Dependency: `IdentityStageOutputFormBundle::try_new`.
//!   Outcome: returns `Ok(IdentityStageOutputFormBundle)` or surfaces any `IdentityStageDeclarationError` via `Err(IdentityStageCompositionRefusal::Declaration(_))`.
//! - `BRANCH-ACCEPTANCE-ADMIT-UPGRADE-CUSTODY`: Condition: all member-declaration, capability, mandatory `Compensable` finality, inner-family (`Custody`, `Chain`, `IdempotencyStore`, `AtRestCipher`), cross-slot-relation, accepted planned `recipient_envelope_algebra`, `Principal`, and custody-protected declared `CustodySecret` checks succeed for `UpgradeCustodyInPlace`.
//!   Decision: builds `IdentityStageOutputFormBundle` with `IdentityStageOutputFormDescriptor::UpgradedCustody`, `expected_principal_form()`, and `inherited_fields` `{(PrincipalForm, Principal), (CustodyUpgradeReceiptForm, CustodySecret)}` (`IC-05`, `IW-02`, `IW-04`, `IW-05`).
//!   Dependency: `IdentityStageOutputFormBundle::try_new`.
//!   Outcome: returns `Ok(IdentityStageOutputFormBundle)` or surfaces any `IdentityStageDeclarationError` via `Err(IdentityStageCompositionRefusal::Declaration(_))`.
//! - `BRANCH-ACCEPTANCE-ADMIT-RECOVER-IDENTITY`: Condition: all member-declaration, role, capability, finality, inner-family, cross-slot-relation, `Principal`, `PqKeyCommitment`, and recipient `EnvelopePublicKey` checks succeed for `RecoverIdentity`.
//!   Decision: builds `IdentityStageOutputFormBundle` with `IdentityStageOutputFormDescriptor::RecoveredIdentity`, `expected_principal_form()`, and `inherited_fields` `{(PrincipalForm, Principal), (PqKeyCommitmentForm, PqKeyCommitment), (EnvelopePublicKeyForm, EnvelopePublicKey)}` (`IC-05`, `IW-04`, `IW-05`).
//!   Dependency: `IdentityStageOutputFormBundle::try_new`.
//!   Outcome: returns `Ok(IdentityStageOutputFormBundle)` or surfaces any `IdentityStageDeclarationError` via `Err(IdentityStageCompositionRefusal::Declaration(_))`.
//! - `BRANCH-ACCEPTANCE-ADMIT-ROTATE-AUTHORITY`: Condition: all member-declaration, capability, irreversible-finality, inner-family, cross-slot-relation (`AuthorityRotationPreservesParameterSetAndAssetBinding`), `Principal`, `SuccessorPrincipal`, `SignedIntent`, successor `PqKeyCommitment`, and preserved `ParameterSetDigestFormDescriptor::CanonicalBytes64`, `CompatibilitySuiteIdFormDescriptor::CanonicalBytes64`, and `DeploymentIdFormDescriptor::CanonicalBytes64` checks succeed for `RotateAuthority` (exhaustively matching `CanonicalBytes64` on each preserved form so future additive variants fail closed at compile time).
//!   Decision: builds `IdentityStageOutputFormBundle` with `IdentityStageOutputFormDescriptor::RotatedAuthority`, `expected_principal_form()`, and `inherited_fields` `{(PrincipalForm, SuccessorPrincipal), (PqKeyCommitmentForm, PqKeyCommitment), (PreservedParameterSetForm, PreservedParameterSet), (PreservedSuiteForm, PreservedSuite), (PreservedDeploymentForm, PreservedDeployment)}` (`IC-05`, `IW-06`, `LC-13`, `X33`).
//!   Dependency: `IdentityStageOutputFormBundle::try_new`.
//!   Outcome: returns `Ok(IdentityStageOutputFormBundle)` or surfaces any `IdentityStageDeclarationError` via `Err(IdentityStageCompositionRefusal::Declaration(_))`.
//!
//! Branches (`IdentityStageCompositionRefusal::fmt` for `std::fmt::Display` and `std::error::Error::source`):
//! - `BRANCH-REFUSAL-DISPLAY-AND-LEAF-SOURCE`: Condition: any leaf `IdentityStageCompositionRefusal` variant (every variant other than `Declaration`) is formatted via `std::fmt::Display` or inspected via `std::error::Error::source`.
//!   Decision: exhaustive `match` writes a secret-free diagnostic message rendering closed identifiers via `name()` and returns `None` from `source(&self)`.
//!   Dependency: closed identifier `name()` methods and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes secret-free diagnostic text returning `std::fmt::Result` on `fmt` and returns `None` on `source`.
//! - `BRANCH-REFUSAL-DECLARATION-SOURCE`: Condition: `IdentityStageCompositionRefusal::Declaration(err)` is formatted via `std::fmt::Display` or inspected via `std::error::Error::source`.
//!   Decision: delegates formatting to `IdentityStageDeclarationError`'s secret-free `Display` and surfaces `err` intact by reference through `source(&self)`.
//!   Dependency: `IdentityStageDeclarationError::fmt` and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes secret-free diagnostic text returning `std::fmt::Result` on `fmt` and returns `Some(err)` on `source`.
