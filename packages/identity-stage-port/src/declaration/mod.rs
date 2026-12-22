//! Closed `IdentityStageIdentifier` member identifier (`account_lifecycle`), identity binding, envelope-key registration, `ML-DSA-87` `pq_key_commitment` rotation (`X33`), `Q17g` reader-pairing coordination, device admission, rescoping, and revocation, revoked-device local purge (`EC-04`), in-place custody upgrade, identity recovery, and authority rotation boundary forms, plan parameters, input/output form bundles, runtime invocation and single-use recovery envelopes, and static `compensable`, `terminal`, and `resumable` member finality declarations over [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//!
//! This family-declaration folder sits at the base of `identity-stage-port` with zero concrete, adapter, vendor, or process-boundary dependencies and zero `port_substitute` (as an in-process application plan-stage family whose members orchestrate injected custody, pairing, wallet, identity, chain, submission, cipher, and idempotency-store ports rather than wrapping an outside OS or network service directly).
//! Every closed identifier, closed form descriptor, plan-parameter bundle, and static member declaration is totally ordered via derived `Ord` with canonical lowercase snake-case boundary spellings, computes every input and output form strictly from plan parameters and declarations with zero runtime payload reads, keeps secret and move-only single-use payloads wrapped in [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::envelope_and_pop_forms`], and [`protocol_products::intent_and_voucher_forms`] with form-descriptor-only `Debug` and `Display`, and declares explicit input-slot provenance for every output property inherited across the DAG fold.
//!
//! Requirements:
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
//! Architectural surface — closed identifiers, policy enums, and static member finality declarations:
//! - Closed boundary-admitted identifier and policy enums (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each declaring `ALL` in strictly ascending derived `Ord` order, total lowercase snake-case `const fn name(self) -> &'static str`, and boundary text admission `try_from_name(name: &str) -> <Identifier>AdmissionReturn` (`Result<Self, IdentityStageDeclarationError>`, delegated by `TryFrom<&str>`):
//!   - `IdentityStageDeclarationDomain` (`IdentityStageDeclarationDomainAdmissionReturn`; `Domain`, `DeclarationSetKind`, `MemberIdentifier`, `OperationKind`, `InputSlot`, `OutputField`, `OutputForm`, `FinalityMode`, `CompensableRefusalProfile`, `CrashRepetitionBehavior`, `InnerFamilySelection`, `CrossSlotRelation`, `CustodyCapability`, `DeviceRole`, `DevicePermission`, `SigningOrigin`, `SubmissionMode`, `Q17gPairingChannelMode`, `RecoveryMode`, `LocalPurgeTarget`, canonical snake-case spellings) typing unknown-spelling refusals without carrying closed-set names as text.
//!   - `IdentityStageDeclarationSetKind` (`IdentityStageDeclarationSetKindAdmissionReturn`; `AcceptedOperations`, `AcceptedChainForms`, `AcceptedIntentForms`, `AcceptedHandshakeForms`, `AcceptedPqCommitmentForms`, `AcceptedDidAnchorForms`, `AcceptedRecipientEnvelopePublicKeyForms`, `AcceptedRecipientPopForms`, `AcceptedPairwisePublicKeyForms`, `AcceptedPairwisePopForms`, `AcceptedPairwiseWrapCoinsForms`, `AcceptedSigningOrigins`, `AcceptedDeviceRoles`, `AcceptedCustodyCapabilities`, `AcceptedSubmissionModes`, `InnerFamilySelections`, `RequiredCrossSlotRelations`, canonical snake-case spellings) typing empty member-declaration set refusals one-to-one with every `IdentityStageMemberDeclaration` `BTreeSet` field.
//!   - `IdentityStageIdentifier` (`IdentityStageIdentifierAdmissionReturn`; `AccountLifecycle`, spelling `"account_lifecycle"`) identifying the closed `identity-stage-port` family member for plan intake and `BTreeMap` dispatch keying in `call`.
//!   - `IdentityStageOperationKind` (`IdentityStageOperationKindAdmissionReturn`; `BindIdentity`, `RegisterEnvelopeKeys`, `RotatePqKeyCommitment`, `CoordinateQ17gPairing`, `AdmitDevice`, `RescopeDevice`, `RevokeDevice`, `PurgeRevokedDeviceLocalState`, `UpgradeCustodyInPlace`, `RecoverIdentity`, `RotateAuthority`, canonical snake-case spellings), splitting `BindIdentity` from `RegisterEnvelopeKeys` so handshake-key binding and envelope-key registration preserve `IW-01` and `IW-03` single-intent separation:
//!     - Exposes `const fn expected_intent_action(self) -> Option<IntentActionKind>` mapping `BindIdentity` to `Some(IntentActionKind::BindHandshakeKey)`, `RegisterEnvelopeKeys` to `Some(IntentActionKind::RegisterEnvelopeKeys)`, `RotatePqKeyCommitment` to `Some(IntentActionKind::RotatePqKeyCommitment)`, `AdmitDevice` to `Some(IntentActionKind::AdmitDevice)`, `RescopeDevice` to `Some(IntentActionKind::RescopeDevice)`, `RevokeDevice` to `Some(IntentActionKind::RevokeDevice)`, `RotateAuthority` to `Some(IntentActionKind::TransferAuthority)`, and local/custody operations (`CoordinateQ17gPairing`, `PurgeRevokedDeviceLocalState`, `UpgradeCustodyInPlace`, `RecoverIdentity`) to `None`.
//!     - Exposes `const fn requires_root_authority(self) -> bool` returning `true` for `BindIdentity`, `RegisterEnvelopeKeys`, `RotatePqKeyCommitment`, `CoordinateQ17gPairing`, `AdmitDevice`, `RescopeDevice`, `RevokeDevice`, `UpgradeCustodyInPlace`, and `RotateAuthority`, and `false` for `PurgeRevokedDeviceLocalState` and `RecoverIdentity` (where `RecoverIdentity` further checks `IdentityRecoveryMode::requires_root_device_role`).
//!   - `IdentityStageInputSlot` (`IdentityStageInputSlotAdmissionReturn`; `Principal`, `SuccessorPrincipal`, `SignedIntent`, `HandshakeKeyCommitment`, `PqKeyCommitment`, `DidDocumentAnchor`, `EnvelopePublicKey`, `PopStatement`, `RecipientEnvelopeSecret`, `PairwiseWrapCoins`, `PresenceConfirmation`, `CompatibilityStatement`, `DeviceKeyCommitment`, `RevocationStateView`, `CustodySecret`, `PreservedParameterSet`, `PreservedSuite`, `PreservedDeployment`) and `IdentityStageOutputField` (`IdentityStageOutputFieldAdmissionReturn`; `PrincipalForm`, `HandshakeKeyCommitmentForm`, `PqKeyCommitmentForm`, `DidDocumentAnchorForm`, `EnvelopePublicKeyForm`, `PairwiseSyncEnvelopeForm`, `DeviceKeyCommitmentForm`, `PurgedLocalStateForm`, `CustodyUpgradeReceiptForm`, `PreservedParameterSetForm`, `PreservedSuiteForm`, `PreservedDeploymentForm`) typing DAG input-slot and output-field provenance without raw strings.
//!   - `IdentityStageOutputFormDescriptor` (`IdentityStageOutputFormDescriptorAdmissionReturn`; `BoundIdentity`, `RegisteredEnvelopeKeys`, `RotatedPqKeyCommitment`, `PairedReaderEnvelopeSync`, `AdmittedDevice`, `RescopedDevice`, `RevokedDevice`, `PurgedRevokedDevice`, `UpgradedCustody`, `RecoveredIdentity`, `RotatedAuthority`), exposing bijective `const fn operation_kind(self) -> IdentityStageOperationKind` and `const fn from_operation_kind(operation: IdentityStageOperationKind) -> Self`.
//!   - `IdentityStageFinalityMode` (`IdentityStageFinalityModeAdmissionReturn`; `Compensable`, `Terminal`, `Resumable`, spellings `"compensable"`, `"terminal"`, `"resumable"`), `CompensableRefusalProfile` (`CompensableRefusalProfileAdmissionReturn`; `NoPostAdmissionRefusal`, `RefusesBeforeOwnEffectOnly`, `RefusesAfterOwnEffect`), and `IdentityStageCrashRepetitionBehavior` (`IdentityStageCrashRepetitionBehaviorAdmissionReturn`; `DeduplicatedByServiceIdentity`, `MayRepeatAfterCrash`).
//!   - `IdentityStageInnerFamilySelection` (`IdentityStageInnerFamilySelectionAdmissionReturn`; `Custody`, `PairingStage`, `Wallet`, `Identity`, `Chain`, `Submission`, `IdempotencyStore`, `AtRestCipher`) and `IdentityStageCrossSlotRelation` (`IdentityStageCrossSlotRelationAdmissionReturn`; `PrincipalMatchesChainForms`, `SignedIntentMatchesChainAndAction`, `EnvelopeKeyDisjointFromWalletKey`, `PopMatchesEnvelopePublicKeyAndPrincipal`, `PqRotationSignedByExistingMlDsa87Anchor`, `PairwiseWrapCoinsMatchPairwiseEnvelopeForm`, `AuthorityRotationPreservesParameterSetAndAssetBinding`, `RevokedDevicePurgeMatchesStateViewDevice`).
//!   - `IdentityCustodyCapability` (`IdentityCustodyCapabilityAdmissionReturn`; `Signing`, `EnvelopeKey`, `IssuanceMaterial`, `ExternalKeyProtection`, `MultiDevice`, `DeviceRole`, `DeviceAdmission`, `Recovery`, `InPlaceUpgrade`, `UserPresence`, `PublisherSeed`) covering every declared `IW-02` capability.
//!   - `IdentityDeviceRole` (`IdentityDeviceRoleAdmissionReturn`; `Root`, `Reader`, spellings `"root"`, `"reader"`), exposing `const fn permits_holder_seed_custody(self) -> bool` (`true` solely for `Root`, confining `holder_seed` to root devices per `IW-05`) and `const fn permits_control_branch_mutation(self) -> bool` (`true` solely for `Root`, confining `LC-13` account control mutations to root devices).
//!   - `IdentityDevicePermission` (`IdentityDevicePermissionAdmissionReturn`; `ControlBranch`, `OperationalIntent`, `EnvelopeKeyRegistration`, `GrantAndDelivery`, `ReadAuthorizationAssertion`), exposing `const fn is_admitted_for_role(self, role: IdentityDeviceRole) -> bool` admitting every permission on `Root` and refusing `ControlBranch` on `Reader` (`IW-05`, `LC-13`).
//!   - `IdentitySigningOrigin` (`IdentitySigningOriginAdmissionReturn`; `LocalCustodyKey`, `ExternalWalletEip1193`, `ExternalWalletWalletConnect`), exposing `const fn is_external_wallet(self) -> bool`, `const fn admits_signed_intent_form(self, intent_form: SignedIntentFormDescriptor) -> bool` (confining `ExternalWalletEip1193` strictly to `SignedIntentFormDescriptor::EvmEip712` while admitting both `EvmEip712` and `PqNativeMlDsa87` on `LocalCustodyKey` and `ExternalWalletWalletConnect` per `IW-07`), and `const fn admits_envelope_key_custody(self) -> bool` (`true` solely for `LocalCustodyKey`, ensuring envelope keys are never wallet keys per `IW-01` and `IW-07`).
//!   - `IdentitySubmissionMode` (`IdentitySubmissionModeAdmissionReturn`; `PaymasterSponsored`, `RelayerSubmitted`, `SelfFunded`) sharing one signed-intent entry form across paymaster-sponsored, relayer-submitted, and self-funded execution (`LC-13`).
//!   - `Q17gPairingChannelMode` (`Q17gPairingChannelModeAdmissionReturn`; `QrCommitment512`, `CommitThenRevealMlKem1024`), `IdentityRecoveryMode` (`IdentityRecoveryModeAdmissionReturn`; `PreservePrincipalFromRootSeed`, `ExplicitBindingRotation`, `ChainHistoryEnvelopeRecovery`, exposing `const fn requires_root_device_role(self) -> bool` returning `true` for `PreservePrincipalFromRootSeed` and `ExplicitBindingRotation` and `false` for `ChainHistoryEnvelopeRecovery`), and `IdentityLocalPurgeTarget` (`IdentityLocalPurgeTargetAdmissionReturn`; `PersistedEnvelopes`, `RecipientEnvelopeSecrets`, `MemoryOnlyTransientMaterial`).
//! - Static finality, provenance, and member declaration types (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, zero production `Default`):
//!   - `IdentityStageFinalityDeclaration` (`Copy`): closed enum with arms `Compensable(CompensableRefusalProfile)`, `Terminal { can_refuse_after_admission: bool }`, and `Resumable { can_refuse_after_admission: bool }` — making post-own-effect refusal structurally unrepresentable outside `Compensable` and making `can_refuse_after_own_effect` without `can_refuse_after_admission` unrepresentable; exposes `const fn finality_mode(self) -> IdentityStageFinalityMode`, `const fn can_refuse_after_admission(self) -> bool`, `const fn can_refuse_after_own_effect(self) -> bool`, and `const fn requires_finalizer_and_compensation(self) -> bool` (`true` solely for `Compensable`).
//!   - `IdentityStageIrreversibleEffectDeclaration` (`Copy`; `pub finality: IdentityStageFinalityDeclaration`, `pub crash_repetition: IdentityStageCrashRepetitionBehavior`) and closed `IdentityStageSideEffectDeclaration` (`Copy`; `NonIrreversible { can_refuse_after_admission: bool }` or `Irreversible(IdentityStageIrreversibleEffectDeclaration)`), exposing `const fn performs_irreversible_effect(self) -> bool`, `const fn finality_declaration(self) -> Option<IdentityStageFinalityDeclaration>`, `const fn crash_repetition(self) -> Option<IdentityStageCrashRepetitionBehavior>`, `const fn can_refuse_after_admission(self) -> bool`, and `const fn can_refuse_after_own_effect(self) -> bool`.
//!   - `IdentityStageFieldInheritance` (`Copy`; `pub output_field: IdentityStageOutputField`, `pub inherited_from_slot: IdentityStageInputSlot`).
//!   - `IdentityStageMemberDeclaration` (private fields, constructed exclusively via `IdentityStageMemberDeclaration::try_new(params: IdentityStageMemberDeclarationConstructorParams) -> IdentityStageMemberDeclarationTryNewReturn` where `IdentityStageMemberDeclarationTryNewReturn = Result<IdentityStageMemberDeclaration, IdentityStageDeclarationError>`):
//!     - Holds `identifier: IdentityStageIdentifier`, non-empty `BTreeSet`s (`accepted_operations`, `accepted_chain_forms`, `accepted_intent_forms`, `accepted_handshake_forms`, `accepted_pq_commitment_forms`, `accepted_did_anchor_forms`, `accepted_recipient_envelope_public_key_forms`, `accepted_recipient_pop_forms`, `accepted_pairwise_public_key_forms`, `accepted_pairwise_pop_forms`, `accepted_pairwise_wrap_coins_forms`, `accepted_signing_origins`, `accepted_device_roles`, `accepted_custody_capabilities`, `accepted_submission_modes`, `inner_family_selections`, `required_cross_slot_relations`), and `operation_side_effects: BTreeMap<IdentityStageOperationKind, IdentityStageSideEffectDeclaration>`.
//!     - `try_new` refuses any empty accepted/selection/relation set, any non-recipient algebra inside `accepted_recipient_envelope_public_key_forms` or `accepted_recipient_pop_forms`, any non-pairwise algebra inside `accepted_pairwise_public_key_forms`, `accepted_pairwise_pop_forms`, or `accepted_pairwise_wrap_coins_forms`, and any mismatch between `operation_side_effects` keys and `accepted_operations`.
//!     - Exposes shared-reference getters for every field plus `fn side_effect_declaration_for(&self, operation: IdentityStageOperationKind) -> Option<IdentityStageSideEffectDeclaration>`.
//!
//! Architectural surface — plan parameters, form bundles, runtime envelopes, outputs, errors, and test builders:
//! - Bounds constants: `MIN_CUSTODY_ADAPTER_VERSION` (`1_u32`, refusing uninitialized zero adapter versions in `IW-02` blobs) and `MAX_REVOCATION_VIEW_AGE_SECONDS` (`MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS` = `86_400_u32` from [`protocol_products::compatibility_suite`], refusing zero or unbounded `EC-04` revocation-view freshness ceilings).
//! - Operation-specific plan-parameter structs (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, zero production `Default`) carried inside closed `IdentityStageOperationPlanParams`:
//!   - `BindIdentity(BindIdentityPlanParams { pub handshake_form: HandshakeKeyCommitmentFormDescriptor, pub did_anchor_form: DidDocumentAnchorFormDescriptor, pub submission_mode: IdentitySubmissionMode })`.
//!   - `RegisterEnvelopeKeys(RegisterEnvelopeKeysPlanParams { pub envelope_algebra: EnvelopeAlgebraIdentifier, pub credential_form: CredentialForm, pub submission_mode: IdentitySubmissionMode })`.
//!   - `RotatePqKeyCommitment(RotatePqKeyCommitmentPlanParams { pub submission_mode: IdentitySubmissionMode })` (fixing `PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87`, `SignatureSchemeId::MlDsa87`, and `ReplayKeyingModeIdentifier::RotationCounter` by construction per `X33`).
//!   - `CoordinateQ17gPairing(CoordinateQ17gPairingPlanParams { pub channel_mode: Q17gPairingChannelMode, pub pairwise_algebra: EnvelopeAlgebraIdentifier, pub recipient_envelope_algebra: EnvelopeAlgebraIdentifier, pub target_device_role: IdentityDeviceRole })`.
//!   - `AdmitDevice(AdmitDevicePlanParams { pub target_device_role: IdentityDeviceRole, pub target_device_scheme: SignatureSchemeId, pub granted_permissions: BTreeSet<IdentityDevicePermission>, pub submission_mode: IdentitySubmissionMode })`, `RescopeDevice(RescopeDevicePlanParams { pub target_device_role: IdentityDeviceRole, pub target_device_scheme: SignatureSchemeId, pub updated_permissions: BTreeSet<IdentityDevicePermission>, pub submission_mode: IdentitySubmissionMode })`, and `RevokeDevice(RevokeDevicePlanParams { pub target_device_role: IdentityDeviceRole, pub target_device_scheme: SignatureSchemeId, pub submission_mode: IdentitySubmissionMode })`.
//!   - `PurgeRevokedDeviceLocalState(PurgeRevokedDevicePlanParams { pub minimum_revocation_tier: SettlementTierIdentifier, pub max_view_age_seconds: u32, pub purge_targets: BTreeSet<IdentityLocalPurgeTarget> })`.
//!   - `UpgradeCustodyInPlace(UpgradeCustodyInPlacePlanParams { pub target_adapter_version: u32, pub recipient_envelope_algebra: EnvelopeAlgebraIdentifier, pub protected_secret_kinds: BTreeSet<SecretMaterialKind> })`.
//!   - `RecoverIdentity(RecoverIdentityPlanParams { pub recovery_mode: IdentityRecoveryMode, pub recipient_envelope_algebra: EnvelopeAlgebraIdentifier })`.
//!   - `RotateAuthority(RotateAuthorityPlanParams { pub authority_posture: DeploymentAuthorityPosture, pub successor_pq_form: PqKeyCommitmentFormDescriptor, pub submission_mode: IdentitySubmissionMode })`.
//! - Validated stage plan parameters `IdentityStagePlanParameters` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; private fields; constructed exclusively via `IdentityStagePlanParameters::try_new(params: IdentityStagePlanParametersConstructorParams) -> IdentityStagePlanParametersTryNewReturn` where `IdentityStagePlanParametersTryNewReturn = Result<IdentityStagePlanParameters, IdentityStageDeclarationError>`):
//!   - Holds `chain_forms: SuiteChainFormsIdentifier`, `caip2_chain_id: Caip2ChainId`, `signing_origin: IdentitySigningOrigin`, `acting_device_role: IdentityDeviceRole`, `required_custody_capabilities: BTreeSet<IdentityCustodyCapability>`, `admit_crash_repetition: bool`, and `operation_params: IdentityStageOperationPlanParams`.
//!   - Exposes getters for every field plus `const fn operation_kind(&self) -> IdentityStageOperationKind`, `const fn expected_principal_form(&self) -> PrincipalIdFormDescriptor`, `const fn expected_signed_intent_form(&self) -> Option<SignedIntentFormDescriptor>`, and `const fn expected_replay_keying_mode(&self) -> Option<ReplayKeyingModeIdentifier>`.
//! - Closed form-descriptor bundles (carrying zero runtime payload values; computable strictly from declarations and plan parameters for pre-fold DAG admission and pre-decode receipt acceptance):
//!   - `IdentityStageInputFormBundle` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): closed 11-arm enum pairing each `IdentityStageOperationKind` with its named slot-descriptor struct (`BindIdentityInputForms`, `RegisterEnvelopeKeysInputForms`, `RotatePqKeyCommitmentInputForms`, `CoordinateQ17gPairingInputForms`, `DeviceMutationInputForms` shared across `AdmitDevice`/`RescopeDevice`/`RevokeDevice`, `PurgeRevokedDeviceInputForms`, `UpgradeCustodyInPlaceInputForms`, `RecoverIdentityInputForms`, `RotateAuthorityInputForms`), exposing `const fn operation_kind(&self) -> IdentityStageOperationKind`.
//!   - `IdentityStageOutputFormBundle` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; private fields; constructed exclusively via `IdentityStageOutputFormBundle::try_new(params: IdentityStageOutputFormBundleConstructorParams) -> IdentityStageOutputFormBundleTryNewReturn`): holds `operation_kind: IdentityStageOperationKind`, `output_form: IdentityStageOutputFormDescriptor`, `principal_form: PrincipalIdFormDescriptor`, and non-empty `inherited_fields: BTreeSet<IdentityStageFieldInheritance>`, exposing shared-reference getters for every field.
//! - Family call, port, runtime invocation, single-use input recovery, and committed boundary output types:
//!   - `IdentityStageCallParams { pub identifier: IdentityStageIdentifier, pub plan_params: IdentityStagePlanParameters }` and `IdentityStagePortParams { pub plan_params: IdentityStagePlanParameters }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`).
//!   - `IdentityStageFreshInput` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug` and `Display`): closed 11-arm enum (`BindIdentity(BindIdentityFreshInput)`, `RegisterEnvelopeKeys(RegisterEnvelopeKeysFreshInput)`, `RotatePqKeyCommitment(RotatePqKeyCommitmentFreshInput)`, `CoordinateQ17gPairing(CoordinateQ17gPairingFreshInput)`, `AdmitDevice(DeviceMutationFreshInput)`, `RescopeDevice(DeviceMutationFreshInput)`, `RevokeDevice(DeviceMutationFreshInput)`, `PurgeRevokedDeviceLocalState(PurgeRevokedDeviceFreshInput)`, `UpgradeCustodyInPlace(UpgradeCustodyInPlaceFreshInput)`, `RecoverIdentity(RecoverIdentityFreshInput)`, `RotateAuthority(RotateAuthorityFreshInput)`), exposing `const fn operation_kind(&self) -> IdentityStageOperationKind`, `fn input_form_bundle(&self) -> IdentityStageInputFormBundle`, and consuming `fn into_unconsumed_single_use_inputs(self) -> IdentityStageUnconsumedInputs`.
//!   - Invariant-guarded fresh-input constructors (`try_new` returning `Result<Self, IdentityStageDeclarationError>`): `CoordinateQ17gPairingFreshInput::try_new` (enforcing recipient delivery `EnvelopeSecretKeyProduct` so `holder_seed` and memory-only `dk_pair` never enter pairwise wrap, pairwise `WrapCoinsProduct`, and `PublicSingleUseMaterialKind::PresenceConfirmationNonce` `SingleUseWrapper`), `PurgeRevokedDeviceFreshInput::try_new` (enforcing `revocation_view_age_seconds <= MAX_REVOCATION_VIEW_AGE_SECONDS`), `UpgradeCustodyInPlaceFreshInput::try_new` (enforcing `previous_adapter_version >= MIN_CUSTODY_ADAPTER_VERSION`, non-zero `64`-byte `wrapping_key_id` and `derivation_params_digest`, and `SecretCustodyClass::CustodyProtected` `SecretWrapper`), and `RotateAuthorityFreshInput::try_new` (enforcing `current_authority != successor_authority`).
//!   - `IdentityStageUnconsumedInputs` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug` and `Display`): closed enum holding `None`, `SignedIntent(Box<SignedIntentProduct>)`, or `PairwisePairing { pairwise_wrap_coins: Box<WrapCoinsProduct>, presence_confirmation: SingleUseWrapper }` (boxing large move-only products to keep `IdentityStageError` compact without reference-sharing), exposing `const fn is_empty(&self) -> bool`.
//!   - `IdentityStageInvocationEnvelope` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug` and `Display`): `Fresh(Box<IdentityStageFreshInput>)` or `ResumeByKey`.
//!   - `IdentityStagePayload` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, metadata-only `Debug` and `Display`): `{ pub idempotency_key: ExecutionStageIdempotencyKey, pub envelope: IdentityStageInvocationEnvelope }` using the narrowed non-`SagaRun` key from [`boundary_wrappers::idempotency_primitives`].
//!   - `IdentityStageOutput` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`, holding zero secret material):
//!     - Closed 11-arm enum (`BoundIdentity(BoundIdentityOutput)`, `RegisteredEnvelopeKeys(RegisteredEnvelopeKeysOutput)`, `RotatedPqKeyCommitment(RotatedPqKeyCommitmentOutput)`, `PairedReaderEnvelopeSync(PairedReaderEnvelopeSyncOutput)`, `AdmittedDevice(DeviceRegistryMutationOutput)`, `RescopedDevice(DeviceRegistryMutationOutput)`, `RevokedDevice(RevokedDeviceOutput)`, `PurgedRevokedDevice(PurgedRevokedDeviceOutput)`, `UpgradedCustody(UpgradedCustodyOutput)`, `RecoveredIdentity(RecoveredIdentityOutput)`, `RotatedAuthority(RotatedAuthorityOutput)`), exposing `const fn form_descriptor(&self) -> IdentityStageOutputFormDescriptor` and `fn output_form_bundle(&self) -> &IdentityStageOutputFormBundle`.
//!     - Invariant-guarded output constructors (`try_new`): `PairedReaderEnvelopeSyncOutput` (enforcing pairwise `EnvelopeProductFormDescriptor`), `PurgedRevokedDeviceOutput` (enforcing both `PersistedEnvelopes` and `RecipientEnvelopeSecrets` purged), `UpgradedCustodyOutput` (enforcing `retired_previous_adapter_version >= MIN_CUSTODY_ADAPTER_VERSION` and `active_adapter_version > retired_previous_adapter_version`), and `RotatedAuthorityOutput` (enforcing `previous_authority != successor_authority` while carrying preserved `ParameterSetDigest`, `CompatibilitySuiteId`, and `DeploymentId`).
//! - Uniquely owned secret-free typed error `IdentityStageDeclarationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`):
//!   - Boundary identifier admission: `UnknownIdentifierName { domain: IdentityStageDeclarationDomain, unrecognized_name: String }`.
//!   - Member declaration invariants: `EmptyDeclarationSet { set_kind: IdentityStageDeclarationSetKind }`, `NonRecipientEnvelopeFormInRecipientSet { envelope_algebra: EnvelopeAlgebraIdentifier }`, `NonPairwiseEnvelopeFormInPairwiseSet { envelope_algebra: EnvelopeAlgebraIdentifier }`, and `OperationSideEffectKeySetMismatch { operation: IdentityStageOperationKind }`.
//!   - Plan parameter chain, signing, role, and binding invariants: `Caip2NamespaceMismatchForChainForms { chain_forms: SuiteChainFormsIdentifier, actual_namespace: Caip2ChainNamespace }`, `SigningOriginDisallowsIntentForm { signing_origin: IdentitySigningOrigin, intent_form: SignedIntentFormDescriptor }`, `EmptyRequiredCustodyCapabilities`, `RootDeviceRoleRequired { operation: IdentityStageOperationKind }`, `HandshakeFormDisallowedForBinding { chain_forms: SuiteChainFormsIdentifier, handshake_form: HandshakeKeyCommitmentFormDescriptor }`, `NonRecipientEnvelopeAlgebra { envelope_algebra: EnvelopeAlgebraIdentifier }`, `IncompatibleCredentialFormForEnvelopeAlgebra { envelope_algebra: EnvelopeAlgebraIdentifier, credential_form: CredentialForm }`, and `CapabilityChoiceDisallowedForChainForms { chain_forms: SuiteChainFormsIdentifier, capability_choice: AlgebraicCapabilityChoice }`.
//!   - Plan parameter pairing, device, purge, custody, and authority invariants: `NonPairwisePairingAlgebra { envelope_algebra: EnvelopeAlgebraIdentifier }`, `PairingTargetMustBeReader { target_device_role: IdentityDeviceRole }`, `DeviceSchemeDisallowed { chain_forms: SuiteChainFormsIdentifier, scheme_id: SignatureSchemeId }`, `EmptyDevicePermissionSet`, `PermissionDisallowedForDeviceRole { role: IdentityDeviceRole, permission: IdentityDevicePermission }`, `InvalidRevocationViewAgeBound { actual_seconds: u32, max_seconds: u32 }`, `IncompleteRevokedDevicePurgeTargets`, `ZeroCustodyAdapterVersion`, `EmptyProtectedSecretKinds`, `MemoryOnlySecretKindForbiddenInCustody { material_kind: SecretMaterialKind }`, and `AuthorityRotationRequiresExplicitPublisher { actual_posture: DeploymentAuthorityPosture }`.
//!   - Output form bundle, fresh input, and output invariants: `OutputFormOperationMismatch { expected_operation: IdentityStageOperationKind, actual_output_form: IdentityStageOutputFormDescriptor }`, `EmptyOutputFieldInheritance`, `InvalidPresenceConfirmationForm { actual_form: SingleUseFormDescriptor }`, `InvalidPairwiseWrapCoinsForm { actual_form: WrapCoinsFormDescriptor }`, `ZeroCustodyWrappingKeyId`, `ZeroCustodyDerivationParamsDigest`, `UnchangedAuthorityPrincipal`, `NonPairwiseSyncEnvelopeForm { actual_form: EnvelopeProductFormDescriptor }`, and `CustodyUpgradeVersionDidNotAdvance { previous_version: u32, active_version: u32 }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `<Type>Overrides` and `build_<type>` builders for every owned struct and constructor-params struct declared in this folder (omitting enum builders on closed sums whose arm structs each have their own builders), reusing upstream builders from [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//!   - Constant-time `PartialEq` and `Eq` on `IdentityStageFreshInput`, `IdentityStageUnconsumedInputs`, `IdentityStageInvocationEnvelope`, and `IdentityStagePayload`.
//!
//! Branches (canonical `Ord` and `ALL` ordering across all closed identifier, policy, finality, plan-parameter, and input-form types):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ALL` on every parameterless closed identifier and policy enum (`IdentityStageDeclarationDomain` through `IdentityLocalPurgeTarget`) is inspected across adjacent pairs and `BTreeSet` insertion, and parameterized closed enums (`IdentityStageFinalityDeclaration`, `IdentityStageSideEffectDeclaration`, `IdentityStageOperationPlanParams`, `IdentityStageInputFormBundle`) are compared across variants and inner fields.
//!   Decision: derived `Ord` ranks every parameterless closed set in strictly ascending `ALL` order and ranks parameterized closed enums by declared variant then declared field order.
//!   Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically in strictly ascending order with deterministic parameterized-enum ordering.
//!
//! Branches (`name` across all closed identifier and policy enums):
//! - `BRANCH-IDENTIFIER-SPELLING`: Condition: any closed variant of `IdentityStageDeclarationDomain`, `IdentityStageDeclarationSetKind`, `IdentityStageIdentifier`, `IdentityStageOperationKind`, `IdentityStageInputSlot`, `IdentityStageOutputField`, `IdentityStageOutputFormDescriptor`, `IdentityStageFinalityMode`, `CompensableRefusalProfile`, `IdentityStageCrashRepetitionBehavior`, `IdentityStageInnerFamilySelection`, `IdentityStageCrossSlotRelation`, `IdentityCustodyCapability`, `IdentityDeviceRole`, `IdentityDevicePermission`, `IdentitySigningOrigin`, `IdentitySubmissionMode`, `Q17gPairingChannelMode`, `IdentityRecoveryMode`, or `IdentityLocalPurgeTarget` is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct static lowercase snake-case `&'static str` spelling (`"account_lifecycle"` on `IdentityStageIdentifier::AccountLifecycle`).
//!   Dependency: none.
//!   Outcome: returns the variant's distinct static `&'static str` spelling.
//!
//! Branches (`try_from_name` and `TryFrom<&str>` across all closed identifier and policy enums):
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` equals the declared spelling of one variant in the target closed enum's `ALL` slice.
//!   Decision: total spelling comparison locates the unique variant owning `name`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no spelling in the target closed enum's `ALL` slice.
//!   Decision: spelling scan exhausts `ALL` without a match and refuses fail-closed.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(IdentityStageDeclarationError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//!
//! Branches (`IdentityStageOperationKind::expected_intent_action` and `IdentityStageOperationKind::requires_root_authority`):
//! - `BRANCH-OPERATION-INTENT-ACTION-PRESENT`: Condition: `self` is an on-chain signed-intent operation (`BindIdentity`, `RegisterEnvelopeKeys`, `RotatePqKeyCommitment`, `AdmitDevice`, `RescopeDevice`, `RevokeDevice`, or `RotateAuthority`).
//!   Decision: exhaustive `match` maps each on-chain operation to its unique `IntentActionKind` from [`protocol_products::intent_and_voucher_forms`] (`BindHandshakeKey`, `RegisterEnvelopeKeys`, `RotatePqKeyCommitment`, `AdmitDevice`, `RescopeDevice`, `RevokeDevice`, or `TransferAuthority`).
//!   Dependency: none.
//!   Outcome: returns `Some(IntentActionKind)`.
//! - `BRANCH-OPERATION-INTENT-ACTION-NONE`: Condition: `self` is a local or custody-coordination operation (`CoordinateQ17gPairing`, `PurgeRevokedDeviceLocalState`, `UpgradeCustodyInPlace`, or `RecoverIdentity`).
//!   Decision: exhaustive `match` classifies the operation as requiring no on-chain `SignedIntentProduct`.
//!   Dependency: none.
//!   Outcome: returns `None`.
//! - `BRANCH-OPERATION-ROOT-AUTHORITY`: Condition: `self` is any closed `IdentityStageOperationKind` variant evaluated via `requires_root_authority(self)`.
//!   Decision: exhaustive `match` returns `true` for control-branch, pairing-initiator, custody-upgrade, and authority-rotation operations and `false` for `PurgeRevokedDeviceLocalState` and `RecoverIdentity` (which delegates root checks to `IdentityRecoveryMode::requires_root_device_role`).
//!   Dependency: none.
//!   Outcome: returns `true` or `false`.
//!
//! Branches (`IdentityStageOutputFormDescriptor::operation_kind` and `IdentityStageOutputFormDescriptor::from_operation_kind`):
//! - `BRANCH-OUTPUT-FORM-OPERATION-BIJECTION`: Condition: any closed `IdentityStageOutputFormDescriptor` or `IdentityStageOperationKind` variant is mapped through `operation_kind(self)` or `from_operation_kind(operation)`.
//!   Decision: exhaustive `match` maps each of the 11 output form descriptors to its exact `IdentityStageOperationKind` and back.
//!   Dependency: none.
//!   Outcome: returns the bijectively paired `IdentityStageOperationKind` or `IdentityStageOutputFormDescriptor`.
//!
//! Branches (`IdentityDeviceRole::permits_holder_seed_custody`, `IdentityDeviceRole::permits_control_branch_mutation`, and `IdentityDevicePermission::is_admitted_for_role`):
//! - `BRANCH-DEVICE-ROLE-ROOT-PRIVILEGES`: Condition: `role == IdentityDeviceRole::Root`.
//!   Decision: exhaustive `match` permits `holder_seed` custody, control-branch account mutation, and every closed `IdentityDevicePermission` variant on root devices (`IW-05`, `LC-13`).
//!   Dependency: none.
//!   Outcome: returns `true`.
//! - `BRANCH-DEVICE-ROLE-READER-RESTRICTIONS`: Condition: `role == IdentityDeviceRole::Reader` on `permits_holder_seed_custody`, `permits_control_branch_mutation`, or `IdentityDevicePermission::ControlBranch.is_admitted_for_role(role)`.
//!   Decision: exhaustive `match` confines `holder_seed` and `ControlBranch` authority strictly off reader devices (`IW-05`, `LC-13`).
//!   Dependency: none.
//!   Outcome: returns `false`.
//! - `BRANCH-DEVICE-ROLE-READER-NON-CONTROL-PERMISSION`: Condition: `role == IdentityDeviceRole::Reader` and `permission` is `OperationalIntent`, `EnvelopeKeyRegistration`, `GrantAndDelivery`, or `ReadAuthorizationAssertion`.
//!   Decision: exhaustive `match` admits non-control device permissions on reader devices.
//!   Dependency: none.
//!   Outcome: returns `true`.
//!
//! Branches (`IdentitySigningOrigin::is_external_wallet`, `IdentitySigningOrigin::admits_signed_intent_form`, and `IdentitySigningOrigin::admits_envelope_key_custody`):
//! - `BRANCH-SIGNING-ORIGIN-LOCAL-CUSTODY`: Condition: `self == IdentitySigningOrigin::LocalCustodyKey`.
//!   Decision: exhaustive `match` classifies the origin as local custody (`is_external_wallet == false`), admits both `SignedIntentFormDescriptor::EvmEip712` and `SignedIntentFormDescriptor::PqNativeMlDsa87`, and admits local envelope-key custody (`IW-01`, `IW-07`).
//!   Dependency: none.
//!   Outcome: returns `false` for `is_external_wallet` and `true` for `admits_signed_intent_form` and `admits_envelope_key_custody`.
//! - `BRANCH-SIGNING-ORIGIN-EIP1193-WALLET`: Condition: `self == IdentitySigningOrigin::ExternalWalletEip1193`.
//!   Decision: exhaustive `match` classifies the origin as external signing-only (`is_external_wallet == true`, `admits_envelope_key_custody == false`), admits `SignedIntentFormDescriptor::EvmEip712` (`eip155`), and refuses `SignedIntentFormDescriptor::PqNativeMlDsa87` (`chainpq`, `IW-07`).
//!   Dependency: none.
//!   Outcome: returns `true` for `EvmEip712` and `is_external_wallet`, and `false` for `PqNativeMlDsa87` and `admits_envelope_key_custody`.
//! - `BRANCH-SIGNING-ORIGIN-WALLETCONNECT`: Condition: `self == IdentitySigningOrigin::ExternalWalletWalletConnect`.
//!   Decision: exhaustive `match` classifies the origin as external signing-only (`is_external_wallet == true`, `admits_envelope_key_custody == false`) while admitting both `SignedIntentFormDescriptor::EvmEip712` and `SignedIntentFormDescriptor::PqNativeMlDsa87` (`ct_signIntent`, `IW-07`).
//!   Dependency: none.
//!   Outcome: returns `true` for `is_external_wallet` and `admits_signed_intent_form`, and `false` for `admits_envelope_key_custody`.
//!
//! Branches (`IdentityRecoveryMode::requires_root_device_role`):
//! - `BRANCH-RECOVERY-MODE-ROOT-REQUIRED`: Condition: `self` is `PreservePrincipalFromRootSeed` or `ExplicitBindingRotation`.
//!   Decision: exhaustive `match` requires a `Root` device for seed recovery or explicit binding rotation (`IW-05`).
//!   Dependency: none.
//!   Outcome: returns `true`.
//! - `BRANCH-RECOVERY-MODE-CHAIN-ENVELOPE-ANY-ROLE`: Condition: `self == IdentityRecoveryMode::ChainHistoryEnvelopeRecovery`.
//!   Decision: exhaustive `match` allows any device role lacking a held envelope to recover it from chain history without `holder_seed` (`IW-05`).
//!   Dependency: none.
//!   Outcome: returns `false`.
//!
//! Branches (`IdentityStageFinalityDeclaration` and `IdentityStageSideEffectDeclaration` projections):
//! - `BRANCH-FINALITY-COMPENSABLE`: Condition: `IdentityStageFinalityDeclaration::Compensable(profile)` is queried via `finality_mode`, `can_refuse_after_admission`, `can_refuse_after_own_effect`, or `requires_finalizer_and_compensation`.
//!   Decision: exhaustive `match` maps `Compensable` to `IdentityStageFinalityMode::Compensable` with `requires_finalizer_and_compensation == true`, `can_refuse_after_admission == (profile != NoPostAdmissionRefusal)`, and `can_refuse_after_own_effect == (profile == RefusesAfterOwnEffect)`.
//!   Dependency: none.
//!   Outcome: returns the exact `IdentityStageFinalityMode` or `bool`.
//! - `BRANCH-FINALITY-TERMINAL-AND-RESUMABLE`: Condition: `IdentityStageFinalityDeclaration::Terminal { can_refuse_after_admission }` or `IdentityStageFinalityDeclaration::Resumable { can_refuse_after_admission }` is queried.
//!   Decision: exhaustive `match` maps to `Terminal` or `Resumable` with `requires_finalizer_and_compensation == false`, `can_refuse_after_own_effect == false`, and the declared `can_refuse_after_admission`.
//!   Dependency: none.
//!   Outcome: returns the exact `IdentityStageFinalityMode` or `bool`.
//! - `BRANCH-SIDE-EFFECT-DECLARATION-PROJECTIONS`: Condition: `IdentityStageSideEffectDeclaration::NonIrreversible` or `IdentityStageSideEffectDeclaration::Irreversible` is queried via `performs_irreversible_effect`, `finality_declaration`, `crash_repetition`, `can_refuse_after_admission`, or `can_refuse_after_own_effect`.
//!   Decision: exhaustive `match` returns `false`/`None` for finality and crash repetition on `NonIrreversible` and delegates directly to `IdentityStageIrreversibleEffectDeclaration` on `Irreversible`.
//!   Dependency: `IdentityStageFinalityDeclaration::can_refuse_after_admission` and `IdentityStageFinalityDeclaration::can_refuse_after_own_effect`.
//!   Outcome: returns the exact `bool` or `Option` projection.
//!
//! Branches (`IdentityStageMemberDeclaration::try_new` and `IdentityStageMemberDeclaration::side_effect_declaration_for`):
//! - `BRANCH-MEMBER-DECLARATION-EMPTY-SET`: Condition: any accepted form, capability, selection, or cross-slot relation `BTreeSet` in `params` is empty.
//!   Decision: refuses incomplete member declaration fail-closed before fold admission.
//!   Dependency: none.
//!   Outcome: returns `Err(IdentityStageDeclarationError::EmptyDeclarationSet { set_kind })`.
//! - `BRANCH-MEMBER-DECLARATION-NON-RECIPIENT-ENVELOPE`: Condition: any descriptor in `accepted_recipient_envelope_public_key_forms` or `accepted_recipient_pop_forms` has `!descriptor.envelope_algebra().is_recipient_delivery_algebra()`.
//!   Decision: refuses pairwise pairing algebras in on-chain recipient envelope registration slots (`IW-03`, `IW-05`).
//!   Dependency: `EnvelopePublicKeyFormDescriptor::envelope_algebra`, `PopStatementFormDescriptor::envelope_algebra`, and `EnvelopeAlgebraIdentifier::is_recipient_delivery_algebra`.
//!   Outcome: returns `Err(IdentityStageDeclarationError::NonRecipientEnvelopeFormInRecipientSet { envelope_algebra })`.
//! - `BRANCH-MEMBER-DECLARATION-NON-PAIRWISE-ENVELOPE`: Condition: any descriptor in `accepted_pairwise_public_key_forms`, `accepted_pairwise_pop_forms`, or `accepted_pairwise_wrap_coins_forms` has `!descriptor.envelope_algebra().is_pairwise_device_pairing_algebra()`.
//!   Decision: refuses recipient delivery algebras in `Q17g` pairwise reader-pairing slots (`IW-05`, `X33`).
//!   Dependency: `EnvelopePublicKeyFormDescriptor::envelope_algebra`, `PopStatementFormDescriptor::envelope_algebra`, `WrapCoinsFormDescriptor::envelope_algebra`, and `EnvelopeAlgebraIdentifier::is_pairwise_device_pairing_algebra`.
//!   Outcome: returns `Err(IdentityStageDeclarationError::NonPairwiseEnvelopeFormInPairwiseSet { envelope_algebra })`.
//! - `BRANCH-MEMBER-DECLARATION-SIDE-EFFECT-KEY-MISMATCH`: Condition: the key set of `params.operation_side_effects` does not match `params.accepted_operations` identically (an admitted operation lacks a finality declaration, or an unadmitted operation has an extraneous entry).
//!   Decision: refuses mismatched static finality declarations ahead of fold admission.
//!   Dependency: none.
//!   Outcome: returns `Err(IdentityStageDeclarationError::OperationSideEffectKeySetMismatch { operation })`.
//! - `BRANCH-MEMBER-DECLARATION-VALID`: Condition: all accepted sets are non-empty, recipient and pairwise envelope algebras are segregated by slot class, and `operation_side_effects` covers `accepted_operations` identically.
//!   Decision: admits static member declaration into owned private fields.
//!   Dependency: none.
//!   Outcome: returns `Ok(IdentityStageMemberDeclaration)`.
//! - `BRANCH-MEMBER-DECLARATION-SIDE-EFFECT-LOOKUP`: Condition: `side_effect_declaration_for(&self, operation)` looks up `operation` in `self.operation_side_effects`.
//!   Decision: returns the declared `IdentityStageSideEffectDeclaration` when `operation` is admitted and `None` otherwise.
//!   Dependency: none.
//!   Outcome: returns `Option<IdentityStageSideEffectDeclaration>`.
//!
//! Branches (`IdentityStagePlanParameters::try_new` and projections):
//! - `BRANCH-PLAN-PARAMS-CAIP2-NAMESPACE-MISMATCH`: Condition: `params.chain_forms == SuiteChainFormsIdentifier::Evm` with `params.caip2_chain_id.namespace() != Caip2ChainNamespace::Eip155`, or `params.chain_forms == SuiteChainFormsIdentifier::ChainPq` with `params.caip2_chain_id.namespace() != Caip2ChainNamespace::ChainPq`.
//!   Decision: refuses cross-namespace `CAIP-2` chain-ID binding (`IW-07`, `LC-13`).
//!   Dependency: `Caip2ChainId::namespace`.
//!   Outcome: returns `Err(IdentityStageDeclarationError::Caip2NamespaceMismatchForChainForms { chain_forms, actual_namespace })`.
//! - `BRANCH-PLAN-PARAMS-SIGNING-ORIGIN-INTENT-DISALLOWED`: Condition: `params.operation_params` names an intent-bearing operation (`expected_intent_action().is_some()`) and `!params.signing_origin.admits_signed_intent_form(expected_intent_form)`.
//!   Decision: refuses `ExternalWalletEip1193` on `ChainPq` `PqNativeMlDsa87` intents (`IW-07`).
//!   Dependency: `IdentitySigningOrigin::admits_signed_intent_form`.
//!   Outcome: returns `Err(IdentityStageDeclarationError::SigningOriginDisallowsIntentForm { signing_origin, intent_form })`.
//! - `BRANCH-PLAN-PARAMS-EMPTY-CUSTODY-CAPABILITIES`: Condition: `params.required_custody_capabilities.is_empty()`.
//!   Decision: refuses identity stage plan declaring zero `IW-02` custody capabilities.
//!   Dependency: none.
//!   Outcome: returns `Err(IdentityStageDeclarationError::EmptyRequiredCustodyCapabilities)`.
//! - `BRANCH-PLAN-PARAMS-ROOT-ROLE-REQUIRED`: Condition: `params.acting_device_role != IdentityDeviceRole::Root` while either `operation.requires_root_authority()` holds or `RecoverIdentity` selects a `recovery_mode` with `recovery_mode.requires_root_device_role()`.
//!   Decision: refuses reader devices from initiating control-branch mutations, `Q17g` pairing, custody upgrade, root-seed recovery, or authority rotation (`IW-05`, `LC-13`).
//!   Dependency: `IdentityStageOperationKind::requires_root_authority` and `IdentityRecoveryMode::requires_root_device_role`.
//!   Outcome: returns `Err(IdentityStageDeclarationError::RootDeviceRoleRequired { operation })`.
//! - `BRANCH-PLAN-PARAMS-BIND-HANDSHAKE-FORM-DISALLOWED`: Condition: `BindIdentity` selects `HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner`, or selects `LaunchStageHandshake` when `chain_forms == SuiteChainFormsIdentifier::ChainPq`.
//!   Decision: refuses non-handshake signer forms and classical launch-stage handshake forms on `ChainPq` (`IW-03`, `X33`).
//!   Dependency: none.
//!   Outcome: returns `Err(IdentityStageDeclarationError::HandshakeFormDisallowedForBinding { chain_forms, handshake_form })`.
//! - `BRANCH-PLAN-PARAMS-REGISTER-ENVELOPE-INVALID`: Condition: `RegisterEnvelopeKeys` selects an `envelope_algebra` failing `is_recipient_delivery_algebra()`, a `credential_form` failing `envelope_algebra.admits_credential_form(credential_form)`, or a `credential_form.capability_choice()` failing `chain_forms.admits_capability_choice(...)`.
//!   Decision: refuses incompatible recipient envelope-key, credential-form, or chain-form combinations (`IW-01`, `IW-03`).
//!   Dependency: `EnvelopeAlgebraIdentifier::is_recipient_delivery_algebra`, `EnvelopeAlgebraIdentifier::admits_credential_form`, `CredentialForm::capability_choice`, and `SuiteChainFormsIdentifier::admits_capability_choice`.
//!   Outcome: returns `Err(NonRecipientEnvelopeAlgebra | IncompatibleCredentialFormForEnvelopeAlgebra | CapabilityChoiceDisallowedForChainForms)`.
//! - `BRANCH-PLAN-PARAMS-Q17G-PAIRING-INVALID`: Condition: `CoordinateQ17gPairing` selects a non-pairwise `pairwise_algebra`, a non-recipient `recipient_envelope_algebra`, or `target_device_role != IdentityDeviceRole::Reader`.
//!   Decision: confines `Q17g` pairing strictly to hedged `ML-KEM-1024` / `MLKEM1024-P384` pairwise wrapping of recipient envelope secrets toward a `Reader` device (`IW-05`, `X33`).
//!   Dependency: `EnvelopeAlgebraIdentifier::is_pairwise_device_pairing_algebra` and `EnvelopeAlgebraIdentifier::is_recipient_delivery_algebra`.
//!   Outcome: returns `Err(NonPairwisePairingAlgebra | NonRecipientEnvelopeAlgebra | PairingTargetMustBeReader)`.
//! - `BRANCH-PLAN-PARAMS-DEVICE-MUTATION-INVALID`: Condition: `AdmitDevice`, `RescopeDevice`, or `RevokeDevice` names a `target_device_scheme` failing `is_admitted_for_handshake_binding() || target_device_scheme == SignatureSchemeId::Secp256k1` on `Evm` (excluding ingest-only `EcdsaP256` and `EcdsaP384` while admitting classical `Base` `ERC-1271` `Secp256k1` device signers) or failing `is_post_quantum_or_hybrid()` on `ChainPq` (refusing classical `Ed25519` and `Secp256k1` per `X33`), or `AdmitDevice`/`RescopeDevice` passes empty permissions or any permission failing `permission.is_admitted_for_role(target_device_role)`.
//!   Decision: enforces chain-scoped `(scheme_id, key_commitment)` device-registry admission and confines `ControlBranch` permissions off `Reader` devices (`IW-05`, `LC-13`, `X33`).
//!   Dependency: `SignatureSchemeId::is_admitted_for_handshake_binding`, `SignatureSchemeId::is_post_quantum_or_hybrid`, and `IdentityDevicePermission::is_admitted_for_role`.
//!   Outcome: returns `Err(DeviceSchemeDisallowed | EmptyDevicePermissionSet | PermissionDisallowedForDeviceRole)`.
//! - `BRANCH-PLAN-PARAMS-PURGE-INVALID`: Condition: `PurgeRevokedDeviceLocalState` sets `max_view_age_seconds == 0` or `> MAX_REVOCATION_VIEW_AGE_SECONDS` (`86_400`), or omits `PersistedEnvelopes` or `RecipientEnvelopeSecrets` from `purge_targets`.
//!   Decision: enforces bounded `EC-04` state-view freshness and complete local purge of persisted envelopes and envelope secrets.
//!   Dependency: none.
//!   Outcome: returns `Err(InvalidRevocationViewAgeBound | IncompleteRevokedDevicePurgeTargets)`.
//! - `BRANCH-PLAN-PARAMS-CUSTODY-UPGRADE-INVALID`: Condition: `UpgradeCustodyInPlace` sets `target_adapter_version < MIN_CUSTODY_ADAPTER_VERSION` (`1`), passes a non-recipient `recipient_envelope_algebra`, passes empty `protected_secret_kinds`, or includes any `SecretMaterialKind` with `custody_class() == SecretCustodyClass::MemoryOnly`.
//!   Decision: enforces `IW-02` versioned upgrade bounds and `IW-04` prohibition against persisting decrypted credentials, piece-group keys, or ephemeral secrets in custody.
//!   Dependency: `EnvelopeAlgebraIdentifier::is_recipient_delivery_algebra` and `SecretMaterialKind::custody_class`.
//!   Outcome: returns `Err(ZeroCustodyAdapterVersion | NonRecipientEnvelopeAlgebra | EmptyProtectedSecretKinds | MemoryOnlySecretKindForbiddenInCustody)`.
//! - `BRANCH-PLAN-PARAMS-RECOVERY-AND-AUTHORITY-INVALID`: Condition: `RecoverIdentity` passes a non-recipient `recipient_envelope_algebra`, or `RotateAuthority` sets `authority_posture != DeploymentAuthorityPosture::ExplicitPublisher`.
//!   Decision: enforces recipient envelope algebra on recovery (`IW-05`) and explicit-publisher authority posture on authority rotation (`IW-06`).
//!   Dependency: `EnvelopeAlgebraIdentifier::is_recipient_delivery_algebra`.
//!   Outcome: returns `Err(NonRecipientEnvelopeAlgebra | AuthorityRotationRequiresExplicitPublisher)`.
//! - `BRANCH-PLAN-PARAMS-VALID-AND-PROJECTIONS`: Condition: all chain, signing-origin, device-role, custody-capability, and operation-specific invariants hold; `operation_kind`, `expected_principal_form`, `expected_signed_intent_form`, and `expected_replay_keying_mode` are queried on the validated `IdentityStagePlanParameters`.
//!   Decision: admits `IdentityStagePlanParameters` into private fields and projects `expected_principal_form` from `SuiteChainFormsIdentifier::principal_form`, `expected_signed_intent_form` (`Some(EvmEip712)` or `Some(PqNativeMlDsa87)` on intent-bearing operations; `None` on local/custody operations), and `expected_replay_keying_mode` (`Some(RotationCounter)` on `RotatePqKeyCommitment`, `Some(IntentCounter)` on other intent-bearing operations, `None` otherwise — strictly excluding signature-byte nullifiers per `X33`).
//!   Dependency: `SuiteChainFormsIdentifier::principal_form` and `IdentityStageOperationKind::expected_intent_action`.
//!   Outcome: returns `Ok(IdentityStagePlanParameters)` and exact form/replay projections.
//!
//! Branches (`IdentityStageInputFormBundle::operation_kind` and `IdentityStageOutputFormBundle::try_new`):
//! - `BRANCH-INPUT-FORM-BUNDLE-OPERATION`: Condition: any closed variant of `IdentityStageInputFormBundle` is queried via `operation_kind(&self)`.
//!   Decision: exhaustive `match` maps each of the 11 input form-bundle variants to its matching `IdentityStageOperationKind`.
//!   Dependency: none.
//!   Outcome: returns `IdentityStageOperationKind`.
//! - `BRANCH-OUTPUT-FORM-BUNDLE-OPERATION-MISMATCH`: Condition: `params.output_form.operation_kind() != params.operation_kind`.
//!   Decision: refuses mismatched output form descriptor and operation kind.
//!   Dependency: `IdentityStageOutputFormDescriptor::operation_kind`.
//!   Outcome: returns `Err(IdentityStageDeclarationError::OutputFormOperationMismatch { expected_operation, actual_output_form })`.
//! - `BRANCH-OUTPUT-FORM-BUNDLE-EMPTY-INHERITANCE`: Condition: `params.output_form.operation_kind() == params.operation_kind` and `params.inherited_fields.is_empty()`.
//!   Decision: refuses output form bundle declaring zero input-slot provenance links (`IW-06`, DAG fold provenance).
//!   Dependency: none.
//!   Outcome: returns `Err(IdentityStageDeclarationError::EmptyOutputFieldInheritance)`.
//! - `BRANCH-OUTPUT-FORM-BUNDLE-VALID`: Condition: `params.output_form.operation_kind() == params.operation_kind` and `!params.inherited_fields.is_empty()`.
//!   Decision: admits validated output form bundle into private fields.
//!   Dependency: none.
//!   Outcome: returns `Ok(IdentityStageOutputFormBundle)`.
//!
//! Branches (`CoordinateQ17gPairingFreshInput::try_new`, `PurgeRevokedDeviceFreshInput::try_new`, `UpgradeCustodyInPlaceFreshInput::try_new`, and `RotateAuthorityFreshInput::try_new`):
//! - `BRANCH-FRESH-Q17G-PAIRING-INVALID`: Condition: `recipient_envelope_secret.form_descriptor().envelope_algebra()` is not a recipient delivery algebra, `pairwise_wrap_coins.form_descriptor().envelope_algebra()` is not a pairwise pairing algebra, or `presence_confirmation.form_descriptor()` is not `SingleUseFormDescriptor::PublicUnscoped { material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce, .. }`.
//!   Decision: refuses invalid secret, unhedged/wrong-algebra wrap coins, or non-presence-nonce tokens ahead of `Q17g` execution (`IW-05`, `X33`).
//!   Dependency: `EnvelopeSecretKeyProduct::form_descriptor`, `WrapCoinsProduct::form_descriptor`, `SingleUseWrapper::form_descriptor`, `EnvelopeAlgebraIdentifier::is_recipient_delivery_algebra`, and `EnvelopeAlgebraIdentifier::is_pairwise_device_pairing_algebra`.
//!   Outcome: returns `Err(NonRecipientEnvelopeAlgebra | InvalidPairwiseWrapCoinsForm | InvalidPresenceConfirmationForm)`.
//! - `BRANCH-FRESH-Q17G-PAIRING-VALID`: Condition: recipient envelope secret, pairwise wrap coins, and `PresenceConfirmationNonce` wrapper all satisfy their form invariants.
//!   Decision: constructs validated move-only `CoordinateQ17gPairingFreshInput`.
//!   Dependency: none.
//!   Outcome: returns `Ok(CoordinateQ17gPairingFreshInput)`.
//! - `BRANCH-FRESH-PURGE-AGE-OUT-OF-BOUNDS`: Condition: `params.revocation_view_age_seconds > MAX_REVOCATION_VIEW_AGE_SECONDS` (`86_400`).
//!   Decision: refuses unbounded revocation state-view age (`EC-04`).
//!   Dependency: none.
//!   Outcome: returns `Err(IdentityStageDeclarationError::InvalidRevocationViewAgeBound { actual_seconds, max_seconds: MAX_REVOCATION_VIEW_AGE_SECONDS })`.
//! - `BRANCH-FRESH-PURGE-VALID`: Condition: `params.revocation_view_age_seconds <= MAX_REVOCATION_VIEW_AGE_SECONDS`.
//!   Decision: constructs validated `PurgeRevokedDeviceFreshInput`.
//!   Dependency: none.
//!   Outcome: returns `Ok(PurgeRevokedDeviceFreshInput)`.
//! - `BRANCH-FRESH-CUSTODY-UPGRADE-INVALID`: Condition: `previous_adapter_version < MIN_CUSTODY_ADAPTER_VERSION`, `wrapping_key_id == [0_u8; BYTES64_IDENTIFIER_BYTES]`, `derivation_params_digest == [0_u8; BYTES64_IDENTIFIER_BYTES]`, or `custody_secret.form_descriptor().custody_class() == SecretCustodyClass::MemoryOnly`.
//!   Decision: refuses uninitialized `IW-02` metadata or `IW-04` memory-only secret persistence.
//!   Dependency: `SecretWrapper::form_descriptor` and `SecretFormDescriptor::custody_class`.
//!   Outcome: returns `Err(ZeroCustodyAdapterVersion | ZeroCustodyWrappingKeyId | ZeroCustodyDerivationParamsDigest | MemoryOnlySecretKindForbiddenInCustody)`.
//! - `BRANCH-FRESH-CUSTODY-UPGRADE-VALID`: Condition: `previous_adapter_version >= MIN_CUSTODY_ADAPTER_VERSION`, non-zero wrapping-key ID and derivation digest, and `CustodyProtected` `custody_secret`.
//!   Decision: constructs validated `UpgradeCustodyInPlaceFreshInput`.
//!   Dependency: none.
//!   Outcome: returns `Ok(UpgradeCustodyInPlaceFreshInput)`.
//! - `BRANCH-FRESH-AUTHORITY-ROTATION-UNCHANGED`: Condition: `params.current_authority == params.successor_authority`.
//!   Decision: refuses no-op self-rotation of authority principal (`IW-06`).
//!   Dependency: none.
//!   Outcome: returns `Err(IdentityStageDeclarationError::UnchangedAuthorityPrincipal)`.
//! - `BRANCH-FRESH-AUTHORITY-ROTATION-VALID`: Condition: `params.current_authority != params.successor_authority`.
//!   Decision: constructs validated `RotateAuthorityFreshInput`.
//!   Dependency: none.
//!   Outcome: returns `Ok(RotateAuthorityFreshInput)`.
//!
//! Branches (`IdentityStageFreshInput::operation_kind`, `IdentityStageFreshInput::input_form_bundle`, `IdentityStageFreshInput::into_unconsumed_single_use_inputs`, and `IdentityStageUnconsumedInputs::is_empty`):
//! - `BRANCH-FRESH-INPUT-FORM-PROJECTION`: Condition: any of the 11 variants of `IdentityStageFreshInput` is queried via `operation_kind(&self)` or `input_form_bundle(&self)`.
//!   Decision: exhaustive `match` reads closed form descriptors directly from contained product and wrapper handles without copying or exposing secret bytes.
//!   Dependency: `form_descriptor` accessors on [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//!   Outcome: returns the exact `IdentityStageOperationKind` or `IdentityStageInputFormBundle`.
//! - `BRANCH-FRESH-INPUT-EXTRACT-SINGLE-USE-INTENT`: Condition: `self` is one of the 7 intent-bearing operations (`BindIdentity`, `RegisterEnvelopeKeys`, `RotatePqKeyCommitment`, `AdmitDevice`, `RescopeDevice`, `RevokeDevice`, or `RotateAuthority`).
//!   Decision: moves `signed_intent` unchanged into `IdentityStageUnconsumedInputs::SignedIntent(Box::new(signed_intent))` for pre-effect error recovery while dropping non-single-use fields.
//!   Dependency: none.
//!   Outcome: returns `IdentityStageUnconsumedInputs::SignedIntent(_)` (`is_empty() == false`).
//! - `BRANCH-FRESH-INPUT-EXTRACT-PAIRWISE-SINGLE-USE`: Condition: `self` is `IdentityStageFreshInput::CoordinateQ17gPairing(_)`.
//!   Decision: moves `pairwise_wrap_coins` and `presence_confirmation` unchanged into `IdentityStageUnconsumedInputs::PairwisePairing` while dropping and zeroizing `recipient_envelope_secret`.
//!   Dependency: none.
//!   Outcome: returns `IdentityStageUnconsumedInputs::PairwisePairing { .. }` (`is_empty() == false`).
//! - `BRANCH-FRESH-INPUT-EXTRACT-NO-SINGLE-USE`: Condition: `self` is `PurgeRevokedDeviceLocalState`, `UpgradeCustodyInPlace`, or `RecoverIdentity`.
//!   Decision: drops and zeroizes any secret input with zero single-use wrappers remaining.
//!   Dependency: none.
//!   Outcome: returns `IdentityStageUnconsumedInputs::None` (`is_empty() == true`).
//!
//! Branches (`PairedReaderEnvelopeSyncOutput::try_new`, `PurgedRevokedDeviceOutput::try_new`, `UpgradedCustodyOutput::try_new`, `RotatedAuthorityOutput::try_new`, `IdentityStageOutput::form_descriptor`, and `IdentityStageOutput::output_form_bundle`):
//! - `BRANCH-OUTPUT-PAIRWISE-SYNC-INVALID`: Condition: `!params.pairwise_envelope.form_descriptor().envelope_algebra().is_pairwise_device_pairing_algebra()`.
//!   Decision: refuses non-pairwise envelope product on `Q17g` pairing output (`IW-05`).
//!   Dependency: `EnvelopeProduct::form_descriptor`, `EnvelopeProductFormDescriptor::envelope_algebra`, and `EnvelopeAlgebraIdentifier::is_pairwise_device_pairing_algebra`.
//!   Outcome: returns `Err(IdentityStageDeclarationError::NonPairwiseSyncEnvelopeForm { actual_form })`.
//! - `BRANCH-OUTPUT-PAIRWISE-SYNC-VALID`: Condition: `params.pairwise_envelope` carries a pairwise `Q17g` sync form (`MlKem1024PairwiseSecretSync` or `MlKem1024P384PairwiseSecretSync`).
//!   Decision: constructs validated `PairedReaderEnvelopeSyncOutput`.
//!   Dependency: none.
//!   Outcome: returns `Ok(PairedReaderEnvelopeSyncOutput)`.
//! - `BRANCH-OUTPUT-PURGE-INCOMPLETE`: Condition: `params.purged_targets` omits `IdentityLocalPurgeTarget::PersistedEnvelopes` or `IdentityLocalPurgeTarget::RecipientEnvelopeSecrets`.
//!   Decision: refuses incomplete revoked-device purge receipt (`EC-04`).
//!   Dependency: none.
//!   Outcome: returns `Err(IdentityStageDeclarationError::IncompleteRevokedDevicePurgeTargets)`.
//! - `BRANCH-OUTPUT-PURGE-VALID`: Condition: `params.purged_targets` contains both `PersistedEnvelopes` and `RecipientEnvelopeSecrets`.
//!   Decision: constructs validated `PurgedRevokedDeviceOutput`.
//!   Dependency: none.
//!   Outcome: returns `Ok(PurgedRevokedDeviceOutput)`.
//! - `BRANCH-OUTPUT-CUSTODY-UPGRADE-INVALID`: Condition: `params.retired_previous_adapter_version < MIN_CUSTODY_ADAPTER_VERSION` or `params.active_adapter_version <= params.retired_previous_adapter_version`.
//!   Decision: refuses zero or non-advancing custody-upgrade retirement receipts (`IW-02`).
//!   Dependency: none.
//!   Outcome: returns `Err(ZeroCustodyAdapterVersion | CustodyUpgradeVersionDidNotAdvance)`.
//! - `BRANCH-OUTPUT-CUSTODY-UPGRADE-VALID`: Condition: `params.retired_previous_adapter_version >= MIN_CUSTODY_ADAPTER_VERSION` and `params.active_adapter_version > params.retired_previous_adapter_version`.
//!   Decision: constructs validated `UpgradedCustodyOutput`.
//!   Dependency: none.
//!   Outcome: returns `Ok(UpgradedCustodyOutput)`.
//! - `BRANCH-OUTPUT-AUTHORITY-ROTATION-UNCHANGED`: Condition: `params.previous_authority == params.successor_authority`.
//!   Decision: refuses unchanged authority principal on rotation output (`IW-06`).
//!   Dependency: none.
//!   Outcome: returns `Err(IdentityStageDeclarationError::UnchangedAuthorityPrincipal)`.
//! - `BRANCH-OUTPUT-AUTHORITY-ROTATION-VALID`: Condition: `params.previous_authority != params.successor_authority`.
//!   Decision: constructs validated `RotatedAuthorityOutput` preserving `ParameterSetDigest`, `CompatibilitySuiteId`, and `DeploymentId` unchanged (`IW-06`).
//!   Dependency: none.
//!   Outcome: returns `Ok(RotatedAuthorityOutput)`.
//! - `BRANCH-OUTPUT-PROJECTIONS`: Condition: any of the 11 variants of `IdentityStageOutput` is queried via `form_descriptor(&self)` or `output_form_bundle(&self)`.
//!   Decision: exhaustive `match` returns the variant's closed `IdentityStageOutputFormDescriptor` or `&IdentityStageOutputFormBundle`.
//!   Dependency: none.
//!   Outcome: returns `IdentityStageOutputFormDescriptor` or `&IdentityStageOutputFormBundle`.
//!
//! Branches (`Debug`/`Display` on move-only runtime containers and `IdentityStageDeclarationError::fmt` / `std::error::Error::source`):
//! - `BRANCH-RUNTIME-FORM-ONLY-DIAGNOSTICS`: Condition: `IdentityStageFreshInput`, `IdentityStageUnconsumedInputs`, `IdentityStageInvocationEnvelope`, or `IdentityStagePayload` is formatted via `std::fmt::Debug` or `std::fmt::Display`.
//!   Decision: formats closed operation kind, input form bundle, single-use form descriptors, and non-secret `ExecutionStageIdempotencyKey` metadata alone without reading or rendering any secret or single-use payload bytes (`IW-04`, `IW-05`).
//!   Dependency: `std::fmt::Formatter::debug_struct`, `std::fmt::Formatter::write_fmt`, and upstream form-descriptor-only `Debug`/`Display` implementations.
//!   Outcome: writes secret-free metadata-only diagnostic output and returns `std::fmt::Result`.
//! - `BRANCH-DECLARATION-ERROR-DISPLAY-AND-SOURCE`: Condition: any `IdentityStageDeclarationError` variant is formatted via `std::fmt::Display` or inspected via `std::error::Error::source`.
//!   Decision: exhaustive `match` writes a secret-free diagnostic message naming closed identifiers via `name()` and numeric bounds, and returns `None` from `source(&self)` (all declaration variants are leaf validation errors).
//!   Dependency: closed identifier `name()` methods and `std::fmt::Formatter::write_fmt`.
//!   Outcome: returns `std::fmt::Result` on `fmt` and `None` on `source`.

#[cfg(any(test, feature = "test-support"))]
mod ct_equality;
mod declaration_and_plan;
mod diagnostics;
mod error_fmt;
mod identifiers;
mod identifiers_policy;
mod interface;
mod interface_error;
mod interface_plan_and_forms;
mod interface_policy_and_decl;
mod interface_runtime_and_error;
mod member_declaration;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_forms;
#[cfg(any(test, feature = "test-support"))]
mod mock_outputs;
#[cfg(any(test, feature = "test-support"))]
mod mock_plan_params;
#[cfg(any(test, feature = "test-support"))]
mod mock_runtime;
mod outputs;
mod runtime_and_outputs;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_fresh_inputs;
#[cfg(test)]
mod test_member_and_plan;
#[cfg(test)]
mod test_outputs_and_diagnostics;
#[cfg(test)]
mod test_plan_operations;
#[cfg(test)]
mod test_plan_parameters;

pub use self::interface::{
    AdmitDevicePlanParams, BindIdentityFreshInput, BindIdentityInputForms, BindIdentityPlanParams,
    BoundIdentityOutput, CompensableRefusalProfile, CompensableRefusalProfileAdmissionReturn,
    CoordinateQ17gPairingFreshInput, CoordinateQ17gPairingFreshInputConstructorParams,
    CoordinateQ17gPairingFreshInputTryNewReturn, CoordinateQ17gPairingInputForms,
    CoordinateQ17gPairingPlanParams, DeviceMutationFreshInput, DeviceMutationInputForms,
    DeviceRegistryMutationOutput, IdentityCustodyCapability,
    IdentityCustodyCapabilityAdmissionReturn, IdentityDevicePermission,
    IdentityDevicePermissionAdmissionReturn, IdentityDeviceRole, IdentityDeviceRoleAdmissionReturn,
    IdentityLocalPurgeTarget, IdentityLocalPurgeTargetAdmissionReturn, IdentityRecoveryMode,
    IdentityRecoveryModeAdmissionReturn, IdentitySigningOrigin,
    IdentitySigningOriginAdmissionReturn, IdentityStageCallParams,
    IdentityStageCrashRepetitionBehavior, IdentityStageCrashRepetitionBehaviorAdmissionReturn,
    IdentityStageCrossSlotRelation, IdentityStageCrossSlotRelationAdmissionReturn,
    IdentityStageDeclarationDomain, IdentityStageDeclarationDomainAdmissionReturn,
    IdentityStageDeclarationError, IdentityStageDeclarationSetKind,
    IdentityStageDeclarationSetKindAdmissionReturn, IdentityStageFieldInheritance,
    IdentityStageFinalityDeclaration, IdentityStageFinalityMode,
    IdentityStageFinalityModeAdmissionReturn, IdentityStageFreshInput, IdentityStageIdentifier,
    IdentityStageIdentifierAdmissionReturn, IdentityStageInnerFamilySelection,
    IdentityStageInnerFamilySelectionAdmissionReturn, IdentityStageInputFormBundle,
    IdentityStageInputSlot, IdentityStageInputSlotAdmissionReturn, IdentityStageInvocationEnvelope,
    IdentityStageIrreversibleEffectDeclaration, IdentityStageMemberDeclaration,
    IdentityStageMemberDeclarationConstructorParams, IdentityStageMemberDeclarationTryNewReturn,
    IdentityStageOperationKind, IdentityStageOperationKindAdmissionReturn,
    IdentityStageOperationPlanParams, IdentityStageOutput, IdentityStageOutputField,
    IdentityStageOutputFieldAdmissionReturn, IdentityStageOutputFormBundle,
    IdentityStageOutputFormBundleConstructorParams, IdentityStageOutputFormBundleTryNewReturn,
    IdentityStageOutputFormDescriptor, IdentityStageOutputFormDescriptorAdmissionReturn,
    IdentityStagePayload, IdentityStagePlanParameters,
    IdentityStagePlanParametersConstructorParams, IdentityStagePlanParametersTryNewReturn,
    IdentityStagePortParams, IdentityStageSideEffectDeclaration, IdentityStageUnconsumedInputs,
    IdentitySubmissionMode, IdentitySubmissionModeAdmissionReturn, MAX_REVOCATION_VIEW_AGE_SECONDS,
    MIN_CUSTODY_ADAPTER_VERSION, PairedReaderEnvelopeSyncOutput,
    PairedReaderEnvelopeSyncOutputConstructorParams, PairedReaderEnvelopeSyncOutputTryNewReturn,
    PurgeRevokedDeviceFreshInput, PurgeRevokedDeviceFreshInputConstructorParams,
    PurgeRevokedDeviceFreshInputTryNewReturn, PurgeRevokedDeviceInputForms,
    PurgeRevokedDevicePlanParams, PurgedRevokedDeviceOutput,
    PurgedRevokedDeviceOutputConstructorParams, PurgedRevokedDeviceOutputTryNewReturn,
    Q17gPairingChannelMode, Q17gPairingChannelModeAdmissionReturn, RecoverIdentityFreshInput,
    RecoverIdentityInputForms, RecoverIdentityPlanParams, RecoveredIdentityOutput,
    RegisterEnvelopeKeysFreshInput, RegisterEnvelopeKeysInputForms, RegisterEnvelopeKeysPlanParams,
    RegisteredEnvelopeKeysOutput, RescopeDevicePlanParams, RevokeDevicePlanParams,
    RevokedDeviceOutput, RotateAuthorityFreshInput, RotateAuthorityFreshInputConstructorParams,
    RotateAuthorityFreshInputTryNewReturn, RotateAuthorityInputForms, RotateAuthorityPlanParams,
    RotatePqKeyCommitmentFreshInput, RotatePqKeyCommitmentInputForms,
    RotatePqKeyCommitmentPlanParams, RotatedAuthorityOutput,
    RotatedAuthorityOutputConstructorParams, RotatedAuthorityOutputTryNewReturn,
    RotatedPqKeyCommitmentOutput, UpgradeCustodyInPlaceFreshInput,
    UpgradeCustodyInPlaceFreshInputConstructorParams, UpgradeCustodyInPlaceFreshInputTryNewReturn,
    UpgradeCustodyInPlaceInputForms, UpgradeCustodyInPlacePlanParams, UpgradedCustodyOutput,
    UpgradedCustodyOutputConstructorParams, UpgradedCustodyOutputTryNewReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    AdmitDevicePlanParamsOverrides, BindIdentityFreshInputOverrides,
    BindIdentityInputFormsOverrides, BindIdentityPlanParamsOverrides, BoundIdentityOutputOverrides,
    CoordinateQ17gPairingFreshInputConstructorParamsOverrides,
    CoordinateQ17gPairingInputFormsOverrides, CoordinateQ17gPairingPlanParamsOverrides,
    DeviceMutationFreshInputOverrides, DeviceMutationInputFormsOverrides,
    DeviceRegistryMutationOutputOverrides, IdentityStageCallParamsOverrides,
    IdentityStageFieldInheritanceOverrides, IdentityStageIrreversibleEffectDeclarationOverrides,
    IdentityStageMemberDeclarationConstructorParamsOverrides,
    IdentityStageOutputFormBundleConstructorParamsOverrides, IdentityStagePayloadOverrides,
    IdentityStagePlanParametersConstructorParamsOverrides, IdentityStagePortParamsOverrides,
    PairedReaderEnvelopeSyncOutputConstructorParamsOverrides,
    PurgeRevokedDeviceFreshInputConstructorParamsOverrides, PurgeRevokedDeviceInputFormsOverrides,
    PurgeRevokedDevicePlanParamsOverrides, PurgedRevokedDeviceOutputConstructorParamsOverrides,
    RecoverIdentityFreshInputOverrides, RecoverIdentityInputFormsOverrides,
    RecoverIdentityPlanParamsOverrides, RecoveredIdentityOutputOverrides,
    RegisterEnvelopeKeysFreshInputOverrides, RegisterEnvelopeKeysInputFormsOverrides,
    RegisterEnvelopeKeysPlanParamsOverrides, RegisteredEnvelopeKeysOutputOverrides,
    RescopeDevicePlanParamsOverrides, RevokeDevicePlanParamsOverrides,
    RevokedDeviceOutputOverrides, RotateAuthorityFreshInputConstructorParamsOverrides,
    RotateAuthorityInputFormsOverrides, RotateAuthorityPlanParamsOverrides,
    RotatePqKeyCommitmentFreshInputOverrides, RotatePqKeyCommitmentInputFormsOverrides,
    RotatePqKeyCommitmentPlanParamsOverrides, RotatedAuthorityOutputConstructorParamsOverrides,
    RotatedPqKeyCommitmentOutputOverrides,
    UpgradeCustodyInPlaceFreshInputConstructorParamsOverrides,
    UpgradeCustodyInPlaceInputFormsOverrides, UpgradeCustodyInPlacePlanParamsOverrides,
    UpgradedCustodyOutputConstructorParamsOverrides, build_admit_device_plan_params,
    build_bind_identity_fresh_input, build_bind_identity_input_forms,
    build_bind_identity_plan_params, build_bound_identity_output,
    build_coordinate_q17g_pairing_fresh_input,
    build_coordinate_q17g_pairing_fresh_input_constructor_params,
    build_coordinate_q17g_pairing_input_forms, build_coordinate_q17g_pairing_plan_params,
    build_device_mutation_fresh_input, build_device_mutation_input_forms,
    build_device_registry_mutation_output, build_identity_stage_call_params,
    build_identity_stage_field_inheritance, build_identity_stage_irreversible_effect_declaration,
    build_identity_stage_member_declaration,
    build_identity_stage_member_declaration_constructor_params,
    build_identity_stage_output_form_bundle,
    build_identity_stage_output_form_bundle_constructor_params, build_identity_stage_payload,
    build_identity_stage_plan_parameters, build_identity_stage_plan_parameters_constructor_params,
    build_identity_stage_port_params, build_paired_reader_envelope_sync_output,
    build_paired_reader_envelope_sync_output_constructor_params,
    build_purge_revoked_device_fresh_input,
    build_purge_revoked_device_fresh_input_constructor_params,
    build_purge_revoked_device_input_forms, build_purge_revoked_device_plan_params,
    build_purged_revoked_device_output, build_purged_revoked_device_output_constructor_params,
    build_recover_identity_fresh_input, build_recover_identity_input_forms,
    build_recover_identity_plan_params, build_recovered_identity_output,
    build_register_envelope_keys_fresh_input, build_register_envelope_keys_input_forms,
    build_register_envelope_keys_plan_params, build_registered_envelope_keys_output,
    build_rescope_device_plan_params, build_revoke_device_plan_params, build_revoked_device_output,
    build_rotate_authority_fresh_input, build_rotate_authority_fresh_input_constructor_params,
    build_rotate_authority_input_forms, build_rotate_authority_plan_params,
    build_rotate_pq_key_commitment_fresh_input, build_rotate_pq_key_commitment_input_forms,
    build_rotate_pq_key_commitment_plan_params, build_rotated_authority_output,
    build_rotated_authority_output_constructor_params, build_rotated_pq_key_commitment_output,
    build_upgrade_custody_in_place_fresh_input,
    build_upgrade_custody_in_place_fresh_input_constructor_params,
    build_upgrade_custody_in_place_input_forms, build_upgrade_custody_in_place_plan_params,
    build_upgraded_custody_output, build_upgraded_custody_output_constructor_params,
};
