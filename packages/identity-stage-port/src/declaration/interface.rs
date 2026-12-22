//! Public constants, closed identifiers, policy enums, static finality declarations, provenance records, and member-declaration types for [`super`], re-exporting policy/declaration, plan/form, runtime/output, and error interfaces.

use protocol_products::compatibility_suite::MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS;

pub use super::interface_error::IdentityStageDeclarationError;
pub use super::interface_plan_and_forms::{
    AdmitDevicePlanParams, BindIdentityInputForms, BindIdentityPlanParams,
    CoordinateQ17gPairingInputForms, CoordinateQ17gPairingPlanParams, DeviceMutationInputForms,
    IdentityStageCallParams, IdentityStageInputFormBundle, IdentityStageOperationPlanParams,
    IdentityStageOutputFormBundle, IdentityStageOutputFormBundleConstructorParams,
    IdentityStageOutputFormBundleTryNewReturn, IdentityStagePlanParameters,
    IdentityStagePlanParametersConstructorParams, IdentityStagePlanParametersTryNewReturn,
    IdentityStagePortParams, PurgeRevokedDeviceInputForms, PurgeRevokedDevicePlanParams,
    RecoverIdentityInputForms, RecoverIdentityPlanParams, RegisterEnvelopeKeysInputForms,
    RegisterEnvelopeKeysPlanParams, RescopeDevicePlanParams, RevokeDevicePlanParams,
    RotateAuthorityInputForms, RotateAuthorityPlanParams, RotatePqKeyCommitmentInputForms,
    RotatePqKeyCommitmentPlanParams, UpgradeCustodyInPlaceInputForms,
    UpgradeCustodyInPlacePlanParams,
};
pub use super::interface_policy_and_decl::{
    IdentityCustodyCapability, IdentityCustodyCapabilityAdmissionReturn, IdentityDevicePermission,
    IdentityDevicePermissionAdmissionReturn, IdentityDeviceRole, IdentityDeviceRoleAdmissionReturn,
    IdentityLocalPurgeTarget, IdentityLocalPurgeTargetAdmissionReturn, IdentityRecoveryMode,
    IdentityRecoveryModeAdmissionReturn, IdentitySigningOrigin,
    IdentitySigningOriginAdmissionReturn, IdentityStageFieldInheritance,
    IdentityStageFinalityDeclaration, IdentityStageIrreversibleEffectDeclaration,
    IdentityStageMemberDeclaration, IdentityStageMemberDeclarationConstructorParams,
    IdentityStageMemberDeclarationTryNewReturn, IdentityStageSideEffectDeclaration,
    IdentitySubmissionMode, IdentitySubmissionModeAdmissionReturn, Q17gPairingChannelMode,
    Q17gPairingChannelModeAdmissionReturn,
};
pub use super::interface_runtime_and_error::{
    BindIdentityFreshInput, BoundIdentityOutput, CoordinateQ17gPairingFreshInput,
    CoordinateQ17gPairingFreshInputConstructorParams, CoordinateQ17gPairingFreshInputTryNewReturn,
    DeviceMutationFreshInput, DeviceRegistryMutationOutput, IdentityStageFreshInput,
    IdentityStageInvocationEnvelope, IdentityStageOutput, IdentityStagePayload,
    IdentityStageUnconsumedInputs, PairedReaderEnvelopeSyncOutput,
    PairedReaderEnvelopeSyncOutputConstructorParams, PairedReaderEnvelopeSyncOutputTryNewReturn,
    PurgeRevokedDeviceFreshInput, PurgeRevokedDeviceFreshInputConstructorParams,
    PurgeRevokedDeviceFreshInputTryNewReturn, PurgedRevokedDeviceOutput,
    PurgedRevokedDeviceOutputConstructorParams, PurgedRevokedDeviceOutputTryNewReturn,
    RecoverIdentityFreshInput, RecoveredIdentityOutput, RegisterEnvelopeKeysFreshInput,
    RegisteredEnvelopeKeysOutput, RevokedDeviceOutput, RotateAuthorityFreshInput,
    RotateAuthorityFreshInputConstructorParams, RotateAuthorityFreshInputTryNewReturn,
    RotatePqKeyCommitmentFreshInput, RotatedAuthorityOutput,
    RotatedAuthorityOutputConstructorParams, RotatedAuthorityOutputTryNewReturn,
    RotatedPqKeyCommitmentOutput, UpgradeCustodyInPlaceFreshInput,
    UpgradeCustodyInPlaceFreshInputConstructorParams, UpgradeCustodyInPlaceFreshInputTryNewReturn,
    UpgradedCustodyOutput, UpgradedCustodyOutputConstructorParams,
    UpgradedCustodyOutputTryNewReturn,
};

/// Minimum valid custody adapter schema version (`1_u32`), refusing uninitialized zero versions in `IW-02` blobs.
pub const MIN_CUSTODY_ADAPTER_VERSION: u32 = 1_u32;

/// Maximum admitted revocation-view freshness age in seconds (`86_400_u32`, `EC-04`).
pub const MAX_REVOCATION_VIEW_AGE_SECONDS: u32 = MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS;

pub(super) type InternalAdmissionReturn<T> = Result<T, IdentityStageDeclarationError>;

/// Closed domain identifier typing unknown-spelling refusals across every closed enum in [`super`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityStageDeclarationDomain {
    /// Domain of [`IdentityStageDeclarationDomain`] itself (`"domain"`).
    Domain,
    /// Domain of [`IdentityStageDeclarationSetKind`] (`"declaration_set_kind"`).
    DeclarationSetKind,
    /// Domain of [`IdentityStageIdentifier`] (`"member_identifier"`).
    MemberIdentifier,
    /// Domain of [`IdentityStageOperationKind`] (`"operation_kind"`).
    OperationKind,
    /// Domain of [`IdentityStageInputSlot`] (`"input_slot"`).
    InputSlot,
    /// Domain of [`IdentityStageOutputField`] (`"output_field"`).
    OutputField,
    /// Domain of [`IdentityStageOutputFormDescriptor`] (`"output_form"`).
    OutputForm,
    /// Domain of [`IdentityStageFinalityMode`] (`"finality_mode"`).
    FinalityMode,
    /// Domain of [`CompensableRefusalProfile`] (`"compensable_refusal_profile"`).
    CompensableRefusalProfile,
    /// Domain of [`IdentityStageCrashRepetitionBehavior`] (`"crash_repetition_behavior"`).
    CrashRepetitionBehavior,
    /// Domain of [`IdentityStageInnerFamilySelection`] (`"inner_family_selection"`).
    InnerFamilySelection,
    /// Domain of [`IdentityStageCrossSlotRelation`] (`"cross_slot_relation"`).
    CrossSlotRelation,
    /// Domain of [`IdentityCustodyCapability`] (`"custody_capability"`).
    CustodyCapability,
    /// Domain of [`IdentityDeviceRole`] (`"device_role"`).
    DeviceRole,
    /// Domain of [`IdentityDevicePermission`] (`"device_permission"`).
    DevicePermission,
    /// Domain of [`IdentitySigningOrigin`] (`"signing_origin"`).
    SigningOrigin,
    /// Domain of [`IdentitySubmissionMode`] (`"submission_mode"`).
    SubmissionMode,
    /// Domain of [`Q17gPairingChannelMode`] (`"q17g_pairing_channel_mode"`).
    Q17gPairingChannelMode,
    /// Domain of [`IdentityRecoveryMode`] (`"recovery_mode"`).
    RecoveryMode,
    /// Domain of [`IdentityLocalPurgeTarget`] (`"local_purge_target"`).
    LocalPurgeTarget,
}

/// Two-arm boundary admission return type for [`IdentityStageDeclarationDomain`].
pub type IdentityStageDeclarationDomainAdmissionReturn =
    Result<IdentityStageDeclarationDomain, IdentityStageDeclarationError>;

/// Closed identifier typing empty `BTreeSet` member-declaration refusals one-to-one with every set field of [`IdentityStageMemberDeclaration`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityStageDeclarationSetKind {
    /// `accepted_operations` set (`"accepted_operations"`).
    AcceptedOperations,
    /// `accepted_chain_forms` set (`"accepted_chain_forms"`).
    AcceptedChainForms,
    /// `accepted_intent_forms` set (`"accepted_intent_forms"`).
    AcceptedIntentForms,
    /// `accepted_handshake_forms` set (`"accepted_handshake_forms"`).
    AcceptedHandshakeForms,
    /// `accepted_pq_commitment_forms` set (`"accepted_pq_commitment_forms"`).
    AcceptedPqCommitmentForms,
    /// `accepted_did_anchor_forms` set (`"accepted_did_anchor_forms"`).
    AcceptedDidAnchorForms,
    /// `accepted_recipient_envelope_public_key_forms` set (`"accepted_recipient_envelope_public_key_forms"`).
    AcceptedRecipientEnvelopePublicKeyForms,
    /// `accepted_recipient_pop_forms` set (`"accepted_recipient_pop_forms"`).
    AcceptedRecipientPopForms,
    /// `accepted_pairwise_public_key_forms` set (`"accepted_pairwise_public_key_forms"`).
    AcceptedPairwisePublicKeyForms,
    /// `accepted_pairwise_pop_forms` set (`"accepted_pairwise_pop_forms"`).
    AcceptedPairwisePopForms,
    /// `accepted_pairwise_wrap_coins_forms` set (`"accepted_pairwise_wrap_coins_forms"`).
    AcceptedPairwiseWrapCoinsForms,
    /// `accepted_signing_origins` set (`"accepted_signing_origins"`).
    AcceptedSigningOrigins,
    /// `accepted_device_roles` set (`"accepted_device_roles"`).
    AcceptedDeviceRoles,
    /// `accepted_custody_capabilities` set (`"accepted_custody_capabilities"`).
    AcceptedCustodyCapabilities,
    /// `accepted_submission_modes` set (`"accepted_submission_modes"`).
    AcceptedSubmissionModes,
    /// `inner_family_selections` set (`"inner_family_selections"`).
    InnerFamilySelections,
    /// `required_cross_slot_relations` set (`"required_cross_slot_relations"`).
    RequiredCrossSlotRelations,
}

/// Two-arm boundary admission return type for [`IdentityStageDeclarationSetKind`].
pub type IdentityStageDeclarationSetKindAdmissionReturn =
    Result<IdentityStageDeclarationSetKind, IdentityStageDeclarationError>;

/// Closed `identity-stage-port` family member identifier for plan intake and `BTreeMap` dispatch keying.
///
/// # Examples
///
/// ```
/// // Covers: IW-01, IW-03, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME
/// // Contract: IdentityStageIdentifier::AccountLifecycle spells "account_lifecycle" and round-trips try_from_name.
/// // Arrange: IdentityStageIdentifier::AccountLifecycle.
/// // Act: inspect name() and admit via try_from_name.
/// // Assert: spelling equals "account_lifecycle" and try_from_name returns Ok(AccountLifecycle).
/// use identity_stage_port::declaration::{
///     IdentityStageDeclarationError, IdentityStageIdentifier,
/// };
///
/// // Arrange
/// let id = IdentityStageIdentifier::AccountLifecycle;
///
/// // Act
/// let admitted = IdentityStageIdentifier::try_from_name(id.name())?;
///
/// // Assert
/// assert_eq!(id.name(), "account_lifecycle");
/// assert_eq!(admitted, IdentityStageIdentifier::AccountLifecycle);
/// # Ok::<(), IdentityStageDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityStageIdentifier {
    /// Account identity lifecycle stage member (`"account_lifecycle"`).
    AccountLifecycle,
}

/// Two-arm boundary admission return type for [`IdentityStageIdentifier`].
pub type IdentityStageIdentifierAdmissionReturn =
    Result<IdentityStageIdentifier, IdentityStageDeclarationError>;

/// Closed identity-stage operation classification splitting handshake-key binding from envelope-key registration (`IW-01` to `IW-07`, `EC-04`, `LC-13`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: IW-01, IW-03, EC-04, LC-13, X33, BRANCH-OPERATION-INTENT-ACTION-PRESENT, BRANCH-OPERATION-INTENT-ACTION-NONE, BRANCH-OPERATION-ROOT-AUTHORITY, BRANCH-OUTPUT-FORM-OPERATION-BIJECTION
/// // Contract: BindIdentity and RegisterEnvelopeKeys map to distinct IntentActionKind values while PurgeRevokedDeviceLocalState is local without root authority, and output forms biject with operations.
/// // Arrange: BindIdentity, RegisterEnvelopeKeys, and PurgeRevokedDeviceLocalState.
/// // Act: query expected_intent_action, requires_root_authority, and IdentityStageOutputFormDescriptor bijection.
/// // Assert: exact action kinds, root flags, and round-trip output form descriptors.
/// use identity_stage_port::declaration::{
///     IdentityStageOperationKind, IdentityStageOutputFormDescriptor,
/// };
/// use protocol_products::intent_and_voucher_forms::IntentActionKind;
///
/// // Arrange
/// let bind = IdentityStageOperationKind::BindIdentity;
/// let register = IdentityStageOperationKind::RegisterEnvelopeKeys;
/// let purge = IdentityStageOperationKind::PurgeRevokedDeviceLocalState;
///
/// // Act
/// let bind_out = IdentityStageOutputFormDescriptor::from_operation_kind(bind);
///
/// // Assert
/// assert_eq!(bind.expected_intent_action(), Some(IntentActionKind::BindHandshakeKey));
/// assert_eq!(register.expected_intent_action(), Some(IntentActionKind::RegisterEnvelopeKeys));
/// assert_eq!(purge.expected_intent_action(), None);
/// assert!(bind.requires_root_authority());
/// assert!(!purge.requires_root_authority());
/// assert_eq!(bind_out.operation_kind(), bind);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityStageOperationKind {
    /// On-chain handshake key-commitment binding (`"bind_identity"`).
    BindIdentity,
    /// On-chain recipient envelope-key registration (`"register_envelope_keys"`).
    RegisterEnvelopeKeys,
    /// On-chain `ML-DSA-87` `pq_key_commitment` rotation (`"rotate_pq_key_commitment"`, `X33`).
    RotatePqKeyCommitment,
    /// Local `Q17g` reader-pairing coordination (`"coordinate_q17g_pairing"`, `IW-05`).
    CoordinateQ17gPairing,
    /// On-chain device signer admission (`"admit_device"`, `IW-05`, `LC-13`).
    AdmitDevice,
    /// On-chain device permission rescoping (`"rescope_device"`, `IW-05`, `LC-13`).
    RescopeDevice,
    /// On-chain device signer revocation (`"revoke_device"`, `IW-05`, `LC-13`).
    RevokeDevice,
    /// Local revoked-device persisted envelope and secret purge (`"purge_revoked_device_local_state"`, `EC-04`).
    PurgeRevokedDeviceLocalState,
    /// Local in-place versioned custody adapter upgrade (`"upgrade_custody_in_place"`, `IW-02`, `IW-04`).
    UpgradeCustodyInPlace,
    /// Local or seed-based identity and envelope recovery (`"recover_identity"`, `IW-05`).
    RecoverIdentity,
    /// On-chain explicit-publisher authority rotation (`"rotate_authority"`, `IW-06`).
    RotateAuthority,
}

/// Two-arm boundary admission return type for [`IdentityStageOperationKind`].
pub type IdentityStageOperationKindAdmissionReturn =
    Result<IdentityStageOperationKind, IdentityStageDeclarationError>;

/// Closed DAG input-slot identifier typing input-slot provenance across the identity stage.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityStageInputSlot {
    /// Primary account principal slot (`"principal"`).
    Principal,
    /// Successor authority principal slot (`"successor_principal"`).
    SuccessorPrincipal,
    /// Single-use signed account intent slot (`"signed_intent"`).
    SignedIntent,
    /// Handshake key-commitment slot (`"handshake_key_commitment"`).
    HandshakeKeyCommitment,
    /// `ML-DSA-87` post-quantum anchor key-commitment slot (`"pq_key_commitment"`).
    PqKeyCommitment,
    /// DID document anchor slot (`"did_document_anchor"`).
    DidDocumentAnchor,
    /// Envelope public-key slot (`"envelope_public_key"`).
    EnvelopePublicKey,
    /// Proof-of-possession or pairwise binding statement slot (`"pop_statement"`).
    PopStatement,
    /// Recipient delivery envelope secret-key slot (`"recipient_envelope_secret"`).
    RecipientEnvelopeSecret,
    /// Single-use `Q17g` pairwise wrap-coins slot (`"pairwise_wrap_coins"`).
    PairwiseWrapCoins,
    /// Single-use interactive presence-confirmation nonce slot (`"presence_confirmation"`).
    PresenceConfirmation,
    /// Compatibility statement product slot (`"compatibility_statement"`).
    CompatibilityStatement,
    /// Device signer key-commitment slot (`"device_key_commitment"`).
    DeviceKeyCommitment,
    /// Bounded on-chain revocation state-view slot (`"revocation_state_view"`).
    RevocationStateView,
    /// Custody-protected secret wrapper slot (`"custody_secret"`).
    CustodySecret,
    /// Preserved parameter-set digest slot (`"preserved_parameter_set"`).
    PreservedParameterSet,
    /// Preserved compatibility-suite identifier slot (`"preserved_suite"`).
    PreservedSuite,
    /// Preserved deployment identifier slot (`"preserved_deployment"`).
    PreservedDeployment,
}

/// Two-arm boundary admission return type for [`IdentityStageInputSlot`].
pub type IdentityStageInputSlotAdmissionReturn =
    Result<IdentityStageInputSlot, IdentityStageDeclarationError>;

/// Closed DAG output-field identifier typing inherited output-property provenance across the identity stage.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityStageOutputField {
    /// Output principal form property (`"principal_form"`).
    PrincipalForm,
    /// Output handshake key-commitment form property (`"handshake_key_commitment_form"`).
    HandshakeKeyCommitmentForm,
    /// Output post-quantum anchor key-commitment form property (`"pq_key_commitment_form"`).
    PqKeyCommitmentForm,
    /// Output DID document anchor form property (`"did_document_anchor_form"`).
    DidDocumentAnchorForm,
    /// Output envelope public-key form property (`"envelope_public_key_form"`).
    EnvelopePublicKeyForm,
    /// Output `Q17g` pairwise sync envelope form property (`"pairwise_sync_envelope_form"`).
    PairwiseSyncEnvelopeForm,
    /// Output device key-commitment form property (`"device_key_commitment_form"`).
    DeviceKeyCommitmentForm,
    /// Output purged local-state receipt property (`"purged_local_state_form"`).
    PurgedLocalStateForm,
    /// Output custody-upgrade receipt property (`"custody_upgrade_receipt_form"`).
    CustodyUpgradeReceiptForm,
    /// Output preserved parameter-set digest form property (`"preserved_parameter_set_form"`).
    PreservedParameterSetForm,
    /// Output preserved compatibility-suite form property (`"preserved_suite_form"`).
    PreservedSuiteForm,
    /// Output preserved deployment identifier form property (`"preserved_deployment_form"`).
    PreservedDeploymentForm,
}

/// Two-arm boundary admission return type for [`IdentityStageOutputField`].
pub type IdentityStageOutputFieldAdmissionReturn =
    Result<IdentityStageOutputField, IdentityStageDeclarationError>;

/// Closed output form descriptor bijectively paired with [`IdentityStageOperationKind`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityStageOutputFormDescriptor {
    /// Bound identity output form (`"bound_identity"`).
    BoundIdentity,
    /// Registered envelope-keys output form (`"registered_envelope_keys"`).
    RegisteredEnvelopeKeys,
    /// Rotated `ML-DSA-87` `pq_key_commitment` output form (`"rotated_pq_key_commitment"`).
    RotatedPqKeyCommitment,
    /// Paired reader `Q17g` envelope-sync output form (`"paired_reader_envelope_sync"`).
    PairedReaderEnvelopeSync,
    /// Admitted device output form (`"admitted_device"`).
    AdmittedDevice,
    /// Rescoped device output form (`"rescoped_device"`).
    RescopedDevice,
    /// Revoked device output form (`"revoked_device"`).
    RevokedDevice,
    /// Purged revoked-device local-state output form (`"purged_revoked_device"`).
    PurgedRevokedDevice,
    /// In-place upgraded custody output form (`"upgraded_custody"`).
    UpgradedCustody,
    /// Recovered identity output form (`"recovered_identity"`).
    RecoveredIdentity,
    /// Rotated explicit-publisher authority output form (`"rotated_authority"`).
    RotatedAuthority,
}

/// Two-arm boundary admission return type for [`IdentityStageOutputFormDescriptor`].
pub type IdentityStageOutputFormDescriptorAdmissionReturn =
    Result<IdentityStageOutputFormDescriptor, IdentityStageDeclarationError>;

/// Closed saga finality mode declared per irreversible identity-stage operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityStageFinalityMode {
    /// Compensable irreversible step requiring finalizer and compensation wiring (`"compensable"`).
    Compensable,
    /// Terminal irreversible step with zero post-own-effect refusal (`"terminal"`).
    Terminal,
    /// Resumable irreversible step reconciled by idempotency key with zero post-own-effect refusal (`"resumable"`).
    Resumable,
}

/// Two-arm boundary admission return type for [`IdentityStageFinalityMode`].
pub type IdentityStageFinalityModeAdmissionReturn =
    Result<IdentityStageFinalityMode, IdentityStageDeclarationError>;

/// Closed post-admission refusal profile permitted on [`IdentityStageFinalityDeclaration::Compensable`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CompensableRefusalProfile {
    /// Never refuses after admission (`"no_post_admission_refusal"`).
    NoPostAdmissionRefusal,
    /// May refuse after admission only before its own irreversible effect (`"refuses_before_own_effect_only"`).
    RefusesBeforeOwnEffectOnly,
    /// May refuse after its own irreversible effect, triggering compensation (`"refuses_after_own_effect"`).
    RefusesAfterOwnEffect,
}

/// Two-arm boundary admission return type for [`CompensableRefusalProfile`].
pub type CompensableRefusalProfileAdmissionReturn =
    Result<CompensableRefusalProfile, IdentityStageDeclarationError>;

/// Closed crash-repetition behavior declared for irreversible identity-stage operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityStageCrashRepetitionBehavior {
    /// Remote or durable service deduplicates repeated calls by stage idempotency key (`"deduplicated_by_service_identity"`).
    DeduplicatedByServiceIdentity,
    /// Operation may repeat after a process crash unless explicitly admitted by plan (`"may_repeat_after_crash"`).
    MayRepeatAfterCrash,
}

/// Two-arm boundary admission return type for [`IdentityStageCrashRepetitionBehavior`].
pub type IdentityStageCrashRepetitionBehaviorAdmissionReturn =
    Result<IdentityStageCrashRepetitionBehavior, IdentityStageDeclarationError>;

/// Closed inner family dependency selector declared by an `identity-stage-port` member.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityStageInnerFamilySelection {
    /// Local key custody port family (`"custody"`).
    Custody,
    /// `Q17g` pairing stage port family (`"pairing_stage"`).
    PairingStage,
    /// External signing-only wallet port family (`"wallet"`).
    Wallet,
    /// Identity commitment and DID anchor port family (`"identity"`).
    Identity,
    /// On-chain state read/verify port family (`"chain"`).
    Chain,
    /// Transaction submission port family (`"submission"`).
    Submission,
    /// Durable idempotency-store port family (`"idempotency_store"`).
    IdempotencyStore,
    /// Encrypted at-rest cipher port family (`"at_rest_cipher"`).
    AtRestCipher,
}

/// Two-arm boundary admission return type for [`IdentityStageInnerFamilySelection`].
pub type IdentityStageInnerFamilySelectionAdmissionReturn =
    Result<IdentityStageInnerFamilySelection, IdentityStageDeclarationError>;

/// Closed cross-slot invariant relation declared by an `identity-stage-port` member for DAG admission.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityStageCrossSlotRelation {
    /// Principal form matches selected chain-forms profile (`"principal_matches_chain_forms"`).
    PrincipalMatchesChainForms,
    /// Signed intent matches chain-forms profile and operation action (`"signed_intent_matches_chain_and_action"`).
    SignedIntentMatchesChainAndAction,
    /// Recipient envelope key is disjoint from any external wallet key (`"envelope_key_disjoint_from_wallet_key"`).
    EnvelopeKeyDisjointFromWalletKey,
    /// Registration proof-of-possession matches envelope public key and principal (`"pop_matches_envelope_public_key_and_principal"`).
    PopMatchesEnvelopePublicKeyAndPrincipal,
    /// `pq_key_commitment` rotation is signed by the existing `ML-DSA-87` anchor (`"pq_rotation_signed_by_existing_ml_dsa_87_anchor"`).
    PqRotationSignedByExistingMlDsa87Anchor,
    /// `Q17g` pairwise wrap coins match the pairwise sync envelope form (`"pairwise_wrap_coins_match_pairwise_envelope_form"`).
    PairwiseWrapCoinsMatchPairwiseEnvelopeForm,
    /// Authority rotation preserves parameter-set, suite, and deployment bindings (`"authority_rotation_preserves_parameter_set_and_asset_binding"`).
    AuthorityRotationPreservesParameterSetAndAssetBinding,
    /// Revoked-device local purge targets match the verified state-view device (`"revoked_device_purge_matches_state_view_device"`).
    RevokedDevicePurgeMatchesStateViewDevice,
}

/// Two-arm boundary admission return type for [`IdentityStageCrossSlotRelation`].
pub type IdentityStageCrossSlotRelationAdmissionReturn =
    Result<IdentityStageCrossSlotRelation, IdentityStageDeclarationError>;
