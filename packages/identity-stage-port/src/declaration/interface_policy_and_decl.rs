//! Policy enums (`IdentityCustodyCapability` through `IdentityLocalPurgeTarget`), static finality/side-effect declarations, field inheritance, and [`IdentityStageMemberDeclaration`] types for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor, WrapCoinsFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentFormDescriptor,
};

use super::interface::{
    CompensableRefusalProfile, IdentityStageCrashRepetitionBehavior,
    IdentityStageCrossSlotRelation, IdentityStageDeclarationError, IdentityStageIdentifier,
    IdentityStageInnerFamilySelection, IdentityStageInputSlot, IdentityStageOperationKind,
    IdentityStageOutputField,
};

/// Closed `IW-02` key-custody capability identifier declared by members and required by plans.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityCustodyCapability {
    /// Local signing capability (`"signing"`).
    Signing,
    /// Local recipient envelope-key custody capability (`"envelope_key"`).
    EnvelopeKey,
    /// Credential issuance material custody capability (`"issuance_material"`).
    IssuanceMaterial,
    /// External key-protection boundary capability (`"external_key_protection"`).
    ExternalKeyProtection,
    /// Multi-device account custody capability (`"multi_device"`).
    MultiDevice,
    /// Explicit root vs reader device-role custody capability (`"device_role"`).
    DeviceRole,
    /// Device admission and revocation custody capability (`"device_admission"`).
    DeviceAdmission,
    /// Seed and chain-history identity recovery capability (`"recovery"`).
    Recovery,
    /// In-place versioned custody-adapter upgrade capability (`"in_place_upgrade"`).
    InPlaceUpgrade,
    /// Interactive user-presence confirmation capability (`"user_presence"`).
    UserPresence,
    /// Deterministic publisher derivation seed custody capability (`"publisher_seed"`).
    PublisherSeed,
}

/// Two-arm boundary admission return type for [`IdentityCustodyCapability`].
pub type IdentityCustodyCapabilityAdmissionReturn =
    Result<IdentityCustodyCapability, IdentityStageDeclarationError>;

/// Closed device role separating root authority (`holder_seed`, control branch) from reader devices (`IW-05`, `LC-13`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityDeviceRole {
    /// Root device holding `holder_seed` and control-branch mutation authority (`"root"`).
    Root,
    /// Reader device barred from `holder_seed` custody and control-branch mutations (`"reader"`).
    Reader,
}

/// Two-arm boundary admission return type for [`IdentityDeviceRole`].
pub type IdentityDeviceRoleAdmissionReturn =
    Result<IdentityDeviceRole, IdentityStageDeclarationError>;

/// Closed device permission scope assigned during device admission or rescoping (`IW-05`, `LC-13`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityDevicePermission {
    /// Control-branch account mutation permission, strictly confined to [`IdentityDeviceRole::Root`] (`"control_branch"`).
    ControlBranch,
    /// Operational signed-intent submission permission (`"operational_intent"`).
    OperationalIntent,
    /// Recipient envelope-key registration permission (`"envelope_key_registration"`).
    EnvelopeKeyRegistration,
    /// Entitlement grant and delivery participation permission (`"grant_and_delivery"`).
    GrantAndDelivery,
    /// Read-authorization assertion permission (`"read_authorization_assertion"`).
    ReadAuthorizationAssertion,
}

/// Two-arm boundary admission return type for [`IdentityDevicePermission`].
pub type IdentityDevicePermissionAdmissionReturn =
    Result<IdentityDevicePermission, IdentityStageDeclarationError>;

/// Closed intent-signing origin isolating local custody keys from external signing-only wallets (`IW-01`, `IW-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentitySigningOrigin {
    /// Local custody-managed signing key (`"local_custody_key"`).
    LocalCustodyKey,
    /// External `EIP-1193` wallet restricted to `EIP-712` EVM intents (`"external_wallet_eip1193"`).
    ExternalWalletEip1193,
    /// External `WalletConnect v2` signing-only wallet supporting `EIP-712` and `ct_signIntent` (`"external_wallet_wallet_connect"`).
    ExternalWalletWalletConnect,
}

/// Two-arm boundary admission return type for [`IdentitySigningOrigin`].
pub type IdentitySigningOriginAdmissionReturn =
    Result<IdentitySigningOrigin, IdentityStageDeclarationError>;

/// Closed on-chain transaction submission funding mode sharing one signed-intent entry form (`LC-13`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentitySubmissionMode {
    /// Paymaster-sponsored submission (`"paymaster_sponsored"`).
    PaymasterSponsored,
    /// Relayer-submitted gas-abstracted submission (`"relayer_submitted"`).
    RelayerSubmitted,
    /// Account self-funded submission (`"self_funded"`).
    SelfFunded,
}

/// Two-arm boundary admission return type for [`IdentitySubmissionMode`].
pub type IdentitySubmissionModeAdmissionReturn =
    Result<IdentitySubmissionMode, IdentityStageDeclarationError>;

/// Closed `Q17g` pairwise reader-pairing channel transport mode (`IW-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Q17gPairingChannelMode {
    /// 512-bit QR commitment channel mode (`"qr_commitment_512"`).
    QrCommitment512,
    /// Commit-then-reveal `ML-KEM-1024` channel mode (`"commit_then_reveal_ml_kem_1024"`).
    CommitThenRevealMlKem1024,
}

/// Two-arm boundary admission return type for [`Q17gPairingChannelMode`].
pub type Q17gPairingChannelModeAdmissionReturn =
    Result<Q17gPairingChannelMode, IdentityStageDeclarationError>;

/// Closed identity and envelope recovery mode (`IW-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityRecoveryMode {
    /// Deterministic recovery preserving principal from root `holder_seed` (`"preserve_principal_from_root_seed"`).
    PreservePrincipalFromRootSeed,
    /// Root-initiated explicit binding rotation recovery (`"explicit_binding_rotation"`).
    ExplicitBindingRotation,
    /// Any-role recovery of missing envelopes from chain history without `holder_seed` (`"chain_history_envelope_recovery"`).
    ChainHistoryEnvelopeRecovery,
}

/// Two-arm boundary admission return type for [`IdentityRecoveryMode`].
pub type IdentityRecoveryModeAdmissionReturn =
    Result<IdentityRecoveryMode, IdentityStageDeclarationError>;

/// Closed local-state target scrubbed when a device is revoked (`EC-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityLocalPurgeTarget {
    /// Persisted encrypted credential envelopes (`"persisted_envelopes"`).
    PersistedEnvelopes,
    /// Persisted recipient envelope decryption secrets (`"recipient_envelope_secrets"`).
    RecipientEnvelopeSecrets,
    /// Memory-only transient decrypted material (`"memory_only_transient_material"`).
    MemoryOnlyTransientMaterial,
}

/// Two-arm boundary admission return type for [`IdentityLocalPurgeTarget`].
pub type IdentityLocalPurgeTargetAdmissionReturn =
    Result<IdentityLocalPurgeTarget, IdentityStageDeclarationError>;

/// Static finality declaration making post-own-effect refusal structurally unrepresentable outside [`IdentityStageFinalityDeclaration::Compensable`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityStageFinalityDeclaration {
    /// Compensable irreversible operation carrying its [`CompensableRefusalProfile`].
    Compensable(CompensableRefusalProfile),
    /// Terminal irreversible operation refusing post-own-effect refusal by construction.
    Terminal {
        /// Whether refusal may occur after admission prior to the own irreversible effect.
        can_refuse_after_admission: bool,
    },
    /// Resumable irreversible operation reconciled by idempotency key.
    Resumable {
        /// Whether refusal may occur after admission prior to the own irreversible effect.
        can_refuse_after_admission: bool,
    },
}

/// Static irreversible-effect finality and crash-repetition pair for one operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdentityStageIrreversibleEffectDeclaration {
    /// Static finality mode and refusal posture.
    pub finality: IdentityStageFinalityDeclaration,
    /// Static crash-repetition classification.
    pub crash_repetition: IdentityStageCrashRepetitionBehavior,
}

/// Closed per-operation static side-effect classification declared on [`IdentityStageMemberDeclaration`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityStageSideEffectDeclaration {
    /// Pure or reversible operation performing zero irreversible side effects.
    NonIrreversible {
        /// Whether the operation may refuse after admission.
        can_refuse_after_admission: bool,
    },
    /// Operation performing an irreversible side effect governed by [`IdentityStageIrreversibleEffectDeclaration`].
    Irreversible(IdentityStageIrreversibleEffectDeclaration),
}

/// Explicit input-slot provenance link naming one output property inherited across the DAG fold.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdentityStageFieldInheritance {
    /// Output property carrying inherited form provenance.
    pub output_field: IdentityStageOutputField,
    /// Input slot from which `output_field` inherits its form.
    pub inherited_from_slot: IdentityStageInputSlot,
}

/// Constructor parameters for [`IdentityStageMemberDeclaration::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdentityStageMemberDeclarationConstructorParams {
    /// Closed family member identifier.
    pub identifier: IdentityStageIdentifier,
    /// Non-empty set of admitted identity-stage operations.
    pub accepted_operations: BTreeSet<IdentityStageOperationKind>,
    /// Non-empty set of admitted chain-forms profiles.
    pub accepted_chain_forms: BTreeSet<SuiteChainFormsIdentifier>,
    /// Non-empty set of admitted signed-intent form descriptors.
    pub accepted_intent_forms: BTreeSet<SignedIntentFormDescriptor>,
    /// Non-empty set of admitted handshake key-commitment form descriptors.
    pub accepted_handshake_forms: BTreeSet<HandshakeKeyCommitmentFormDescriptor>,
    /// Non-empty set of admitted `ML-DSA-87` post-quantum anchor form descriptors.
    pub accepted_pq_commitment_forms: BTreeSet<PqKeyCommitmentFormDescriptor>,
    /// Non-empty set of admitted DID document anchor form descriptors.
    pub accepted_did_anchor_forms: BTreeSet<DidDocumentAnchorFormDescriptor>,
    /// Non-empty set of admitted recipient-delivery envelope public-key form descriptors.
    pub accepted_recipient_envelope_public_key_forms: BTreeSet<EnvelopePublicKeyFormDescriptor>,
    /// Non-empty set of admitted recipient-delivery PoP form descriptors.
    pub accepted_recipient_pop_forms: BTreeSet<PopStatementFormDescriptor>,
    /// Non-empty set of admitted `Q17g` pairwise envelope public-key form descriptors.
    pub accepted_pairwise_public_key_forms: BTreeSet<EnvelopePublicKeyFormDescriptor>,
    /// Non-empty set of admitted `Q17g` pairwise PoP form descriptors.
    pub accepted_pairwise_pop_forms: BTreeSet<PopStatementFormDescriptor>,
    /// Non-empty set of admitted `Q17g` pairwise wrap-coins form descriptors.
    pub accepted_pairwise_wrap_coins_forms: BTreeSet<WrapCoinsFormDescriptor>,
    /// Non-empty set of admitted signing origins.
    pub accepted_signing_origins: BTreeSet<IdentitySigningOrigin>,
    /// Non-empty set of admitted device roles.
    pub accepted_device_roles: BTreeSet<IdentityDeviceRole>,
    /// Non-empty set of admitted `IW-02` custody capabilities.
    pub accepted_custody_capabilities: BTreeSet<IdentityCustodyCapability>,
    /// Non-empty set of admitted transaction submission modes.
    pub accepted_submission_modes: BTreeSet<IdentitySubmissionMode>,
    /// Non-empty set of declared inner family dependencies.
    pub inner_family_selections: BTreeSet<IdentityStageInnerFamilySelection>,
    /// Non-empty set of required cross-slot invariant relations.
    pub required_cross_slot_relations: BTreeSet<IdentityStageCrossSlotRelation>,
    /// Static side-effect and finality map whose keys must match `accepted_operations` identically.
    pub operation_side_effects:
        BTreeMap<IdentityStageOperationKind, IdentityStageSideEffectDeclaration>,
}

/// Two-arm constructor return alias for [`IdentityStageMemberDeclaration::try_new`].
pub type IdentityStageMemberDeclarationTryNewReturn =
    Result<IdentityStageMemberDeclaration, IdentityStageDeclarationError>;

/// Validated static member declaration advertising accepted forms, segregated recipient/pairwise envelope slots, inner families, cross-slot relations, and per-operation finality.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdentityStageMemberDeclaration {
    pub(super) identifier: IdentityStageIdentifier,
    pub(super) accepted_operations: BTreeSet<IdentityStageOperationKind>,
    pub(super) accepted_chain_forms: BTreeSet<SuiteChainFormsIdentifier>,
    pub(super) accepted_intent_forms: BTreeSet<SignedIntentFormDescriptor>,
    pub(super) accepted_handshake_forms: BTreeSet<HandshakeKeyCommitmentFormDescriptor>,
    pub(super) accepted_pq_commitment_forms: BTreeSet<PqKeyCommitmentFormDescriptor>,
    pub(super) accepted_did_anchor_forms: BTreeSet<DidDocumentAnchorFormDescriptor>,
    pub(super) accepted_recipient_envelope_public_key_forms:
        BTreeSet<EnvelopePublicKeyFormDescriptor>,
    pub(super) accepted_recipient_pop_forms: BTreeSet<PopStatementFormDescriptor>,
    pub(super) accepted_pairwise_public_key_forms: BTreeSet<EnvelopePublicKeyFormDescriptor>,
    pub(super) accepted_pairwise_pop_forms: BTreeSet<PopStatementFormDescriptor>,
    pub(super) accepted_pairwise_wrap_coins_forms: BTreeSet<WrapCoinsFormDescriptor>,
    pub(super) accepted_signing_origins: BTreeSet<IdentitySigningOrigin>,
    pub(super) accepted_device_roles: BTreeSet<IdentityDeviceRole>,
    pub(super) accepted_custody_capabilities: BTreeSet<IdentityCustodyCapability>,
    pub(super) accepted_submission_modes: BTreeSet<IdentitySubmissionMode>,
    pub(super) inner_family_selections: BTreeSet<IdentityStageInnerFamilySelection>,
    pub(super) required_cross_slot_relations: BTreeSet<IdentityStageCrossSlotRelation>,
    pub(super) operation_side_effects:
        BTreeMap<IdentityStageOperationKind, IdentityStageSideEffectDeclaration>,
}
