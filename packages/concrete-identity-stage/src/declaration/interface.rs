//! Public static declaration constants, plan-admission records, return aliases, and secret-free policy-refusal error surface for [`super`].

use identity_stage_port::declaration::{
    IdentityStageDeclarationError, IdentityStageIdentifier, IdentityStageMemberDeclaration,
    IdentityStageOperationKind, IdentityStageOutputFormBundle, IdentityStagePlanParameters,
    IdentityStageSideEffectDeclaration,
};
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor, WrapCoinsFormDescriptor,
};
use protocol_products::key_commitment::HandshakeKeyCommitmentFormDescriptor;

use crate::settings::IdentityStageSettings;

/// Fixed `identity-stage-port` family member identifier for `concrete-identity-stage` (`"account_lifecycle"`).
pub const ACCOUNT_LIFECYCLE_IDENTIFIER: IdentityStageIdentifier =
    IdentityStageIdentifier::AccountLifecycle;

/// Exact count of closed `IdentityStageOperationKind` variants admitted by `AccountLifecycle` (`11`).
pub const ACCOUNT_LIFECYCLE_OPERATION_COUNT: usize = 11;

/// Exact count of closed `SuiteChainFormsIdentifier` profiles admitted by `AccountLifecycle` (`2`: `Evm`, `ChainPq`).
pub const ACCOUNT_LIFECYCLE_CHAIN_FORM_COUNT: usize = 2;

/// Exact count of closed `SignedIntentFormDescriptor` forms admitted by `AccountLifecycle` (`2`: `EvmEip712`, `PqNativeMlDsa87`).
pub const ACCOUNT_LIFECYCLE_INTENT_FORM_COUNT: usize = 2;

/// Exact count of handshake key-commitment forms admitted by `AccountLifecycle` (`2`, excluding `AnySchemeSigner`, `IW-03`).
pub const ACCOUNT_LIFECYCLE_HANDSHAKE_FORM_COUNT: usize = 2;

/// Admitted handshake key-commitment forms for `AccountLifecycle`, excluding `AnySchemeSigner` (`IW-03`).
pub const ACCOUNT_LIFECYCLE_ACCEPTED_HANDSHAKE_FORMS: [HandshakeKeyCommitmentFormDescriptor;
    ACCOUNT_LIFECYCLE_HANDSHAKE_FORM_COUNT] = [
    HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
    HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
];

/// Exact count of `ML-DSA-87` post-quantum anchor commitment forms admitted by `AccountLifecycle` (`2`, `IW-03`, `X33`).
pub const ACCOUNT_LIFECYCLE_PQ_COMMITMENT_FORM_COUNT: usize = 2;

/// Exact count of DID document anchor forms admitted by `AccountLifecycle` (`3`, `IW-03`).
pub const ACCOUNT_LIFECYCLE_DID_ANCHOR_FORM_COUNT: usize = 3;

/// Exact count of recipient-delivery envelope public-key and PoP forms admitted by `AccountLifecycle` (`5`, `IW-01`, `IW-03`).
pub const ACCOUNT_LIFECYCLE_RECIPIENT_ENVELOPE_FORM_COUNT: usize = 5;

/// Admitted recipient-delivery envelope public-key forms for `AccountLifecycle`, strictly excluding `Q17g` pairwise algebras (`IW-01`, `IW-03`).
pub const ACCOUNT_LIFECYCLE_ACCEPTED_RECIPIENT_PUBLIC_KEY_FORMS: [EnvelopePublicKeyFormDescriptor;
    ACCOUNT_LIFECYCLE_RECIPIENT_ENVELOPE_FORM_COUNT] = [
    EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
    EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient,
    EnvelopePublicKeyFormDescriptor::ElGamalBn254Recipient,
    EnvelopePublicKeyFormDescriptor::AlternativeDDualRecipient,
    EnvelopePublicKeyFormDescriptor::ModuleLweCat3Recipient,
];

/// Admitted recipient-delivery PoP forms for `AccountLifecycle`, strictly excluding `Q17g` pairwise binding statements (`IW-01`, `IW-03`).
pub const ACCOUNT_LIFECYCLE_ACCEPTED_RECIPIENT_POP_FORMS: [PopStatementFormDescriptor;
    ACCOUNT_LIFECYCLE_RECIPIENT_ENVELOPE_FORM_COUNT] = [
    PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
    PopStatementFormDescriptor::SchnorrBls12_381Pop,
    PopStatementFormDescriptor::SchnorrBn254Pop,
    PopStatementFormDescriptor::AlternativeDDualPop,
    PopStatementFormDescriptor::MlweCat3T1ShortKeyPop,
];

/// Exact count of `Q17g` pairwise envelope, PoP, and wrap-coins forms admitted by `AccountLifecycle` (`2`, `IW-05`, `X33`).
pub const ACCOUNT_LIFECYCLE_PAIRWISE_ENVELOPE_FORM_COUNT: usize = 2;

/// Admitted `Q17g` pairwise ephemeral public-key forms for `AccountLifecycle`, strictly excluding recipient-delivery algebras (`IW-05`, `X33`).
pub const ACCOUNT_LIFECYCLE_ACCEPTED_PAIRWISE_PUBLIC_KEY_FORMS: [EnvelopePublicKeyFormDescriptor;
    ACCOUNT_LIFECYCLE_PAIRWISE_ENVELOPE_FORM_COUNT] = [
    EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral,
    EnvelopePublicKeyFormDescriptor::MlKem1024P384PairwiseEphemeral,
];

/// Admitted `Q17g` pairwise device-binding PoP forms for `AccountLifecycle`, strictly excluding recipient-delivery PoP forms (`IW-05`, `X33`).
pub const ACCOUNT_LIFECYCLE_ACCEPTED_PAIRWISE_POP_FORMS: [PopStatementFormDescriptor;
    ACCOUNT_LIFECYCLE_PAIRWISE_ENVELOPE_FORM_COUNT] = [
    PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding,
    PopStatementFormDescriptor::MlKem1024P384PairwiseDeviceBinding,
];

/// Admitted `Q17g` pairwise wrap-coins forms for `AccountLifecycle` (`IW-05`, `X33`).
pub const ACCOUNT_LIFECYCLE_ACCEPTED_PAIRWISE_WRAP_COINS_FORMS: [WrapCoinsFormDescriptor;
    ACCOUNT_LIFECYCLE_PAIRWISE_ENVELOPE_FORM_COUNT] = [
    WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync,
    WrapCoinsFormDescriptor::MlKem1024P384PairwiseSecretSync,
];

/// Exact count of `IdentitySigningOrigin` variants admitted by `AccountLifecycle` (`3`, `IW-07`).
pub const ACCOUNT_LIFECYCLE_SIGNING_ORIGIN_COUNT: usize = 3;

/// Exact count of `IdentityDeviceRole` variants admitted by `AccountLifecycle` (`2`: `Root`, `Reader`, `IW-05`, `LC-13`).
pub const ACCOUNT_LIFECYCLE_DEVICE_ROLE_COUNT: usize = 2;

/// Exact count of `IdentityCustodyCapability` variants admitted by `AccountLifecycle` (`11`, `IW-02`).
pub const ACCOUNT_LIFECYCLE_CUSTODY_CAPABILITY_COUNT: usize = 11;

/// Exact count of `IdentitySubmissionMode` variants admitted by `AccountLifecycle` (`3`, `LC-13`).
pub const ACCOUNT_LIFECYCLE_SUBMISSION_MODE_COUNT: usize = 3;

/// Exact count of `IdentityStageInnerFamilySelection` inward ports declared by `AccountLifecycle` (`8`).
pub const ACCOUNT_LIFECYCLE_INNER_FAMILY_COUNT: usize = 8;

/// Exact count of `IdentityStageCrossSlotRelation` invariants declared by `AccountLifecycle` (`8`).
pub const ACCOUNT_LIFECYCLE_CROSS_SLOT_RELATION_COUNT: usize = 8;

/// Two-arm return alias for [`super::account_lifecycle_member_declaration`].
pub type AccountLifecycleMemberDeclarationReturn =
    Result<IdentityStageMemberDeclaration, IdentityStageDeclarationError>;

/// Two-arm return alias for [`super::account_lifecycle_output_form_bundle`].
pub type AccountLifecycleOutputFormBundleReturn =
    Result<IdentityStageOutputFormBundle, IdentityStageDeclarationError>;

/// Borrowed inputs pairing validated [`IdentityStageSettings`] with validated [`IdentityStagePlanParameters`] for pre-execution policy admission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccountLifecyclePlanAdmissionParams<'a> {
    /// Validated member settings bounding `EC-04` revocation freshness/tier and `IW-02` custody-upgrade version windows.
    pub settings: &'a IdentityStageSettings,
    /// Validated stage plan parameters to admit against `settings`.
    pub plan_params: &'a IdentityStagePlanParameters,
}

/// Settings-admitted plan summary pairing the validated operation kind with its static side-effect declaration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AccountLifecycleAdmittedPlan {
    /// Admitted `IdentityStageOperationKind`.
    pub operation_kind: IdentityStageOperationKind,
    /// Static `IdentityStageSideEffectDeclaration` bound to `operation_kind`.
    pub side_effect_declaration: IdentityStageSideEffectDeclaration,
}

/// Two-arm return alias for [`super::admit_plan_parameters_for_settings`].
pub type AccountLifecyclePlanAdmissionReturn =
    Result<AccountLifecycleAdmittedPlan, AccountLifecycleDeclarationError>;

/// Secret-free, uniquely owned, thread-safe policy refusal raised when validated plan parameters exceed validated [`IdentityStageSettings`] bounds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccountLifecycleDeclarationError {
    /// `EC-04` revoked-device purge plan requested a view age ceiling exceeding `settings.max_revocation_view_age_seconds()`.
    RevocationViewAgeExceedsSettingsCeiling {
        /// Requested maximum revocation-view age in seconds from the plan.
        requested_seconds: u32,
        /// Configured maximum revocation-view age in seconds from settings.
        settings_max_seconds: u32,
    },
    /// `EC-04` revoked-device purge plan requested a settlement tier below `settings.minimum_revocation_tier()`.
    RevocationTierBelowSettingsMinimum {
        /// Requested minimum settlement tier from the plan.
        requested_tier: SettlementTierIdentifier,
        /// Configured minimum settlement tier from settings.
        settings_minimum_tier: SettlementTierIdentifier,
    },
    /// `IW-02` in-place custody upgrade plan targeted an adapter version outside `(min_version, max_target_version]`.
    CustodyUpgradeTargetOutOfSettingsWindow {
        /// Requested target custody adapter version from the plan.
        target_version: u32,
        /// Configured minimum custody adapter version floor from settings.
        min_version: u32,
        /// Configured maximum target custody adapter version ceiling from settings.
        max_target_version: u32,
    },
}
