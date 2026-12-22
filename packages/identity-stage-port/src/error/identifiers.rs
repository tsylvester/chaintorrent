//! Closed identifier `ALL`, `name`, `try_from_name`, `TryFrom<&str>`, disposition narrowing/widening, capability mapping, safe recovery guidance/widening, refusal-detail discriminant, and unconsumed-input form projection for [`super`].

use crate::declaration::{IdentityStageOperationKind, IdentityStageUnconsumedInputs};

use super::interface::{
    IdentityStageDisposition, IdentityStageDispositionAdmissionReturn,
    IdentityStageDispositionNarrowing, IdentityStageErrorDomain,
    IdentityStageErrorDomainAdmissionReturn, IdentityStageErrorIdentifierError,
    IdentityStageFailedCapability, IdentityStageFailedCapabilityAdmissionReturn,
    IdentityStagePostEffectDisposition, IdentityStagePostEffectDispositionAdmissionReturn,
    IdentityStagePreEffectDisposition, IdentityStagePreEffectDispositionAdmissionReturn,
    IdentityStagePreEffectRecoveryAction, IdentityStagePreEffectRecoveryActionAdmissionReturn,
    IdentityStageRecoveryAction, IdentityStageRecoveryActionAdmissionReturn,
    IdentityStageRefusalDetail, IdentityStageRefusalDetailKind,
    IdentityStageRefusalDetailKindAdmissionReturn, IdentityStageSettledRecoveryAction,
    IdentityStageSettledRecoveryActionAdmissionReturn, IdentityStageUnconsumedInputForm,
    InternalAdmissionReturn, UnknownIdentityStageErrorIdentifierParams,
};

fn admit_by_name<T: Copy>(
    all: &[T],
    name_of: fn(T) -> &'static str,
    domain: IdentityStageErrorDomain,
    name: &str,
) -> InternalAdmissionReturn<T> {
    for candidate in all {
        if name_of(*candidate) == name {
            return Ok(*candidate);
        }
    }
    Err(IdentityStageErrorIdentifierError::from_unknown_name(
        UnknownIdentityStageErrorIdentifierParams {
            domain,
            unrecognized_name: name.to_owned(),
        },
    ))
}

macro_rules! impl_closed_name_admission {
    ($ty:ty, $ret:ty, $domain:expr) => {
        impl $ty {
            /// Admits canonical lowercase snake-case boundary text into this closed identifier.
            pub fn try_from_name(name: &str) -> $ret {
                admit_by_name(&Self::ALL, Self::name, $domain, name)
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = IdentityStageErrorIdentifierError;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }
    };
}

impl IdentityStageErrorDomain {
    /// Complete ordered array of all 9 closed [`IdentityStageErrorDomain`] variants.
    pub const ALL: [Self; 9] = [
        Self::Domain,
        Self::Disposition,
        Self::PreEffectDisposition,
        Self::PostEffectDisposition,
        Self::FailedCapability,
        Self::RecoveryAction,
        Self::PreEffectRecoveryAction,
        Self::SettledRecoveryAction,
        Self::RefusalDetailKind,
    ];

    /// Total canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Disposition => "disposition",
            Self::PreEffectDisposition => "pre_effect_disposition",
            Self::PostEffectDisposition => "post_effect_disposition",
            Self::FailedCapability => "failed_capability",
            Self::RecoveryAction => "recovery_action",
            Self::PreEffectRecoveryAction => "pre_effect_recovery_action",
            Self::SettledRecoveryAction => "settled_recovery_action",
            Self::RefusalDetailKind => "refusal_detail_kind",
        }
    }
}

impl_closed_name_admission!(
    IdentityStageErrorDomain,
    IdentityStageErrorDomainAdmissionReturn,
    IdentityStageErrorDomain::Domain
);

impl IdentityStageDisposition {
    /// Complete ordered array of all 4 closed [`IdentityStageDisposition`] variants.
    pub const ALL: [Self; 4] = [
        Self::ValueRefusal,
        Self::PreEffectFailure,
        Self::SettledPostEffectFailure,
        Self::AmbiguousInFlightFailure,
    ];

    /// Total canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
            Self::SettledPostEffectFailure => "settled_post_effect_failure",
            Self::AmbiguousInFlightFailure => "ambiguous_in_flight_failure",
        }
    }

    /// Returns `true` solely on pre-effect dispositions (`ValueRefusal` and `PreEffectFailure`) that may carry unconsumed single-use inputs by move.
    #[must_use]
    pub const fn permits_unconsumed_input_recovery(self) -> bool {
        match self {
            Self::ValueRefusal | Self::PreEffectFailure => true,
            Self::SettledPostEffectFailure | Self::AmbiguousInFlightFailure => false,
        }
    }

    /// Consumes `self` into its closed pre-custody vs settled/in-flight narrowing sum.
    #[must_use]
    pub const fn into_narrowing(self) -> IdentityStageDispositionNarrowing {
        match self {
            Self::ValueRefusal => IdentityStageDispositionNarrowing::BeforeCustody(
                IdentityStagePreEffectDisposition::ValueRefusal,
            ),
            Self::PreEffectFailure => IdentityStageDispositionNarrowing::BeforeCustody(
                IdentityStagePreEffectDisposition::PreEffectFailure,
            ),
            Self::SettledPostEffectFailure => IdentityStageDispositionNarrowing::SettledOrInFlight(
                IdentityStagePostEffectDisposition::SettledPostEffect,
            ),
            Self::AmbiguousInFlightFailure => IdentityStageDispositionNarrowing::SettledOrInFlight(
                IdentityStagePostEffectDisposition::AmbiguousInFlight,
            ),
        }
    }
}

impl_closed_name_admission!(
    IdentityStageDisposition,
    IdentityStageDispositionAdmissionReturn,
    IdentityStageErrorDomain::Disposition
);

impl IdentityStagePreEffectDisposition {
    /// Complete ordered array of all 2 closed [`IdentityStagePreEffectDisposition`] variants.
    pub const ALL: [Self; 2] = [Self::ValueRefusal, Self::PreEffectFailure];

    /// Total canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
        }
    }

    /// Infallibly and losslessly widens `self` into [`IdentityStageDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> IdentityStageDisposition {
        match self {
            Self::ValueRefusal => IdentityStageDisposition::ValueRefusal,
            Self::PreEffectFailure => IdentityStageDisposition::PreEffectFailure,
        }
    }
}

impl_closed_name_admission!(
    IdentityStagePreEffectDisposition,
    IdentityStagePreEffectDispositionAdmissionReturn,
    IdentityStageErrorDomain::PreEffectDisposition
);

impl IdentityStagePostEffectDisposition {
    /// Complete ordered array of all 2 closed [`IdentityStagePostEffectDisposition`] variants.
    pub const ALL: [Self; 2] = [Self::SettledPostEffect, Self::AmbiguousInFlight];

    /// Total canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SettledPostEffect => "settled_post_effect",
            Self::AmbiguousInFlight => "ambiguous_in_flight",
        }
    }

    /// Infallibly and losslessly widens `self` into [`IdentityStageDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> IdentityStageDisposition {
        match self {
            Self::SettledPostEffect => IdentityStageDisposition::SettledPostEffectFailure,
            Self::AmbiguousInFlight => IdentityStageDisposition::AmbiguousInFlightFailure,
        }
    }
}

impl_closed_name_admission!(
    IdentityStagePostEffectDisposition,
    IdentityStagePostEffectDispositionAdmissionReturn,
    IdentityStageErrorDomain::PostEffectDisposition
);

impl IdentityStageDispositionNarrowing {
    /// Infallibly and losslessly widens `self` back into [`IdentityStageDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> IdentityStageDisposition {
        match self {
            Self::BeforeCustody(pre) => pre.into_disposition(),
            Self::SettledOrInFlight(post) => post.into_disposition(),
        }
    }
}

impl IdentityStageFailedCapability {
    /// Complete ordered array of all 12 closed [`IdentityStageFailedCapability`] variants.
    pub const ALL: [Self; 12] = [
        Self::StageDispatch,
        Self::IdentityBinding,
        Self::EnvelopeKeyRegistration,
        Self::PqKeyCommitmentRotation,
        Self::Q17gReaderPairing,
        Self::DeviceRegistryControl,
        Self::RevokedDeviceLocalPurge,
        Self::CustodyInPlaceUpgrade,
        Self::IdentityRecovery,
        Self::AuthorityRotation,
        Self::ExternalWalletSigning,
        Self::IdempotencyCustody,
    ];

    /// Total canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::StageDispatch => "stage_dispatch",
            Self::IdentityBinding => "identity_binding",
            Self::EnvelopeKeyRegistration => "envelope_key_registration",
            Self::PqKeyCommitmentRotation => "pq_key_commitment_rotation",
            Self::Q17gReaderPairing => "q17g_reader_pairing",
            Self::DeviceRegistryControl => "device_registry_control",
            Self::RevokedDeviceLocalPurge => "revoked_device_local_purge",
            Self::CustodyInPlaceUpgrade => "custody_in_place_upgrade",
            Self::IdentityRecovery => "identity_recovery",
            Self::AuthorityRotation => "authority_rotation",
            Self::ExternalWalletSigning => "external_wallet_signing",
            Self::IdempotencyCustody => "idempotency_custody",
        }
    }

    /// Maps every closed [`IdentityStageOperationKind`] deterministically to its concrete-independent failed capability.
    #[must_use]
    pub const fn from_operation_kind(operation: IdentityStageOperationKind) -> Self {
        match operation {
            IdentityStageOperationKind::BindIdentity => Self::IdentityBinding,
            IdentityStageOperationKind::RegisterEnvelopeKeys => Self::EnvelopeKeyRegistration,
            IdentityStageOperationKind::RotatePqKeyCommitment => Self::PqKeyCommitmentRotation,
            IdentityStageOperationKind::CoordinateQ17gPairing => Self::Q17gReaderPairing,
            IdentityStageOperationKind::AdmitDevice
            | IdentityStageOperationKind::RescopeDevice
            | IdentityStageOperationKind::RevokeDevice => Self::DeviceRegistryControl,
            IdentityStageOperationKind::PurgeRevokedDeviceLocalState => {
                Self::RevokedDeviceLocalPurge
            }
            IdentityStageOperationKind::UpgradeCustodyInPlace => Self::CustodyInPlaceUpgrade,
            IdentityStageOperationKind::RecoverIdentity => Self::IdentityRecovery,
            IdentityStageOperationKind::RotateAuthority => Self::AuthorityRotation,
        }
    }
}

impl_closed_name_admission!(
    IdentityStageFailedCapability,
    IdentityStageFailedCapabilityAdmissionReturn,
    IdentityStageErrorDomain::FailedCapability
);

impl IdentityStageRecoveryAction {
    /// Complete ordered array of all 9 closed [`IdentityStageRecoveryAction`] variants.
    pub const ALL: [Self; 9] = [
        Self::FixPlanOrReceiptForm,
        Self::RetryAfterResolvingDependency,
        Self::VerifyCustodyAndRollback,
        Self::ReauthenticateOnRootDevice,
        Self::CompleteRevokedDevicePurge,
        Self::VerifyPrincipalAndAuthorityBindings,
        Self::ReconcileInFlightStage,
        Self::InspectSettledOutcomeAndReplan,
        Self::UseExistingSettledOutput,
    ];

    /// Total canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::FixPlanOrReceiptForm => "fix_plan_or_receipt_form",
            Self::RetryAfterResolvingDependency => "retry_after_resolving_dependency",
            Self::VerifyCustodyAndRollback => "verify_custody_and_rollback",
            Self::ReauthenticateOnRootDevice => "reauthenticate_on_root_device",
            Self::CompleteRevokedDevicePurge => "complete_revoked_device_purge",
            Self::VerifyPrincipalAndAuthorityBindings => "verify_principal_and_authority_bindings",
            Self::ReconcileInFlightStage => "reconcile_in_flight_stage",
            Self::InspectSettledOutcomeAndReplan => "inspect_settled_outcome_and_replan",
            Self::UseExistingSettledOutput => "use_existing_settled_output",
        }
    }

    /// Returns a distinct, concrete-independent, secret-free, and bypass-free safe recovery instruction (`XA-04`).
    #[must_use]
    pub const fn guidance(self) -> &'static str {
        match self {
            Self::FixPlanOrReceiptForm => {
                "Correct the stage plan parameters, selected member identifier, idempotency payload binding, or input receipt form before retrying."
            }
            Self::RetryAfterResolvingDependency => {
                "Resolve the underlying dependency or service failure and retry with the returned unconsumed single-use inputs."
            }
            Self::VerifyCustodyAndRollback => {
                "Verify custody adapter version and local key storage state, then roll back any incomplete local custody transition safely."
            }
            Self::ReauthenticateOnRootDevice => {
                "Re-authenticate on an authorized root device with interactive user presence before repeating the operation."
            }
            Self::CompleteRevokedDevicePurge => {
                "Complete verified purging of persisted envelopes and recipient envelope secrets on the revoked device."
            }
            Self::VerifyPrincipalAndAuthorityBindings => {
                "Verify account principal, device commitment, and authority bindings against canonical chain state before retrying."
            }
            Self::ReconcileInFlightStage => {
                "Reconcile the in-flight stage execution using its execution-stage idempotency key before starting new work."
            }
            Self::InspectSettledOutcomeAndReplan => {
                "Inspect the recorded data-only settled outcome and construct a fresh plan and idempotency key if another attempt is required."
            }
            Self::UseExistingSettledOutput => {
                "Use the already-claimed settled single-use output from the completed execution rather than replaying the stage."
            }
        }
    }
}

impl_closed_name_admission!(
    IdentityStageRecoveryAction,
    IdentityStageRecoveryActionAdmissionReturn,
    IdentityStageErrorDomain::RecoveryAction
);

impl IdentityStagePreEffectRecoveryAction {
    /// Complete ordered array of all 6 closed [`IdentityStagePreEffectRecoveryAction`] variants.
    pub const ALL: [Self; 6] = [
        Self::FixPlanOrReceiptForm,
        Self::RetryAfterResolvingDependency,
        Self::VerifyCustodyAndRollback,
        Self::ReauthenticateOnRootDevice,
        Self::CompleteRevokedDevicePurge,
        Self::VerifyPrincipalAndAuthorityBindings,
    ];

    /// Total canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::FixPlanOrReceiptForm => "fix_plan_or_receipt_form",
            Self::RetryAfterResolvingDependency => "retry_after_resolving_dependency",
            Self::VerifyCustodyAndRollback => "verify_custody_and_rollback",
            Self::ReauthenticateOnRootDevice => "reauthenticate_on_root_device",
            Self::CompleteRevokedDevicePurge => "complete_revoked_device_purge",
            Self::VerifyPrincipalAndAuthorityBindings => "verify_principal_and_authority_bindings",
        }
    }

    /// Infallibly widens `self` into [`IdentityStageRecoveryAction`].
    #[must_use]
    pub const fn into_recovery_action(self) -> IdentityStageRecoveryAction {
        match self {
            Self::FixPlanOrReceiptForm => IdentityStageRecoveryAction::FixPlanOrReceiptForm,
            Self::RetryAfterResolvingDependency => {
                IdentityStageRecoveryAction::RetryAfterResolvingDependency
            }
            Self::VerifyCustodyAndRollback => IdentityStageRecoveryAction::VerifyCustodyAndRollback,
            Self::ReauthenticateOnRootDevice => {
                IdentityStageRecoveryAction::ReauthenticateOnRootDevice
            }
            Self::CompleteRevokedDevicePurge => {
                IdentityStageRecoveryAction::CompleteRevokedDevicePurge
            }
            Self::VerifyPrincipalAndAuthorityBindings => {
                IdentityStageRecoveryAction::VerifyPrincipalAndAuthorityBindings
            }
        }
    }
}

impl_closed_name_admission!(
    IdentityStagePreEffectRecoveryAction,
    IdentityStagePreEffectRecoveryActionAdmissionReturn,
    IdentityStageErrorDomain::PreEffectRecoveryAction
);

impl IdentityStageSettledRecoveryAction {
    /// Complete ordered array of all 5 closed [`IdentityStageSettledRecoveryAction`] variants.
    pub const ALL: [Self; 5] = [
        Self::VerifyCustodyAndRollback,
        Self::CompleteRevokedDevicePurge,
        Self::VerifyPrincipalAndAuthorityBindings,
        Self::InspectSettledOutcomeAndReplan,
        Self::UseExistingSettledOutput,
    ];

    /// Total canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::VerifyCustodyAndRollback => "verify_custody_and_rollback",
            Self::CompleteRevokedDevicePurge => "complete_revoked_device_purge",
            Self::VerifyPrincipalAndAuthorityBindings => "verify_principal_and_authority_bindings",
            Self::InspectSettledOutcomeAndReplan => "inspect_settled_outcome_and_replan",
            Self::UseExistingSettledOutput => "use_existing_settled_output",
        }
    }

    /// Infallibly widens `self` into [`IdentityStageRecoveryAction`].
    #[must_use]
    pub const fn into_recovery_action(self) -> IdentityStageRecoveryAction {
        match self {
            Self::VerifyCustodyAndRollback => IdentityStageRecoveryAction::VerifyCustodyAndRollback,
            Self::CompleteRevokedDevicePurge => {
                IdentityStageRecoveryAction::CompleteRevokedDevicePurge
            }
            Self::VerifyPrincipalAndAuthorityBindings => {
                IdentityStageRecoveryAction::VerifyPrincipalAndAuthorityBindings
            }
            Self::InspectSettledOutcomeAndReplan => {
                IdentityStageRecoveryAction::InspectSettledOutcomeAndReplan
            }
            Self::UseExistingSettledOutput => IdentityStageRecoveryAction::UseExistingSettledOutput,
        }
    }
}

impl_closed_name_admission!(
    IdentityStageSettledRecoveryAction,
    IdentityStageSettledRecoveryActionAdmissionReturn,
    IdentityStageErrorDomain::SettledRecoveryAction
);

impl IdentityStageRefusalDetailKind {
    /// Complete ordered array of all 6 closed [`IdentityStageRefusalDetailKind`] variants.
    pub const ALL: [Self; 6] = [
        Self::ReceiptFormRefusal,
        Self::UnselectedIdentifier,
        Self::ReplayedFailure,
        Self::LiveLeaseConflict,
        Self::KeyPayloadMismatch,
        Self::AlreadyClaimedSingleUseOutput,
    ];

    /// Total canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ReceiptFormRefusal => "receipt_form_refusal",
            Self::UnselectedIdentifier => "unselected_identifier",
            Self::ReplayedFailure => "replayed_failure",
            Self::LiveLeaseConflict => "live_lease_conflict",
            Self::KeyPayloadMismatch => "key_payload_mismatch",
            Self::AlreadyClaimedSingleUseOutput => "already_claimed_single_use_output",
        }
    }
}

impl_closed_name_admission!(
    IdentityStageRefusalDetailKind,
    IdentityStageRefusalDetailKindAdmissionReturn,
    IdentityStageErrorDomain::RefusalDetailKind
);

impl IdentityStageRefusalDetail {
    /// Returns the closed [`IdentityStageRefusalDetailKind`] discriminant for `self`.
    #[must_use]
    pub const fn kind(&self) -> IdentityStageRefusalDetailKind {
        match self {
            Self::ReceiptFormRefusal { .. } => IdentityStageRefusalDetailKind::ReceiptFormRefusal,
            Self::UnselectedIdentifier { .. } => {
                IdentityStageRefusalDetailKind::UnselectedIdentifier
            }
            Self::ReplayedFailure { .. } => IdentityStageRefusalDetailKind::ReplayedFailure,
            Self::LiveLeaseConflict => IdentityStageRefusalDetailKind::LiveLeaseConflict,
            Self::KeyPayloadMismatch => IdentityStageRefusalDetailKind::KeyPayloadMismatch,
            Self::AlreadyClaimedSingleUseOutput => {
                IdentityStageRefusalDetailKind::AlreadyClaimedSingleUseOutput
            }
        }
    }
}

impl IdentityStageUnconsumedInputForm {
    /// Projects [`IdentityStageUnconsumedInputs`] into its secret-free closed form descriptor without reading payload bytes.
    #[must_use]
    pub fn from_unconsumed_inputs(inputs: &IdentityStageUnconsumedInputs) -> Self {
        match inputs {
            IdentityStageUnconsumedInputs::None => Self::None,
            IdentityStageUnconsumedInputs::SignedIntent(intent) => {
                Self::SignedIntent(intent.form_descriptor())
            }
            IdentityStageUnconsumedInputs::PairwisePairing {
                pairwise_wrap_coins,
                presence_confirmation,
            } => Self::PairwisePairing {
                pairwise_wrap_coins: pairwise_wrap_coins.form_descriptor(),
                presence_confirmation: presence_confirmation.form_descriptor(),
            },
        }
    }

    /// Returns `true` solely when `self` represents zero unconsumed single-use inputs.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        match self {
            Self::None => true,
            Self::SignedIntent(_) | Self::PairwisePairing { .. } => false,
        }
    }
}
