//! Closed-set canonical `ALL`, `name`, `tag`, widening/narrowing, receipt slot projection, refusal-detail narrowing, and [`CredentialStoreUnconsumedInputs`] helpers for [`super`].

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapper};
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};

use crate::declaration::{CredentialStoreInputSlot, CredentialStoreOutputSlot};

use super::interface::{
    CredentialStoreDisposition, CredentialStoreDispositionNarrowing,
    CredentialStoreReceiptFormMismatch, CredentialStoreReceiptSlot, CredentialStoreRecoveryAction,
    CredentialStoreRefusalDetail, CredentialStoreRefusalDetailNarrowing,
    CredentialStoreUnconsumedInputs, PostCustodyCredentialStoreDisposition,
    PreEffectCredentialStoreDisposition, PreEffectCredentialStoreRefusalDetail,
    SettledCredentialStoreDisposition,
};

impl CredentialStoreDisposition {
    /// All closed [`CredentialStoreDisposition`] variants in strictly ascending `Ord` and `tag` order.
    pub const ALL: [Self; 4] = [
        Self::ValueRefusal,
        Self::PreEffectFailure,
        Self::SettledPostEffectFailure,
        Self::AmbiguousInFlightFailure,
    ];

    /// Returns the canonical lowercase snake-case spelling of this failure disposition.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
            Self::SettledPostEffectFailure => "settled_post_effect_failure",
            Self::AmbiguousInFlightFailure => "ambiguous_in_flight_failure",
        }
    }

    /// Returns the distinct nonzero `u8` framing discriminant tag (`1_u8..=4_u8`).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::ValueRefusal => 1_u8,
            Self::PreEffectFailure => 2_u8,
            Self::SettledPostEffectFailure => 3_u8,
            Self::AmbiguousInFlightFailure => 4_u8,
        }
    }

    /// Reports whether this disposition precedes durable effect custody and admits returning unconsumed wrappers by move.
    #[must_use]
    pub const fn preserves_pre_effect_inputs(self) -> bool {
        match self {
            Self::ValueRefusal | Self::PreEffectFailure => true,
            Self::SettledPostEffectFailure | Self::AmbiguousInFlightFailure => false,
        }
    }

    /// Consumes and partitions `self` into [`CredentialStoreDispositionNarrowing`] without rechecking invariants.
    #[must_use]
    pub const fn into_narrowing(self) -> CredentialStoreDispositionNarrowing {
        match self {
            Self::ValueRefusal => CredentialStoreDispositionNarrowing::PreEffect(
                PreEffectCredentialStoreDisposition::ValueRefusal,
            ),
            Self::PreEffectFailure => CredentialStoreDispositionNarrowing::PreEffect(
                PreEffectCredentialStoreDisposition::PreEffectFailure,
            ),
            Self::SettledPostEffectFailure => CredentialStoreDispositionNarrowing::PostCustody(
                PostCustodyCredentialStoreDisposition::SettledPostEffectFailure,
            ),
            Self::AmbiguousInFlightFailure => CredentialStoreDispositionNarrowing::PostCustody(
                PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure,
            ),
        }
    }
}

impl PreEffectCredentialStoreDisposition {
    /// All closed [`PreEffectCredentialStoreDisposition`] variants in strictly ascending `Ord` and `tag` order.
    pub const ALL: [Self; 2] = [Self::ValueRefusal, Self::PreEffectFailure];

    /// Returns the canonical lowercase snake-case spelling agreeing with [`CredentialStoreDisposition::name`].
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
        }
    }

    /// Returns the distinct nonzero `u8` framing discriminant tag (`1_u8..=2_u8`).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::ValueRefusal => 1_u8,
            Self::PreEffectFailure => 2_u8,
        }
    }

    /// Widens `self` infallibly into its matching [`CredentialStoreDisposition`] variant.
    #[must_use]
    pub const fn into_disposition(self) -> CredentialStoreDisposition {
        match self {
            Self::ValueRefusal => CredentialStoreDisposition::ValueRefusal,
            Self::PreEffectFailure => CredentialStoreDisposition::PreEffectFailure,
        }
    }
}

impl PostCustodyCredentialStoreDisposition {
    /// All closed [`PostCustodyCredentialStoreDisposition`] variants in strictly ascending `Ord` and `tag` order.
    pub const ALL: [Self; 2] = [
        Self::SettledPostEffectFailure,
        Self::AmbiguousInFlightFailure,
    ];

    /// Returns the canonical lowercase snake-case spelling agreeing with [`CredentialStoreDisposition::name`].
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SettledPostEffectFailure => "settled_post_effect_failure",
            Self::AmbiguousInFlightFailure => "ambiguous_in_flight_failure",
        }
    }

    /// Returns the distinct nonzero `u8` framing discriminant tag (`1_u8..=2_u8`).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::SettledPostEffectFailure => 1_u8,
            Self::AmbiguousInFlightFailure => 2_u8,
        }
    }

    /// Widens `self` infallibly into its matching [`CredentialStoreDisposition`] variant.
    #[must_use]
    pub const fn into_disposition(self) -> CredentialStoreDisposition {
        match self {
            Self::SettledPostEffectFailure => CredentialStoreDisposition::SettledPostEffectFailure,
            Self::AmbiguousInFlightFailure => CredentialStoreDisposition::AmbiguousInFlightFailure,
        }
    }
}

impl SettledCredentialStoreDisposition {
    /// All closed [`SettledCredentialStoreDisposition`] variants in strictly ascending `Ord` and `tag` order.
    pub const ALL: [Self; 3] = [
        Self::ValueRefusal,
        Self::PreEffectFailure,
        Self::SettledPostEffectFailure,
    ];

    /// Returns the canonical lowercase snake-case spelling agreeing with [`CredentialStoreDisposition::name`].
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
            Self::SettledPostEffectFailure => "settled_post_effect_failure",
        }
    }

    /// Returns the distinct nonzero `u8` framing discriminant tag (`1_u8..=3_u8`).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::ValueRefusal => 1_u8,
            Self::PreEffectFailure => 2_u8,
            Self::SettledPostEffectFailure => 3_u8,
        }
    }

    /// Widens `self` infallibly into its matching [`CredentialStoreDisposition`] variant.
    #[must_use]
    pub const fn into_disposition(self) -> CredentialStoreDisposition {
        match self {
            Self::ValueRefusal => CredentialStoreDisposition::ValueRefusal,
            Self::PreEffectFailure => CredentialStoreDisposition::PreEffectFailure,
            Self::SettledPostEffectFailure => CredentialStoreDisposition::SettledPostEffectFailure,
        }
    }
}

impl CredentialStoreRecoveryAction {
    /// All closed [`CredentialStoreRecoveryAction`] variants in strictly ascending `Ord` and `tag` order.
    pub const ALL: [Self; 4] = [
        Self::InspectInputsWithoutSideEffect,
        Self::VerifyKeystoreAvailability,
        Self::InspectSettlementOrCompensateSaga,
        Self::ReconcileLapsedLease,
    ];

    /// Returns the canonical lowercase snake-case spelling of this safe recovery action.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::InspectInputsWithoutSideEffect => "inspect_inputs_without_side_effect",
            Self::VerifyKeystoreAvailability => "verify_keystore_availability",
            Self::InspectSettlementOrCompensateSaga => "inspect_settlement_or_compensate_saga",
            Self::ReconcileLapsedLease => "reconcile_lapsed_lease",
        }
    }

    /// Returns the distinct nonzero `u8` framing discriminant tag (`1_u8..=4_u8`).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::InspectInputsWithoutSideEffect => 1_u8,
            Self::VerifyKeystoreAvailability => 2_u8,
            Self::InspectSettlementOrCompensateSaga => 3_u8,
            Self::ReconcileLapsedLease => 4_u8,
        }
    }
}

impl CredentialStoreReceiptSlot {
    /// Returns the canonical snake-case slot spelling delegated from [`crate::declaration`].
    #[must_use]
    pub const fn slot_name(self) -> &'static str {
        match self {
            Self::Input(slot) => slot.name(),
            Self::Output(slot) => slot.name(),
        }
    }
}

impl CredentialStoreReceiptFormMismatch {
    /// Returns the [`CredentialStoreReceiptSlot`] whose boundary form or custody mode mismatched.
    #[must_use]
    pub const fn expected_slot(self) -> CredentialStoreReceiptSlot {
        match self {
            Self::HolderPrincipalInput { .. } => {
                CredentialStoreReceiptSlot::Input(CredentialStoreInputSlot::HolderPrincipal)
            }
            Self::SingleUseWrappingKeyInput { .. } => {
                CredentialStoreReceiptSlot::Input(CredentialStoreInputSlot::SingleUseWrappingKey)
            }
            Self::SlotReceiptOutput { .. } => {
                CredentialStoreReceiptSlot::Output(CredentialStoreOutputSlot::SlotReceipt)
            }
            Self::LoadedWrappingKeyOutput { .. } => {
                CredentialStoreReceiptSlot::Output(CredentialStoreOutputSlot::LoadedWrappingKey)
            }
        }
    }
}

impl PreEffectCredentialStoreRefusalDetail {
    /// Widens `self` infallibly into [`CredentialStoreRefusalDetail`].
    #[must_use]
    pub const fn into_refusal_detail(self) -> CredentialStoreRefusalDetail {
        match self {
            Self::ReceiptFormRefusal { mismatch } => {
                CredentialStoreRefusalDetail::ReceiptFormRefusal { mismatch }
            }
            Self::UnselectedIdentifier { identifier } => {
                CredentialStoreRefusalDetail::UnselectedIdentifier { identifier }
            }
            Self::LiveLeaseConflict => CredentialStoreRefusalDetail::LiveLeaseConflict,
            Self::KeyPayloadMismatch => CredentialStoreRefusalDetail::KeyPayloadMismatch,
            Self::AlreadyClaimedSingleUseOutput => {
                CredentialStoreRefusalDetail::AlreadyClaimedSingleUseOutput
            }
        }
    }
}

impl CredentialStoreRefusalDetail {
    /// Returns the canonical lowercase snake-case kind spelling of this refusal detail variant.
    #[must_use]
    pub const fn kind_name(&self) -> &'static str {
        match self {
            Self::ReceiptFormRefusal { .. } => "receipt_form_refusal",
            Self::UnselectedIdentifier { .. } => "unselected_identifier",
            Self::ReplayedFailure { .. } => "replayed_failure",
            Self::LiveLeaseConflict => "live_lease_conflict",
            Self::KeyPayloadMismatch => "key_payload_mismatch",
            Self::AlreadyClaimedSingleUseOutput => "already_claimed_single_use_output",
        }
    }

    /// Consumes and partitions `self` into pre-effect refusal detail or replayed settled outcome.
    #[must_use]
    pub fn into_narrowing(self) -> CredentialStoreRefusalDetailNarrowing {
        match self {
            Self::ReceiptFormRefusal { mismatch } => {
                CredentialStoreRefusalDetailNarrowing::PreEffect(
                    PreEffectCredentialStoreRefusalDetail::ReceiptFormRefusal { mismatch },
                )
            }
            Self::UnselectedIdentifier { identifier } => {
                CredentialStoreRefusalDetailNarrowing::PreEffect(
                    PreEffectCredentialStoreRefusalDetail::UnselectedIdentifier { identifier },
                )
            }
            Self::ReplayedFailure { outcome } => {
                CredentialStoreRefusalDetailNarrowing::Replayed(outcome)
            }
            Self::LiveLeaseConflict => CredentialStoreRefusalDetailNarrowing::PreEffect(
                PreEffectCredentialStoreRefusalDetail::LiveLeaseConflict,
            ),
            Self::KeyPayloadMismatch => CredentialStoreRefusalDetailNarrowing::PreEffect(
                PreEffectCredentialStoreRefusalDetail::KeyPayloadMismatch,
            ),
            Self::AlreadyClaimedSingleUseOutput => {
                CredentialStoreRefusalDetailNarrowing::PreEffect(
                    PreEffectCredentialStoreRefusalDetail::AlreadyClaimedSingleUseOutput,
                )
            }
        }
    }
}

impl CredentialStoreUnconsumedInputs {
    /// Constructs an empty [`CredentialStoreUnconsumedInputs`] holding zero wrappers.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            single_use_wrapping_key: None,
            secret_material: None,
        }
    }

    /// Reports whether both `single_use_wrapping_key` and `secret_material` are `None`.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.single_use_wrapping_key.is_none() && self.secret_material.is_none()
    }

    /// Projects the closed [`SingleUseFormDescriptor`] of `single_use_wrapping_key` without exposing secret bytes.
    #[must_use]
    pub fn single_use_form_descriptor(&self) -> Option<SingleUseFormDescriptor> {
        self.single_use_wrapping_key
            .as_ref()
            .map(SingleUseWrapper::form_descriptor)
    }

    /// Projects the closed [`SecretFormDescriptor`] of `secret_material` without exposing secret bytes.
    #[must_use]
    pub fn secret_form_descriptor(&self) -> Option<SecretFormDescriptor> {
        self.secret_material
            .as_ref()
            .map(SecretWrapper::form_descriptor)
    }
}
