//! Closed-set `ALL`, spellings, nonzero wire codes, boundary admissions, disposition/recovery narrowing and widening, slot naming, refusal-detail kind projection, and [`ClaimStageErrorIdentifierError`] formatting for [`super`].

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use crate::declaration::ClaimStageOperation;

use super::interface_identifiers::{
    ClaimStageDisposition, ClaimStageDispositionAdmissionReturn, ClaimStageDispositionNarrowing,
    ClaimStageErrorDomain, ClaimStageErrorDomainAdmissionReturn, ClaimStageErrorIdentifierError,
    ClaimStageFailedCapability, ClaimStageFailedCapabilityAdmissionReturn,
    ClaimStagePostEffectDisposition, ClaimStagePostEffectDispositionAdmissionReturn,
    ClaimStagePreEffectDisposition, ClaimStagePreEffectDispositionAdmissionReturn,
    ClaimStagePreEffectRecoveryAction, ClaimStagePreEffectRecoveryActionAdmissionReturn,
    ClaimStageRecoveryAction, ClaimStageRecoveryActionAdmissionReturn, ClaimStageRefusalDetail,
    ClaimStageRefusalDetailKind, ClaimStageRefusalDetailKindAdmissionReturn,
    ClaimStageSettledRecoveryAction, ClaimStageSettledRecoveryActionAdmissionReturn,
    ClaimStageSlot,
};

fn admit_closed_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: ClaimStageErrorDomain,
    name: &str,
) -> Result<T, ClaimStageErrorIdentifierError> {
    for &variant in all {
        if name_fn(variant) == name {
            return Ok(variant);
        }
    }
    Err(ClaimStageErrorIdentifierError::UnrecognizedName {
        domain,
        unrecognized_name: name.to_owned(),
    })
}

fn admit_closed_wire_code<T: Copy>(
    all: &[T],
    wire_code_fn: fn(T) -> u8,
    domain: ClaimStageErrorDomain,
    wire_code: u8,
) -> Result<T, ClaimStageErrorIdentifierError> {
    for &variant in all {
        if wire_code_fn(variant) == wire_code {
            return Ok(variant);
        }
    }
    Err(ClaimStageErrorIdentifierError::InvalidWireCode { domain, wire_code })
}

macro_rules! impl_closed_identifier {
    (
        $ty:ident,
        $ret:ident,
        $domain:expr,
        $count:expr,
        [ $( ($variant:ident, $name:expr, $code:expr) ),+ $(,)? ]
    ) => {
        impl $ty {
            /// All closed variants in strictly ascending [`Ord`] and nonzero `wire_code` order (`1_u8..=N_u8`).
            pub const ALL: [Self; $count] = [ $( Self::$variant ),+ ];

            /// Returns the distinct canonical lowercase snake-case spelling for `self`.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $( Self::$variant => $name, )+
                }
            }

            /// Returns the distinct nonzero `u8` wire code for `self` (`0_u8` reserved outside [`Self::ALL`]).
            #[must_use]
            pub const fn wire_code(self) -> u8 {
                match self {
                    $( Self::$variant => $code, )+
                }
            }

            /// Admits a boundary spelling matching [`Self::ALL`] or fails closed with [`ClaimStageErrorIdentifierError::UnrecognizedName`].
            pub fn try_from_name(name: &str) -> $ret {
                admit_closed_name(&Self::ALL, Self::name, $domain, name)
            }

            /// Admits a boundary nonzero `u8` wire code matching [`Self::ALL`] or fails closed with [`ClaimStageErrorIdentifierError::InvalidWireCode`].
            pub fn try_from_wire_code(wire_code: u8) -> $ret {
                admit_closed_wire_code(&Self::ALL, Self::wire_code, $domain, wire_code)
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = ClaimStageErrorIdentifierError;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = ClaimStageErrorIdentifierError;

            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

impl_closed_identifier!(
    ClaimStageErrorDomain,
    ClaimStageErrorDomainAdmissionReturn,
    ClaimStageErrorDomain::Domain,
    9,
    [
        (Domain, "domain", 1_u8),
        (Disposition, "disposition", 2_u8),
        (PreEffectDisposition, "pre_effect_disposition", 3_u8),
        (PostEffectDisposition, "post_effect_disposition", 4_u8),
        (FailedCapability, "failed_capability", 5_u8),
        (RecoveryAction, "recovery_action", 6_u8),
        (PreEffectRecoveryAction, "pre_effect_recovery_action", 7_u8),
        (SettledRecoveryAction, "settled_recovery_action", 8_u8),
        (RefusalDetailKind, "refusal_detail_kind", 9_u8),
    ]
);

impl_closed_identifier!(
    ClaimStageDisposition,
    ClaimStageDispositionAdmissionReturn,
    ClaimStageErrorDomain::Disposition,
    4,
    [
        (ValueRefusal, "value_refusal", 1_u8),
        (PreEffectFailure, "pre_effect_failure", 2_u8),
        (
            SettledPostEffectFailure,
            "settled_post_effect_failure",
            3_u8
        ),
        (
            AmbiguousInFlightFailure,
            "ambiguous_in_flight_failure",
            4_u8
        ),
    ]
);

impl_closed_identifier!(
    ClaimStagePreEffectDisposition,
    ClaimStagePreEffectDispositionAdmissionReturn,
    ClaimStageErrorDomain::PreEffectDisposition,
    2,
    [
        (ValueRefusal, "value_refusal", 1_u8),
        (PreEffectFailure, "pre_effect_failure", 2_u8),
    ]
);

impl_closed_identifier!(
    ClaimStagePostEffectDisposition,
    ClaimStagePostEffectDispositionAdmissionReturn,
    ClaimStageErrorDomain::PostEffectDisposition,
    2,
    [
        (SettledPostEffect, "settled_post_effect", 1_u8),
        (AmbiguousInFlight, "ambiguous_in_flight", 2_u8),
    ]
);

impl_closed_identifier!(
    ClaimStageFailedCapability,
    ClaimStageFailedCapabilityAdmissionReturn,
    ClaimStageErrorDomain::FailedCapability,
    11,
    [
        (StageDispatch, "stage_dispatch", 1_u8),
        (ReceiptValidation, "receipt_validation", 2_u8),
        (IdempotencyCustody, "idempotency_custody", 3_u8),
        (ClaimVoucherVerification, "claim_voucher_verification", 4_u8),
        (VoucherNonceSpend, "voucher_nonce_spend", 5_u8),
        (EscrowClaimSettlement, "escrow_claim_settlement", 6_u8),
        (IssuanceSecretHandover, "issuance_secret_handover", 7_u8),
        (SidecarAddition, "sidecar_addition", 8_u8),
        (
            SuccessorDeploymentPublication,
            "successor_deployment_publication",
            9_u8
        ),
        (
            VoluntaryCredentialReplacement,
            "voluntary_credential_replacement",
            10_u8
        ),
        (ParameterSetRetirement, "parameter_set_retirement", 11_u8),
    ]
);

impl_closed_identifier!(
    ClaimStageRecoveryAction,
    ClaimStageRecoveryActionAdmissionReturn,
    ClaimStageErrorDomain::RecoveryAction,
    10,
    [
        (FixPlanOrReceiptForm, "fix_plan_or_receipt_form", 1_u8),
        (
            RequestFreshClaimVoucher,
            "request_fresh_claim_voucher",
            2_u8
        ),
        (
            VerifyClaimantAnchorAndParameterSet,
            "verify_claimant_anchor_and_parameter_set",
            3_u8
        ),
        (
            ReverifyHandoverProofOrOmitHandover,
            "reverify_handover_proof_or_omit_handover",
            4_u8
        ),
        (
            CompleteLiveSetSidecarCoverage,
            "complete_live_set_sidecar_coverage",
            5_u8
        ),
        (
            VerifyReplacementOrZeroEntitlementRetirement,
            "verify_replacement_or_zero_entitlement_retirement",
            6_u8
        ),
        (
            RetryAfterResolvingDependency,
            "retry_after_resolving_dependency",
            7_u8
        ),
        (ReconcileInFlightClaim, "reconcile_in_flight_claim", 8_u8),
        (
            InspectSettledOutcomeAndReplan,
            "inspect_settled_outcome_and_replan",
            9_u8
        ),
        (
            UseExistingSettledOutput,
            "use_existing_settled_output",
            10_u8
        ),
    ]
);

impl_closed_identifier!(
    ClaimStagePreEffectRecoveryAction,
    ClaimStagePreEffectRecoveryActionAdmissionReturn,
    ClaimStageErrorDomain::PreEffectRecoveryAction,
    7,
    [
        (FixPlanOrReceiptForm, "fix_plan_or_receipt_form", 1_u8),
        (
            RequestFreshClaimVoucher,
            "request_fresh_claim_voucher",
            2_u8
        ),
        (
            VerifyClaimantAnchorAndParameterSet,
            "verify_claimant_anchor_and_parameter_set",
            3_u8
        ),
        (
            ReverifyHandoverProofOrOmitHandover,
            "reverify_handover_proof_or_omit_handover",
            4_u8
        ),
        (
            CompleteLiveSetSidecarCoverage,
            "complete_live_set_sidecar_coverage",
            5_u8
        ),
        (
            VerifyReplacementOrZeroEntitlementRetirement,
            "verify_replacement_or_zero_entitlement_retirement",
            6_u8
        ),
        (
            RetryAfterResolvingDependency,
            "retry_after_resolving_dependency",
            7_u8
        ),
    ]
);

impl_closed_identifier!(
    ClaimStageSettledRecoveryAction,
    ClaimStageSettledRecoveryActionAdmissionReturn,
    ClaimStageErrorDomain::SettledRecoveryAction,
    5,
    [
        (
            VerifyClaimantAnchorAndParameterSet,
            "verify_claimant_anchor_and_parameter_set",
            1_u8
        ),
        (
            CompleteLiveSetSidecarCoverage,
            "complete_live_set_sidecar_coverage",
            2_u8
        ),
        (
            VerifyReplacementOrZeroEntitlementRetirement,
            "verify_replacement_or_zero_entitlement_retirement",
            3_u8
        ),
        (
            InspectSettledOutcomeAndReplan,
            "inspect_settled_outcome_and_replan",
            4_u8
        ),
        (
            UseExistingSettledOutput,
            "use_existing_settled_output",
            5_u8
        ),
    ]
);

impl_closed_identifier!(
    ClaimStageRefusalDetailKind,
    ClaimStageRefusalDetailKindAdmissionReturn,
    ClaimStageErrorDomain::RefusalDetailKind,
    6,
    [
        (ReceiptFormRefusal, "receipt_form_refusal", 1_u8),
        (UnselectedIdentifier, "unselected_identifier", 2_u8),
        (ReplayedFailure, "replayed_failure", 3_u8),
        (LiveLeaseConflict, "live_lease_conflict", 4_u8),
        (KeyPayloadMismatch, "key_payload_mismatch", 5_u8),
        (
            AlreadyClaimedSingleUseOutput,
            "already_claimed_single_use_output",
            6_u8
        ),
    ]
);

impl ClaimStageDisposition {
    /// Returns `true` solely on pre-custody dispositions (`ValueRefusal` and `PreEffectFailure`) admitting move-only unconsumed single-use input recovery.
    #[must_use]
    pub const fn permits_unconsumed_input_recovery(self) -> bool {
        match self {
            Self::ValueRefusal | Self::PreEffectFailure => true,
            Self::SettledPostEffectFailure | Self::AmbiguousInFlightFailure => false,
        }
    }

    /// Consumes `self` and narrows it into [`ClaimStageDispositionNarrowing`] via one exhaustive `match`.
    #[must_use]
    pub const fn into_narrowing(self) -> ClaimStageDispositionNarrowing {
        match self {
            Self::ValueRefusal => ClaimStageDispositionNarrowing::BeforeCustody(
                ClaimStagePreEffectDisposition::ValueRefusal,
            ),
            Self::PreEffectFailure => ClaimStageDispositionNarrowing::BeforeCustody(
                ClaimStagePreEffectDisposition::PreEffectFailure,
            ),
            Self::SettledPostEffectFailure => ClaimStageDispositionNarrowing::SettledOrInFlight(
                ClaimStagePostEffectDisposition::SettledPostEffect,
            ),
            Self::AmbiguousInFlightFailure => ClaimStageDispositionNarrowing::SettledOrInFlight(
                ClaimStagePostEffectDisposition::AmbiguousInFlight,
            ),
        }
    }
}

impl ClaimStagePreEffectDisposition {
    /// Widens this narrowed pre-effect disposition losslessly onto [`ClaimStageDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> ClaimStageDisposition {
        match self {
            Self::ValueRefusal => ClaimStageDisposition::ValueRefusal,
            Self::PreEffectFailure => ClaimStageDisposition::PreEffectFailure,
        }
    }
}

impl ClaimStagePostEffectDisposition {
    /// Widens this narrowed post-effect disposition losslessly onto [`ClaimStageDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> ClaimStageDisposition {
        match self {
            Self::SettledPostEffect => ClaimStageDisposition::SettledPostEffectFailure,
            Self::AmbiguousInFlight => ClaimStageDisposition::AmbiguousInFlightFailure,
        }
    }
}

impl ClaimStageDispositionNarrowing {
    /// Widens this narrowed disposition sum losslessly back onto [`ClaimStageDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> ClaimStageDisposition {
        match self {
            Self::BeforeCustody(pre) => pre.into_disposition(),
            Self::SettledOrInFlight(post) => post.into_disposition(),
        }
    }
}

impl ClaimStageFailedCapability {
    /// Maps every closed [`ClaimStageOperation`] onto its primary concrete-independent [`ClaimStageFailedCapability`].
    #[must_use]
    pub const fn from_operation(operation: ClaimStageOperation) -> Self {
        match operation {
            ClaimStageOperation::ClaimEscrow => Self::EscrowClaimSettlement,
            ClaimStageOperation::AddSidecar => Self::SidecarAddition,
            ClaimStageOperation::PublishSuccessor => Self::SuccessorDeploymentPublication,
            ClaimStageOperation::ReplaceCredential => Self::VoluntaryCredentialReplacement,
            ClaimStageOperation::RetireParameterSet => Self::ParameterSetRetirement,
        }
    }
}

impl ClaimStageRecoveryAction {
    /// Returns a distinct non-empty, concrete-independent, secret-free safe recovery instruction with zero insecure workarounds (`PC-03` to `PC-07`, `CD-06`, `XA-04`, `X33`).
    #[must_use]
    pub const fn guidance(self) -> &'static str {
        match self {
            Self::FixPlanOrReceiptForm => {
                "align the claim-stage plan selection, idempotency key payload, and product receipt form descriptors before resubmitting"
            }
            Self::RequestFreshClaimVoucher => {
                "request a freshly attested CT-CLAIM-VOUCHER-V1 with an unused VoucherNonce under an active verifier key within its validity window"
            }
            Self::VerifyClaimantAnchorAndParameterSet => {
                "verify the claimant ML-DSA-87 post-quantum anchor commitment and claimant parameter-set digest registration against canonical chain state"
            }
            Self::ReverifyHandoverProofOrOmitHandover => {
                "re-verify the optional escrow issuance-secret handover compatibility proof against the claimant envelope or submit the claim without handover"
            }
            Self::CompleteLiveSetSidecarCoverage => {
                "append and verify sidecar coverage for every simultaneously live parameter set while preserving existing deployment ciphertexts unchanged"
            }
            Self::VerifyReplacementOrZeroEntitlementRetirement => {
                "verify post-genesis voluntary replacement delivery against the claimant parameter set or confirm zero remaining live entitlements before retirement"
            }
            Self::RetryAfterResolvingDependency => {
                "resolve the upstream service or store custody dependency and retry using the recovered unconsumed single-use inputs"
            }
            Self::ReconcileInFlightClaim => {
                "reconcile the in-flight execution by idempotency key once the active lease lapses rather than issuing a duplicate claim"
            }
            Self::InspectSettledOutcomeAndReplan => {
                "inspect the recorded data-only settled outcome and construct a fresh execution key and plan before taking further action"
            }
            Self::UseExistingSettledOutput => {
                "use the previously delivered single-use settled output rather than re-claiming an already-erased output slot"
            }
        }
    }
}

impl ClaimStagePreEffectRecoveryAction {
    /// Widens this narrowed pre-effect recovery action losslessly onto [`ClaimStageRecoveryAction`].
    #[must_use]
    pub const fn into_recovery_action(self) -> ClaimStageRecoveryAction {
        match self {
            Self::FixPlanOrReceiptForm => ClaimStageRecoveryAction::FixPlanOrReceiptForm,
            Self::RequestFreshClaimVoucher => ClaimStageRecoveryAction::RequestFreshClaimVoucher,
            Self::VerifyClaimantAnchorAndParameterSet => {
                ClaimStageRecoveryAction::VerifyClaimantAnchorAndParameterSet
            }
            Self::ReverifyHandoverProofOrOmitHandover => {
                ClaimStageRecoveryAction::ReverifyHandoverProofOrOmitHandover
            }
            Self::CompleteLiveSetSidecarCoverage => {
                ClaimStageRecoveryAction::CompleteLiveSetSidecarCoverage
            }
            Self::VerifyReplacementOrZeroEntitlementRetirement => {
                ClaimStageRecoveryAction::VerifyReplacementOrZeroEntitlementRetirement
            }
            Self::RetryAfterResolvingDependency => {
                ClaimStageRecoveryAction::RetryAfterResolvingDependency
            }
        }
    }
}

impl ClaimStageSettledRecoveryAction {
    /// Widens this narrowed settled recovery action losslessly onto [`ClaimStageRecoveryAction`].
    #[must_use]
    pub const fn into_recovery_action(self) -> ClaimStageRecoveryAction {
        match self {
            Self::VerifyClaimantAnchorAndParameterSet => {
                ClaimStageRecoveryAction::VerifyClaimantAnchorAndParameterSet
            }
            Self::CompleteLiveSetSidecarCoverage => {
                ClaimStageRecoveryAction::CompleteLiveSetSidecarCoverage
            }
            Self::VerifyReplacementOrZeroEntitlementRetirement => {
                ClaimStageRecoveryAction::VerifyReplacementOrZeroEntitlementRetirement
            }
            Self::InspectSettledOutcomeAndReplan => {
                ClaimStageRecoveryAction::InspectSettledOutcomeAndReplan
            }
            Self::UseExistingSettledOutput => ClaimStageRecoveryAction::UseExistingSettledOutput,
        }
    }
}

impl ClaimStageSlot {
    /// Delegates to the declared [`crate::declaration::ClaimStageInputSlot::name`] or [`crate::declaration::ClaimStageOutputSlot::name`].
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Input(slot) => slot.name(),
            Self::Output(slot) => slot.name(),
        }
    }
}

impl ClaimStageRefusalDetail {
    /// Classifies this refusal detail into its closed [`ClaimStageRefusalDetailKind`] without cloning payload data.
    #[must_use]
    pub const fn kind(&self) -> ClaimStageRefusalDetailKind {
        match self {
            Self::ReceiptFormRefusal { .. } => ClaimStageRefusalDetailKind::ReceiptFormRefusal,
            Self::UnselectedIdentifier { .. } => ClaimStageRefusalDetailKind::UnselectedIdentifier,
            Self::ReplayedFailure { .. } => ClaimStageRefusalDetailKind::ReplayedFailure,
            Self::LiveLeaseConflict => ClaimStageRefusalDetailKind::LiveLeaseConflict,
            Self::KeyPayloadMismatch => ClaimStageRefusalDetailKind::KeyPayloadMismatch,
            Self::AlreadyClaimedSingleUseOutput => {
                ClaimStageRefusalDetailKind::AlreadyClaimedSingleUseOutput
            }
        }
    }
}

impl Display for ClaimStageErrorIdentifierError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnrecognizedName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized {} identifier name '{}'",
                domain.name(),
                unrecognized_name
            ),
            Self::InvalidWireCode { domain, wire_code } => {
                write!(f, "invalid {} wire code {}", domain.name(), wire_code)
            }
        }
    }
}

impl Error for ClaimStageErrorIdentifierError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}
