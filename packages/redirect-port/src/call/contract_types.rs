//! Closed-set methods and secret-free `Debug`, `Display`, and `Error` implementations for `test-support` contract types in [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use super::interface_contract::{
    RedirectContractCheck, RedirectContractRunnerDeps, RedirectContractViolation,
};

impl RedirectContractCheck {
    /// All closed contract checks in strictly ascending derived `Ord` and nonzero `u8` `tag` order (`1_u8..=11_u8`).
    pub const ALL: [Self; 11] = [
        Self::AcceptedFormComputation,
        Self::ForwardApplyEmission,
        Self::ProvisionalCompensateEmission,
        Self::FinalizerAndRevertEmission,
        Self::ResumeByKeyReplay,
        Self::UnacceptedDescriptorRefusal,
        Self::PresenceNonceExactBounds,
        Self::PresenceNonceOutOfBoundsRefusal,
        Self::CrossSlotAndScopeRefusal,
        Self::MalformedProductValueRefusal,
        Self::SingleUsePreEffectRecovery,
    ];

    /// Total canonical snake-case spelling for diagnostics and regression reporting.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AcceptedFormComputation => "accepted_form_computation",
            Self::ForwardApplyEmission => "forward_apply_emission",
            Self::ProvisionalCompensateEmission => "provisional_compensate_emission",
            Self::FinalizerAndRevertEmission => "finalizer_and_revert_emission",
            Self::ResumeByKeyReplay => "resume_by_key_replay",
            Self::UnacceptedDescriptorRefusal => "unaccepted_descriptor_refusal",
            Self::PresenceNonceExactBounds => "presence_nonce_exact_bounds",
            Self::PresenceNonceOutOfBoundsRefusal => "presence_nonce_out_of_bounds_refusal",
            Self::CrossSlotAndScopeRefusal => "cross_slot_and_scope_refusal",
            Self::MalformedProductValueRefusal => "malformed_product_value_refusal",
            Self::SingleUsePreEffectRecovery => "single_use_pre_effect_recovery",
        }
    }

    /// Nonzero framing tag (`1_u8..=11_u8`, reserving `0_u8`) matching `ALL` and derived `Ord`.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::AcceptedFormComputation => 1_u8,
            Self::ForwardApplyEmission => 2_u8,
            Self::ProvisionalCompensateEmission => 3_u8,
            Self::FinalizerAndRevertEmission => 4_u8,
            Self::ResumeByKeyReplay => 5_u8,
            Self::UnacceptedDescriptorRefusal => 6_u8,
            Self::PresenceNonceExactBounds => 7_u8,
            Self::PresenceNonceOutOfBoundsRefusal => 8_u8,
            Self::CrossSlotAndScopeRefusal => 9_u8,
            Self::MalformedProductValueRefusal => 10_u8,
            Self::SingleUsePreEffectRecovery => 11_u8,
        }
    }
}

impl Debug for RedirectContractRunnerDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedirectContractRunnerDeps")
            .field("build_member", &"RedirectMemberFactory")
            .finish()
    }
}

impl Display for RedirectContractViolation {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "redirect contract violation [check={}, member={}]: {}",
            self.check.name(),
            self.member.name(),
            self.detail,
        )
    }
}

impl Error for RedirectContractViolation {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}
