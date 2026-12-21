//! Outer equality (`PartialEq`, `Eq`) implementations across [`WalletError`], [`WalletErrorInvariantError`], cause envelopes, and ticket-bearing parameter and decomposition structs.

use boundary_wrappers::single_use_wrapper::SingleUseWrapper;

use super::interface::{
    LiveWalletRefusalErrorParams, RecoverableMemberWalletErrorParams, ValidatedWalletErrorCause,
    WalletError, WalletErrorCause, WalletErrorConstructorParams, WalletErrorInvariantError,
    WalletErrorInvariantErrorConstructorParams, WalletErrorParts,
};

#[cfg(any(test, feature = "test-support"))]
fn presence_tickets_equal(
    left: Option<&SingleUseWrapper>,
    right: Option<&SingleUseWrapper>,
) -> bool {
    left == right
}

#[cfg(not(any(test, feature = "test-support")))]
fn presence_tickets_equal(
    left: Option<&SingleUseWrapper>,
    right: Option<&SingleUseWrapper>,
) -> bool {
    left.map(SingleUseWrapper::form_descriptor) == right.map(SingleUseWrapper::form_descriptor)
}

impl PartialEq for WalletErrorCause {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::RefusalDetail(left), Self::RefusalDetail(right)) => left == right,
            (Self::MemberSource(_), Self::MemberSource(_)) => true,
            (Self::RefusalDetail(_), Self::MemberSource(_))
            | (Self::MemberSource(_), Self::RefusalDetail(_)) => false,
        }
    }
}

impl Eq for WalletErrorCause {}

impl PartialEq for ValidatedWalletErrorCause {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::RecoverableRefusal {
                    disposition: l_disp,
                    detail: l_detail,
                    unconsumed_presence_ticket: l_ticket,
                },
                Self::RecoverableRefusal {
                    disposition: r_disp,
                    detail: r_detail,
                    unconsumed_presence_ticket: r_ticket,
                },
            ) => {
                l_disp == r_disp
                    && l_detail == r_detail
                    && presence_tickets_equal(l_ticket.as_ref(), r_ticket.as_ref())
            }
            (
                Self::PostCustodyRefusal {
                    disposition: l_disp,
                    detail: l_detail,
                },
                Self::PostCustodyRefusal {
                    disposition: r_disp,
                    detail: r_detail,
                },
            ) => l_disp == r_disp && l_detail == r_detail,
            (
                Self::ReplayedFailure {
                    disposition: l_disp,
                    outcome: l_outcome,
                },
                Self::ReplayedFailure {
                    disposition: r_disp,
                    outcome: r_outcome,
                },
            ) => l_disp == r_disp && l_outcome == r_outcome,
            (
                Self::RecoverableMemberSource {
                    disposition: l_disp,
                    unconsumed_presence_ticket: l_ticket,
                    ..
                },
                Self::RecoverableMemberSource {
                    disposition: r_disp,
                    unconsumed_presence_ticket: r_ticket,
                    ..
                },
            ) => l_disp == r_disp && presence_tickets_equal(l_ticket.as_ref(), r_ticket.as_ref()),
            (
                Self::PostCustodyMemberSource {
                    disposition: l_disp,
                    ..
                },
                Self::PostCustodyMemberSource {
                    disposition: r_disp,
                    ..
                },
            ) => l_disp == r_disp,
            (
                Self::RecoverableRefusal { .. },
                Self::PostCustodyRefusal { .. }
                | Self::ReplayedFailure { .. }
                | Self::RecoverableMemberSource { .. }
                | Self::PostCustodyMemberSource { .. },
            )
            | (
                Self::PostCustodyRefusal { .. },
                Self::RecoverableRefusal { .. }
                | Self::ReplayedFailure { .. }
                | Self::RecoverableMemberSource { .. }
                | Self::PostCustodyMemberSource { .. },
            )
            | (
                Self::ReplayedFailure { .. },
                Self::RecoverableRefusal { .. }
                | Self::PostCustodyRefusal { .. }
                | Self::RecoverableMemberSource { .. }
                | Self::PostCustodyMemberSource { .. },
            )
            | (
                Self::RecoverableMemberSource { .. },
                Self::RecoverableRefusal { .. }
                | Self::PostCustodyRefusal { .. }
                | Self::ReplayedFailure { .. }
                | Self::PostCustodyMemberSource { .. },
            )
            | (
                Self::PostCustodyMemberSource { .. },
                Self::RecoverableRefusal { .. }
                | Self::PostCustodyRefusal { .. }
                | Self::ReplayedFailure { .. }
                | Self::RecoverableMemberSource { .. },
            ) => false,
        }
    }
}

impl Eq for ValidatedWalletErrorCause {}

impl PartialEq for WalletErrorInvariantErrorConstructorParams {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason
            && presence_tickets_equal(
                self.unconsumed_presence_ticket.as_ref(),
                other.unconsumed_presence_ticket.as_ref(),
            )
    }
}

impl Eq for WalletErrorInvariantErrorConstructorParams {}

impl PartialEq for WalletErrorInvariantError {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason
            && presence_tickets_equal(
                self.unconsumed_presence_ticket.as_ref(),
                other.unconsumed_presence_ticket.as_ref(),
            )
    }
}

impl Eq for WalletErrorInvariantError {}

impl PartialEq for WalletErrorConstructorParams {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && self.failed_capability == other.failed_capability
            && self.member_id == other.member_id
            && self.recovery_action == other.recovery_action
            && self.cause == other.cause
            && presence_tickets_equal(
                self.unconsumed_presence_ticket.as_ref(),
                other.unconsumed_presence_ticket.as_ref(),
            )
    }
}

impl Eq for WalletErrorConstructorParams {}

impl PartialEq for LiveWalletRefusalErrorParams {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && self.failed_capability == other.failed_capability
            && self.member_id == other.member_id
            && self.recovery_action == other.recovery_action
            && self.detail == other.detail
            && presence_tickets_equal(
                self.unconsumed_presence_ticket.as_ref(),
                other.unconsumed_presence_ticket.as_ref(),
            )
    }
}

impl Eq for LiveWalletRefusalErrorParams {}

impl<E: PartialEq> PartialEq for RecoverableMemberWalletErrorParams<E> {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && self.failed_capability == other.failed_capability
            && self.member_id == other.member_id
            && self.recovery_action == other.recovery_action
            && self.source == other.source
            && presence_tickets_equal(
                self.unconsumed_presence_ticket.as_ref(),
                other.unconsumed_presence_ticket.as_ref(),
            )
    }
}

impl<E: Eq> Eq for RecoverableMemberWalletErrorParams<E> {}

impl PartialEq for WalletErrorParts {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && self.failed_capability == other.failed_capability
            && self.member_id == other.member_id
            && self.recovery_action == other.recovery_action
            && self.cause == other.cause
            && presence_tickets_equal(
                self.unconsumed_presence_ticket.as_ref(),
                other.unconsumed_presence_ticket.as_ref(),
            )
    }
}

impl Eq for WalletErrorParts {}

impl PartialEq for WalletError {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && self.failed_capability == other.failed_capability
            && self.member_id == other.member_id
            && self.recovery_action == other.recovery_action
            && self.cause == other.cause
            && presence_tickets_equal(
                self.unconsumed_presence_ticket.as_ref(),
                other.unconsumed_presence_ticket.as_ref(),
            )
    }
}

impl Eq for WalletError {}
