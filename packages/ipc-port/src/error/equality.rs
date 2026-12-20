//! Test-configuration (`#[cfg(any(test, feature = "test-support"))]`) outer `PartialEq` and `Eq` implementations for [`super`].

#![cfg(any(test, feature = "test-support"))]

use super::interface::{
    IpcError, IpcErrorCause, IpcErrorCauseParams, IpcErrorConstructionError,
    IpcErrorConstructionErrorParams, IpcErrorConstructorParams, IpcErrorParts, IpcUnconsumedInputs,
    PostCustodyMemberSourceErrorParams, PostCustodyRefusalErrorParams,
    PreEffectMemberSourceErrorParams, PreEffectRefusalErrorParams,
};

impl PartialEq for IpcUnconsumedInputs {
    fn eq(&self, other: &Self) -> bool {
        self.control_principal == other.control_principal
            && self.presence_nonce == other.presence_nonce
    }
}

impl Eq for IpcUnconsumedInputs {}

impl PartialEq for IpcErrorConstructionErrorParams {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason && self.unconsumed_inputs == other.unconsumed_inputs
    }
}

impl Eq for IpcErrorConstructionErrorParams {}

impl PartialEq for IpcErrorConstructionError {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason && self.unconsumed_inputs == other.unconsumed_inputs
    }
}

impl Eq for IpcErrorConstructionError {}

impl PartialEq for IpcErrorCauseParams {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::MemberSource {
                    member_id: lhs_id, ..
                },
                Self::MemberSource {
                    member_id: rhs_id, ..
                },
            ) => lhs_id == rhs_id,
            (
                Self::RefusalDetail {
                    member_id: lhs_id,
                    detail: lhs_detail,
                },
                Self::RefusalDetail {
                    member_id: rhs_id,
                    detail: rhs_detail,
                },
            ) => lhs_id == rhs_id && lhs_detail == rhs_detail,
            (Self::MemberSource { .. }, Self::RefusalDetail { .. })
            | (Self::RefusalDetail { .. }, Self::MemberSource { .. }) => false,
        }
    }
}

impl Eq for IpcErrorCauseParams {}

impl PartialEq for IpcErrorCause {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::MemberSource {
                    member_id: lhs_id, ..
                },
                Self::MemberSource {
                    member_id: rhs_id, ..
                },
            ) => lhs_id == rhs_id,
            (Self::RefusalDetail(lhs_detail), Self::RefusalDetail(rhs_detail)) => {
                lhs_detail == rhs_detail
            }
            (Self::MemberSource { .. }, Self::RefusalDetail(_))
            | (Self::RefusalDetail(_), Self::MemberSource { .. }) => false,
        }
    }
}

impl Eq for IpcErrorCause {}

impl PartialEq for IpcErrorConstructorParams {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && self.cause == other.cause
            && self.unconsumed_inputs == other.unconsumed_inputs
    }
}

impl Eq for IpcErrorConstructorParams {}

impl PartialEq for PreEffectMemberSourceErrorParams {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && self.member_id == other.member_id
            && self.unconsumed_inputs == other.unconsumed_inputs
    }
}

impl Eq for PreEffectMemberSourceErrorParams {}

impl PartialEq for PostCustodyMemberSourceErrorParams {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition && self.member_id == other.member_id
    }
}

impl Eq for PostCustodyMemberSourceErrorParams {}

impl PartialEq for PreEffectRefusalErrorParams {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && self.member_id == other.member_id
            && self.refusal_detail == other.refusal_detail
            && self.unconsumed_inputs == other.unconsumed_inputs
    }
}

impl Eq for PreEffectRefusalErrorParams {}

impl PartialEq for PostCustodyRefusalErrorParams {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && self.member_id == other.member_id
            && self.refusal_detail == other.refusal_detail
    }
}

impl Eq for PostCustodyRefusalErrorParams {}

impl PartialEq for IpcErrorParts {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && self.member_id == other.member_id
            && self.cause == other.cause
            && self.unconsumed_inputs == other.unconsumed_inputs
    }
}

impl Eq for IpcErrorParts {}

impl PartialEq for IpcError {
    fn eq(&self, other: &Self) -> bool {
        self.inner.disposition == other.inner.disposition
            && self.inner.member_id == other.inner.member_id
            && self.inner.cause == other.inner.cause
            && self.inner.unconsumed_inputs == other.inner.unconsumed_inputs
    }
}

impl Eq for IpcError {}
