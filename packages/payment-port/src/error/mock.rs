//! Reusable `test-support` [`StubPaymentMemberError`] and owned-object `Overrides` and `build_*` builders for [`super`].

#![allow(clippy::expect_used)]

use std::fmt::{Display, Formatter};

use crate::declaration::{
    PaymentIdentifier, PaymentLockId, PaymentLockIdConstructorParamsOverrides,
    PaymentOperationKind, UnconsumedPaymentInputs,
    UnconsumedPaymentInputsConstructorParamsOverrides, build_payment_lock_id,
    build_unconsumed_payment_inputs,
};

use super::interface::{
    PaymentDisposition, PaymentError, PaymentErrorConstructionError,
    PaymentErrorConstructionFailureKind, PaymentErrorRecoverySplit, PaymentMemberErrorParams,
    PaymentOpaqueMemberError, PaymentReceiptSlot, PaymentRefusalDetail, PaymentRefusalErrorParams,
};

const DEFAULT_STUB_MEMBER_DETAIL: &str = "insufficient buyer balance for payment lock";

/// Deterministic synthetic member error enabling opaque-source boxing and reference downcasting tests without concrete or adapter dependencies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StubPaymentMemberError {
    pub member_id: PaymentIdentifier,
    pub operation_kind: PaymentOperationKind,
    pub detail: String,
}

impl Display for StubPaymentMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "stub payment member error (member={}, operation={}, detail={})",
            self.member_id.name(),
            self.operation_kind.name(),
            self.detail
        )
    }
}

impl std::error::Error for StubPaymentMemberError {}

/// Optional field overrides for [`build_stub_payment_member_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StubPaymentMemberErrorOverrides {
    pub member_id: Option<PaymentIdentifier>,
    pub operation_kind: Option<PaymentOperationKind>,
    pub detail: Option<String>,
}

/// Builds a deterministic [`StubPaymentMemberError`] with documented defaults and optional overrides.
#[must_use]
pub fn build_stub_payment_member_error(
    overrides: StubPaymentMemberErrorOverrides,
) -> StubPaymentMemberError {
    StubPaymentMemberError {
        member_id: overrides.member_id.unwrap_or(PaymentIdentifier::Native),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(PaymentOperationKind::CreateLock),
        detail: overrides
            .detail
            .unwrap_or_else(|| DEFAULT_STUB_MEMBER_DETAIL.to_owned()),
    }
}

/// Optional field overrides for [`build_payment_error_construction_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PaymentErrorConstructionErrorOverrides {
    pub kind: Option<PaymentErrorConstructionFailureKind>,
    pub unconsumed_inputs: Option<Option<UnconsumedPaymentInputs>>,
}

/// Builds a valid [`PaymentErrorConstructionError`] defaulting to `DisallowedUnconsumedInputs` on `SettledPostEffectFailure` preserving an unconsumed signed intent.
#[must_use]
pub fn build_payment_error_construction_error(
    overrides: PaymentErrorConstructionErrorOverrides,
) -> PaymentErrorConstructionError {
    let kind = overrides.kind.unwrap_or(
        PaymentErrorConstructionFailureKind::DisallowedUnconsumedInputs {
            disposition: PaymentDisposition::SettledPostEffectFailure,
        },
    );
    let unconsumed_inputs = overrides.unconsumed_inputs.unwrap_or_else(|| {
        Some(build_unconsumed_payment_inputs(
            UnconsumedPaymentInputsConstructorParamsOverrides::default(),
        ))
    });
    PaymentErrorConstructionError {
        kind,
        unconsumed_inputs,
    }
}

/// Optional field overrides for [`build_payment_member_error_params`] and [`build_payment_member_error`].
#[derive(Debug, Default)]
pub struct PaymentMemberErrorParamsOverrides {
    pub disposition: Option<PaymentDisposition>,
    pub member_id: Option<Option<PaymentIdentifier>>,
    pub operation_kind: Option<Option<PaymentOperationKind>>,
    pub lock_id: Option<Option<PaymentLockId>>,
    pub source: Option<PaymentOpaqueMemberError>,
    pub unconsumed_inputs: Option<Option<UnconsumedPaymentInputs>>,
}

/// Builds valid [`PaymentMemberErrorParams`] defaulting to a pre-effect [`StubPaymentMemberError`] carrying an unconsumed signed intent.
#[must_use]
pub fn build_payment_member_error_params(
    overrides: PaymentMemberErrorParamsOverrides,
) -> PaymentMemberErrorParams {
    let disposition = overrides
        .disposition
        .unwrap_or(PaymentDisposition::PreEffectFailure);
    let member_id = overrides
        .member_id
        .unwrap_or(Some(PaymentIdentifier::Native));
    let operation_kind = overrides
        .operation_kind
        .unwrap_or(Some(PaymentOperationKind::CreateLock));
    let lock_id = overrides.lock_id.unwrap_or_else(|| {
        Some(build_payment_lock_id(
            PaymentLockIdConstructorParamsOverrides::default(),
        ))
    });
    let source = overrides.source.unwrap_or_else(|| {
        Box::new(build_stub_payment_member_error(
            StubPaymentMemberErrorOverrides {
                member_id,
                operation_kind,
                detail: None,
            },
        ))
    });
    let unconsumed_inputs = overrides.unconsumed_inputs.unwrap_or_else(|| {
        if disposition.admits_unconsumed_input_recovery() {
            Some(build_unconsumed_payment_inputs(
                UnconsumedPaymentInputsConstructorParamsOverrides::default(),
            ))
        } else {
            None
        }
    });
    PaymentMemberErrorParams {
        disposition,
        member_id,
        operation_kind,
        lock_id,
        source,
        unconsumed_inputs,
    }
}

/// Builds a validated member-source [`PaymentError`] via [`PaymentError::try_from_member_source`].
#[must_use]
pub fn build_payment_member_error(overrides: PaymentMemberErrorParamsOverrides) -> PaymentError {
    PaymentError::try_from_member_source(build_payment_member_error_params(overrides)).expect(
        "built PaymentMemberErrorParams satisfy disposition and unconsumed-input invariants",
    )
}

/// Optional field overrides for [`build_payment_refusal_error_params`] and [`build_payment_refusal_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PaymentRefusalErrorParamsOverrides {
    pub disposition: Option<PaymentDisposition>,
    pub member_id: Option<Option<PaymentIdentifier>>,
    pub operation_kind: Option<Option<PaymentOperationKind>>,
    pub lock_id: Option<Option<PaymentLockId>>,
    pub detail: Option<PaymentRefusalDetail>,
    pub unconsumed_inputs: Option<Option<UnconsumedPaymentInputs>>,
}

/// Builds valid [`PaymentRefusalErrorParams`] defaulting to a `ValueRefusal` `ReceiptFormRefusal` carrying an unconsumed signed intent.
#[must_use]
pub fn build_payment_refusal_error_params(
    overrides: PaymentRefusalErrorParamsOverrides,
) -> PaymentRefusalErrorParams {
    let disposition = overrides
        .disposition
        .unwrap_or(PaymentDisposition::ValueRefusal);
    let member_id = overrides
        .member_id
        .unwrap_or(Some(PaymentIdentifier::Native));
    let operation_kind = overrides
        .operation_kind
        .unwrap_or(Some(PaymentOperationKind::CreateLock));
    let lock_id = overrides.lock_id.unwrap_or_else(|| {
        Some(build_payment_lock_id(
            PaymentLockIdConstructorParamsOverrides::default(),
        ))
    });
    let detail = overrides
        .detail
        .unwrap_or(PaymentRefusalDetail::ReceiptFormRefusal {
            expected_slot: PaymentReceiptSlot::SignedIntent,
        });
    let unconsumed_inputs = overrides.unconsumed_inputs.unwrap_or_else(|| {
        if disposition.admits_unconsumed_input_recovery() {
            Some(build_unconsumed_payment_inputs(
                UnconsumedPaymentInputsConstructorParamsOverrides::default(),
            ))
        } else {
            None
        }
    });
    PaymentRefusalErrorParams {
        disposition,
        member_id,
        operation_kind,
        lock_id,
        detail,
        unconsumed_inputs,
    }
}

/// Builds a validated family-refusal [`PaymentError`] via [`PaymentError::try_from_refusal_detail`].
#[must_use]
pub fn build_payment_refusal_error(overrides: PaymentRefusalErrorParamsOverrides) -> PaymentError {
    PaymentError::try_from_refusal_detail(build_payment_refusal_error_params(overrides)).expect(
        "built PaymentRefusalErrorParams satisfy disposition, detail, and unconsumed-input invariants",
    )
}

/// Optional field overrides for [`build_payment_error_recovery_split`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PaymentErrorRecoverySplitOverrides {
    pub error: Option<PaymentError>,
    pub unconsumed_inputs: Option<Option<UnconsumedPaymentInputs>>,
}

/// Builds a valid [`PaymentErrorRecoverySplit`] pairing an extracted [`PaymentError`] (with cleared inputs) and moved [`UnconsumedPaymentInputs`].
#[must_use]
pub fn build_payment_error_recovery_split(
    overrides: PaymentErrorRecoverySplitOverrides,
) -> PaymentErrorRecoverySplit {
    let error = overrides.error.unwrap_or_else(|| {
        build_payment_member_error(PaymentMemberErrorParamsOverrides {
            unconsumed_inputs: Some(None),
            ..PaymentMemberErrorParamsOverrides::default()
        })
    });
    let unconsumed_inputs = overrides.unconsumed_inputs.unwrap_or_else(|| {
        Some(build_unconsumed_payment_inputs(
            UnconsumedPaymentInputsConstructorParamsOverrides::default(),
        ))
    });
    PaymentErrorRecoverySplit {
        error,
        unconsumed_inputs,
    }
}
