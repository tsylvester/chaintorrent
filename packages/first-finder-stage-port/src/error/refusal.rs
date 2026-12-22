//! Slot-form kind derivation, receipt-form and key-payload mismatch constructors, refusal-detail predicates/widenings, and opaque cause traits for [`super`].

use std::fmt::{self, Debug, Formatter};

use boundary_wrappers::idempotency_primitives::{ExecutionStageIdempotencyKey, InputFingerprint};

use crate::declaration::{FirstFinderDeclaredSlotKind, FirstFinderStageInputForm};

use super::interface_identifiers::{FirstFinderRefusalDetailKind, FirstFinderStageDisposition};
use super::interface_refusal::{
    FirstFinderKeyPayloadComparison, FirstFinderKeyPayloadComparisonParams,
    FirstFinderKeyPayloadMismatch, FirstFinderKeyPayloadMismatchConstructorParams,
    FirstFinderKeyPayloadMismatchReturn, FirstFinderReceiptFormMismatch,
    FirstFinderReceiptFormMismatchConstructorParams, FirstFinderReceiptFormMismatchReturn,
    FirstFinderSettledRefusalDetail, FirstFinderSlotFormComparison, FirstFinderStageErrorCause,
    FirstFinderStageErrorValidationError, FirstFinderStageRefusalDetail, FirstFinderStageSlotForm,
    FirstFinderValueRefusalDetail,
};

impl FirstFinderStageSlotForm {
    /// Derives the closed [`FirstFinderDeclaredSlotKind`] corresponding to `self`.
    #[must_use]
    pub const fn slot_kind(self) -> FirstFinderDeclaredSlotKind {
        match self {
            Self::Input(input_form) => match input_form {
                FirstFinderStageInputForm::ForegroundIngest(_) => {
                    FirstFinderDeclaredSlotKind::ForegroundIngest
                }
                FirstFinderStageInputForm::DeploymentBootstrap(_) => {
                    FirstFinderDeclaredSlotKind::DeploymentBootstrap
                }
                FirstFinderStageInputForm::EscrowKemAndDelivery(_) => {
                    FirstFinderDeclaredSlotKind::EscrowKemAndDelivery
                }
                FirstFinderStageInputForm::RegistrationAndSeeding(_) => {
                    FirstFinderDeclaredSlotKind::RegistrationAndSeeding
                }
            },
            Self::Output(_) => FirstFinderDeclaredSlotKind::EmittedOutput,
        }
    }

    /// Compares expected `self` against `actual_form`, returning `Matched` when equal or a validated [`FirstFinderReceiptFormMismatch`].
    #[must_use]
    pub fn compare_receipt_form(
        self,
        actual_form: FirstFinderStageSlotForm,
    ) -> FirstFinderSlotFormComparison {
        if self == actual_form {
            FirstFinderSlotFormComparison::Matched(self)
        } else {
            FirstFinderSlotFormComparison::Mismatched(FirstFinderReceiptFormMismatch {
                expected_form: self,
                actual_form,
            })
        }
    }
}

impl FirstFinderReceiptFormMismatch {
    /// Validates `expected_form != actual_form` and constructs a non-vacuous receipt form mismatch.
    pub fn try_new(
        params: FirstFinderReceiptFormMismatchConstructorParams,
    ) -> FirstFinderReceiptFormMismatchReturn {
        match params
            .expected_form
            .compare_receipt_form(params.actual_form)
        {
            FirstFinderSlotFormComparison::Matched(form) => Err(
                FirstFinderStageErrorValidationError::IdenticalReceiptFormExpectedAndActual {
                    slot_kind: form.slot_kind(),
                    form: Box::new(form),
                },
            ),
            FirstFinderSlotFormComparison::Mismatched(mismatch) => Ok(mismatch),
        }
    }

    /// Returns the declared slot kind derived strictly from `expected_form`.
    #[must_use]
    pub const fn slot_kind(self) -> FirstFinderDeclaredSlotKind {
        self.expected_form.slot_kind()
    }

    /// Returns the expected closed slot form descriptor.
    #[must_use]
    pub const fn expected_form(self) -> FirstFinderStageSlotForm {
        self.expected_form
    }

    /// Returns the actual closed slot form descriptor observed at receipt validation.
    #[must_use]
    pub const fn actual_form(self) -> FirstFinderStageSlotForm {
        self.actual_form
    }
}

impl FirstFinderKeyPayloadMismatch {
    /// Compares `expected_fingerprint` against `actual_fingerprint`, narrowing equal values to `Matched` and distinct values to `Mismatched`.
    #[must_use]
    pub fn compare_fingerprints(
        params: FirstFinderKeyPayloadComparisonParams,
    ) -> FirstFinderKeyPayloadComparison {
        if params.expected_fingerprint == params.actual_fingerprint {
            FirstFinderKeyPayloadComparison::Matched {
                idempotency_key: params.idempotency_key,
                fingerprint: params.expected_fingerprint,
            }
        } else {
            FirstFinderKeyPayloadComparison::Mismatched(Self {
                idempotency_key: params.idempotency_key,
                expected_fingerprint: params.expected_fingerprint,
                actual_fingerprint: params.actual_fingerprint,
            })
        }
    }

    /// Validates `expected_fingerprint != actual_fingerprint` and constructs a non-vacuous key-payload mismatch.
    pub fn try_new(
        params: FirstFinderKeyPayloadMismatchConstructorParams,
    ) -> FirstFinderKeyPayloadMismatchReturn {
        match Self::compare_fingerprints(FirstFinderKeyPayloadComparisonParams {
            idempotency_key: params.idempotency_key,
            expected_fingerprint: params.expected_fingerprint,
            actual_fingerprint: params.actual_fingerprint,
        }) {
            FirstFinderKeyPayloadComparison::Matched {
                idempotency_key, ..
            } => Err(
                FirstFinderStageErrorValidationError::IdenticalKeyPayloadMismatchFingerprints {
                    idempotency_key: Box::new(idempotency_key),
                },
            ),
            FirstFinderKeyPayloadComparison::Mismatched(mismatch) => Ok(mismatch),
        }
    }

    /// Borrows the execution idempotency key bound to the fingerprint mismatch.
    #[must_use]
    pub const fn idempotency_key(&self) -> &ExecutionStageIdempotencyKey {
        &self.idempotency_key
    }

    /// Borrows the recorded expected `KMAC256` input fingerprint.
    #[must_use]
    pub const fn expected_fingerprint(&self) -> &InputFingerprint {
        &self.expected_fingerprint
    }

    /// Borrows the observed actual `KMAC256` input fingerprint.
    #[must_use]
    pub const fn actual_fingerprint(&self) -> &InputFingerprint {
        &self.actual_fingerprint
    }
}

impl FirstFinderStageRefusalDetail {
    /// Returns the closed [`FirstFinderRefusalDetailKind`] matching `self`.
    #[must_use]
    pub const fn kind(&self) -> FirstFinderRefusalDetailKind {
        match self {
            Self::ReceiptFormRefusal(_) => FirstFinderRefusalDetailKind::ReceiptFormRefusal,
            Self::UnselectedIdentifier { .. } => FirstFinderRefusalDetailKind::UnselectedIdentifier,
            Self::ReplayedFailure { .. } => FirstFinderRefusalDetailKind::ReplayedFailure,
            Self::LiveLeaseConflict { .. } => FirstFinderRefusalDetailKind::LiveLeaseConflict,
            Self::KeyPayloadMismatch(_) => FirstFinderRefusalDetailKind::KeyPayloadMismatch,
            Self::AlreadyClaimedSingleUseOutput { .. } => {
                FirstFinderRefusalDetailKind::AlreadyClaimedSingleUseOutput
            }
        }
    }

    /// Returns `true` iff `disposition` is contractually admitted for `self`.
    #[must_use]
    pub const fn admits_disposition(&self, disposition: FirstFinderStageDisposition) -> bool {
        match self {
            Self::ReceiptFormRefusal(_)
            | Self::UnselectedIdentifier { .. }
            | Self::KeyPayloadMismatch(_) => match disposition {
                FirstFinderStageDisposition::ValueRefusal => true,
                FirstFinderStageDisposition::PreEffectFailure
                | FirstFinderStageDisposition::SettledPostEffectFailure
                | FirstFinderStageDisposition::AmbiguousInFlightFailure => false,
            },
            Self::LiveLeaseConflict { .. } => match disposition {
                FirstFinderStageDisposition::PreEffectFailure => true,
                FirstFinderStageDisposition::ValueRefusal
                | FirstFinderStageDisposition::SettledPostEffectFailure
                | FirstFinderStageDisposition::AmbiguousInFlightFailure => false,
            },
            Self::ReplayedFailure { .. } | Self::AlreadyClaimedSingleUseOutput { .. } => {
                match disposition {
                    FirstFinderStageDisposition::ValueRefusal
                    | FirstFinderStageDisposition::SettledPostEffectFailure => true,
                    FirstFinderStageDisposition::PreEffectFailure
                    | FirstFinderStageDisposition::AmbiguousInFlightFailure => false,
                }
            }
        }
    }

    /// Returns `true` iff `self` strictly forbids attaching unconsumed single-use inputs.
    #[must_use]
    pub const fn forbids_unconsumed_inputs(&self) -> bool {
        match self {
            Self::ReceiptFormRefusal(_)
            | Self::UnselectedIdentifier { .. }
            | Self::LiveLeaseConflict { .. }
            | Self::KeyPayloadMismatch(_) => false,
            Self::ReplayedFailure { .. } | Self::AlreadyClaimedSingleUseOutput { .. } => true,
        }
    }
}

impl FirstFinderValueRefusalDetail {
    /// Widens `self` infallibly into [`FirstFinderStageRefusalDetail`].
    #[must_use]
    pub fn into_refusal_detail(self) -> FirstFinderStageRefusalDetail {
        match self {
            Self::ReceiptFormRefusal(mismatch) => {
                FirstFinderStageRefusalDetail::ReceiptFormRefusal(mismatch)
            }
            Self::UnselectedIdentifier { identifier } => {
                FirstFinderStageRefusalDetail::UnselectedIdentifier { identifier }
            }
            Self::KeyPayloadMismatch(mismatch) => {
                FirstFinderStageRefusalDetail::KeyPayloadMismatch(mismatch)
            }
        }
    }
}

impl FirstFinderSettledRefusalDetail {
    /// Widens `self` infallibly into [`FirstFinderStageRefusalDetail`].
    #[must_use]
    pub fn into_refusal_detail(self) -> FirstFinderStageRefusalDetail {
        match self {
            Self::ReplayedFailure { outcome } => {
                FirstFinderStageRefusalDetail::ReplayedFailure { outcome }
            }
            Self::AlreadyClaimedSingleUseOutput {
                idempotency_key,
                output_slot_index,
            } => FirstFinderStageRefusalDetail::AlreadyClaimedSingleUseOutput {
                idempotency_key,
                output_slot_index,
            },
        }
    }
}

impl Debug for FirstFinderStageErrorCause {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::MemberSource(source) => f
                .debug_tuple("MemberSource")
                .field(&source.to_string())
                .finish(),
            Self::RefusalDetail(detail) => f.debug_tuple("RefusalDetail").field(detail).finish(),
        }
    }
}

impl PartialEq for FirstFinderStageErrorCause {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::MemberSource(_), Self::MemberSource(_)) => true,
            (Self::RefusalDetail(lhs), Self::RefusalDetail(rhs)) => lhs == rhs,
            (Self::MemberSource(_), Self::RefusalDetail(_))
            | (Self::RefusalDetail(_), Self::MemberSource(_)) => false,
        }
    }
}

impl Eq for FirstFinderStageErrorCause {}
