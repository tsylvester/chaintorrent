//! Thread-safe [`super::FilesystemError`], [`super::FilesystemErrorConstructionReason`], and [`super::FilesystemErrorConstructionError`] implementations for [`super`].

use super::interface::{
    FilesystemCauseKind, FilesystemDisposition, FilesystemError, FilesystemErrorCause,
    FilesystemErrorConstructionError, FilesystemErrorConstructionReason,
    FilesystemErrorConstructorParams, FilesystemErrorDecomposedParts, FilesystemErrorNewParams,
    FilesystemErrorTryNewReturn, FilesystemRecoveredInputs, FilesystemRefusalDetail,
    FilesystemRefusalKind, FilesystemStageErrorContext, FilesystemTypedFailure,
    FilesystemUnconsumedInputs, OptionalFilesystemMemberErrorRef,
};

fn unconsumed_from_optional_recovered(
    optional_recovered_inputs: Option<FilesystemRecoveredInputs>,
) -> FilesystemUnconsumedInputs {
    match optional_recovered_inputs {
        Some(recovered) => FilesystemUnconsumedInputs::from_parts(recovered.into_parts()),
        None => FilesystemUnconsumedInputs::empty(),
    }
}

impl FilesystemError {
    /// Constructs a thread-safe [`FilesystemError`] infallibly from validated [`FilesystemStageErrorContext`] and closed [`FilesystemTypedFailure`] without runtime checks.
    #[must_use]
    pub fn new(params: FilesystemErrorNewParams) -> Self {
        let (disposition, cause, optional_recovered_inputs) = match params.failure {
            FilesystemTypedFailure::ReceiptFormRefusal {
                expected_slot,
                optional_recovered_inputs,
            } => (
                FilesystemDisposition::ValueRefusal,
                FilesystemErrorCause::RefusalDetail(FilesystemRefusalDetail::ReceiptFormRefusal {
                    expected_slot,
                }),
                optional_recovered_inputs,
            ),
            FilesystemTypedFailure::PreCustodyRefusal {
                disposition,
                detail,
                optional_recovered_inputs,
            } => (
                disposition.into_disposition(),
                FilesystemErrorCause::RefusalDetail(detail.into_refusal_detail()),
                optional_recovered_inputs,
            ),
            FilesystemTypedFailure::SettledRefusal {
                disposition,
                detail,
            } => (
                disposition.into_disposition(),
                FilesystemErrorCause::RefusalDetail(detail.into_refusal_detail()),
                None,
            ),
            FilesystemTypedFailure::PreCustodyMember {
                disposition,
                source,
                optional_recovered_inputs,
            } => (
                disposition.into_disposition(),
                FilesystemErrorCause::MemberSource(source),
                optional_recovered_inputs,
            ),
            FilesystemTypedFailure::PostCustodyMember {
                disposition,
                source,
            } => (
                disposition.into_disposition(),
                FilesystemErrorCause::MemberSource(source),
                None,
            ),
        };
        Self {
            disposition,
            stage_context: params.stage_context,
            cause,
            optional_recovered_inputs,
        }
    }
    /// Validates refusal-versus-disposition compatibility and pre-custody input-recovery eligibility, preserving any supplied wrappers unconsumed inside [`FilesystemErrorConstructionError`] on refusal.
    pub fn try_new(params: FilesystemErrorConstructorParams) -> FilesystemErrorTryNewReturn {
        if let FilesystemErrorCause::RefusalDetail(ref detail) = params.cause {
            let refusal_kind = detail.kind();
            if !refusal_kind.admits_disposition(params.disposition) {
                let reason = match refusal_kind {
                    FilesystemRefusalKind::ReceiptFormRefusal => {
                        FilesystemErrorConstructionReason::ReceiptFormRefusalRequiresValueRefusal {
                            disposition: params.disposition,
                        }
                    }
                    FilesystemRefusalKind::UnselectedIdentifier
                    | FilesystemRefusalKind::LiveLeaseConflict
                    | FilesystemRefusalKind::KeyPayloadMismatch => {
                        FilesystemErrorConstructionReason::PreEffectRefusalDisallowedForPostEffectDisposition {
                            refusal_kind,
                            disposition: params.disposition,
                        }
                    }
                    FilesystemRefusalKind::ReplayedFailure
                    | FilesystemRefusalKind::AlreadyClaimedSingleUseOutput => {
                        FilesystemErrorConstructionReason::SettledRefusalDisallowedForAmbiguousDisposition {
                            refusal_kind,
                        }
                    }
                };
                return Err(FilesystemErrorConstructionError {
                    reason,
                    unconsumed_inputs: unconsumed_from_optional_recovered(
                        params.optional_recovered_inputs,
                    ),
                });
            }
        }
        if let Some(recovered) = params.optional_recovered_inputs {
            if !params.disposition.admits_pre_custody_recovery() {
                return Err(FilesystemErrorConstructionError {
                    reason:
                        FilesystemErrorConstructionReason::PostCustodyDispositionForbidsRecoveredInputs {
                            disposition: params.disposition,
                        },
                    unconsumed_inputs: FilesystemUnconsumedInputs::from_parts(
                        recovered.into_parts(),
                    ),
                });
            }
            if let FilesystemErrorCause::RefusalDetail(ref detail) = params.cause {
                let refusal_kind = detail.kind();
                if !refusal_kind.admits_recovered_inputs() {
                    return Err(FilesystemErrorConstructionError {
                        reason:
                            FilesystemErrorConstructionReason::RefusalDetailForbidsRecoveredInputs {
                                refusal_kind,
                            },
                        unconsumed_inputs: FilesystemUnconsumedInputs::from_parts(
                            recovered.into_parts(),
                        ),
                    });
                }
            }
            return Ok(Self {
                disposition: params.disposition,
                stage_context: params.stage_context,
                cause: params.cause,
                optional_recovered_inputs: Some(recovered),
            });
        }
        Ok(Self {
            disposition: params.disposition,
            stage_context: params.stage_context,
            cause: params.cause,
            optional_recovered_inputs: None,
        })
    }

    /// Returns the concrete-independent [`FilesystemDisposition`].
    #[must_use]
    pub const fn disposition(&self) -> FilesystemDisposition {
        self.disposition
    }

    /// Borrows the validated non-secret [`FilesystemStageErrorContext`].
    #[must_use]
    pub const fn stage_context(&self) -> &FilesystemStageErrorContext {
        &self.stage_context
    }

    /// Borrows the closed [`FilesystemErrorCause`].
    #[must_use]
    pub const fn cause(&self) -> &FilesystemErrorCause {
        &self.cause
    }

    /// Returns the closed [`FilesystemCauseKind`] discriminant.
    #[must_use]
    pub const fn cause_kind(&self) -> FilesystemCauseKind {
        self.cause.kind()
    }

    /// Borrows the [`FilesystemRefusalDetail`] when `self.cause` is `RefusalDetail`, or `None` on `MemberSource`.
    #[must_use]
    pub const fn refusal_detail(&self) -> Option<&FilesystemRefusalDetail> {
        match &self.cause {
            FilesystemErrorCause::MemberSource(_) => None,
            FilesystemErrorCause::RefusalDetail(detail) => Some(detail),
        }
    }

    /// Returns the [`FilesystemRefusalKind`] when `self.cause` is `RefusalDetail`, or `None` on `MemberSource`.
    #[must_use]
    pub const fn refusal_kind(&self) -> Option<FilesystemRefusalKind> {
        match &self.cause {
            FilesystemErrorCause::MemberSource(_) => None,
            FilesystemErrorCause::RefusalDetail(detail) => Some(detail.kind()),
        }
    }

    /// Borrows the opaque thread-safe member error source when `self.cause` is `MemberSource`, or `None` on `RefusalDetail`.
    #[must_use]
    pub fn member_source(&self) -> OptionalFilesystemMemberErrorRef<'_> {
        match &self.cause {
            FilesystemErrorCause::MemberSource(source) => Some(source.as_ref()),
            FilesystemErrorCause::RefusalDetail(_) => None,
        }
    }

    /// Downcasts the opaque `MemberSource` by shared reference to concrete member error type `E`, returning `None` on `RefusalDetail` or type mismatch.
    #[must_use]
    pub fn downcast_member_source_ref<E: std::error::Error + 'static>(&self) -> Option<&E> {
        match &self.cause {
            FilesystemErrorCause::MemberSource(source) => source.downcast_ref::<E>(),
            FilesystemErrorCause::RefusalDetail(_) => None,
        }
    }

    /// Borrows any pre-custody [`FilesystemRecoveredInputs`] carried by this error without consuming `self`.
    #[must_use]
    pub const fn recovered_inputs(&self) -> Option<&FilesystemRecoveredInputs> {
        self.optional_recovered_inputs.as_ref()
    }

    /// Returns `true` when `self` carries pre-custody [`FilesystemRecoveredInputs`].
    #[must_use]
    pub const fn has_recovered_inputs(&self) -> bool {
        self.optional_recovered_inputs.is_some()
    }

    /// Returns `true` when `self` carries at least one unconsumed [`boundary_wrappers::single_use_wrapper::SingleUseWrapper`] or [`protocol_products::deployment_identity::SingleUseDeploymentId`].
    #[must_use]
    pub fn has_unconsumed_single_use_inputs(&self) -> bool {
        match &self.optional_recovered_inputs {
            Some(recovered) => recovered.has_single_use_inputs(),
            None => false,
        }
    }

    /// Consumes `self` and extracts `optional_recovered_inputs` by move.
    #[must_use]
    pub fn into_recovered_inputs(self) -> Option<FilesystemRecoveredInputs> {
        self.optional_recovered_inputs
    }

    /// Decomposes `self` by move into [`FilesystemErrorDecomposedParts`], extracting `optional_recovered_inputs` while retaining the outer [`FilesystemError`] and any opaque `MemberSource` intact.
    #[must_use]
    pub fn into_parts(self) -> FilesystemErrorDecomposedParts {
        let Self {
            disposition,
            stage_context,
            cause,
            optional_recovered_inputs,
        } = self;
        FilesystemErrorDecomposedParts {
            error_without_recovered_inputs: Self {
                disposition,
                stage_context,
                cause,
                optional_recovered_inputs: None,
            },
            optional_recovered_inputs,
        }
    }
}

impl std::fmt::Debug for FilesystemError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FilesystemError")
            .field("disposition", &self.disposition)
            .field("stage_context", &self.stage_context)
            .field("cause", &self.cause)
            .field("optional_recovered_inputs", &self.optional_recovered_inputs)
            .finish()
    }
}

impl std::fmt::Display for FilesystemError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "FilesystemError(disposition={}, stage_context={}, cause=",
            self.disposition.name(),
            self.stage_context
        )?;
        match &self.cause {
            FilesystemErrorCause::MemberSource(source) => write!(f, "member_source({source})")?,
            FilesystemErrorCause::RefusalDetail(detail) => write!(f, "{detail}")?,
        }
        f.write_str(", recovered_inputs=")?;
        match &self.optional_recovered_inputs {
            Some(recovered) => write!(f, "{recovered})"),
            None => f.write_str("none)"),
        }
    }
}

impl std::error::Error for FilesystemError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.cause {
            FilesystemErrorCause::MemberSource(source) => {
                let err_ref: &(dyn std::error::Error + 'static) = &**source;
                Some(err_ref)
            }
            FilesystemErrorCause::RefusalDetail(_) => None,
        }
    }
}

impl PartialEq for FilesystemError {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && self.stage_context == other.stage_context
            && self.optional_recovered_inputs == other.optional_recovered_inputs
            && match (&self.cause, &other.cause) {
                (FilesystemErrorCause::MemberSource(_), FilesystemErrorCause::MemberSource(_)) => {
                    true
                }
                (
                    FilesystemErrorCause::RefusalDetail(lhs),
                    FilesystemErrorCause::RefusalDetail(rhs),
                ) => lhs == rhs,
                (FilesystemErrorCause::MemberSource(_), FilesystemErrorCause::RefusalDetail(_))
                | (FilesystemErrorCause::RefusalDetail(_), FilesystemErrorCause::MemberSource(_)) => {
                    false
                }
            }
    }
}

impl Eq for FilesystemError {}

impl std::fmt::Display for FilesystemErrorConstructionReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized filesystem error identifier name {unrecognized_name:?} in domain {}",
                domain.name()
            ),
            Self::UnknownWireCode { domain, wire_code } => write!(
                f,
                "unrecognized filesystem error wire code {wire_code} in domain {}",
                domain.name()
            ),
            Self::StageContext(inner) => {
                write!(f, "invalid filesystem stage error context: {inner}")
            }
            Self::EmptyRecoveredInputs => {
                f.write_str("filesystem recovered inputs cannot be empty across all wrapper slots")
            }
            Self::SingleUseWrapperCountExceedsMaximum {
                actual_count,
                max_count,
            } => write!(
                f,
                "recovered single-use wrapper count {actual_count} exceeds maximum {max_count}"
            ),
            Self::SingleUseDeploymentIdCountExceedsMaximum {
                actual_count,
                max_count,
            } => write!(
                f,
                "recovered single-use deployment id count {actual_count} exceeds maximum {max_count}"
            ),
            Self::ReceiptFormRefusalRequiresValueRefusal { disposition } => write!(
                f,
                "receipt_form_refusal requires value_refusal disposition, received {}",
                disposition.name()
            ),
            Self::PreEffectRefusalDisallowedForPostEffectDisposition {
                refusal_kind,
                disposition,
            } => write!(
                f,
                "pre-effect refusal {} is disallowed for post-effect disposition {}",
                refusal_kind.name(),
                disposition.name()
            ),
            Self::SettledRefusalDisallowedForAmbiguousDisposition { refusal_kind } => write!(
                f,
                "settled refusal {} cannot pair with ambiguous_in_flight_failure",
                refusal_kind.name()
            ),
            Self::PostCustodyDispositionForbidsRecoveredInputs { disposition } => write!(
                f,
                "post-custody disposition {} forbids recovered pre-custody inputs",
                disposition.name()
            ),
            Self::RefusalDetailForbidsRecoveredInputs { refusal_kind } => write!(
                f,
                "refusal kind {} forbids recovered pre-custody inputs",
                refusal_kind.name()
            ),
        }
    }
}

impl std::error::Error for FilesystemErrorConstructionReason {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::StageContext(inner) => Some(inner),
            Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::EmptyRecoveredInputs
            | Self::SingleUseWrapperCountExceedsMaximum { .. }
            | Self::SingleUseDeploymentIdCountExceedsMaximum { .. }
            | Self::ReceiptFormRefusalRequiresValueRefusal { .. }
            | Self::PreEffectRefusalDisallowedForPostEffectDisposition { .. }
            | Self::SettledRefusalDisallowedForAmbiguousDisposition { .. }
            | Self::PostCustodyDispositionForbidsRecoveredInputs { .. }
            | Self::RefusalDetailForbidsRecoveredInputs { .. } => None,
        }
    }
}

impl FilesystemErrorConstructionError {
    /// Borrows the secret-free [`FilesystemErrorConstructionReason`].
    #[must_use]
    pub const fn reason(&self) -> &FilesystemErrorConstructionReason {
        &self.reason
    }

    /// Consumes `self` and returns all unconsumed single-use and secret wrappers intact by move.
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> FilesystemUnconsumedInputs {
        self.unconsumed_inputs
    }
}

impl std::fmt::Debug for FilesystemErrorConstructionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FilesystemErrorConstructionError")
            .field("reason", &self.reason)
            .field("unconsumed_inputs", &self.unconsumed_inputs)
            .finish()
    }
}

impl std::fmt::Display for FilesystemErrorConstructionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "filesystem error construction refused ({}): {}",
            self.unconsumed_inputs, self.reason
        )
    }
}

impl std::error::Error for FilesystemErrorConstructionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.reason)
    }
}

impl PartialEq for FilesystemErrorConstructionError {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason && self.unconsumed_inputs == other.unconsumed_inputs
    }
}

impl Eq for FilesystemErrorConstructionError {}
