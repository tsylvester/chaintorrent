//! Bound descriptor, closed form descriptor, and static member declaration implementations for [`super`].

use std::cmp::Ordering;

use super::interface::{
    ClockAuthorityScope, ClockDeclaration, ClockDeclarationConstructorParams,
    ClockFreshnessVerdict, ClockIdentifier, ClockOperationKind, ClockRequestForm,
    ClockTimestampForm, EvaluateFreshnessParams, FreshnessEvaluation, FreshnessWindowBounds,
    FreshnessWindowBoundsParams, MAX_DECLARED_CLOCK_FORMS, MAX_REPRESENTABLE_CLOCK_MILLIS,
    MAX_RETRY_ATTEMPTS, MAX_RETRY_CEILING_MILLIS, MIN_FRESHNESS_WINDOW_MILLIS,
    MIN_RETRY_DELAY_MILLIS, MIN_WALL_CLOCK_UNIX_MILLIS, RetryBackoffBounds,
    RetryBackoffBoundsParams, RetryBackoffDelayParams,
};
use super::interface_error::{
    ClockDeclarationError, ClockDeclarationReturn, ClockMillisReturn, FreshnessEvaluationReturn,
    FreshnessWindowBoundsReturn, RetryBackoffBoundsReturn,
};

impl FreshnessWindowBounds {
    /// Validates `declared_window_millis` and optional stricter-only `stricter_local_cap_millis` and constructs [`FreshnessWindowBounds`].
    pub const fn try_new(params: FreshnessWindowBoundsParams) -> FreshnessWindowBoundsReturn {
        if params.declared_window_millis < MIN_FRESHNESS_WINDOW_MILLIS {
            return Err(ClockDeclarationError::ZeroFreshnessWindow);
        }
        if params.declared_window_millis > MAX_REPRESENTABLE_CLOCK_MILLIS {
            return Err(ClockDeclarationError::FreshnessWindowExceedsMaximum {
                actual_millis: params.declared_window_millis,
                max_millis: MAX_REPRESENTABLE_CLOCK_MILLIS,
            });
        }
        if let Some(cap) = params.stricter_local_cap_millis {
            if cap < MIN_FRESHNESS_WINDOW_MILLIS {
                return Err(ClockDeclarationError::ZeroLocalPolicyCap);
            }
            if cap > params.declared_window_millis {
                return Err(ClockDeclarationError::LocalPolicyCapExceedsDeclaredWindow {
                    local_cap_millis: cap,
                    declared_window_millis: params.declared_window_millis,
                });
            }
        }
        Ok(Self {
            declared_window_millis: params.declared_window_millis,
            stricter_local_cap_millis: params.stricter_local_cap_millis,
        })
    }

    /// Returns the deployment-declared freshness window in milliseconds.
    #[must_use]
    pub const fn declared_window_millis(self) -> u64 {
        self.declared_window_millis
    }

    /// Returns the optional stricter local client policy cap in milliseconds.
    #[must_use]
    pub const fn stricter_local_cap_millis(self) -> Option<u64> {
        self.stricter_local_cap_millis
    }

    /// Returns the active freshness window (`stricter_local_cap_millis` when set, otherwise `declared_window_millis`).
    #[must_use]
    pub const fn effective_window_millis(self) -> u64 {
        match self.stricter_local_cap_millis {
            Some(cap) => cap,
            None => self.declared_window_millis,
        }
    }

    /// Classifies an evaluated reading against `params.anchor_millis` and [`Self::effective_window_millis`] using checked subtraction.
    pub const fn evaluate_freshness(
        self,
        params: EvaluateFreshnessParams,
    ) -> FreshnessEvaluationReturn {
        if params.require_nonzero_unix_anchor
            && (params.anchor_millis < MIN_WALL_CLOCK_UNIX_MILLIS
                || params.evaluated_millis < MIN_WALL_CLOCK_UNIX_MILLIS)
        {
            return Err(ClockDeclarationError::ZeroWallClockTimestamp);
        }
        if params.anchor_millis > MAX_REPRESENTABLE_CLOCK_MILLIS {
            return Err(ClockDeclarationError::TimestampExceedsMaximum {
                actual_millis: params.anchor_millis,
                max_millis: MAX_REPRESENTABLE_CLOCK_MILLIS,
            });
        }
        if params.evaluated_millis > MAX_REPRESENTABLE_CLOCK_MILLIS {
            return Err(ClockDeclarationError::TimestampExceedsMaximum {
                actual_millis: params.evaluated_millis,
                max_millis: MAX_REPRESENTABLE_CLOCK_MILLIS,
            });
        }
        match params.evaluated_millis.checked_sub(params.anchor_millis) {
            None => {
                let Some(delta_millis) = params.anchor_millis.checked_sub(params.evaluated_millis)
                else {
                    return Err(ClockDeclarationError::TimestampArithmeticOverflow);
                };
                Ok(FreshnessEvaluation {
                    verdict: ClockFreshnessVerdict::ClockRegressionDetected,
                    delta_millis,
                })
            }
            Some(age_millis) => {
                if age_millis <= self.effective_window_millis() {
                    Ok(FreshnessEvaluation {
                        verdict: ClockFreshnessVerdict::FreshWithinWindow,
                        delta_millis: age_millis,
                    })
                } else {
                    Ok(FreshnessEvaluation {
                        verdict: ClockFreshnessVerdict::StalePastWindow,
                        delta_millis: age_millis,
                    })
                }
            }
        }
    }

    /// Computes a checked expiry deadline `anchor_millis + effective_window_millis` bounded to `MAX_REPRESENTABLE_CLOCK_MILLIS`.
    pub const fn compute_expiry_deadline(self, anchor_millis: u64) -> ClockMillisReturn {
        if anchor_millis > MAX_REPRESENTABLE_CLOCK_MILLIS {
            return Err(ClockDeclarationError::TimestampExceedsMaximum {
                actual_millis: anchor_millis,
                max_millis: MAX_REPRESENTABLE_CLOCK_MILLIS,
            });
        }
        match anchor_millis.checked_add(self.effective_window_millis()) {
            Some(deadline_millis) if deadline_millis <= MAX_REPRESENTABLE_CLOCK_MILLIS => {
                Ok(deadline_millis)
            }
            None | Some(_) => Err(ClockDeclarationError::TimestampArithmeticOverflow),
        }
    }
}

impl RetryBackoffBounds {
    /// Validates `XA-10` retry delays, one-hour ceiling cap, and attempt budget (`1..=MAX_RETRY_ATTEMPTS`) and constructs [`RetryBackoffBounds`].
    pub const fn try_new(params: RetryBackoffBoundsParams) -> RetryBackoffBoundsReturn {
        if params.base_delay_millis < MIN_RETRY_DELAY_MILLIS
            || params.max_ceiling_millis < MIN_RETRY_DELAY_MILLIS
        {
            return Err(ClockDeclarationError::ZeroRetryDelay);
        }
        if params.max_ceiling_millis > MAX_RETRY_CEILING_MILLIS {
            return Err(ClockDeclarationError::RetryCeilingExceedsMaximum {
                actual_millis: params.max_ceiling_millis,
                max_millis: MAX_RETRY_CEILING_MILLIS,
            });
        }
        if params.base_delay_millis > params.max_ceiling_millis {
            return Err(ClockDeclarationError::RetryBaseDelayExceedsCeiling {
                base_delay_millis: params.base_delay_millis,
                max_ceiling_millis: params.max_ceiling_millis,
            });
        }
        if params.max_attempts == 0 || params.max_attempts > MAX_RETRY_ATTEMPTS {
            return Err(ClockDeclarationError::InvalidRetryMaxAttempts {
                actual_attempts: params.max_attempts,
                max_attempts: MAX_RETRY_ATTEMPTS,
            });
        }
        Ok(Self {
            base_delay_millis: params.base_delay_millis,
            max_ceiling_millis: params.max_ceiling_millis,
            max_attempts: params.max_attempts,
        })
    }

    /// Returns the initial `attempt_index = 0` exponential base delay in milliseconds.
    #[must_use]
    pub const fn base_delay_millis(self) -> u64 {
        self.base_delay_millis
    }

    /// Returns the per-wait upper backoff ceiling in milliseconds.
    #[must_use]
    pub const fn max_ceiling_millis(self) -> u64 {
        self.max_ceiling_millis
    }

    /// Returns the total admitted retry attempt budget (`1..=MAX_RETRY_ATTEMPTS`).
    #[must_use]
    pub const fn max_attempts(self) -> u32 {
        self.max_attempts
    }

    /// Computes the ceiling-clamped `XA-10` exponential backoff delay plus bounded jitter using checked arithmetic.
    pub fn compute_backoff_delay(self, params: RetryBackoffDelayParams) -> ClockMillisReturn {
        if params.attempt_index >= self.max_attempts {
            return Err(ClockDeclarationError::RetryAttemptExceedsMaxAttempts {
                attempt_index: params.attempt_index,
                max_attempts: self.max_attempts,
            });
        }
        if params.jitter_millis > self.max_ceiling_millis {
            return Err(ClockDeclarationError::RetryJitterExceedsCeiling {
                jitter_millis: params.jitter_millis,
                max_ceiling_millis: self.max_ceiling_millis,
            });
        }
        let clamped_scaled = match 1_u64
            .checked_shl(params.attempt_index)
            .and_then(|multiplier| self.base_delay_millis.checked_mul(multiplier))
        {
            Some(scaled) => Ord::min(scaled, self.max_ceiling_millis),
            None => self.max_ceiling_millis,
        };
        let Some(with_jitter) = clamped_scaled.checked_add(params.jitter_millis) else {
            return Err(ClockDeclarationError::TimestampArithmeticOverflow);
        };
        Ok(Ord::min(with_jitter, self.max_ceiling_millis))
    }
}

impl ClockRequestForm {
    /// Maps this input form descriptor to its corresponding [`ClockOperationKind`].
    #[must_use]
    pub const fn operation_kind(self) -> ClockOperationKind {
        match self {
            Self::WallClockSample => ClockOperationKind::WallClockSample,
            Self::MonotonicSample => ClockOperationKind::MonotonicSample,
            Self::FreshnessWindowCheck(_) => ClockOperationKind::FreshnessWindowCheck,
            Self::RetryBackoffWait(_) => ClockOperationKind::RetryBackoffWait,
        }
    }

    /// Computes the deterministic output [`ClockTimestampForm`] on `clock_timestamp` inheriting bounds from `self`.
    #[must_use]
    pub const fn expected_output_form(self) -> ClockTimestampForm {
        match self {
            Self::WallClockSample => ClockTimestampForm::WallClock,
            Self::MonotonicSample => ClockTimestampForm::Monotonic,
            Self::FreshnessWindowCheck(bounds) => ClockTimestampForm::FreshnessEvaluated(bounds),
            Self::RetryBackoffWait(bounds) => ClockTimestampForm::RetryWindowCompleted(bounds),
        }
    }
}

impl ClockTimestampForm {
    /// Maps this output form descriptor to its corresponding [`ClockOperationKind`].
    #[must_use]
    pub const fn operation_kind(self) -> ClockOperationKind {
        match self {
            Self::WallClock => ClockOperationKind::WallClockSample,
            Self::Monotonic => ClockOperationKind::MonotonicSample,
            Self::FreshnessEvaluated(_) => ClockOperationKind::FreshnessWindowCheck,
            Self::RetryWindowCompleted(_) => ClockOperationKind::RetryBackoffWait,
        }
    }
}

impl ClockDeclaration {
    /// Validates non-empty strictly ascending accepted forms within `granted_authority_scope` and constructs [`ClockDeclaration`].
    pub fn try_new(params: ClockDeclarationConstructorParams) -> ClockDeclarationReturn {
        if params.accepted_request_forms.is_empty() {
            return Err(ClockDeclarationError::EmptyAcceptedRequestForms);
        }
        if params.accepted_request_forms.len() > MAX_DECLARED_CLOCK_FORMS {
            return Err(ClockDeclarationError::AcceptedRequestFormsExceedMaximum {
                actual_count: params.accepted_request_forms.len(),
                max_count: MAX_DECLARED_CLOCK_FORMS,
            });
        }
        for pair in params.accepted_request_forms.windows(2) {
            if let [previous, current] = pair
                && previous.cmp(current) != Ordering::Less
            {
                return Err(ClockDeclarationError::NonAscendingOrDuplicateAcceptedForms);
            }
        }
        for form in &params.accepted_request_forms {
            let operation = form.operation_kind();
            if !params.granted_authority_scope.permits_operation(operation) {
                return Err(ClockDeclarationError::AcceptedFormExceedsAuthorityScope {
                    granted_scope: params.granted_authority_scope,
                    offending_operation: operation,
                });
            }
        }
        if !params.can_raise_post_admission_refusal_or_failure {
            return Err(ClockDeclarationError::PostAdmissionFailureFlagRequired);
        }
        Ok(Self {
            identifier: params.identifier,
            granted_authority_scope: params.granted_authority_scope,
            accepted_request_forms: params.accepted_request_forms,
            can_raise_post_admission_refusal_or_failure: params
                .can_raise_post_admission_refusal_or_failure,
        })
    }

    /// Returns the selected production [`ClockIdentifier`].
    #[must_use]
    pub const fn identifier(&self) -> ClockIdentifier {
        self.identifier
    }

    /// Returns the holder-scoped [`ClockAuthorityScope`] granted to this declaration.
    #[must_use]
    pub const fn granted_authority_scope(&self) -> ClockAuthorityScope {
        self.granted_authority_scope
    }

    /// Borrows the non-empty, strictly ascending slice of accepted [`ClockRequestForm`]s.
    #[must_use]
    pub fn accepted_request_forms(&self) -> &[ClockRequestForm] {
        &self.accepted_request_forms
    }

    /// Reports whether `form` appears in [`Self::accepted_request_forms`] via binary search.
    #[must_use]
    pub fn accepts_request_form(&self, form: ClockRequestForm) -> bool {
        self.accepted_request_forms.binary_search(&form).is_ok()
    }

    /// Reports that clock sampling and cancel-safe retry waits perform zero irreversible side effects (`false`).
    #[must_use]
    pub const fn performs_irreversible_effect(&self) -> bool {
        false
    }

    /// Reports that `clock-port` members invoke zero inner family selections (`false`).
    #[must_use]
    pub const fn has_inner_family_selections(&self) -> bool {
        false
    }

    /// Reports whether this process-boundary clock adapter can raise post-admission runtime refusals or failures (`true`).
    #[must_use]
    pub const fn can_raise_post_admission_refusal_or_failure(&self) -> bool {
        self.can_raise_post_admission_refusal_or_failure
    }
}
