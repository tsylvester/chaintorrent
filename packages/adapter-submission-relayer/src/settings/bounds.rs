//! Validated `LC-10` liability ceilings and operational deadline / exponential retry-backoff policy implementations for [`super`].

use submission_port::declaration::{
    MAX_QUOTA_ALLOWANCE_UNITS, MAX_QUOTA_PERIOD_DURATION_SECONDS, MAX_SPONSOR_UNITS,
    MAX_SUBMISSION_DEADLINE_MILLIS, MIN_QUOTA_ALLOWANCE_UNITS, MIN_QUOTA_PERIOD_DURATION_SECONDS,
    MIN_SPONSOR_UNITS, MIN_SUBMISSION_DEADLINE_MILLIS,
};

use super::interface::{
    MAX_INTENTS_PER_IDENTITY_WINDOW, MAX_RELAYER_BACKOFF_MILLIS, MAX_RELAYER_BACKOFF_MULTIPLIER,
    MAX_RELAYER_RETRY_ATTEMPTS, MIN_INTENTS_PER_IDENTITY_WINDOW, MIN_RELAYER_BACKOFF_MILLIS,
    MIN_RELAYER_BACKOFF_MULTIPLIER, RelayerLiabilityCeilings,
    RelayerLiabilityCeilingsAdmissionReturn, RelayerLiabilityCeilingsConstructorParams,
    RelayerRetryBackoffPolicy, RelayerRetryBackoffPolicyAdmissionReturn,
    RelayerRetryBackoffPolicyConstructorParams, RelayerSubmissionSettingsError,
};

impl RelayerLiabilityCeilings {
    /// Validates `LC-10` / `LC07` sponsorship liability ceilings, monotonic hierarchy, and checked worst-case exposure.
    pub fn try_new(
        params: RelayerLiabilityCeilingsConstructorParams,
    ) -> RelayerLiabilityCeilingsAdmissionReturn {
        if !(MIN_SPONSOR_UNITS..=MAX_SPONSOR_UNITS).contains(&params.max_per_intent_sponsor_units) {
            return Err(
                RelayerSubmissionSettingsError::PerIntentSponsorUnitsOutOfBounds {
                    actual_units: params.max_per_intent_sponsor_units,
                    min_units: MIN_SPONSOR_UNITS,
                    max_units: MAX_SPONSOR_UNITS,
                },
            );
        }
        if !(MIN_QUOTA_ALLOWANCE_UNITS..=MAX_QUOTA_ALLOWANCE_UNITS)
            .contains(&params.max_per_identity_window_units)
        {
            return Err(
                RelayerSubmissionSettingsError::PerIdentityWindowUnitsOutOfBounds {
                    actual_units: params.max_per_identity_window_units,
                    min_units: MIN_QUOTA_ALLOWANCE_UNITS,
                    max_units: MAX_QUOTA_ALLOWANCE_UNITS,
                },
            );
        }
        if !(MIN_QUOTA_ALLOWANCE_UNITS..=MAX_QUOTA_ALLOWANCE_UNITS)
            .contains(&params.max_global_window_units)
        {
            return Err(
                RelayerSubmissionSettingsError::GlobalWindowUnitsOutOfBounds {
                    actual_units: params.max_global_window_units,
                    min_units: MIN_QUOTA_ALLOWANCE_UNITS,
                    max_units: MAX_QUOTA_ALLOWANCE_UNITS,
                },
            );
        }
        if params.max_per_intent_sponsor_units > params.max_per_identity_window_units {
            return Err(
                RelayerSubmissionSettingsError::PerIntentExceedsPerIdentityCeiling {
                    per_intent_units: params.max_per_intent_sponsor_units,
                    per_identity_units: params.max_per_identity_window_units,
                },
            );
        }
        if params.max_per_identity_window_units > params.max_global_window_units {
            return Err(
                RelayerSubmissionSettingsError::PerIdentityExceedsGlobalCeiling {
                    per_identity_units: params.max_per_identity_window_units,
                    global_units: params.max_global_window_units,
                },
            );
        }
        if !(MIN_QUOTA_PERIOD_DURATION_SECONDS..=MAX_QUOTA_PERIOD_DURATION_SECONDS)
            .contains(&params.quota_window_duration_seconds)
        {
            return Err(
                RelayerSubmissionSettingsError::QuotaWindowDurationOutOfBounds {
                    actual_seconds: params.quota_window_duration_seconds,
                    min_seconds: MIN_QUOTA_PERIOD_DURATION_SECONDS,
                    max_seconds: MAX_QUOTA_PERIOD_DURATION_SECONDS,
                },
            );
        }
        if !(MIN_INTENTS_PER_IDENTITY_WINDOW..=MAX_INTENTS_PER_IDENTITY_WINDOW)
            .contains(&params.max_intents_per_identity_per_window)
        {
            return Err(
                RelayerSubmissionSettingsError::IntentsPerIdentityWindowOutOfBounds {
                    actual_count: params.max_intents_per_identity_per_window,
                    min_count: MIN_INTENTS_PER_IDENTITY_WINDOW,
                    max_count: MAX_INTENTS_PER_IDENTITY_WINDOW,
                },
            );
        }
        let exposure = params
            .max_per_intent_sponsor_units
            .checked_mul(u64::from(params.max_intents_per_identity_per_window));
        match exposure {
            Some(total) if total <= MAX_QUOTA_ALLOWANCE_UNITS => Ok(Self {
                max_per_intent_sponsor_units: params.max_per_intent_sponsor_units,
                max_per_identity_window_units: params.max_per_identity_window_units,
                max_global_window_units: params.max_global_window_units,
                quota_window_duration_seconds: params.quota_window_duration_seconds,
                max_intents_per_identity_per_window: params.max_intents_per_identity_per_window,
            }),
            Some(_) | None => Err(
                RelayerSubmissionSettingsError::IdentityWindowExposureExceedsCeiling {
                    per_intent_units: params.max_per_intent_sponsor_units,
                    max_intents: params.max_intents_per_identity_per_window,
                    max_exposure_units: MAX_QUOTA_ALLOWANCE_UNITS,
                },
            ),
        }
    }

    /// Returns the maximum sponsored units per individual intent.
    pub const fn max_per_intent_sponsor_units(&self) -> u64 {
        self.max_per_intent_sponsor_units
    }

    /// Returns the maximum sponsored units per identity within a quota window.
    pub const fn max_per_identity_window_units(&self) -> u64 {
        self.max_per_identity_window_units
    }

    /// Returns the maximum global sponsored units within a quota window.
    pub const fn max_global_window_units(&self) -> u64 {
        self.max_global_window_units
    }

    /// Returns the quota window duration in seconds.
    pub const fn quota_window_duration_seconds(&self) -> u64 {
        self.quota_window_duration_seconds
    }

    /// Returns the maximum sponsored intents per identity within a quota window.
    pub const fn max_intents_per_identity_per_window(&self) -> u32 {
        self.max_intents_per_identity_per_window
    }
}

impl RelayerRetryBackoffPolicy {
    /// Validates operational request deadline, retry ceiling, and exponential backoff bounds.
    pub fn try_new(
        params: RelayerRetryBackoffPolicyConstructorParams,
    ) -> RelayerRetryBackoffPolicyAdmissionReturn {
        if !(MIN_SUBMISSION_DEADLINE_MILLIS..=MAX_SUBMISSION_DEADLINE_MILLIS)
            .contains(&params.request_deadline_millis)
        {
            return Err(RelayerSubmissionSettingsError::RequestDeadlineOutOfBounds {
                actual_millis: params.request_deadline_millis,
                min_millis: MIN_SUBMISSION_DEADLINE_MILLIS,
                max_millis: MAX_SUBMISSION_DEADLINE_MILLIS,
            });
        }
        if params.max_retry_attempts > MAX_RELAYER_RETRY_ATTEMPTS {
            return Err(
                RelayerSubmissionSettingsError::RetryAttemptsExceedsMaximum {
                    actual_attempts: params.max_retry_attempts,
                    max_attempts: MAX_RELAYER_RETRY_ATTEMPTS,
                },
            );
        }
        if !(MIN_RELAYER_BACKOFF_MILLIS..=MAX_RELAYER_BACKOFF_MILLIS)
            .contains(&params.initial_backoff_millis)
        {
            return Err(RelayerSubmissionSettingsError::BackoffMillisOutOfBounds {
                actual_millis: params.initial_backoff_millis,
                min_millis: MIN_RELAYER_BACKOFF_MILLIS,
                max_millis: MAX_RELAYER_BACKOFF_MILLIS,
            });
        }
        if !(MIN_RELAYER_BACKOFF_MILLIS..=MAX_RELAYER_BACKOFF_MILLIS)
            .contains(&params.max_backoff_millis)
        {
            return Err(RelayerSubmissionSettingsError::BackoffMillisOutOfBounds {
                actual_millis: params.max_backoff_millis,
                min_millis: MIN_RELAYER_BACKOFF_MILLIS,
                max_millis: MAX_RELAYER_BACKOFF_MILLIS,
            });
        }
        if params.initial_backoff_millis > params.max_backoff_millis {
            return Err(
                RelayerSubmissionSettingsError::InitialBackoffExceedsMaxBackoff {
                    initial_millis: params.initial_backoff_millis,
                    max_millis: params.max_backoff_millis,
                },
            );
        }
        if params.max_backoff_millis > params.request_deadline_millis {
            return Err(
                RelayerSubmissionSettingsError::MaxBackoffExceedsRequestDeadline {
                    max_backoff_millis: params.max_backoff_millis,
                    request_deadline_millis: params.request_deadline_millis,
                },
            );
        }
        if !(MIN_RELAYER_BACKOFF_MULTIPLIER..=MAX_RELAYER_BACKOFF_MULTIPLIER)
            .contains(&params.backoff_multiplier)
        {
            return Err(
                RelayerSubmissionSettingsError::BackoffMultiplierOutOfBounds {
                    actual_multiplier: params.backoff_multiplier,
                    min_multiplier: MIN_RELAYER_BACKOFF_MULTIPLIER,
                    max_multiplier: MAX_RELAYER_BACKOFF_MULTIPLIER,
                },
            );
        }
        Ok(Self {
            request_deadline_millis: params.request_deadline_millis,
            max_retry_attempts: params.max_retry_attempts,
            initial_backoff_millis: params.initial_backoff_millis,
            max_backoff_millis: params.max_backoff_millis,
            backoff_multiplier: params.backoff_multiplier,
        })
    }

    /// Returns the operational request deadline in milliseconds.
    pub const fn request_deadline_millis(&self) -> u64 {
        self.request_deadline_millis
    }

    /// Returns the maximum retry attempts (`0..=MAX_RELAYER_RETRY_ATTEMPTS`).
    pub const fn max_retry_attempts(&self) -> u8 {
        self.max_retry_attempts
    }

    /// Returns the initial retry backoff delay in milliseconds.
    pub const fn initial_backoff_millis(&self) -> u64 {
        self.initial_backoff_millis
    }

    /// Returns the maximum retry backoff delay in milliseconds.
    pub const fn max_backoff_millis(&self) -> u64 {
        self.max_backoff_millis
    }

    /// Returns the exponential backoff multiplier.
    pub const fn backoff_multiplier(&self) -> u8 {
        self.backoff_multiplier
    }

    /// Computes the bounded exponential backoff delay in milliseconds for `attempt_index`, returning `None` when retries are exhausted.
    pub fn backoff_delay_millis_for_attempt(&self, attempt_index: u8) -> Option<u64> {
        if attempt_index >= self.max_retry_attempts {
            return None;
        }
        let mut delay = self.initial_backoff_millis;
        let multiplier = u64::from(self.backoff_multiplier);
        for _ in 0..attempt_index {
            match delay.checked_mul(multiplier) {
                Some(next) if next <= self.max_backoff_millis => delay = next,
                Some(_) | None => return Some(self.max_backoff_millis),
            }
        }
        Some(delay)
    }
}
