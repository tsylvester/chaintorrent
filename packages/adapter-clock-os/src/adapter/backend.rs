//! Private operating-system wall-clock, monotonic, and retry-timer sampling and `#[cfg(test)]` fault-injection backend helpers for [`super::OsClockAdapter`].

use std::time::{Duration, Instant as StdInstant, SystemTime, UNIX_EPOCH};

use clock_port::declaration::ClockOperationKind;
use tokio::time::Instant as TokioInstant;

use crate::declaration::{OS_CLOCK_MAX_REPRESENTABLE_MILLIS, OS_CLOCK_MIN_WALL_CLOCK_UNIX_MILLIS};
use crate::error::{
    OsClockDomain, OsClockError, OsClockErrorConstructorParams, OsClockErrorDetail,
    OsClockSystemTimeErrorParams,
};

#[cfg(test)]
use super::interface::InternalClockBackend;
use super::interface::OsClockAdapter;
use super::telemetry::emit_deadline_exceeded_event;

struct RawMonotonicReading {
    instant: TokioInstant,
    elapsed: Duration,
}

pub(super) struct MonotonicReading {
    pub(super) instant: TokioInstant,
    pub(super) millis: u64,
}

pub(super) struct RetrySleepTargetParams {
    pub(super) wait_start: TokioInstant,
    pub(super) started_monotonic_millis: u64,
    pub(super) computed_wait_millis: u64,
}

fn reading_out_of_range_error(
    domain: OsClockDomain,
    operation: ClockOperationKind,
) -> OsClockError {
    OsClockError::new(OsClockErrorConstructorParams {
        detail: OsClockErrorDetail::ReadingOutOfRange { domain, operation },
    })
}

impl OsClockAdapter {
    #[cfg(not(test))]
    pub(super) fn check_pre_operation_fault(
        &self,
        _operation: ClockOperationKind,
    ) -> Result<(), OsClockError> {
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn check_pre_operation_fault(
        &self,
        operation: ClockOperationKind,
    ) -> Result<(), OsClockError> {
        match self.backend {
            InternalClockBackend::TimerSubsystemFault { domain } => {
                Err(OsClockError::new(OsClockErrorConstructorParams {
                    detail: OsClockErrorDetail::TimerUnavailable { domain, operation },
                }))
            }
            InternalClockBackend::Live
            | InternalClockBackend::FixedReadings { .. }
            | InternalClockBackend::WallClockSystemTimeError { .. }
            | InternalClockBackend::WallClockDuration(_)
            | InternalClockBackend::MonotonicDuration(_)
            | InternalClockBackend::MonotonicRegression
            | InternalClockBackend::OperationalDeadlineExpired
            | InternalClockBackend::RetryInstantAddOverflow
            | InternalClockBackend::RetryPostWaitMonotonicRegression { .. } => Ok(()),
        }
    }

    pub(super) fn check_call_deadline(
        &self,
        operation: ClockOperationKind,
        call_started: StdInstant,
    ) -> Result<(), OsClockError> {
        let deadline_millis = self.settings.call_deadline_millis();
        if self.call_elapsed(call_started) <= Duration::from_millis(deadline_millis) {
            return Ok(());
        }
        emit_deadline_exceeded_event(operation, deadline_millis);
        Err(OsClockError::new(OsClockErrorConstructorParams {
            detail: OsClockErrorDetail::CallDeadlineExceeded {
                operation,
                deadline_millis,
            },
        }))
    }

    #[cfg(not(test))]
    fn call_elapsed(&self, call_started: StdInstant) -> Duration {
        call_started.elapsed()
    }

    #[cfg(test)]
    fn call_elapsed(&self, call_started: StdInstant) -> Duration {
        if matches!(
            self.backend,
            InternalClockBackend::OperationalDeadlineExpired
        ) {
            Duration::MAX
        } else {
            call_started.elapsed()
        }
    }

    #[cfg(not(test))]
    fn raw_wall_clock_duration(
        &self,
        operation: ClockOperationKind,
    ) -> Result<Duration, OsClockError> {
        SystemTime::now().duration_since(UNIX_EPOCH).map_err(|err| {
            OsClockError::from_system_time_error(OsClockSystemTimeErrorParams {
                operation,
                source: &err,
            })
        })
    }

    #[cfg(test)]
    fn raw_wall_clock_duration(
        &self,
        operation: ClockOperationKind,
    ) -> Result<Duration, OsClockError> {
        match self.backend {
            InternalClockBackend::FixedReadings {
                wall_unix_millis, ..
            } => Ok(Duration::from_millis(wall_unix_millis)),
            InternalClockBackend::WallClockSystemTimeError { underflow_millis } => {
                let shifted_millis = underflow_millis.max(1_u64);
                let future_epoch = UNIX_EPOCH
                    .checked_add(Duration::from_millis(shifted_millis))
                    .unwrap_or(UNIX_EPOCH);
                match UNIX_EPOCH.duration_since(future_epoch) {
                    Err(err) => Err(OsClockError::from_system_time_error(
                        OsClockSystemTimeErrorParams {
                            operation,
                            source: &err,
                        },
                    )),
                    Ok(_) => Err(OsClockError::new(OsClockErrorConstructorParams {
                        detail: OsClockErrorDetail::WallClockBeforeUnixEpoch { operation },
                    })),
                }
            }
            InternalClockBackend::WallClockDuration(duration) => Ok(duration),
            InternalClockBackend::Live
            | InternalClockBackend::MonotonicDuration(_)
            | InternalClockBackend::MonotonicRegression
            | InternalClockBackend::TimerSubsystemFault { .. }
            | InternalClockBackend::OperationalDeadlineExpired
            | InternalClockBackend::RetryInstantAddOverflow
            | InternalClockBackend::RetryPostWaitMonotonicRegression { .. } => {
                SystemTime::now().duration_since(UNIX_EPOCH).map_err(|err| {
                    OsClockError::from_system_time_error(OsClockSystemTimeErrorParams {
                        operation,
                        source: &err,
                    })
                })
            }
        }
    }

    #[cfg(not(test))]
    fn raw_monotonic_reading(
        &self,
        operation: ClockOperationKind,
    ) -> Result<RawMonotonicReading, OsClockError> {
        let now = TokioInstant::now();
        let Some(elapsed) = now.checked_duration_since(self.monotonic_origin) else {
            return Err(OsClockError::new(OsClockErrorConstructorParams {
                detail: OsClockErrorDetail::TimerUnavailable {
                    domain: OsClockDomain::Monotonic,
                    operation,
                },
            }));
        };
        Ok(RawMonotonicReading {
            instant: now,
            elapsed,
        })
    }

    #[cfg(test)]
    fn raw_monotonic_reading(
        &self,
        operation: ClockOperationKind,
    ) -> Result<RawMonotonicReading, OsClockError> {
        match self.backend {
            InternalClockBackend::FixedReadings {
                monotonic_millis, ..
            } => Ok(RawMonotonicReading {
                instant: TokioInstant::now(),
                elapsed: Duration::from_millis(monotonic_millis),
            }),
            InternalClockBackend::MonotonicDuration(duration) => Ok(RawMonotonicReading {
                instant: TokioInstant::now(),
                elapsed: duration,
            }),
            InternalClockBackend::MonotonicRegression => {
                Err(OsClockError::new(OsClockErrorConstructorParams {
                    detail: OsClockErrorDetail::TimerUnavailable {
                        domain: OsClockDomain::Monotonic,
                        operation,
                    },
                }))
            }
            InternalClockBackend::RetryPostWaitMonotonicRegression {
                started_monotonic_millis,
            } => Ok(RawMonotonicReading {
                instant: TokioInstant::now(),
                elapsed: Duration::from_millis(started_monotonic_millis),
            }),
            InternalClockBackend::Live
            | InternalClockBackend::WallClockSystemTimeError { .. }
            | InternalClockBackend::WallClockDuration(_)
            | InternalClockBackend::TimerSubsystemFault { .. }
            | InternalClockBackend::OperationalDeadlineExpired
            | InternalClockBackend::RetryInstantAddOverflow => {
                let now = TokioInstant::now();
                let Some(elapsed) = now.checked_duration_since(self.monotonic_origin) else {
                    return Err(OsClockError::new(OsClockErrorConstructorParams {
                        detail: OsClockErrorDetail::TimerUnavailable {
                            domain: OsClockDomain::Monotonic,
                            operation,
                        },
                    }));
                };
                Ok(RawMonotonicReading {
                    instant: now,
                    elapsed,
                })
            }
        }
    }

    pub(super) fn sample_wall_clock(
        &self,
        operation: ClockOperationKind,
    ) -> Result<u64, OsClockError> {
        let elapsed = self.raw_wall_clock_duration(operation)?;
        let unix_millis = u64::try_from(elapsed.as_millis())
            .map_err(|_| reading_out_of_range_error(OsClockDomain::Wall, operation))?;
        if unix_millis < OS_CLOCK_MIN_WALL_CLOCK_UNIX_MILLIS {
            return Err(OsClockError::new(OsClockErrorConstructorParams {
                detail: OsClockErrorDetail::WallClockBeforeUnixEpoch { operation },
            }));
        }
        if unix_millis > OS_CLOCK_MAX_REPRESENTABLE_MILLIS {
            return Err(reading_out_of_range_error(OsClockDomain::Wall, operation));
        }
        Ok(unix_millis)
    }

    pub(super) fn sample_monotonic(
        &self,
        operation: ClockOperationKind,
    ) -> Result<MonotonicReading, OsClockError> {
        let raw = self.raw_monotonic_reading(operation)?;
        let millis = u64::try_from(raw.elapsed.as_millis())
            .map_err(|_| reading_out_of_range_error(OsClockDomain::Monotonic, operation))?;
        if millis > OS_CLOCK_MAX_REPRESENTABLE_MILLIS {
            return Err(reading_out_of_range_error(
                OsClockDomain::Monotonic,
                operation,
            ));
        }
        Ok(MonotonicReading {
            instant: raw.instant,
            millis,
        })
    }

    pub(super) fn compute_retry_sleep_target(
        &self,
        params: RetrySleepTargetParams,
    ) -> Result<TokioInstant, OsClockError> {
        #[cfg(test)]
        if matches!(self.backend, InternalClockBackend::RetryInstantAddOverflow) {
            return Err(reading_out_of_range_error(
                OsClockDomain::RetryTimer,
                ClockOperationKind::RetryBackoffWait,
            ));
        }
        let Some(required_completed_millis) = params
            .started_monotonic_millis
            .checked_add(params.computed_wait_millis)
            .filter(|&sum| sum <= OS_CLOCK_MAX_REPRESENTABLE_MILLIS)
        else {
            return Err(reading_out_of_range_error(
                OsClockDomain::RetryTimer,
                ClockOperationKind::RetryBackoffWait,
            ));
        };
        let Some(target_from_start) = params
            .wait_start
            .checked_add(Duration::from_millis(params.computed_wait_millis))
        else {
            return Err(reading_out_of_range_error(
                OsClockDomain::RetryTimer,
                ClockOperationKind::RetryBackoffWait,
            ));
        };
        let Some(target_from_origin) = self
            .monotonic_origin
            .checked_add(Duration::from_millis(required_completed_millis))
        else {
            return Err(reading_out_of_range_error(
                OsClockDomain::RetryTimer,
                ClockOperationKind::RetryBackoffWait,
            ));
        };
        Ok(Ord::max(target_from_start, target_from_origin))
    }
}
