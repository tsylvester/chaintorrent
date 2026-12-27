//! Post-fold construction, least-authority `clock-port` verification, and read-only
//! accessors for [`TrackerDiscoveryAdapter`] (`SW-02@v3`, `XA-04@v4`, `XA-10@v3`).

use clock_port::declaration::{
    ClockAuthorityScope, ClockIdentifier, ClockOperationKind, ClockRequestForm, RetryBackoffBounds,
    RetryBackoffBoundsParams,
};
use clock_port::error::{
    ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParams, ClockProductSlot,
    ClockRefusalDetail,
};
use discovery_port::declaration::DiscoveryDeclaration;

use crate::declaration::{
    TrackerDiscoveryDeclarationDeps, TrackerDiscoveryDeclarationParams,
    TrackerDiscoveryDeclarationPayload, build_tracker_discovery_declaration,
};
use crate::error::{TrackerDiscoveryError, TrackerInnerClockErrorParams, TrackerProtocolScheme};
use crate::settings::{TrackerDiscoverySettings, TrackerEndpointScheme};

use super::interface::{
    TrackerDiscoveryAdapter, TrackerDiscoveryAdapterConstructorParams,
    TrackerDiscoveryAdapterReturn,
};

pub(super) const fn scheme_to_protocol(scheme: TrackerEndpointScheme) -> TrackerProtocolScheme {
    match scheme {
        TrackerEndpointScheme::Http => TrackerProtocolScheme::Http,
        TrackerEndpointScheme::Udp => TrackerProtocolScheme::Udp,
    }
}

pub(super) fn clock_receipt_refusal(
    operation: ClockOperationKind,
    expected_slot: ClockProductSlot,
) -> TrackerDiscoveryError {
    TrackerDiscoveryError::inner_clock_failure(TrackerInnerClockErrorParams {
        operation,
        source: ClockError::new(ClockErrorConstructorParams {
            disposition: ClockDisposition::ValueRefusal,
            cause: ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal {
                expected_slot,
            }),
        }),
    })
}

impl TrackerDiscoveryAdapter {
    /// Constructs a validated post-fold [`TrackerDiscoveryAdapter`] enforcing pre-wired
    /// least-authority split `clock-port` read and (when retries are configured) retry-wait
    /// authority fail-closed with zero network or socket side effects at construction.
    pub fn try_new(
        params: TrackerDiscoveryAdapterConstructorParams,
    ) -> TrackerDiscoveryAdapterReturn {
        let Some(wired_clock) = params.clock_deps.members.get(&params.clock_identifier) else {
            return Err(TrackerDiscoveryError::inner_clock_failure(
                TrackerInnerClockErrorParams {
                    operation: ClockOperationKind::MonotonicSample,
                    source: ClockError::new(ClockErrorConstructorParams {
                        disposition: ClockDisposition::ValueRefusal,
                        cause: ClockErrorCause::RefusalDetail(
                            ClockRefusalDetail::UnselectedIdentifier {
                                identifier: params.clock_identifier,
                            },
                        ),
                    }),
                },
            ));
        };

        let retry_bounds = if params.settings.max_retry_attempts() == 0 {
            if !wired_clock
                .declaration
                .granted_authority_scope()
                .permits_scope(ClockAuthorityScope::MonotonicReadOnly)
                || !wired_clock
                    .declaration
                    .accepts_request_form(ClockRequestForm::MonotonicSample)
            {
                return Err(clock_receipt_refusal(
                    ClockOperationKind::MonotonicSample,
                    ClockProductSlot::RequestInput,
                ));
            }
            None
        } else {
            let bounds = RetryBackoffBounds::try_new(RetryBackoffBoundsParams {
                base_delay_millis: params.settings.retry_initial_backoff_millis(),
                max_ceiling_millis: params.settings.retry_backoff_ceiling_millis(),
                max_attempts: u32::from(params.settings.max_retry_attempts()),
            })
            .map_err(|_| {
                clock_receipt_refusal(
                    ClockOperationKind::RetryBackoffWait,
                    ClockProductSlot::RequestInput,
                )
            })?;
            if !wired_clock
                .declaration
                .granted_authority_scope()
                .permits_scope(ClockAuthorityScope::MonotonicReadAndWait)
                || !wired_clock
                    .declaration
                    .accepts_request_form(ClockRequestForm::MonotonicSample)
                || !wired_clock
                    .declaration
                    .accepts_request_form(ClockRequestForm::RetryBackoffWait(bounds))
            {
                return Err(clock_receipt_refusal(
                    ClockOperationKind::RetryBackoffWait,
                    ClockProductSlot::RequestInput,
                ));
            }
            Some(bounds)
        };

        let member_declaration = build_tracker_discovery_declaration(
            &TrackerDiscoveryDeclarationDeps {},
            TrackerDiscoveryDeclarationParams {},
            TrackerDiscoveryDeclarationPayload {
                settings: params.settings.clone(),
            },
        );

        Ok(Self {
            settings: params.settings,
            member_declaration,
            clock_deps: params.clock_deps,
            clock_identifier: params.clock_identifier,
            retry_bounds,
        })
    }

    /// Returns the admitted [`TrackerDiscoverySettings`].
    #[must_use]
    pub const fn settings(&self) -> &TrackerDiscoverySettings {
        &self.settings
    }

    /// Returns the derived static [`DiscoveryDeclaration`].
    #[must_use]
    pub const fn member_declaration(&self) -> &DiscoveryDeclaration {
        &self.member_declaration
    }

    /// Returns the wired [`ClockIdentifier`].
    #[must_use]
    pub const fn clock_identifier(&self) -> ClockIdentifier {
        self.clock_identifier
    }

    /// Returns the validated [`RetryBackoffBounds`] when retries are configured (`None` for single-shot `0`-retry settings).
    #[must_use]
    pub const fn retry_bounds(&self) -> Option<RetryBackoffBounds> {
        self.retry_bounds
    }
}
