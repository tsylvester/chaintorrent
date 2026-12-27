//! Validation, constructors, and read-only accessors for [`DhtDiscoverySocketBinding`] and
//! [`DhtDiscoveryAdapter`] (`SW-02@v3`, `XA-04@v4`, `XA-10@v3`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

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
    DhtDiscoveryDeclaration, DhtDiscoveryDeclarationError, DhtDiscoveryDeclarationScopeKind,
};
use crate::error::{
    DhtClockDependencyErrorParams, DhtDeclarationInvariantErrorParams, DhtDiscoveryError,
    DhtSocketErrorKind, DhtSocketPhase, DhtUdpSocketIoErrorParams,
};
use crate::settings::{DhtUdpBindScope, MAX_BOOTSTRAP_NODES, MIN_EXPLICIT_UDP_BIND_PORT};

use super::interface::{
    DhtDiscoveryAdapter, DhtDiscoveryAdapterConstructorParams, DhtDiscoveryAdapterReturn,
    DhtDiscoveryScopeBindingParams, DhtDiscoverySocketBinding, DhtDiscoverySocketBindingParams,
    DhtDiscoverySocketBindingReturn,
};

fn bind_address_not_available_error() -> DhtDiscoveryError {
    DhtDiscoveryError::from_udp_socket_io(DhtUdpSocketIoErrorParams {
        phase: DhtSocketPhase::Bind,
        io_kind: DhtSocketErrorKind::AddressNotAvailable,
        raw_os_code: None,
    })
}

fn check_addrs_satisfy_scope(
    udp_bind_scope: DhtUdpBindScope,
    bind_addr: SocketAddr,
    bootstrap_addrs: &[SocketAddr],
) -> bool {
    match udp_bind_scope {
        DhtUdpBindScope::LoopbackOnly => {
            bind_addr.ip().is_loopback()
                && bootstrap_addrs.iter().all(|addr| addr.ip().is_loopback())
        }
        DhtUdpBindScope::Ipv4Unspecified => {
            bind_addr.is_ipv4() && bootstrap_addrs.iter().all(SocketAddr::is_ipv4)
        }
        DhtUdpBindScope::DualStackUnspecified => true,
    }
}

impl DhtDiscoverySocketBinding {
    /// Validates and constructs a [`DhtDiscoverySocketBinding`] enforcing bootstrap cardinality,
    /// unprivileged bind port, nonzero bootstrap ports, IP family agreement, and `DhtUdpBindScope`
    /// confinement fail-closed with zero OS socket allocation.
    pub fn try_new(params: DhtDiscoverySocketBindingParams) -> DhtDiscoverySocketBindingReturn {
        if params.bootstrap_addrs.is_empty() || params.bootstrap_addrs.len() > MAX_BOOTSTRAP_NODES {
            return Err(bind_address_not_available_error());
        }

        let bind_port = params.bind_addr.port();
        if bind_port != 0 && bind_port < MIN_EXPLICIT_UDP_BIND_PORT {
            return Err(bind_address_not_available_error());
        }

        let bind_is_ipv4 = params.bind_addr.is_ipv4();
        if params
            .bootstrap_addrs
            .iter()
            .any(|addr| addr.port() == 0 || addr.is_ipv4() != bind_is_ipv4)
        {
            return Err(bind_address_not_available_error());
        }

        if !check_addrs_satisfy_scope(
            params.udp_bind_scope,
            params.bind_addr,
            &params.bootstrap_addrs,
        ) {
            return Err(bind_address_not_available_error());
        }

        Ok(Self {
            bind_addr: params.bind_addr,
            bootstrap_addrs: params.bootstrap_addrs,
        })
    }

    /// Derives the canonical local bind IP for `params.udp_bind_scope` (`127.0.0.1`, `0.0.0.0`,
    /// or `[::]`) paired with `params.udp_bind_port` and delegates validation to [`Self::try_new`].
    pub fn for_bind_scope(
        params: DhtDiscoveryScopeBindingParams,
    ) -> DhtDiscoverySocketBindingReturn {
        let bind_ip = match params.udp_bind_scope {
            DhtUdpBindScope::LoopbackOnly => IpAddr::V4(Ipv4Addr::LOCALHOST),
            DhtUdpBindScope::Ipv4Unspecified => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            DhtUdpBindScope::DualStackUnspecified => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        };
        Self::try_new(DhtDiscoverySocketBindingParams {
            udp_bind_scope: params.udp_bind_scope,
            bind_addr: SocketAddr::new(bind_ip, params.udp_bind_port),
            bootstrap_addrs: params.bootstrap_addrs,
        })
    }

    /// Returns the validated local UDP bind socket address.
    #[must_use]
    pub const fn bind_addr(&self) -> SocketAddr {
        self.bind_addr
    }

    /// Borrows the validated resolved mainline DHT bootstrap socket addresses.
    #[must_use]
    pub fn bootstrap_addrs(&self) -> &[SocketAddr] {
        &self.bootstrap_addrs
    }

    pub(super) fn satisfies_udp_bind_scope(&self, scope: DhtUdpBindScope) -> bool {
        check_addrs_satisfy_scope(scope, self.bind_addr, &self.bootstrap_addrs)
    }
}

fn clock_receipt_refusal(operation: ClockOperationKind) -> DhtDiscoveryError {
    DhtDiscoveryError::from_clock_error(DhtClockDependencyErrorParams {
        operation,
        source: ClockError::new(ClockErrorConstructorParams {
            disposition: ClockDisposition::ValueRefusal,
            cause: ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal {
                expected_slot: ClockProductSlot::RequestInput,
            }),
        }),
    })
}

impl DhtDiscoveryAdapter {
    /// Validates a `SettingsScoped` [`DhtDiscoveryDeclaration`], pre-wired least-authority
    /// `clock-port` membership (`MonotonicReadOnly` for `0`-retry declarations vs.
    /// `MonotonicReadAndWait` for `>= 1`-retry declarations), and `DhtUdpBindScope` containment
    /// before constructing a post-fold [`DhtDiscoveryAdapter`].
    pub fn try_new(params: DhtDiscoveryAdapterConstructorParams) -> DhtDiscoveryAdapterReturn {
        if params.declaration.scope_kind() != DhtDiscoveryDeclarationScopeKind::SettingsScoped {
            return Err(DhtDiscoveryError::from_declaration_error(
                DhtDeclarationInvariantErrorParams {
                    source: DhtDiscoveryDeclarationError::ScopeBoundsMismatch {
                        scope_kind: params.declaration.scope_kind(),
                    },
                },
            ));
        }

        let Some(wired_clock) = params.clock_deps.members.get(&params.clock_identifier) else {
            return Err(DhtDiscoveryError::from_clock_error(
                DhtClockDependencyErrorParams {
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

        let retry_bounds = if params.declaration.max_retry_attempts() == 0 {
            if !wired_clock
                .declaration
                .granted_authority_scope()
                .permits_scope(ClockAuthorityScope::MonotonicReadOnly)
                || !wired_clock
                    .declaration
                    .accepts_request_form(ClockRequestForm::MonotonicSample)
            {
                return Err(clock_receipt_refusal(ClockOperationKind::MonotonicSample));
            }
            None
        } else {
            let bounds = RetryBackoffBounds::try_new(RetryBackoffBoundsParams {
                base_delay_millis: params.declaration.retry_initial_backoff_millis(),
                max_ceiling_millis: params.declaration.retry_backoff_ceiling_millis(),
                max_attempts: u32::from(params.declaration.max_retry_attempts()),
            })
            .map_err(|_| clock_receipt_refusal(ClockOperationKind::RetryBackoffWait))?;

            if !wired_clock
                .declaration
                .granted_authority_scope()
                .permits_scope(ClockAuthorityScope::MonotonicReadAndWait)
                || !wired_clock
                    .declaration
                    .accepts_request_form(ClockRequestForm::MonotonicSample)
            {
                return Err(clock_receipt_refusal(ClockOperationKind::MonotonicSample));
            }
            if !wired_clock
                .declaration
                .accepts_request_form(ClockRequestForm::RetryBackoffWait(bounds))
            {
                return Err(clock_receipt_refusal(ClockOperationKind::RetryBackoffWait));
            }
            Some(bounds)
        };

        if !params
            .socket_binding
            .satisfies_udp_bind_scope(params.declaration.udp_bind_scope())
        {
            return Err(bind_address_not_available_error());
        }

        Ok(Self {
            declaration: params.declaration,
            clock_deps: params.clock_deps,
            clock_identifier: params.clock_identifier,
            retry_bounds,
            socket_binding: params.socket_binding,
        })
    }

    /// Borrows the validated `SettingsScoped` [`DhtDiscoveryDeclaration`].
    #[must_use]
    pub const fn declaration(&self) -> &DhtDiscoveryDeclaration {
        &self.declaration
    }

    /// Borrows the upstream `discovery-port` [`DiscoveryDeclaration`] for `DiscoveryIdentifier::Dht`.
    #[must_use]
    pub const fn member_declaration(&self) -> &DiscoveryDeclaration {
        self.declaration.member_declaration()
    }

    /// Returns the pre-wired [`ClockIdentifier`] used for monotonic deadline and retry-wait calls.
    #[must_use]
    pub const fn clock_identifier(&self) -> ClockIdentifier {
        self.clock_identifier
    }

    /// Returns the validated [`RetryBackoffBounds`] when `max_retry_attempts > 0`, or `None` for single-shot `0`-retry adapters.
    #[must_use]
    pub const fn retry_bounds(&self) -> Option<RetryBackoffBounds> {
        self.retry_bounds
    }

    /// Borrows the validated [`DhtDiscoverySocketBinding`].
    #[must_use]
    pub const fn socket_binding(&self) -> &DhtDiscoverySocketBinding {
        &self.socket_binding
    }
}
