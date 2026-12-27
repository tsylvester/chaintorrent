//! Canonical `ALL` slices, lowercase snake-case spellings, inner-selection projections, and total inner-family disposition mappers for [`super`].

use cas_port::error::CasDisposition;
use hashing_port::error::HashingDisposition;
use package_host_port::declaration::PackageHostInnerSelection;
use package_host_port::error::PackageHostDisposition;
use storage_port::error::StorageDisposition;

use super::interface::{
    LoopbackTransportFailureKind, NpmPackageHostFailureCategory, NpmPackageHostInnerFamily,
};

impl NpmPackageHostFailureCategory {
    /// All 14 closed [`NpmPackageHostFailureCategory`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 14] = [
        Self::LoopbackTransport,
        Self::CallDeadlineExceeded,
        Self::ConcurrencyLimitReached,
        Self::PreParseRequestBounds,
        Self::MalformedHttpRequest,
        Self::LeastAuthorityRefusal,
        Self::DeclarationRefusal,
        Self::CompetingAliasRoots,
        Self::UnregisteredAlias,
        Self::VerifiedTarballMismatch,
        Self::PackumentSynthesis,
        Self::InnerHashing,
        Self::InnerStorage,
        Self::InnerCas,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for this failure category.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::LoopbackTransport => "loopback_transport",
            Self::CallDeadlineExceeded => "call_deadline_exceeded",
            Self::ConcurrencyLimitReached => "concurrency_limit_reached",
            Self::PreParseRequestBounds => "pre_parse_request_bounds",
            Self::MalformedHttpRequest => "malformed_http_request",
            Self::LeastAuthorityRefusal => "least_authority_refusal",
            Self::DeclarationRefusal => "declaration_refusal",
            Self::CompetingAliasRoots => "competing_alias_roots",
            Self::UnregisteredAlias => "unregistered_alias",
            Self::VerifiedTarballMismatch => "verified_tarball_mismatch",
            Self::PackumentSynthesis => "packument_synthesis",
            Self::InnerHashing => "inner_hashing",
            Self::InnerStorage => "inner_storage",
            Self::InnerCas => "inner_cas",
        }
    }
}

impl LoopbackTransportFailureKind {
    /// All 6 closed [`LoopbackTransportFailureKind`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 6] = [
        Self::BindAddressInUse,
        Self::BindPermissionDenied,
        Self::ListenerClosed,
        Self::ConnectionReset,
        Self::UnexpectedEof,
        Self::IoFailure,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for this transport failure kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::BindAddressInUse => "bind_address_in_use",
            Self::BindPermissionDenied => "bind_permission_denied",
            Self::ListenerClosed => "listener_closed",
            Self::ConnectionReset => "connection_reset",
            Self::UnexpectedEof => "unexpected_eof",
            Self::IoFailure => "io_failure",
        }
    }
}

impl NpmPackageHostInnerFamily {
    /// All 3 closed [`NpmPackageHostInnerFamily`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 3] = [Self::Hashing, Self::Storage, Self::Cas];

    /// Returns the distinct canonical lowercase snake-case spelling for this inner family.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Hashing => "hashing",
            Self::Storage => "storage",
            Self::Cas => "cas",
        }
    }

    /// Projects this inner family onto its exact [`PackageHostInnerSelection`] variant.
    #[must_use]
    pub const fn into_inner_selection(self) -> PackageHostInnerSelection {
        match self {
            Self::Hashing => PackageHostInnerSelection::Hashing,
            Self::Storage => PackageHostInnerSelection::Storage,
            Self::Cas => PackageHostInnerSelection::Cas,
        }
    }
}

/// Losslessly maps a [`HashingDisposition`] onto [`PackageHostDisposition`] without downgrading post-custody failures (`XA-04@v2`).
///
/// # Examples
///
/// ```
/// // Covers: XA-04@v2, BRANCH-MAP-INNER-DISPOSITION-PRE-EFFECT, BRANCH-MAP-INNER-DISPOSITION-POST-CUSTODY
/// // Contract: map_hashing_disposition preserves all four HashingDisposition arms losslessly onto PackageHostDisposition.
/// // Arrange: all four closed HashingDisposition variants.
/// // Act: apply map_hashing_disposition to each variant.
/// // Assert: each variant maps onto its exact PackageHostDisposition counterpart.
/// use adapter_package_host_npm::error::map_hashing_disposition;
/// use hashing_port::error::HashingDisposition;
/// use package_host_port::error::PackageHostDisposition;
///
/// // Arrange
/// let inputs = HashingDisposition::ALL;
///
/// // Act
/// let mapped = inputs.map(map_hashing_disposition);
///
/// // Assert
/// assert_eq!(mapped, PackageHostDisposition::ALL);
/// ```
#[must_use]
pub const fn map_hashing_disposition(disposition: HashingDisposition) -> PackageHostDisposition {
    match disposition {
        HashingDisposition::ValueRefusal => PackageHostDisposition::ValueRefusal,
        HashingDisposition::PreEffectFailure => PackageHostDisposition::PreEffectFailure,
        HashingDisposition::SettledPostEffectFailure => {
            PackageHostDisposition::SettledPostEffectFailure
        }
        HashingDisposition::AmbiguousInFlightFailure => {
            PackageHostDisposition::AmbiguousInFlightFailure
        }
    }
}

/// Losslessly maps a [`StorageDisposition`] onto [`PackageHostDisposition`] without downgrading post-custody failures (`XA-04@v2`).
#[must_use]
pub const fn map_storage_disposition(disposition: StorageDisposition) -> PackageHostDisposition {
    match disposition {
        StorageDisposition::ValueRefusal => PackageHostDisposition::ValueRefusal,
        StorageDisposition::PreEffectFailure => PackageHostDisposition::PreEffectFailure,
        StorageDisposition::SettledPostEffectFailure => {
            PackageHostDisposition::SettledPostEffectFailure
        }
        StorageDisposition::AmbiguousInFlightFailure => {
            PackageHostDisposition::AmbiguousInFlightFailure
        }
    }
}

/// Losslessly maps a [`CasDisposition`] onto [`PackageHostDisposition`] without downgrading post-custody failures (`XA-04@v2`).
#[must_use]
pub const fn map_cas_disposition(disposition: CasDisposition) -> PackageHostDisposition {
    match disposition {
        CasDisposition::ValueRefusal => PackageHostDisposition::ValueRefusal,
        CasDisposition::PreEffectFailure => PackageHostDisposition::PreEffectFailure,
        CasDisposition::SettledPostEffectFailure => {
            PackageHostDisposition::SettledPostEffectFailure
        }
        CasDisposition::AmbiguousInFlightFailure => {
            PackageHostDisposition::AmbiguousInFlightFailure
        }
    }
}
