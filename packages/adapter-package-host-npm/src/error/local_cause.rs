//! Category, pre-effect disposition, and competing-roots projections for [`NpmPackageHostLocalCause`].

use package_host_port::declaration::CompetingAssetRoots;
use package_host_port::error::PreEffectPackageHostDisposition;

use super::interface::{NpmPackageHostFailureCategory, NpmPackageHostLocalCause};

impl NpmPackageHostLocalCause {
    /// Returns the closed [`NpmPackageHostFailureCategory`] matching this adapter-local cause.
    #[must_use]
    pub const fn category(&self) -> NpmPackageHostFailureCategory {
        match self {
            Self::LoopbackTransport { .. } => NpmPackageHostFailureCategory::LoopbackTransport,
            Self::CallDeadlineExceeded { .. } => {
                NpmPackageHostFailureCategory::CallDeadlineExceeded
            }
            Self::ConcurrencyLimitReached { .. } => {
                NpmPackageHostFailureCategory::ConcurrencyLimitReached
            }
            Self::PreParseRequestBounds { .. } => {
                NpmPackageHostFailureCategory::PreParseRequestBounds
            }
            Self::MalformedHttpRequest { .. } => {
                NpmPackageHostFailureCategory::MalformedHttpRequest
            }
            Self::LeastAuthorityViolation { .. } => {
                NpmPackageHostFailureCategory::LeastAuthorityRefusal
            }
            Self::AdapterDeclaration(_) | Self::PortDeclaration(_) => {
                NpmPackageHostFailureCategory::DeclarationRefusal
            }
            Self::CompetingAliasRoots { .. } => NpmPackageHostFailureCategory::CompetingAliasRoots,
            Self::UnregisteredAlias { .. } => NpmPackageHostFailureCategory::UnregisteredAlias,
            Self::VerifiedTarballMismatch { .. } => {
                NpmPackageHostFailureCategory::VerifiedTarballMismatch
            }
            Self::PackumentSynthesis { .. } => NpmPackageHostFailureCategory::PackumentSynthesis,
        }
    }

    /// Returns the narrowed [`PreEffectPackageHostDisposition`] (`PreEffectFailure` for operational transport/deadline/concurrency failures; `ValueRefusal` for the remaining 9 refusal variants).
    #[must_use]
    pub const fn pre_effect_disposition(&self) -> PreEffectPackageHostDisposition {
        match self {
            Self::LoopbackTransport { .. }
            | Self::CallDeadlineExceeded { .. }
            | Self::ConcurrencyLimitReached { .. } => {
                PreEffectPackageHostDisposition::PreEffectFailure
            }
            Self::PreParseRequestBounds { .. }
            | Self::MalformedHttpRequest { .. }
            | Self::LeastAuthorityViolation { .. }
            | Self::AdapterDeclaration(_)
            | Self::PortDeclaration(_)
            | Self::CompetingAliasRoots { .. }
            | Self::UnregisteredAlias { .. }
            | Self::VerifiedTarballMismatch { .. }
            | Self::PackumentSynthesis { .. } => PreEffectPackageHostDisposition::ValueRefusal,
        }
    }

    /// Borrows `Some(&CompetingAssetRoots)` exclusively on `PR-02` [`Self::CompetingAliasRoots`], or `None` on all other local causes.
    #[must_use]
    pub const fn competing_roots(&self) -> Option<&CompetingAssetRoots> {
        match self {
            Self::CompetingAliasRoots {
                competing_roots, ..
            } => Some(competing_roots),
            Self::LoopbackTransport { .. }
            | Self::CallDeadlineExceeded { .. }
            | Self::ConcurrencyLimitReached { .. }
            | Self::PreParseRequestBounds { .. }
            | Self::MalformedHttpRequest { .. }
            | Self::LeastAuthorityViolation { .. }
            | Self::AdapterDeclaration(_)
            | Self::PortDeclaration(_)
            | Self::UnregisteredAlias { .. }
            | Self::VerifiedTarballMismatch { .. }
            | Self::PackumentSynthesis { .. } => None,
        }
    }
}
