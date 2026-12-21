//! Implementations for [`PreEffectPackageHostRefusalDetail`] and [`PackageHostRefusalDetail`] canonical detail names, dispositions, widening, and narrowing.

use super::interface::{
    PackageHostDisposition, PackageHostRefusalDetail, PackageHostRefusalDetailNarrowing,
    PreEffectPackageHostDisposition, PreEffectPackageHostRefusalDetail,
};

impl PreEffectPackageHostRefusalDetail {
    /// Returns the distinct canonical lowercase snake-case detail name for this pre-effect refusal.
    #[must_use]
    pub const fn detail_name(&self) -> &'static str {
        match self {
            Self::ReceiptFormRefusal { .. } => "receipt_form_refusal",
            Self::UnselectedIdentifier { .. } => "unselected_identifier",
            Self::LiveLeaseConflict => "live_lease_conflict",
            Self::KeyPayloadMismatch => "key_payload_mismatch",
            Self::AlreadyClaimedSingleUseOutput => "already_claimed_single_use_output",
            Self::Declaration(_) => "declaration",
            Self::PreParseRequestSizeBounds { .. } => "pre_parse_request_size_bounds",
            Self::LeastAuthorityViolation { .. } => "least_authority_violation",
            Self::UnsupportedCommitmentOrDeploymentForm { .. } => {
                "unsupported_commitment_or_deployment_form"
            }
            Self::CompetingAliasRoots { .. } => "competing_alias_roots",
            Self::UnregisteredPackageAlias { .. } => "unregistered_package_alias",
            Self::VerifiedTarballRootMismatch { .. } => "verified_tarball_root_mismatch",
            Self::PackumentSynthesis { .. } => "packument_synthesis",
        }
    }

    /// Returns the narrowed pre-effect disposition (`PreEffectFailure` for `LiveLeaseConflict`; `ValueRefusal` for the remaining 12 variants).
    #[must_use]
    pub const fn pre_effect_disposition(&self) -> PreEffectPackageHostDisposition {
        match self {
            Self::LiveLeaseConflict => PreEffectPackageHostDisposition::PreEffectFailure,
            Self::ReceiptFormRefusal { .. }
            | Self::UnselectedIdentifier { .. }
            | Self::KeyPayloadMismatch
            | Self::AlreadyClaimedSingleUseOutput
            | Self::Declaration(_)
            | Self::PreParseRequestSizeBounds { .. }
            | Self::LeastAuthorityViolation { .. }
            | Self::UnsupportedCommitmentOrDeploymentForm { .. }
            | Self::CompetingAliasRoots { .. }
            | Self::UnregisteredPackageAlias { .. }
            | Self::VerifiedTarballRootMismatch { .. }
            | Self::PackumentSynthesis { .. } => PreEffectPackageHostDisposition::ValueRefusal,
        }
    }

    /// Widens this pre-effect refusal detail losslessly into [`PackageHostRefusalDetail`].
    #[must_use]
    pub fn into_refusal_detail(self) -> PackageHostRefusalDetail {
        match self {
            Self::ReceiptFormRefusal { expected_slot } => {
                PackageHostRefusalDetail::ReceiptFormRefusal { expected_slot }
            }
            Self::UnselectedIdentifier { identifier } => {
                PackageHostRefusalDetail::UnselectedIdentifier { identifier }
            }
            Self::LiveLeaseConflict => PackageHostRefusalDetail::LiveLeaseConflict,
            Self::KeyPayloadMismatch => PackageHostRefusalDetail::KeyPayloadMismatch,
            Self::AlreadyClaimedSingleUseOutput => {
                PackageHostRefusalDetail::AlreadyClaimedSingleUseOutput
            }
            Self::Declaration(err) => PackageHostRefusalDetail::Declaration(err),
            Self::PreParseRequestSizeBounds {
                actual_bytes,
                ceiling,
            } => PackageHostRefusalDetail::PreParseRequestSizeBounds {
                actual_bytes,
                ceiling,
            },
            Self::LeastAuthorityViolation { scope, violation } => {
                PackageHostRefusalDetail::LeastAuthorityViolation { scope, violation }
            }
            Self::UnsupportedCommitmentOrDeploymentForm {
                namespace,
                commitment_scheme,
                deployment_id_form,
            } => PackageHostRefusalDetail::UnsupportedCommitmentOrDeploymentForm {
                namespace,
                commitment_scheme,
                deployment_id_form,
            },
            Self::CompetingAliasRoots {
                alias_key,
                evidence_policy,
                competing_roots,
            } => PackageHostRefusalDetail::CompetingAliasRoots {
                alias_key,
                evidence_policy,
                competing_roots,
            },
            Self::UnregisteredPackageAlias { alias_key } => {
                PackageHostRefusalDetail::UnregisteredPackageAlias { alias_key }
            }
            Self::VerifiedTarballRootMismatch {
                alias_key,
                expected_root,
                deployment_id,
            } => PackageHostRefusalDetail::VerifiedTarballRootMismatch {
                alias_key,
                expected_root,
                deployment_id,
            },
            Self::PackumentSynthesis {
                package_name,
                upstream_availability,
                reason,
            } => PackageHostRefusalDetail::PackumentSynthesis {
                package_name,
                upstream_availability,
                reason,
            },
        }
    }
}

impl PackageHostRefusalDetail {
    /// Returns the distinct canonical lowercase snake-case detail name for this family refusal.
    #[must_use]
    pub const fn detail_name(&self) -> &'static str {
        match self {
            Self::ReceiptFormRefusal { .. } => "receipt_form_refusal",
            Self::UnselectedIdentifier { .. } => "unselected_identifier",
            Self::ReplayedFailure { .. } => "replayed_failure",
            Self::LiveLeaseConflict => "live_lease_conflict",
            Self::KeyPayloadMismatch => "key_payload_mismatch",
            Self::AlreadyClaimedSingleUseOutput => "already_claimed_single_use_output",
            Self::Declaration(_) => "declaration",
            Self::PreParseRequestSizeBounds { .. } => "pre_parse_request_size_bounds",
            Self::LeastAuthorityViolation { .. } => "least_authority_violation",
            Self::UnsupportedCommitmentOrDeploymentForm { .. } => {
                "unsupported_commitment_or_deployment_form"
            }
            Self::CompetingAliasRoots { .. } => "competing_alias_roots",
            Self::UnregisteredPackageAlias { .. } => "unregistered_package_alias",
            Self::VerifiedTarballRootMismatch { .. } => "verified_tarball_root_mismatch",
            Self::PackumentSynthesis { .. } => "packument_synthesis",
        }
    }

    /// Returns the canonical [`PackageHostDisposition`] for this refusal detail.
    #[must_use]
    pub const fn disposition(&self) -> PackageHostDisposition {
        match self {
            Self::ReplayedFailure { .. } => PackageHostDisposition::SettledPostEffectFailure,
            Self::LiveLeaseConflict => PackageHostDisposition::PreEffectFailure,
            Self::ReceiptFormRefusal { .. }
            | Self::UnselectedIdentifier { .. }
            | Self::KeyPayloadMismatch
            | Self::AlreadyClaimedSingleUseOutput
            | Self::Declaration(_)
            | Self::PreParseRequestSizeBounds { .. }
            | Self::LeastAuthorityViolation { .. }
            | Self::UnsupportedCommitmentOrDeploymentForm { .. }
            | Self::CompetingAliasRoots { .. }
            | Self::UnregisteredPackageAlias { .. }
            | Self::VerifiedTarballRootMismatch { .. }
            | Self::PackumentSynthesis { .. } => PackageHostDisposition::ValueRefusal,
        }
    }

    /// Consumes this refusal detail and partitions it into [`PackageHostRefusalDetailNarrowing`] via one exhaustive `match`.
    #[must_use]
    pub fn into_narrowing(self) -> PackageHostRefusalDetailNarrowing {
        match self {
            Self::ReplayedFailure { outcome } => {
                PackageHostRefusalDetailNarrowing::ReplayedFailure(outcome)
            }
            Self::ReceiptFormRefusal { expected_slot } => {
                PackageHostRefusalDetailNarrowing::PreEffect(
                    PreEffectPackageHostRefusalDetail::ReceiptFormRefusal { expected_slot },
                )
            }
            Self::UnselectedIdentifier { identifier } => {
                PackageHostRefusalDetailNarrowing::PreEffect(
                    PreEffectPackageHostRefusalDetail::UnselectedIdentifier { identifier },
                )
            }
            Self::LiveLeaseConflict => PackageHostRefusalDetailNarrowing::PreEffect(
                PreEffectPackageHostRefusalDetail::LiveLeaseConflict,
            ),
            Self::KeyPayloadMismatch => PackageHostRefusalDetailNarrowing::PreEffect(
                PreEffectPackageHostRefusalDetail::KeyPayloadMismatch,
            ),
            Self::AlreadyClaimedSingleUseOutput => PackageHostRefusalDetailNarrowing::PreEffect(
                PreEffectPackageHostRefusalDetail::AlreadyClaimedSingleUseOutput,
            ),
            Self::Declaration(err) => PackageHostRefusalDetailNarrowing::PreEffect(
                PreEffectPackageHostRefusalDetail::Declaration(err),
            ),
            Self::PreParseRequestSizeBounds {
                actual_bytes,
                ceiling,
            } => PackageHostRefusalDetailNarrowing::PreEffect(
                PreEffectPackageHostRefusalDetail::PreParseRequestSizeBounds {
                    actual_bytes,
                    ceiling,
                },
            ),
            Self::LeastAuthorityViolation { scope, violation } => {
                PackageHostRefusalDetailNarrowing::PreEffect(
                    PreEffectPackageHostRefusalDetail::LeastAuthorityViolation { scope, violation },
                )
            }
            Self::UnsupportedCommitmentOrDeploymentForm {
                namespace,
                commitment_scheme,
                deployment_id_form,
            } => PackageHostRefusalDetailNarrowing::PreEffect(
                PreEffectPackageHostRefusalDetail::UnsupportedCommitmentOrDeploymentForm {
                    namespace,
                    commitment_scheme,
                    deployment_id_form,
                },
            ),
            Self::CompetingAliasRoots {
                alias_key,
                evidence_policy,
                competing_roots,
            } => PackageHostRefusalDetailNarrowing::PreEffect(
                PreEffectPackageHostRefusalDetail::CompetingAliasRoots {
                    alias_key,
                    evidence_policy,
                    competing_roots,
                },
            ),
            Self::UnregisteredPackageAlias { alias_key } => {
                PackageHostRefusalDetailNarrowing::PreEffect(
                    PreEffectPackageHostRefusalDetail::UnregisteredPackageAlias { alias_key },
                )
            }
            Self::VerifiedTarballRootMismatch {
                alias_key,
                expected_root,
                deployment_id,
            } => PackageHostRefusalDetailNarrowing::PreEffect(
                PreEffectPackageHostRefusalDetail::VerifiedTarballRootMismatch {
                    alias_key,
                    expected_root,
                    deployment_id,
                },
            ),
            Self::PackumentSynthesis {
                package_name,
                upstream_availability,
                reason,
            } => PackageHostRefusalDetailNarrowing::PreEffect(
                PreEffectPackageHostRefusalDetail::PackumentSynthesis {
                    package_name,
                    upstream_availability,
                    reason,
                },
            ),
        }
    }
}
