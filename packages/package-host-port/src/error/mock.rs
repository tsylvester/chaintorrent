//! Reusable `test-support` builders for [`super`] owned structs and [`PackageHostError`] constructors.

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcome, ObservedSettlementOutcomeConstructorParamsOverrides,
    build_observed_settlement_outcome,
};
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;

use crate::declaration::{
    AliasEvidencePolicy, CompetingAssetRootsConstructorParamsOverrides, PackageHostIdentifier,
    PackageHostInputSlot, ValidatedPackageAliasKeyParamsOverrides, build_competing_asset_roots,
    build_package_alias_key,
};

use super::interface::{
    PackageHostDisposition, PackageHostError, PackageHostErrorCause, PackageHostErrorParts,
    PostCustodyMemberErrorParams, PostCustodyPackageHostDisposition, PreEffectMemberErrorParams,
    PreEffectPackageHostDisposition, PreEffectPackageHostRefusalDetail,
    PreEffectRefusalErrorParams, ReplayedFailureErrorParams, SamplePackageHostMemberError,
};

const DEFAULT_MEMBER_ERROR_LABEL: &str = "sample_npm_member_failure";

fn default_pre_effect_refusal_detail() -> PreEffectPackageHostRefusalDetail {
    PreEffectPackageHostRefusalDetail::CompetingAliasRoots {
        alias_key: build_package_alias_key(ValidatedPackageAliasKeyParamsOverrides::default()),
        evidence_policy: AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity,
        competing_roots: build_competing_asset_roots(
            CompetingAssetRootsConstructorParamsOverrides::default(),
        ),
    }
}

/// Optional field overrides for [`build_sample_package_host_member_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SamplePackageHostMemberErrorOverrides {
    /// Optional replacement diagnostic label.
    pub label: Option<String>,
}

/// Builds a valid [`SamplePackageHostMemberError`] instance.
#[must_use]
pub fn build_sample_package_host_member_error(
    overrides: SamplePackageHostMemberErrorOverrides,
) -> SamplePackageHostMemberError {
    SamplePackageHostMemberError {
        label: overrides
            .label
            .unwrap_or_else(|| DEFAULT_MEMBER_ERROR_LABEL.to_owned()),
    }
}

/// Optional field overrides for [`build_pre_effect_member_error_params`] and [`build_pre_effect_member_package_host_error`].
#[derive(Debug, Default)]
pub struct PreEffectMemberErrorParamsOverrides {
    /// Optional replacement package-host member identifier.
    pub member: Option<PackageHostIdentifier>,
    /// Optional replacement narrowed pre-effect disposition.
    pub disposition: Option<PreEffectPackageHostDisposition>,
    /// Optional replacement opaque member error source.
    pub source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
    /// Optional replacement map of unconsumed move-only single-use inputs.
    pub unconsumed_single_use_inputs: Option<BTreeMap<PackageHostInputSlot, SingleUseWrapper>>,
}

/// Builds valid [`PreEffectMemberErrorParams`].
#[must_use]
pub fn build_pre_effect_member_error_params(
    overrides: PreEffectMemberErrorParamsOverrides,
) -> PreEffectMemberErrorParams {
    PreEffectMemberErrorParams {
        member: overrides.member.unwrap_or(PackageHostIdentifier::Npm),
        disposition: overrides
            .disposition
            .unwrap_or(PreEffectPackageHostDisposition::PreEffectFailure),
        source: overrides.source.unwrap_or_else(|| {
            Box::new(build_sample_package_host_member_error(
                SamplePackageHostMemberErrorOverrides::default(),
            ))
        }),
        unconsumed_single_use_inputs: overrides.unconsumed_single_use_inputs.unwrap_or_default(),
    }
}

/// Builds a valid pre-effect member [`PackageHostError`] via [`PackageHostError::from_pre_effect_member`].
#[must_use]
pub fn build_pre_effect_member_package_host_error(
    overrides: PreEffectMemberErrorParamsOverrides,
) -> PackageHostError {
    PackageHostError::from_pre_effect_member(build_pre_effect_member_error_params(overrides))
}

/// Optional field overrides for [`build_post_custody_member_error_params`] and [`build_post_custody_member_package_host_error`].
#[derive(Debug, Default)]
pub struct PostCustodyMemberErrorParamsOverrides {
    /// Optional replacement package-host member identifier.
    pub member: Option<PackageHostIdentifier>,
    /// Optional replacement narrowed post-custody disposition.
    pub disposition: Option<PostCustodyPackageHostDisposition>,
    /// Optional replacement opaque member error source.
    pub source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
}

/// Builds valid [`PostCustodyMemberErrorParams`].
#[must_use]
pub fn build_post_custody_member_error_params(
    overrides: PostCustodyMemberErrorParamsOverrides,
) -> PostCustodyMemberErrorParams {
    PostCustodyMemberErrorParams {
        member: overrides.member.unwrap_or(PackageHostIdentifier::Npm),
        disposition: overrides
            .disposition
            .unwrap_or(PostCustodyPackageHostDisposition::SettledPostEffect),
        source: overrides.source.unwrap_or_else(|| {
            Box::new(build_sample_package_host_member_error(
                SamplePackageHostMemberErrorOverrides::default(),
            ))
        }),
    }
}

/// Builds a valid post-custody member [`PackageHostError`] via [`PackageHostError::from_post_custody_member`].
#[must_use]
pub fn build_post_custody_member_package_host_error(
    overrides: PostCustodyMemberErrorParamsOverrides,
) -> PackageHostError {
    PackageHostError::from_post_custody_member(build_post_custody_member_error_params(overrides))
}

/// Optional field overrides for [`build_pre_effect_refusal_error_params`] and [`build_package_host_error`].
#[derive(Debug, Default)]
pub struct PreEffectRefusalErrorParamsOverrides {
    /// Optional replacement pre-effect family refusal detail.
    pub detail: Option<PreEffectPackageHostRefusalDetail>,
    /// Optional replacement map of unconsumed move-only single-use inputs.
    pub unconsumed_single_use_inputs: Option<BTreeMap<PackageHostInputSlot, SingleUseWrapper>>,
}

/// Builds valid [`PreEffectRefusalErrorParams`].
#[must_use]
pub fn build_pre_effect_refusal_error_params(
    overrides: PreEffectRefusalErrorParamsOverrides,
) -> PreEffectRefusalErrorParams {
    PreEffectRefusalErrorParams {
        detail: overrides
            .detail
            .unwrap_or_else(default_pre_effect_refusal_detail),
        unconsumed_single_use_inputs: overrides.unconsumed_single_use_inputs.unwrap_or_default(),
    }
}

/// Builds a valid pre-effect refusal [`PackageHostError`] via [`PackageHostError::from_pre_effect_refusal`].
#[must_use]
pub fn build_package_host_error(
    overrides: PreEffectRefusalErrorParamsOverrides,
) -> PackageHostError {
    PackageHostError::from_pre_effect_refusal(build_pre_effect_refusal_error_params(overrides))
}

/// Optional field overrides for [`build_replayed_failure_error_params`] and [`build_replayed_failure_package_host_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReplayedFailureErrorParamsOverrides {
    /// Optional replacement data-only settled failure outcome record.
    pub outcome: Option<ObservedSettlementOutcome>,
}

/// Builds valid [`ReplayedFailureErrorParams`].
#[must_use]
pub fn build_replayed_failure_error_params(
    overrides: ReplayedFailureErrorParamsOverrides,
) -> ReplayedFailureErrorParams {
    ReplayedFailureErrorParams {
        outcome: overrides.outcome.unwrap_or_else(|| {
            build_observed_settlement_outcome(
                ObservedSettlementOutcomeConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Builds a valid replayed-failure [`PackageHostError`] via [`PackageHostError::from_replayed_failure`].
#[must_use]
pub fn build_replayed_failure_package_host_error(
    overrides: ReplayedFailureErrorParamsOverrides,
) -> PackageHostError {
    PackageHostError::from_replayed_failure(build_replayed_failure_error_params(overrides))
}

/// Optional field overrides for [`build_package_host_error_parts`].
#[derive(Debug, Default)]
pub struct PackageHostErrorPartsOverrides {
    /// Optional replacement concrete-independent four-arm failure disposition.
    pub disposition: Option<PackageHostDisposition>,
    /// Optional replacement uniquely owned two-arm error cause.
    pub cause: Option<PackageHostErrorCause>,
    /// Optional replacement map of unconsumed move-only single-use inputs.
    pub unconsumed_single_use_inputs: Option<BTreeMap<PackageHostInputSlot, SingleUseWrapper>>,
}

/// Builds a valid [`PackageHostErrorParts`] decomposition record.
#[must_use]
pub fn build_package_host_error_parts(
    overrides: PackageHostErrorPartsOverrides,
) -> PackageHostErrorParts {
    let cause = overrides.cause.unwrap_or_else(|| {
        PackageHostErrorCause::RefusalDetail(
            default_pre_effect_refusal_detail().into_refusal_detail(),
        )
    });
    let disposition = overrides.disposition.unwrap_or_else(|| match &cause {
        PackageHostErrorCause::MemberSource { .. } => PackageHostDisposition::PreEffectFailure,
        PackageHostErrorCause::RefusalDetail(detail) => detail.disposition(),
    });
    PackageHostErrorParts {
        disposition,
        cause,
        unconsumed_single_use_inputs: overrides.unconsumed_single_use_inputs.unwrap_or_default(),
    }
}
