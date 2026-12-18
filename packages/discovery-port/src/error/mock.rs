//! Reusable `test-support` sample opaque member error, `<Type>Overrides`, and `build_<type>` builders for [`super`] owned structs and parameter structs.

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::{Display, Formatter};

use crate::declaration::DiscoveryIdentifier;

use super::interface::{
    DiscoveryCandidateSourceFailureMap, DiscoveryDisposition, DiscoveryError,
    DiscoveryExhaustedSourcesErrorParams, DiscoveryMemberRefusalErrorParams,
    DiscoveryMemberSourceErrorParams, DiscoveryRefusalDetail, DiscoveryRefusalDetailErrorParams,
    DiscoverySourceFailure, NonEmptyDiscoverySourceFailures,
    NonEmptyDiscoverySourceFailuresConstructorParams, OpaqueDiscoveryMemberSource,
    ValidatedDiscoverySourceFailuresParams,
};

/// Concrete thread-safe sample member error (`Send + Sync + 'static`) proving opaque member-source downcasting across [`super`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SampleOpaqueDiscoveryMemberError {
    /// Emitting discovery member identifier.
    pub member: DiscoveryIdentifier,
    /// Deterministic non-secret diagnostic sequence counter.
    pub sequence: u32,
}

impl Display for SampleOpaqueDiscoveryMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "sample discovery member error from {} (sequence {})",
            self.member.name(),
            self.sequence
        )
    }
}

impl Error for SampleOpaqueDiscoveryMemberError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

/// Optional field overrides for [`build_sample_opaque_discovery_member_error`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SampleOpaqueDiscoveryMemberErrorOverrides {
    /// Optional override for [`SampleOpaqueDiscoveryMemberError::member`].
    pub member: Option<DiscoveryIdentifier>,
    /// Optional override for [`SampleOpaqueDiscoveryMemberError::sequence`].
    pub sequence: Option<u32>,
}

/// Builds a valid [`SampleOpaqueDiscoveryMemberError`] defaulting to `(DiscoveryIdentifier::Dht, 1)`.
#[must_use]
pub fn build_sample_opaque_discovery_member_error(
    overrides: SampleOpaqueDiscoveryMemberErrorOverrides,
) -> SampleOpaqueDiscoveryMemberError {
    SampleOpaqueDiscoveryMemberError {
        member: overrides.member.unwrap_or(DiscoveryIdentifier::Dht),
        sequence: overrides.sequence.unwrap_or(1_u32),
    }
}

/// Optional field overrides for [`build_discovery_member_source_error_params`].
#[derive(Debug, Default)]
pub struct DiscoveryMemberSourceErrorParamsOverrides {
    /// Optional override for [`DiscoveryMemberSourceErrorParams::disposition`].
    pub disposition: Option<DiscoveryDisposition>,
    /// Optional override for [`DiscoveryMemberSourceErrorParams::member`].
    pub member: Option<DiscoveryIdentifier>,
    /// Optional override for [`DiscoveryMemberSourceErrorParams::source`].
    pub source: Option<OpaqueDiscoveryMemberSource>,
}

/// Builds valid [`DiscoveryMemberSourceErrorParams`] carrying a boxed [`SampleOpaqueDiscoveryMemberError`].
#[must_use]
pub fn build_discovery_member_source_error_params(
    overrides: DiscoveryMemberSourceErrorParamsOverrides,
) -> DiscoveryMemberSourceErrorParams {
    let member = overrides.member.unwrap_or(DiscoveryIdentifier::Dht);
    DiscoveryMemberSourceErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(DiscoveryDisposition::PreEffectFailure),
        member,
        source: overrides.source.unwrap_or_else(|| {
            Box::new(build_sample_opaque_discovery_member_error(
                SampleOpaqueDiscoveryMemberErrorOverrides {
                    member: Some(member),
                    sequence: None,
                },
            ))
        }),
    }
}

/// Optional field overrides for [`build_discovery_member_refusal_error_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiscoveryMemberRefusalErrorParamsOverrides {
    /// Optional override for [`DiscoveryMemberRefusalErrorParams::disposition`].
    pub disposition: Option<DiscoveryDisposition>,
    /// Optional override for [`DiscoveryMemberRefusalErrorParams::member`].
    pub member: Option<DiscoveryIdentifier>,
    /// Optional override for [`DiscoveryMemberRefusalErrorParams::detail`].
    pub detail: Option<DiscoveryRefusalDetail>,
}

/// Builds valid [`DiscoveryMemberRefusalErrorParams`] defaulting to `ValueRefusal` and `UnselectedIdentifier`.
#[must_use]
pub fn build_discovery_member_refusal_error_params(
    overrides: DiscoveryMemberRefusalErrorParamsOverrides,
) -> DiscoveryMemberRefusalErrorParams {
    let member = overrides.member.unwrap_or(DiscoveryIdentifier::Dht);
    DiscoveryMemberRefusalErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(DiscoveryDisposition::ValueRefusal),
        member,
        detail: overrides
            .detail
            .unwrap_or(DiscoveryRefusalDetail::UnselectedIdentifier { identifier: member }),
    }
}

/// Optional field overrides for [`build_discovery_refusal_detail_error_params`] and [`build_refusal_discovery_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiscoveryRefusalDetailErrorParamsOverrides {
    /// Optional override for [`DiscoveryRefusalDetailErrorParams::disposition`].
    pub disposition: Option<DiscoveryDisposition>,
    /// Optional override for [`DiscoveryRefusalDetailErrorParams::member`].
    pub member: Option<Option<DiscoveryIdentifier>>,
    /// Optional override for [`DiscoveryRefusalDetailErrorParams::detail`].
    pub detail: Option<DiscoveryRefusalDetail>,
}

/// Builds valid [`DiscoveryRefusalDetailErrorParams`] defaulting to stage-level `ValueRefusal` (`member: None`).
#[must_use]
pub fn build_discovery_refusal_detail_error_params(
    overrides: DiscoveryRefusalDetailErrorParamsOverrides,
) -> DiscoveryRefusalDetailErrorParams {
    let member = overrides.member.unwrap_or(None);
    let default_identifier = member.unwrap_or(DiscoveryIdentifier::Dht);
    DiscoveryRefusalDetailErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(DiscoveryDisposition::ValueRefusal),
        member,
        detail: overrides
            .detail
            .unwrap_or(DiscoveryRefusalDetail::UnselectedIdentifier {
                identifier: default_identifier,
            }),
    }
}

/// Optional field overrides for [`build_discovery_exhausted_sources_error_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct DiscoveryExhaustedSourcesErrorParamsOverrides {
    /// Optional override for [`DiscoveryExhaustedSourcesErrorParams::exhausted`].
    pub exhausted: Option<NonEmptyDiscoverySourceFailures>,
}

/// Builds valid [`DiscoveryExhaustedSourcesErrorParams`] defaulting `exhausted` via [`build_non_empty_discovery_source_failures`].
#[must_use]
pub fn build_discovery_exhausted_sources_error_params(
    overrides: DiscoveryExhaustedSourcesErrorParamsOverrides,
) -> DiscoveryExhaustedSourcesErrorParams {
    DiscoveryExhaustedSourcesErrorParams {
        exhausted: overrides.exhausted.unwrap_or_else(|| {
            build_non_empty_discovery_source_failures(
                NonEmptyDiscoverySourceFailuresOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_discovery_source_failure`].
#[derive(Debug, Default)]
pub struct DiscoverySourceFailureOverrides {
    /// Optional override for failure [`DiscoveryDisposition`].
    pub disposition: Option<DiscoveryDisposition>,
    /// Optional override for emitting [`DiscoveryIdentifier`].
    pub member: Option<DiscoveryIdentifier>,
    /// Optional override for opaque member source (`OpaqueMemberSource` arm).
    pub source: Option<OpaqueDiscoveryMemberSource>,
    /// Optional family refusal detail selecting the `FamilyRefusalDetail` arm when `Some`.
    pub refusal_detail: Option<DiscoveryRefusalDetail>,
}

/// Builds a valid [`DiscoverySourceFailure`], defaulting to [`DiscoverySourceFailure::from_member_source`] unless `refusal_detail` is `Some`.
#[must_use]
pub fn build_discovery_source_failure(
    overrides: DiscoverySourceFailureOverrides,
) -> DiscoverySourceFailure {
    if let Some(detail) = overrides.refusal_detail {
        DiscoverySourceFailure::from_refusal_detail(build_discovery_member_refusal_error_params(
            DiscoveryMemberRefusalErrorParamsOverrides {
                disposition: overrides.disposition,
                member: overrides.member,
                detail: Some(detail),
            },
        ))
    } else {
        DiscoverySourceFailure::from_member_source(build_discovery_member_source_error_params(
            DiscoveryMemberSourceErrorParamsOverrides {
                disposition: overrides.disposition,
                member: overrides.member,
                source: overrides.source,
            },
        ))
    }
}

/// Optional field overrides for [`build_non_empty_discovery_source_failures_constructor_params`].
#[derive(Debug, Default)]
pub struct NonEmptyDiscoverySourceFailuresConstructorParamsOverrides {
    /// Optional override for [`NonEmptyDiscoverySourceFailuresConstructorParams::failures`].
    pub failures: Option<DiscoveryCandidateSourceFailureMap>,
}

/// Builds valid [`NonEmptyDiscoverySourceFailuresConstructorParams`] defaulting to two non-authoritative source failures (`Dht`, `Tracker`).
#[must_use]
pub fn build_non_empty_discovery_source_failures_constructor_params(
    overrides: NonEmptyDiscoverySourceFailuresConstructorParamsOverrides,
) -> NonEmptyDiscoverySourceFailuresConstructorParams {
    NonEmptyDiscoverySourceFailuresConstructorParams {
        failures: overrides.failures.unwrap_or_else(|| {
            BTreeMap::from([
                (
                    DiscoveryIdentifier::Dht,
                    build_discovery_error(DiscoveryErrorOverrides {
                        disposition: Some(DiscoveryDisposition::ValueRefusal),
                        member: Some(DiscoveryIdentifier::Dht),
                        source: None,
                    }),
                ),
                (
                    DiscoveryIdentifier::Tracker,
                    build_discovery_error(DiscoveryErrorOverrides {
                        disposition: Some(DiscoveryDisposition::PreEffectFailure),
                        member: Some(DiscoveryIdentifier::Tracker),
                        source: None,
                    }),
                ),
            ])
        }),
    }
}

/// Optional field overrides for [`build_validated_discovery_source_failures_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ValidatedDiscoverySourceFailuresParamsOverrides {
    /// Optional override for [`ValidatedDiscoverySourceFailuresParams::primary`].
    pub primary: Option<DiscoverySourceFailure>,
    /// Optional override for [`ValidatedDiscoverySourceFailuresParams::additional`].
    pub additional: Option<Vec<DiscoverySourceFailure>>,
}

/// Builds valid [`ValidatedDiscoverySourceFailuresParams`] defaulting to primary `Dht` (`ValueRefusal`) and additional `[Tracker]` (`PreEffectFailure`).
#[must_use]
pub fn build_validated_discovery_source_failures_params(
    overrides: ValidatedDiscoverySourceFailuresParamsOverrides,
) -> ValidatedDiscoverySourceFailuresParams {
    ValidatedDiscoverySourceFailuresParams {
        primary: overrides.primary.unwrap_or_else(|| {
            build_discovery_source_failure(DiscoverySourceFailureOverrides {
                disposition: Some(DiscoveryDisposition::ValueRefusal),
                member: Some(DiscoveryIdentifier::Dht),
                ..Default::default()
            })
        }),
        additional: overrides.additional.unwrap_or_else(|| {
            vec![build_discovery_source_failure(
                DiscoverySourceFailureOverrides {
                    disposition: Some(DiscoveryDisposition::PreEffectFailure),
                    member: Some(DiscoveryIdentifier::Tracker),
                    ..Default::default()
                },
            )]
        }),
    }
}

/// Optional field overrides for [`build_non_empty_discovery_source_failures`] and [`build_exhausted_discovery_error`].
#[derive(Debug, Default)]
pub struct NonEmptyDiscoverySourceFailuresOverrides {
    /// Optional override for candidate per-member failure entries.
    pub failures: Option<DiscoveryCandidateSourceFailureMap>,
}

/// Builds a valid [`NonEmptyDiscoverySourceFailures`] via [`NonEmptyDiscoverySourceFailures::try_new`].
#[must_use]
pub fn build_non_empty_discovery_source_failures(
    overrides: NonEmptyDiscoverySourceFailuresOverrides,
) -> NonEmptyDiscoverySourceFailures {
    NonEmptyDiscoverySourceFailures::try_new(
        build_non_empty_discovery_source_failures_constructor_params(
            NonEmptyDiscoverySourceFailuresConstructorParamsOverrides {
                failures: overrides.failures,
            },
        ),
    )
    .expect("built NonEmptyDiscoverySourceFailuresConstructorParams satisfy non-empty single-source invariants")
}

/// Optional field overrides for [`build_discovery_error`].
#[derive(Debug, Default)]
pub struct DiscoveryErrorOverrides {
    /// Optional override for [`DiscoveryDisposition`].
    pub disposition: Option<DiscoveryDisposition>,
    /// Optional override for emitting [`DiscoveryIdentifier`].
    pub member: Option<DiscoveryIdentifier>,
    /// Optional override for opaque member source.
    pub source: Option<OpaqueDiscoveryMemberSource>,
}

/// Builds a valid opaque-member-source [`DiscoveryError`] via [`DiscoveryError::from_member_source`].
#[must_use]
pub fn build_discovery_error(overrides: DiscoveryErrorOverrides) -> DiscoveryError {
    DiscoveryError::from_member_source(build_discovery_member_source_error_params(
        DiscoveryMemberSourceErrorParamsOverrides {
            disposition: overrides.disposition,
            member: overrides.member,
            source: overrides.source,
        },
    ))
}

/// Builds a valid family-refusal [`DiscoveryError`] via [`DiscoveryError::from_refusal_detail`].
#[must_use]
pub fn build_refusal_discovery_error(
    overrides: DiscoveryRefusalDetailErrorParamsOverrides,
) -> DiscoveryError {
    DiscoveryError::from_refusal_detail(build_discovery_refusal_detail_error_params(overrides))
}

/// Builds a valid exhausted-sources [`DiscoveryError`] via [`DiscoveryError::from_exhausted_sources`].
#[must_use]
pub fn build_exhausted_discovery_error(
    overrides: NonEmptyDiscoverySourceFailuresOverrides,
) -> DiscoveryError {
    DiscoveryError::from_exhausted_sources(build_discovery_exhausted_sources_error_params(
        DiscoveryExhaustedSourcesErrorParamsOverrides {
            exhausted: Some(build_non_empty_discovery_source_failures(overrides)),
        },
    ))
}
