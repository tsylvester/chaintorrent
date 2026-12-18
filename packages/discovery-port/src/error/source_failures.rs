//! Single-source [`DiscoverySourceFailure`] and validated non-empty exhausted-source [`NonEmptyDiscoverySourceFailures`] constructors, downcasting, outer equality, `Display`, and `std::error::Error` implementations.

use std::collections::BTreeSet;
use std::collections::btree_map::Entry;
use std::error::Error;
use std::fmt::{Display, Formatter};

use crate::declaration::DiscoveryIdentifier;

use super::interface::{
    DiscoveryAggregationFailurePolicy, DiscoveryDisposition, DiscoveryError,
    DiscoveryErrorCauseKind, DiscoveryErrorRepr, DiscoveryMemberRefusalErrorParams,
    DiscoveryMemberSourceErrorParams, DiscoveryRefusalDetail, DiscoverySourceAggregationError,
    DiscoverySourceFailure, DiscoverySourceFailureCause, DiscoverySourceFailureMap,
    InternalSingleSourceAdmissionReturn, NonEmptyDiscoverySourceFailures,
    NonEmptyDiscoverySourceFailuresConstructorParams, NonEmptyDiscoverySourceFailuresTryNewReturn,
    ValidatedDiscoverySourceFailuresParams,
};

impl DiscoverySourceFailure {
    /// Constructs a single-source discovery failure carrying a uniquely owned opaque member error (`SW-02`).
    #[must_use]
    pub fn from_member_source(params: DiscoveryMemberSourceErrorParams) -> Self {
        Self {
            disposition: params.disposition,
            member: params.member,
            cause: DiscoverySourceFailureCause::OpaqueMemberSource(params.source),
        }
    }

    /// Constructs a single-source discovery failure carrying a closed family-level [`DiscoveryRefusalDetail`].
    #[must_use]
    pub fn from_refusal_detail(params: DiscoveryMemberRefusalErrorParams) -> Self {
        Self {
            disposition: params.disposition,
            member: params.member,
            cause: DiscoverySourceFailureCause::FamilyRefusalDetail(params.detail),
        }
    }

    /// Returns the attributed [`DiscoveryIdentifier`].
    #[must_use]
    pub const fn member(&self) -> DiscoveryIdentifier {
        self.member
    }

    /// Returns this source failure's [`DiscoveryDisposition`].
    #[must_use]
    pub const fn disposition(&self) -> DiscoveryDisposition {
        self.disposition
    }

    /// Projects this source failure's [`DiscoveryAggregationFailurePolicy`].
    #[must_use]
    pub const fn aggregation_policy(&self) -> DiscoveryAggregationFailurePolicy {
        self.disposition.aggregation_policy()
    }

    /// Classifies whether this source failure holds an `OpaqueMemberSource` or a `FamilyRefusalDetail`.
    #[must_use]
    pub const fn cause_kind(&self) -> DiscoveryErrorCauseKind {
        match &self.cause {
            DiscoverySourceFailureCause::OpaqueMemberSource(_) => {
                DiscoveryErrorCauseKind::OpaqueMemberSource
            }
            DiscoverySourceFailureCause::FamilyRefusalDetail(_) => {
                DiscoveryErrorCauseKind::FamilyRefusalDetail
            }
        }
    }

    /// Borrows the carried [`DiscoveryRefusalDetail`] when `self.cause_kind()` is `FamilyRefusalDetail`.
    #[must_use]
    pub const fn refusal_detail(&self) -> Option<&DiscoveryRefusalDetail> {
        match &self.cause {
            DiscoverySourceFailureCause::OpaqueMemberSource(_) => None,
            DiscoverySourceFailureCause::FamilyRefusalDetail(detail) => Some(detail),
        }
    }

    /// Downcasts the uniquely owned opaque member source to `&E` when present and of runtime type `E`.
    #[must_use]
    pub fn downcast_member_source<E: Error + 'static>(&self) -> Option<&E> {
        match &self.cause {
            DiscoverySourceFailureCause::OpaqueMemberSource(source) => source.downcast_ref::<E>(),
            DiscoverySourceFailureCause::FamilyRefusalDetail(_) => None,
        }
    }
}

impl PartialEq for DiscoverySourceFailure {
    fn eq(&self, other: &Self) -> bool {
        if self.member != other.member || self.disposition != other.disposition {
            return false;
        }
        match (&self.cause, &other.cause) {
            (
                DiscoverySourceFailureCause::OpaqueMemberSource(_),
                DiscoverySourceFailureCause::OpaqueMemberSource(_),
            ) => true,
            (
                DiscoverySourceFailureCause::FamilyRefusalDetail(left),
                DiscoverySourceFailureCause::FamilyRefusalDetail(right),
            ) => left == right,
            (
                DiscoverySourceFailureCause::OpaqueMemberSource(_),
                DiscoverySourceFailureCause::FamilyRefusalDetail(_),
            )
            | (
                DiscoverySourceFailureCause::FamilyRefusalDetail(_),
                DiscoverySourceFailureCause::OpaqueMemberSource(_),
            ) => false,
        }
    }
}

impl Eq for DiscoverySourceFailure {}

impl Display for DiscoverySourceFailure {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match &self.cause {
            DiscoverySourceFailureCause::OpaqueMemberSource(_) => write!(
                f,
                "discovery source {} failed with disposition {} ({})",
                self.member.name(),
                self.disposition.name(),
                self.cause_kind().name()
            ),
            DiscoverySourceFailureCause::FamilyRefusalDetail(detail) => write!(
                f,
                "discovery source {} failed with disposition {} ({}): {detail}",
                self.member.name(),
                self.disposition.name(),
                self.cause_kind().name()
            ),
        }
    }
}

impl Error for DiscoverySourceFailure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.cause {
            DiscoverySourceFailureCause::OpaqueMemberSource(source) => Some(source.as_ref()),
            DiscoverySourceFailureCause::FamilyRefusalDetail(detail) => detail.inner_error_source(),
        }
    }
}

fn admit_single_source_entry(
    expected_member: DiscoveryIdentifier,
    err: DiscoveryError,
) -> InternalSingleSourceAdmissionReturn {
    match *err.repr {
        DiscoveryErrorRepr::ExhaustedNonAuthoritativeSources(_) => {
            Err(DiscoverySourceAggregationError::NestedExhaustedSources {
                member: expected_member,
            })
        }
        DiscoveryErrorRepr::OpaqueMemberSource(failure) => {
            if failure.member != expected_member {
                return Err(DiscoverySourceAggregationError::MemberKeyMismatch {
                    expected_member,
                    actual_member: failure.member,
                });
            }
            Ok(failure)
        }
        DiscoveryErrorRepr::FamilyRefusalDetail {
            disposition,
            member,
            detail,
        } => {
            if let Some(actual_member) = member
                && actual_member != expected_member
            {
                return Err(DiscoverySourceAggregationError::MemberKeyMismatch {
                    expected_member,
                    actual_member,
                });
            }
            Ok(DiscoverySourceFailure::from_refusal_detail(
                DiscoveryMemberRefusalErrorParams {
                    disposition,
                    member: expected_member,
                    detail,
                },
            ))
        }
    }
}

impl NonEmptyDiscoverySourceFailures {
    /// Validates non-empty single-source entries, enforces member-key consistency, and synthesizes `Ord::max` [`DiscoveryDisposition`].
    pub fn try_new(
        params: NonEmptyDiscoverySourceFailuresConstructorParams,
    ) -> NonEmptyDiscoverySourceFailuresTryNewReturn {
        let mut iter = params.failures.into_iter();
        let Some((first_member, first_err)) = iter.next() else {
            return Err(DiscoverySourceAggregationError::EmptySourceFailures);
        };
        let first_failure = admit_single_source_entry(first_member, first_err)?;
        let mut synthesized_disposition = first_failure.disposition();
        let minimum_member = first_member;
        let mut failures = DiscoverySourceFailureMap::new();
        failures.insert(first_member, first_failure);

        for (map_key, err) in iter {
            let failure = admit_single_source_entry(map_key, err)?;
            synthesized_disposition = Ord::max(synthesized_disposition, failure.disposition());
            failures.insert(map_key, failure);
        }

        Ok(Self {
            synthesized_disposition,
            minimum_member,
            failures,
        })
    }

    /// Constructs [`NonEmptyDiscoverySourceFailures`] infallibly from a primary [`DiscoverySourceFailure`] and optional additional failures, retaining first-occurrence attribution per [`DiscoveryIdentifier`] and synthesizing `Ord::max` [`DiscoveryDisposition`].
    #[must_use]
    pub fn from_source_failures(params: ValidatedDiscoverySourceFailuresParams) -> Self {
        let primary_member = params.primary.member();
        let mut synthesized_disposition = params.primary.disposition();
        let mut minimum_member = primary_member;
        let mut failures = DiscoverySourceFailureMap::new();
        failures.insert(primary_member, params.primary);

        for failure in params.additional {
            let member = failure.member();
            if let Entry::Vacant(vacant) = failures.entry(member) {
                synthesized_disposition = Ord::max(synthesized_disposition, failure.disposition());
                minimum_member = Ord::min(minimum_member, member);
                vacant.insert(failure);
            }
        }

        Self {
            synthesized_disposition,
            minimum_member,
            failures,
        }
    }

    /// Returns the `Ord::max` [`DiscoveryDisposition`] synthesized across all failing configured sources.
    #[must_use]
    pub const fn disposition(&self) -> DiscoveryDisposition {
        self.synthesized_disposition
    }

    /// Projects the stage [`DiscoveryAggregationFailurePolicy`] from `self.disposition()`.
    #[must_use]
    pub const fn aggregation_policy(&self) -> DiscoveryAggregationFailurePolicy {
        self.synthesized_disposition.aggregation_policy()
    }

    /// Returns the number of failing configured sources (`1..=MAX_CONFIGURED_DISCOVERY_SOURCES`).
    #[must_use]
    pub fn failure_count(&self) -> usize {
        self.failures.len()
    }

    /// Borrows the ordered per-source failure map in place.
    #[must_use]
    pub const fn failures(&self) -> &DiscoverySourceFailureMap {
        &self.failures
    }

    /// Returns the ordered [`BTreeSet`] of failing [`DiscoveryIdentifier`] keys.
    #[must_use]
    pub fn failed_members(&self) -> BTreeSet<DiscoveryIdentifier> {
        self.failures.keys().copied().collect()
    }

    /// Looks up the [`DiscoverySourceFailure`] recorded for `member`, if present.
    #[must_use]
    pub fn get(&self, member: DiscoveryIdentifier) -> Option<&DiscoverySourceFailure> {
        self.failures.get(&member)
    }

    /// Borrows the guaranteed `Ord`-minimum [`DiscoveryIdentifier`]'s [`DiscoverySourceFailure`].
    #[must_use]
    pub fn minimum_ordered_failure(&self) -> &DiscoverySourceFailure {
        &self.failures[&self.minimum_member]
    }

    /// Downcasts `member`'s opaque member source to `&E` when `member` is present and holds runtime type `E`.
    #[must_use]
    pub fn downcast_member_source<E: Error + 'static>(
        &self,
        member: DiscoveryIdentifier,
    ) -> Option<&E> {
        self.failures
            .get(&member)
            .and_then(DiscoverySourceFailure::downcast_member_source::<E>)
    }
}

impl PartialEq for NonEmptyDiscoverySourceFailures {
    fn eq(&self, other: &Self) -> bool {
        self.synthesized_disposition == other.synthesized_disposition
            && self.failures == other.failures
    }
}

impl Eq for NonEmptyDiscoverySourceFailures {}

impl Display for NonEmptyDiscoverySourceFailures {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "all configured discovery sources failed (synthesized disposition {}): [",
            self.synthesized_disposition.name()
        )?;
        let mut is_first = true;
        for (member, failure) in &self.failures {
            if !is_first {
                write!(f, ", ")?;
            }
            is_first = false;
            write!(f, "{}: {failure}", member.name())?;
        }
        write!(f, "]")
    }
}
