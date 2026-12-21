//! Infallible constructors, inspection, opaque member-source downcasting, single-use move recovery, and outer / test-configuration equality for [`PackageHostError`], [`PackageHostErrorCause`], and [`PackageHostErrorParts`].

use std::collections::BTreeMap;
use std::error::Error;

use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};

use crate::declaration::{CompetingAssetRoots, PackageHostIdentifier, PackageHostInputSlot};

use super::interface::{
    PackageHostDisposition, PackageHostError, PackageHostErrorCause, PackageHostErrorCauseRef,
    PackageHostErrorConstructorParams, PackageHostErrorParts, PackageHostRefusalDetail,
    PostCustodyMemberErrorParams, PreEffectMemberErrorParams, PreEffectRefusalErrorParams,
    ReplayedFailureErrorParams,
};
use super::interface_error::PackageHostErrorInner;

impl PackageHostError {
    /// Infallibly constructs a pre-effect member [`PackageHostError`] preserving an opaque member source and moving unconsumed single-use inputs into uniquely owned boxed private custody.
    #[must_use]
    pub fn from_pre_effect_member(params: PreEffectMemberErrorParams) -> Self {
        Self {
            inner: Box::new(PackageHostErrorInner {
                disposition: params.disposition.into_disposition(),
                cause: PackageHostErrorCause::MemberSource {
                    member: params.member,
                    source: params.source,
                },
                unconsumed_single_use_inputs: params.unconsumed_single_use_inputs,
            }),
        }
    }

    /// Infallibly constructs a post-custody member [`PackageHostError`] preserving an opaque member source and sealing zero single-use inputs inside uniquely owned boxed private storage.
    #[must_use]
    pub fn from_post_custody_member(params: PostCustodyMemberErrorParams) -> Self {
        Self {
            inner: Box::new(PackageHostErrorInner {
                disposition: params.disposition.into_disposition(),
                cause: PackageHostErrorCause::MemberSource {
                    member: params.member,
                    source: params.source,
                },
                unconsumed_single_use_inputs: BTreeMap::new(),
            }),
        }
    }

    /// Infallibly constructs a pre-effect refusal [`PackageHostError`] deriving its disposition from `params.detail` and moving unconsumed single-use inputs into uniquely owned boxed private custody.
    #[must_use]
    pub fn from_pre_effect_refusal(params: PreEffectRefusalErrorParams) -> Self {
        let disposition = params.detail.pre_effect_disposition().into_disposition();
        Self {
            inner: Box::new(PackageHostErrorInner {
                disposition,
                cause: PackageHostErrorCause::RefusalDetail(params.detail.into_refusal_detail()),
                unconsumed_single_use_inputs: params.unconsumed_single_use_inputs,
            }),
        }
    }

    /// Infallibly constructs a settled replayed-failure [`PackageHostError`] carrying `params.outcome` and zero single-use inputs inside uniquely owned boxed private storage.
    #[must_use]
    pub fn from_replayed_failure(params: ReplayedFailureErrorParams) -> Self {
        Self {
            inner: Box::new(PackageHostErrorInner {
                disposition: PackageHostDisposition::SettledPostEffectFailure,
                cause: PackageHostErrorCause::RefusalDetail(
                    PackageHostRefusalDetail::ReplayedFailure {
                        outcome: params.outcome,
                    },
                ),
                unconsumed_single_use_inputs: BTreeMap::new(),
            }),
        }
    }

    /// Infallibly constructs a [`PackageHostError`] from the closed [`PackageHostErrorConstructorParams`] sum.
    #[must_use]
    pub fn new(params: PackageHostErrorConstructorParams) -> Self {
        match params {
            PackageHostErrorConstructorParams::PreEffectMember(inner) => {
                Self::from_pre_effect_member(inner)
            }
            PackageHostErrorConstructorParams::PostCustodyMember(inner) => {
                Self::from_post_custody_member(inner)
            }
            PackageHostErrorConstructorParams::PreEffectRefusal(inner) => {
                Self::from_pre_effect_refusal(inner)
            }
            PackageHostErrorConstructorParams::ReplayedFailure(inner) => {
                Self::from_replayed_failure(inner)
            }
        }
    }

    /// Returns the concrete-independent four-arm failure disposition.
    #[must_use]
    pub const fn disposition(&self) -> PackageHostDisposition {
        self.inner.disposition
    }

    /// Borrows the two-arm [`PackageHostErrorCauseRef`] view over this error's cause.
    #[must_use]
    pub fn cause(&self) -> PackageHostErrorCauseRef<'_> {
        match &self.inner.cause {
            PackageHostErrorCause::MemberSource { member, source } => {
                PackageHostErrorCauseRef::MemberSource {
                    member: *member,
                    source: source.as_ref(),
                }
            }
            PackageHostErrorCause::RefusalDetail(detail) => {
                PackageHostErrorCauseRef::RefusalDetail(detail)
            }
        }
    }

    /// Returns `Some(member)` when this error carries an opaque member source, or `None` on family refusal details.
    #[must_use]
    pub const fn member_identifier(&self) -> Option<PackageHostIdentifier> {
        match &self.inner.cause {
            PackageHostErrorCause::MemberSource { member, .. } => Some(*member),
            PackageHostErrorCause::RefusalDetail(_) => None,
        }
    }

    /// Borrows `Some(&PackageHostRefusalDetail)` on family refusal details, or `None` on opaque member sources.
    #[must_use]
    pub const fn refusal_detail(&self) -> Option<&PackageHostRefusalDetail> {
        match &self.inner.cause {
            PackageHostErrorCause::MemberSource { .. } => None,
            PackageHostErrorCause::RefusalDetail(detail) => Some(detail),
        }
    }

    /// Borrows `Some(&CompetingAssetRoots)` on `PR-02` `CompetingAliasRoots` refusals, or `None` on all other causes.
    #[must_use]
    pub const fn competing_roots(&self) -> Option<&CompetingAssetRoots> {
        match &self.inner.cause {
            PackageHostErrorCause::MemberSource { .. } => None,
            PackageHostErrorCause::RefusalDetail(detail) => match detail {
                PackageHostRefusalDetail::CompetingAliasRoots {
                    competing_roots, ..
                } => Some(competing_roots),
                PackageHostRefusalDetail::ReceiptFormRefusal { .. }
                | PackageHostRefusalDetail::UnselectedIdentifier { .. }
                | PackageHostRefusalDetail::ReplayedFailure { .. }
                | PackageHostRefusalDetail::LiveLeaseConflict
                | PackageHostRefusalDetail::KeyPayloadMismatch
                | PackageHostRefusalDetail::AlreadyClaimedSingleUseOutput
                | PackageHostRefusalDetail::Declaration(_)
                | PackageHostRefusalDetail::PreParseRequestSizeBounds { .. }
                | PackageHostRefusalDetail::LeastAuthorityViolation { .. }
                | PackageHostRefusalDetail::UnsupportedCommitmentOrDeploymentForm { .. }
                | PackageHostRefusalDetail::UnregisteredPackageAlias { .. }
                | PackageHostRefusalDetail::VerifiedTarballRootMismatch { .. }
                | PackageHostRefusalDetail::PackumentSynthesis { .. } => None,
            },
        }
    }

    /// Downcasts an opaque `MemberSource` by shared reference to concrete member error type `E`, returning `None` on type mismatch or `RefusalDetail`.
    #[must_use]
    pub fn downcast_member_source<E: Error + 'static>(&self) -> Option<&E> {
        match &self.inner.cause {
            PackageHostErrorCause::MemberSource { source, .. } => source.downcast_ref::<E>(),
            PackageHostErrorCause::RefusalDetail(_) => None,
        }
    }

    /// Returns `true` when at least one unconsumed [`SingleUseWrapper`] input is held in private custody.
    #[must_use]
    pub fn has_unconsumed_single_use_inputs(&self) -> bool {
        !self.inner.unconsumed_single_use_inputs.is_empty()
    }

    /// Projects non-secret [`SingleUseFormDescriptor`] metadata for every custodied single-use input slot in deterministic `BTreeMap` order without reading payload bytes.
    #[must_use]
    pub fn unconsumed_single_use_forms(
        &self,
    ) -> BTreeMap<PackageHostInputSlot, SingleUseFormDescriptor> {
        self.inner
            .unconsumed_single_use_inputs
            .iter()
            .map(|(&slot, wrapper)| (slot, wrapper.form_descriptor()))
            .collect()
    }

    /// Consumes `self` and moves all unconsumed [`SingleUseWrapper`] inputs out by value intact.
    #[must_use]
    pub fn into_unconsumed_single_use_inputs(
        self,
    ) -> BTreeMap<PackageHostInputSlot, SingleUseWrapper> {
        let inner = *self.inner;
        inner.unconsumed_single_use_inputs
    }

    /// Consumes `self` and decomposes it into owned [`PackageHostErrorParts`] without cloning or dropping single-use wrappers.
    #[must_use]
    pub fn into_parts(self) -> PackageHostErrorParts {
        let inner = *self.inner;
        PackageHostErrorParts {
            disposition: inner.disposition,
            cause: inner.cause,
            unconsumed_single_use_inputs: inner.unconsumed_single_use_inputs,
        }
    }
}

impl PartialEq for PackageHostErrorCause {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::MemberSource { member: lhs, .. }, Self::MemberSource { member: rhs, .. }) => {
                lhs == rhs
            }
            (Self::RefusalDetail(lhs), Self::RefusalDetail(rhs)) => lhs == rhs,
            (Self::MemberSource { .. }, Self::RefusalDetail(_))
            | (Self::RefusalDetail(_), Self::MemberSource { .. }) => false,
        }
    }
}

impl Eq for PackageHostErrorCause {}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for PackageHostError {
    fn eq(&self, other: &Self) -> bool {
        let lhs = &*self.inner;
        let rhs = &*other.inner;
        lhs.disposition == rhs.disposition
            && lhs.cause == rhs.cause
            && lhs.unconsumed_single_use_inputs == rhs.unconsumed_single_use_inputs
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for PackageHostError {}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for PackageHostErrorParts {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && self.cause == other.cause
            && self.unconsumed_single_use_inputs == other.unconsumed_single_use_inputs
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for PackageHostErrorParts {}
