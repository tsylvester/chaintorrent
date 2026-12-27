//! Infallible constructors, non-consuming inspectors, consuming single-use recovery and `PackageHostError` lifting, and test-gated equality for [`NpmPackageHostError`], [`NpmPackageHostErrorCause`], [`NpmPackageHostErrorParts`], and [`NpmPackageHostErrorRecoverySplit`].

use std::collections::BTreeMap;

use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};
use cas_port::error::CasError;
use hashing_port::error::HashingError;
use package_host_port::declaration::{
    CompetingAssetRoots, PackageHostIdentifier, PackageHostInputSlot,
};
use package_host_port::error::{
    PackageHostAuthorityViolation, PackageHostDisposition, PackageHostDispositionNarrowing,
    PackageHostError, PostCustodyMemberErrorParams, PreEffectMemberErrorParams,
};
use storage_port::error::StorageError;

use crate::declaration::{NPM_PACKAGE_HOST_AUTHORITY_SCOPE, NPM_PACKAGE_HOST_MEMBER_IDENTIFIER};

use super::identifiers::{map_cas_disposition, map_hashing_disposition, map_storage_disposition};
use super::interface::{
    LocalNpmPackageHostErrorParams, MisroutedSingleUseErrorParams, NpmPackageHostError,
    NpmPackageHostErrorCause, NpmPackageHostErrorCauseRef, NpmPackageHostErrorConstructorParams,
    NpmPackageHostErrorInner, NpmPackageHostErrorParts, NpmPackageHostErrorRecoverySplit,
    NpmPackageHostFailureCategory, NpmPackageHostInnerFamily, NpmPackageHostLocalCause,
};

impl NpmPackageHostError {
    /// Infallibly constructs a pointer-sized [`NpmPackageHostError`] from a strictly pre-effect local cause and optional misrouted single-use inputs (`XA-02`, `XA-04@v2`).
    #[must_use]
    pub fn from_local(params: LocalNpmPackageHostErrorParams) -> Self {
        Self {
            inner: Box::new(NpmPackageHostErrorInner {
                cause: NpmPackageHostErrorCause::Local(params.cause),
                misrouted_single_use_inputs: params.misrouted_single_use_inputs,
            }),
        }
    }

    /// Infallibly constructs an `XA-02` least-authority refusal preserving `params.wrapper` unconsumed under `params.slot` without reading raw bytes.
    #[must_use]
    pub fn from_misrouted_single_use(params: MisroutedSingleUseErrorParams) -> Self {
        let single_use_form = params.wrapper.form_descriptor();
        let cause = NpmPackageHostLocalCause::LeastAuthorityViolation {
            scope: NPM_PACKAGE_HOST_AUTHORITY_SCOPE,
            violation: PackageHostAuthorityViolation::SingleUseInputOnReadOnlySlot {
                slot: params.slot,
                single_use_form,
            },
        };
        let mut misrouted_single_use_inputs = BTreeMap::new();
        misrouted_single_use_inputs.insert(params.slot, params.wrapper);
        Self {
            inner: Box::new(NpmPackageHostErrorInner {
                cause: NpmPackageHostErrorCause::Local(cause),
                misrouted_single_use_inputs,
            }),
        }
    }

    /// Infallibly constructs a pointer-sized [`NpmPackageHostError`] preserving an inner [`HashingError`] unchanged with zero misrouted single-use inputs (`XA-04@v2`).
    #[must_use]
    pub fn from_hashing_error(error: HashingError) -> Self {
        Self {
            inner: Box::new(NpmPackageHostErrorInner {
                cause: NpmPackageHostErrorCause::Hashing(error),
                misrouted_single_use_inputs: BTreeMap::new(),
            }),
        }
    }

    /// Infallibly constructs a pointer-sized [`NpmPackageHostError`] preserving an inner [`StorageError`] unchanged with zero misrouted single-use inputs (`XA-04@v2`).
    #[must_use]
    pub fn from_storage_error(error: StorageError) -> Self {
        Self {
            inner: Box::new(NpmPackageHostErrorInner {
                cause: NpmPackageHostErrorCause::Storage(error),
                misrouted_single_use_inputs: BTreeMap::new(),
            }),
        }
    }

    /// Infallibly constructs a pointer-sized [`NpmPackageHostError`] preserving an inner [`CasError`] unchanged with zero misrouted single-use inputs (`XA-04@v2`).
    #[must_use]
    pub fn from_cas_error(error: CasError) -> Self {
        Self {
            inner: Box::new(NpmPackageHostErrorInner {
                cause: NpmPackageHostErrorCause::Cas(error),
                misrouted_single_use_inputs: BTreeMap::new(),
            }),
        }
    }

    /// Infallibly constructs a pointer-sized [`NpmPackageHostError`] from the closed [`NpmPackageHostErrorConstructorParams`] sum.
    #[must_use]
    pub fn new(params: NpmPackageHostErrorConstructorParams) -> Self {
        match params {
            NpmPackageHostErrorConstructorParams::Local(inner) => Self::from_local(inner),
            NpmPackageHostErrorConstructorParams::MisroutedSingleUse(inner) => {
                Self::from_misrouted_single_use(inner)
            }
            NpmPackageHostErrorConstructorParams::Hashing(inner) => Self::from_hashing_error(inner),
            NpmPackageHostErrorConstructorParams::Storage(inner) => Self::from_storage_error(inner),
            NpmPackageHostErrorConstructorParams::Cas(inner) => Self::from_cas_error(inner),
        }
    }

    /// Returns the fixed package-host member identifier (`PackageHostIdentifier::Npm`).
    #[must_use]
    pub const fn member_identifier(&self) -> PackageHostIdentifier {
        NPM_PACKAGE_HOST_MEMBER_IDENTIFIER
    }

    /// Returns the exact concrete-independent [`PackageHostDisposition`] for this error.
    #[must_use]
    pub fn disposition(&self) -> PackageHostDisposition {
        match &self.inner.cause {
            NpmPackageHostErrorCause::Local(local) => {
                local.pre_effect_disposition().into_disposition()
            }
            NpmPackageHostErrorCause::Hashing(err) => map_hashing_disposition(err.disposition()),
            NpmPackageHostErrorCause::Storage(err) => map_storage_disposition(err.disposition()),
            NpmPackageHostErrorCause::Cas(err) => map_cas_disposition(err.disposition()),
        }
    }

    /// Returns the closed [`NpmPackageHostFailureCategory`] for this error.
    #[must_use]
    pub const fn category(&self) -> NpmPackageHostFailureCategory {
        match &self.inner.cause {
            NpmPackageHostErrorCause::Local(local) => local.category(),
            NpmPackageHostErrorCause::Hashing(_) => NpmPackageHostFailureCategory::InnerHashing,
            NpmPackageHostErrorCause::Storage(_) => NpmPackageHostFailureCategory::InnerStorage,
            NpmPackageHostErrorCause::Cas(_) => NpmPackageHostFailureCategory::InnerCas,
        }
    }

    /// Borrows the four-arm [`NpmPackageHostErrorCauseRef`] view over this error's cause.
    #[must_use]
    pub fn cause(&self) -> NpmPackageHostErrorCauseRef<'_> {
        match &self.inner.cause {
            NpmPackageHostErrorCause::Local(local) => NpmPackageHostErrorCauseRef::Local(local),
            NpmPackageHostErrorCause::Hashing(err) => NpmPackageHostErrorCauseRef::Hashing(err),
            NpmPackageHostErrorCause::Storage(err) => NpmPackageHostErrorCauseRef::Storage(err),
            NpmPackageHostErrorCause::Cas(err) => NpmPackageHostErrorCauseRef::Cas(err),
        }
    }

    /// Borrows `Some(&NpmPackageHostLocalCause)` on local causes, or `None` on inner family errors.
    #[must_use]
    pub const fn local_cause(&self) -> Option<&NpmPackageHostLocalCause> {
        match &self.inner.cause {
            NpmPackageHostErrorCause::Local(local) => Some(local),
            NpmPackageHostErrorCause::Hashing(_)
            | NpmPackageHostErrorCause::Storage(_)
            | NpmPackageHostErrorCause::Cas(_) => None,
        }
    }

    /// Returns `Some(NpmPackageHostInnerFamily)` on inner family errors, or `None` on local causes.
    #[must_use]
    pub const fn inner_family(&self) -> Option<NpmPackageHostInnerFamily> {
        match &self.inner.cause {
            NpmPackageHostErrorCause::Local(_) => None,
            NpmPackageHostErrorCause::Hashing(_) => Some(NpmPackageHostInnerFamily::Hashing),
            NpmPackageHostErrorCause::Storage(_) => Some(NpmPackageHostInnerFamily::Storage),
            NpmPackageHostErrorCause::Cas(_) => Some(NpmPackageHostInnerFamily::Cas),
        }
    }

    /// Borrows `Some(&HashingError)` when this error carries an inner hashing error, or `None` otherwise.
    #[must_use]
    pub const fn inner_hashing_error(&self) -> Option<&HashingError> {
        match &self.inner.cause {
            NpmPackageHostErrorCause::Hashing(err) => Some(err),
            NpmPackageHostErrorCause::Local(_)
            | NpmPackageHostErrorCause::Storage(_)
            | NpmPackageHostErrorCause::Cas(_) => None,
        }
    }

    /// Borrows `Some(&StorageError)` when this error carries an inner storage error, or `None` otherwise.
    #[must_use]
    pub const fn inner_storage_error(&self) -> Option<&StorageError> {
        match &self.inner.cause {
            NpmPackageHostErrorCause::Storage(err) => Some(err),
            NpmPackageHostErrorCause::Local(_)
            | NpmPackageHostErrorCause::Hashing(_)
            | NpmPackageHostErrorCause::Cas(_) => None,
        }
    }

    /// Borrows `Some(&CasError)` when this error carries an inner CAS error, or `None` otherwise.
    #[must_use]
    pub const fn inner_cas_error(&self) -> Option<&CasError> {
        match &self.inner.cause {
            NpmPackageHostErrorCause::Cas(err) => Some(err),
            NpmPackageHostErrorCause::Local(_)
            | NpmPackageHostErrorCause::Hashing(_)
            | NpmPackageHostErrorCause::Storage(_) => None,
        }
    }

    /// Borrows `Some(&CompetingAssetRoots)` exclusively on `PR-02` `CompetingAliasRoots` local refusals, or `None` otherwise.
    #[must_use]
    pub const fn competing_roots(&self) -> Option<&CompetingAssetRoots> {
        match &self.inner.cause {
            NpmPackageHostErrorCause::Local(local) => local.competing_roots(),
            NpmPackageHostErrorCause::Hashing(_)
            | NpmPackageHostErrorCause::Storage(_)
            | NpmPackageHostErrorCause::Cas(_) => None,
        }
    }

    /// Returns `true` when at least one misrouted [`SingleUseWrapper`] is held in private custody.
    #[must_use]
    pub fn has_misrouted_single_use_inputs(&self) -> bool {
        !self.inner.misrouted_single_use_inputs.is_empty()
    }

    /// Projects non-secret [`SingleUseFormDescriptor`] metadata for every misrouted single-use input slot in deterministic `BTreeMap` order without reading wrapped payload bytes.
    #[must_use]
    pub fn misrouted_single_use_forms(
        &self,
    ) -> BTreeMap<PackageHostInputSlot, SingleUseFormDescriptor> {
        self.inner
            .misrouted_single_use_inputs
            .iter()
            .map(|(&slot, wrapper)| (slot, wrapper.form_descriptor()))
            .collect()
    }

    /// Consumes `self`, moving `misrouted_single_use_inputs` out intact while preserving `self`'s exact cause inside `split.error` (`XA-02`, `XA-04@v2`).
    #[must_use]
    pub fn into_recovery_split(self) -> NpmPackageHostErrorRecoverySplit {
        let inner = *self.inner;
        NpmPackageHostErrorRecoverySplit {
            error: Self {
                inner: Box::new(NpmPackageHostErrorInner {
                    cause: inner.cause,
                    misrouted_single_use_inputs: BTreeMap::new(),
                }),
            },
            misrouted_single_use_inputs: inner.misrouted_single_use_inputs,
        }
    }

    /// Consumes `self` and moves all misrouted [`SingleUseWrapper`] inputs out by value intact.
    #[must_use]
    pub fn into_misrouted_single_use_inputs(
        self,
    ) -> BTreeMap<PackageHostInputSlot, SingleUseWrapper> {
        let inner = *self.inner;
        inner.misrouted_single_use_inputs
    }

    /// Consumes `self` into its owned [`NpmPackageHostErrorParts`] decomposition without cloning or dropping single-use wrappers.
    #[must_use]
    pub fn into_parts(self) -> NpmPackageHostErrorParts {
        let inner = *self.inner;
        NpmPackageHostErrorParts {
            cause: inner.cause,
            misrouted_single_use_inputs: inner.misrouted_single_use_inputs,
        }
    }

    /// Lifts `self` into [`PackageHostError`] with `PackageHostIdentifier::Npm` attribution, moving any misrouted single-use wrappers on pre-effect dispositions and preserving `split.error` as the opaque downcastable member source (`XA-02`, `XA-04@v2`).
    #[must_use]
    pub fn into_package_host_error(self) -> PackageHostError {
        let narrowing = self.disposition().into_narrowing();
        let split = self.into_recovery_split();
        match narrowing {
            PackageHostDispositionNarrowing::PreEffect(pre_effect) => {
                PackageHostError::from_pre_effect_member(PreEffectMemberErrorParams {
                    member: NPM_PACKAGE_HOST_MEMBER_IDENTIFIER,
                    disposition: pre_effect,
                    source: Box::new(split.error),
                    unconsumed_single_use_inputs: split.misrouted_single_use_inputs,
                })
            }
            PackageHostDispositionNarrowing::PostCustody(post_custody) => {
                PackageHostError::from_post_custody_member(PostCustodyMemberErrorParams {
                    member: NPM_PACKAGE_HOST_MEMBER_IDENTIFIER,
                    disposition: post_custody,
                    source: Box::new(split.error),
                })
            }
        }
    }
}

impl From<HashingError> for NpmPackageHostError {
    fn from(error: HashingError) -> Self {
        Self::from_hashing_error(error)
    }
}

impl From<StorageError> for NpmPackageHostError {
    fn from(error: StorageError) -> Self {
        Self::from_storage_error(error)
    }
}

impl From<CasError> for NpmPackageHostError {
    fn from(error: CasError) -> Self {
        Self::from_cas_error(error)
    }
}

impl From<NpmPackageHostErrorConstructorParams> for NpmPackageHostError {
    fn from(params: NpmPackageHostErrorConstructorParams) -> Self {
        Self::new(params)
    }
}

impl From<NpmPackageHostError> for PackageHostError {
    fn from(error: NpmPackageHostError) -> Self {
        error.into_package_host_error()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for NpmPackageHostErrorCause {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Local(lhs), Self::Local(rhs)) => lhs == rhs,
            (Self::Hashing(lhs), Self::Hashing(rhs)) => lhs == rhs,
            (Self::Storage(lhs), Self::Storage(rhs)) => lhs == rhs,
            (Self::Cas(lhs), Self::Cas(rhs)) => lhs == rhs,
            (Self::Local(_), Self::Hashing(_) | Self::Storage(_) | Self::Cas(_))
            | (Self::Hashing(_), Self::Local(_) | Self::Storage(_) | Self::Cas(_))
            | (Self::Storage(_), Self::Local(_) | Self::Hashing(_) | Self::Cas(_))
            | (Self::Cas(_), Self::Local(_) | Self::Hashing(_) | Self::Storage(_)) => false,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for NpmPackageHostErrorCause {}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for NpmPackageHostError {
    fn eq(&self, other: &Self) -> bool {
        let lhs = &*self.inner;
        let rhs = &*other.inner;
        lhs.cause == rhs.cause && lhs.misrouted_single_use_inputs == rhs.misrouted_single_use_inputs
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for NpmPackageHostError {}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for NpmPackageHostErrorParts {
    fn eq(&self, other: &Self) -> bool {
        self.cause == other.cause
            && self.misrouted_single_use_inputs == other.misrouted_single_use_inputs
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for NpmPackageHostErrorParts {}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for NpmPackageHostErrorRecoverySplit {
    fn eq(&self, other: &Self) -> bool {
        self.error == other.error
            && self.misrouted_single_use_inputs == other.misrouted_single_use_inputs
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for NpmPackageHostErrorRecoverySplit {}
