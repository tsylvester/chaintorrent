//! Owned and borrowed error causes, infallible constructor-params records, consuming decomposition record, move-only thread-safe [`PackageHostError`], and `test-support` sample member error for [`super`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::ObservedSettlementOutcome;
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;

use crate::declaration::{PackageHostIdentifier, PackageHostInputSlot};

use super::interface_identifiers::{
    PackageHostDisposition, PostCustodyPackageHostDisposition, PreEffectPackageHostDisposition,
};
use super::interface_refusal::{PackageHostRefusalDetail, PreEffectPackageHostRefusalDetail};

/// Uniquely owned move-only two-arm cause carried by [`PackageHostError`] and [`PackageHostErrorParts`] (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`).
pub enum PackageHostErrorCause {
    /// Concrete or adapter member error carried unchanged behind an opaque uniquely owned thread-safe trait object.
    MemberSource {
        /// Closed package-host family member identifier that originated `source`.
        member: PackageHostIdentifier,
        /// Uniquely owned thread-safe opaque member error source.
        source: Box<dyn std::error::Error + Send + Sync + 'static>,
    },
    /// Closed family-level refusal detail where no live member error exists.
    RefusalDetail(PackageHostRefusalDetail),
}

/// Borrowed two-arm cause view returned by [`PackageHostError::cause`].
#[derive(Clone, Copy, Debug)]
pub enum PackageHostErrorCauseRef<'a> {
    /// Borrowed reference to an opaque thread-safe member error source alongside its member identifier.
    MemberSource {
        /// Closed package-host family member identifier that originated `source`.
        member: PackageHostIdentifier,
        /// Borrowed opaque thread-safe member error source.
        source: &'a (dyn std::error::Error + Send + Sync + 'static),
    },
    /// Borrowed reference to a closed family-level refusal detail.
    RefusalDetail(&'a PackageHostRefusalDetail),
}

/// Infallible constructor parameters for [`PackageHostError::from_pre_effect_member`].
pub struct PreEffectMemberErrorParams {
    /// Closed package-host family member identifier that originated `source`.
    pub member: PackageHostIdentifier,
    /// Narrowed pre-effect disposition admitting unconsumed single-use input recovery.
    pub disposition: PreEffectPackageHostDisposition,
    /// Uniquely owned thread-safe opaque member error source.
    pub source: Box<dyn std::error::Error + Send + Sync + 'static>,
    /// Unconsumed move-only single-use inputs keyed by [`PackageHostInputSlot`] (`0..=3` entries).
    pub unconsumed_single_use_inputs: BTreeMap<PackageHostInputSlot, SingleUseWrapper>,
}

/// Infallible constructor parameters for [`PackageHostError::from_post_custody_member`].
pub struct PostCustodyMemberErrorParams {
    /// Closed package-host family member identifier that originated `source`.
    pub member: PackageHostIdentifier,
    /// Narrowed post-custody disposition carrying zero unconsumed single-use inputs by construction.
    pub disposition: PostCustodyPackageHostDisposition,
    /// Uniquely owned thread-safe opaque member error source.
    pub source: Box<dyn std::error::Error + Send + Sync + 'static>,
}

/// Infallible constructor parameters for [`PackageHostError::from_pre_effect_refusal`].
pub struct PreEffectRefusalErrorParams {
    /// Closed pre-effect refusal detail whose disposition is derived automatically.
    pub detail: PreEffectPackageHostRefusalDetail,
    /// Unconsumed move-only single-use inputs keyed by [`PackageHostInputSlot`] (`0..=3` entries).
    pub unconsumed_single_use_inputs: BTreeMap<PackageHostInputSlot, SingleUseWrapper>,
}

/// Infallible constructor parameters for [`PackageHostError::from_replayed_failure`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplayedFailureErrorParams {
    /// Data-only settled failure outcome replayed from durable execution custody.
    pub outcome: ObservedSettlementOutcome,
}

/// Closed infallible constructor-parameter sum consumed by [`PackageHostError::new`].
pub enum PackageHostErrorConstructorParams {
    /// Pre-effect member error carrying an opaque member source and optional unconsumed single-use inputs.
    PreEffectMember(PreEffectMemberErrorParams),
    /// Post-custody member error carrying an opaque member source and zero single-use inputs.
    PostCustodyMember(PostCustodyMemberErrorParams),
    /// Pre-effect family refusal carrying a closed refusal detail and optional unconsumed single-use inputs.
    PreEffectRefusal(PreEffectRefusalErrorParams),
    /// Replayed settled failure carrying a data-only outcome record and zero single-use inputs.
    ReplayedFailure(ReplayedFailureErrorParams),
}

/// Consuming decomposition record returned by [`PackageHostError::into_parts`] (`!Clone`, `!Copy`, `Send + Sync + 'static`).
pub struct PackageHostErrorParts {
    /// Concrete-independent four-arm failure disposition.
    pub disposition: PackageHostDisposition,
    /// Uniquely owned two-arm cause moved out of [`PackageHostError`].
    pub cause: PackageHostErrorCause,
    /// Unconsumed move-only single-use inputs moved out of [`PackageHostError`].
    pub unconsumed_single_use_inputs: BTreeMap<PackageHostInputSlot, SingleUseWrapper>,
}

pub(super) struct PackageHostErrorInner {
    pub(super) disposition: PackageHostDisposition,
    pub(super) cause: PackageHostErrorCause,
    pub(super) unconsumed_single_use_inputs: BTreeMap<PackageHostInputSlot, SingleUseWrapper>,
}

/// Pointer-sized, uniquely owned, move-only thread-safe `package-host-port` family error carrying concrete-independent failure dispositions, opaque member sources, closed refusal details, and pre-effect single-use input recovery behind `Box<PackageHostErrorInner>` (`!Clone`, `!Copy`, `Send + Sync + 'static`, `size_of == size_of::<usize>() < 128`, zero `Arc`/`Rc`, zero raw secret bytes; `XA-01`, `XA-02`, `XA-04@v2`, `PR-01`, `PR-02`, `PR-09`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, XA-02, XA-04@v2, PR-01, PR-02, PR-09, BRANCH-CONSTRUCT-PRE-EFFECT-REFUSAL@v2, BRANCH-INSPECT-CAUSE-NON-COMPETING-REFUSAL, BRANCH-INSPECT-UNCONSUMED-SINGLE-USE-FORMS@v2, BRANCH-EXTRACT-UNCONSUMED-SINGLE-USE-INPUTS@v2, BRANCH-DISPLAY-AND-DEBUG-REFUSAL-DETAIL-SECRET-FREE
/// // Contract: PackageHostError::from_pre_effect_refusal returns a pointer-sized boxed error deriving the refusal detail's disposition, formatting secret-free diagnostics, and recovering moved single-use inputs intact.
/// // Arrange: PreEffectRefusalErrorParams carrying KeyPayloadMismatch and an empty unconsumed single-use input map.
/// // Act: construct PackageHostError via from_pre_effect_refusal, inspect disposition, member_identifier, refusal_detail, has_unconsumed_single_use_inputs, Display, and into_unconsumed_single_use_inputs.
/// // Assert: PackageHostError is pointer-sized (< 128 bytes), disposition is ValueRefusal, member_identifier is None, refusal_detail equals KeyPayloadMismatch, has_unconsumed_single_use_inputs is false, Display contains canonical names, and recovered map is empty.
/// use std::collections::BTreeMap;
///
/// use package_host_port::error::{
///     PackageHostDisposition, PackageHostError, PackageHostRefusalDetail,
///     PreEffectPackageHostRefusalDetail, PreEffectRefusalErrorParams,
/// };
///
/// // Arrange
/// let params = PreEffectRefusalErrorParams {
///     detail: PreEffectPackageHostRefusalDetail::KeyPayloadMismatch,
///     unconsumed_single_use_inputs: BTreeMap::new(),
/// };
///
/// // Act
/// let error = PackageHostError::from_pre_effect_refusal(params);
/// let disposition = error.disposition();
/// let member = error.member_identifier();
/// let detail = error.refusal_detail().cloned();
/// let has_inputs = error.has_unconsumed_single_use_inputs();
/// let rendered = format!("{error}");
/// let recovered = error.into_unconsumed_single_use_inputs();
///
/// // Assert
/// assert_eq!(
///     std::mem::size_of::<PackageHostError>(),
///     std::mem::size_of::<usize>()
/// );
/// assert!(std::mem::size_of::<PackageHostError>() < 128);
/// assert_eq!(disposition, PackageHostDisposition::ValueRefusal);
/// assert_eq!(member, None);
/// assert_eq!(detail, Some(PackageHostRefusalDetail::KeyPayloadMismatch));
/// assert!(!has_inputs);
/// assert!(rendered.contains("package_host"));
/// assert!(rendered.contains("value_refusal"));
/// assert!(rendered.contains("key_payload_mismatch"));
/// assert!(recovered.is_empty());
/// ```
pub struct PackageHostError {
    pub(super) inner: Box<PackageHostErrorInner>,
}

/// Secret-free sample member error for `test-support` opaque-source preservation and downcasting checks (`Send + Sync + 'static`).
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SamplePackageHostMemberError {
    /// Non-secret diagnostic label distinguishing sample member errors.
    pub label: String,
}
