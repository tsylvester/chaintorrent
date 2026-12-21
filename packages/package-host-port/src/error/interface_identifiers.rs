//! Closed concrete-independent failure dispositions, narrowed custody subsets, boundary slots, least-authority violation identifiers, and packument-synthesis refusal reasons for [`super`].

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;

use crate::declaration::{
    CanonicalRegistryHost, DistTagName, PackageHostInputSlot, PackageHostOutputSlot, PackageVersion,
};

/// Closed four-arm concrete-independent failure disposition for `package-host-port` (`XA-01`, `XA-02`, `XA-04@v2`, `PR-01`, `PR-02`, `PR-09`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, XA-02, XA-04@v2, PR-01, PR-02, PR-09, BRANCH-CLOSED-SET-ORDER, BRANCH-DISPOSITION-SPELLING-AND-WIRE-CODE, BRANCH-DISPOSITION-ADMITS-SINGLE-USE-RECOVERY, BRANCH-DISPOSITION-FORBIDS-SINGLE-USE-RECOVERY, BRANCH-DISPOSITION-WIDEN-AND-NARROW
/// // Contract: PackageHostDisposition exposes strictly ascending ALL with canonical names, nonzero wire codes, single-use recovery gating, and lossless narrowing.
/// // Arrange: all four closed PackageHostDisposition variants.
/// // Act: inspect names, wire codes, admits_single_use_recovery, and into_narrowing / into_disposition round-trips.
/// // Assert: ALL is strictly ascending, names match the four canonical spellings, wire codes are 1..=4 (matching narrowed PreEffect and PostCustody subset wire codes), only ValueRefusal and PreEffectFailure admit recovery, and narrowing widens identically.
/// use package_host_port::error::{
///     PackageHostDisposition, PackageHostDispositionNarrowing, PostCustodyPackageHostDisposition,
///     PreEffectPackageHostDisposition,
/// };
///
/// // Arrange
/// let all = PackageHostDisposition::ALL;
///
/// // Act
/// let names = all.map(PackageHostDisposition::name);
/// let codes = all.map(PackageHostDisposition::wire_code);
/// let recovery = all.map(PackageHostDisposition::admits_single_use_recovery);
/// let widened = all.map(|d| match d.into_narrowing() {
///     PackageHostDispositionNarrowing::PreEffect(pre) => pre.into_disposition(),
///     PackageHostDispositionNarrowing::PostCustody(post) => post.into_disposition(),
/// });
///
/// // Assert
/// assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
/// assert_eq!(
///     names,
///     [
///         "value_refusal",
///         "pre_effect_failure",
///         "settled_post_effect_failure",
///         "ambiguous_in_flight_failure",
///     ]
/// );
/// assert_eq!(codes, [1_u8, 2_u8, 3_u8, 4_u8]);
/// assert_eq!(recovery, [true, true, false, false]);
/// assert_eq!(widened, all);
/// assert_eq!(
///     PreEffectPackageHostDisposition::ValueRefusal.wire_code(),
///     1_u8
/// );
/// assert_eq!(
///     PostCustodyPackageHostDisposition::SettledPostEffect.wire_code(),
///     3_u8
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PackageHostDisposition {
    /// Payload, form, pre-parse ceiling, least-authority, competing-root, or packument refusal with zero irreversible effect performed (`"value_refusal"`, wire code `1_u8`).
    ValueRefusal,
    /// Failure prior to any irreversible effect entering in-flight store custody (`"pre_effect_failure"`, wire code `2_u8`).
    PreEffectFailure,
    /// Observed failure after an effect settled (`"settled_post_effect_failure"`, wire code `3_u8`).
    SettledPostEffectFailure,
    /// Failure while an irreversible effect is in flight and unsettled (`"ambiguous_in_flight_failure"`, wire code `4_u8`).
    AmbiguousInFlightFailure,
}

/// Narrowed pre-effect [`PackageHostDisposition`] subset admitting unconsumed single-use input recovery by move without runtime checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PreEffectPackageHostDisposition {
    /// Value refusal disposition (`"value_refusal"`, wire code `1_u8`).
    ValueRefusal,
    /// Pre-effect failure disposition (`"pre_effect_failure"`, wire code `2_u8`).
    PreEffectFailure,
}

/// Narrowed post-custody [`PackageHostDisposition`] subset carrying zero unconsumed pre-effect single-use wrappers by construction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PostCustodyPackageHostDisposition {
    /// Settled post-effect failure disposition (`"settled_post_effect_failure"`, wire code `3_u8`).
    SettledPostEffect,
    /// Ambiguous in-flight failure disposition (`"ambiguous_in_flight_failure"`, wire code `4_u8`).
    AmbiguousInFlight,
}

/// Closed consuming narrowing sum partitioning [`PackageHostDisposition`] into pre-effect versus post-custody subsets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PackageHostDispositionNarrowing {
    /// Narrowed pre-effect disposition admitting single-use input recovery.
    PreEffect(PreEffectPackageHostDisposition),
    /// Narrowed post-custody disposition carrying zero single-use inputs.
    PostCustody(PostCustodyPackageHostDisposition),
}

/// Closed boundary slot identifier typing receipt form refusals without holding slot names as raw strings.
///
/// # Examples
///
/// ```
/// // Covers: XA-01, PR-01, BRANCH-CLOSED-SET-ORDER, BRANCH-SLOT-SPELLING
/// // Contract: PackageHostSlot::ALL orders Input slots ahead of Output slots and maps every slot to its prefixed snake-case name.
/// // Arrange: PackageHostSlot::ALL.
/// // Act: collect names across all six slots and verify adjacent Ord order.
/// // Assert: ALL is strictly ascending and names match the six declared "input.*" and "output.*" spellings.
/// use package_host_port::error::PackageHostSlot;
///
/// // Arrange
/// let all = PackageHostSlot::ALL;
///
/// // Act
/// let names = all.map(PackageHostSlot::name);
///
/// // Assert
/// assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
/// assert_eq!(
///     names,
///     [
///         "input.loopback_inbound_request",
///         "input.alias_lookup_query",
///         "input.packument_synthesis_input",
///         "output.loopback_outbound_response",
///         "output.alias_resolution_record",
///         "output.assembled_portable_packument",
///     ]
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PackageHostSlot {
    /// Pre-invocation package-host input slot from [`crate::declaration::PackageHostInputSlot`].
    Input(PackageHostInputSlot),
    /// Post-invocation package-host output slot from [`crate::declaration::PackageHostOutputSlot`].
    Output(PackageHostOutputSlot),
}

/// Closed `XA-02` read-only least-authority boundary violation identifier without raw string labels.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PackageHostAuthorityViolation {
    /// Inbound loopback request used a write HTTP verb (`PUT`, `POST`, `DELETE`, `PATCH`) on a read-only registry endpoint.
    WriteVerbOnReadOnlyEndpoint,
    /// Caller attempted to attach single-use authority material on a read-only package-host input slot.
    SingleUseInputOnReadOnlySlot {
        /// Offending package-host input slot.
        slot: PackageHostInputSlot,
        /// Forbidden single-use form descriptor presented on `slot`.
        single_use_form: SingleUseFormDescriptor,
    },
    /// Operation attempted to expose or cross secret custody material across the read-only package-host boundary.
    SecretMaterialExposure {
        /// Forbidden secret form descriptor.
        secret_form: SecretFormDescriptor,
    },
    /// Call presented a non-execution idempotency scope forbidden on read-only package-host stages.
    NonExecutionIdempotencyScope {
        /// Rejected [`IdempotencyScopeKind`].
        scope_kind: IdempotencyScopeKind,
    },
}

/// Closed `PR-09` zero-metadata-store portable packument synthesis refusal reason.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PackumentSynthesisFailureReason {
    /// No decryptable version tarballs were available to synthesize a portable packument.
    NoDecryptableVersions,
    /// A `dist-tags` entry referenced a `PackageVersion` absent from the assembled packument versions map.
    DanglingDistTag {
        /// Offending npm dist-tag name.
        dist_tag: DistTagName,
        /// Missing referenced package version.
        referenced_version: PackageVersion,
    },
    /// A version tarball URL deviated from the expected canonical portable HTTPS registry host.
    NonCanonicalTarballHost {
        /// Required canonical portable HTTPS registry host origin.
        expected_host: CanonicalRegistryHost,
    },
}
