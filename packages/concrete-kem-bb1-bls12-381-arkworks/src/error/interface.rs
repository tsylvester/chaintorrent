//! Closed failure-classification identifiers, uniquely owned cause union, constructor and recovery parameters, dismantled parts, and thread-safe secret-safe [`Bb1Bls12_381ArkworksError`] for [`super`].

use entropy_port::declaration::EntropyIdentifier;
use entropy_port::error::EntropyError;
use hashing_port::declaration::{HashingIdentifier, HashingOperationKind};
use hashing_port::error::HashingError;
use kdf_port::declaration::{KdfDomainProfile, KdfIdentifier, KdfOperationMode};
use kdf_port::error::KdfError;
use kem_port::declaration::{
    KemDeclarationError, KemIdentifier, KemInputSlot, KemOperation, KemOutputSlot,
};
use kem_port::error::KemUnconsumedInput;

use crate::declaration::{
    Bb1Bls12_381ArkworksDeclarationError, Bb1Bls12_381ArkworksVerificationPosture,
};

/// Closed classification identifier for every cause arm of [`Bb1Bls12_381ArkworksError`] without text comparison (`CR-08`, `CD-08`).
///
/// # Examples
///
/// ```
/// // Covers: CR-08, CD-08, BRANCH-CLASSIFICATION-IDENTIFIER-NAME-AND-DISPLAY, BRANCH-CLOSED-SET-ORDER
/// // Contract: Bb1Bls12_381ArkworksErrorKind::ALL enumerates all 11 closed variants in strictly ascending Ord order with distinct canonical snake-case Display spellings.
/// // Arrange: Bb1Bls12_381ArkworksErrorKind::ALL.
/// // Act: project name() and Display formatting across ALL and collect reversed ALL into a BTreeSet.
/// // Assert: spellings match canonical literals, Display equals name(), and BTreeSet reproduces ALL in ascending order.
/// use std::collections::BTreeSet;
///
/// use concrete_kem_bb1_bls12_381_arkworks::error::Bb1Bls12_381ArkworksErrorKind;
///
/// // Arrange
/// let all = Bb1Bls12_381ArkworksErrorKind::ALL;
///
/// // Act
/// let spellings = all.map(Bb1Bls12_381ArkworksErrorKind::name);
/// let ordered: Vec<Bb1Bls12_381ArkworksErrorKind> = all
///     .into_iter()
///     .rev()
///     .collect::<BTreeSet<_>>()
///     .into_iter()
///     .collect();
///
/// // Assert
/// assert_eq!(
///     spellings,
///     [
///         "entropy",
///         "hashing",
///         "kdf",
///         "declaration",
///         "kem_declaration",
///         "holder_grant_forbidden",
///         "input_encoding",
///         "pairing_verification",
///         "scalar_arithmetic",
///         "cross_slot_binding",
///         "output_encoding",
///     ]
/// );
/// assert_eq!(ordered, all.to_vec());
/// assert_eq!(
///     Bb1Bls12_381ArkworksErrorKind::HolderGrantForbidden.to_string(),
///     "holder_grant_forbidden"
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Bb1Bls12_381ArkworksErrorKind {
    /// Inner `entropy-port` collaborator failure (`"entropy"`).
    Entropy,
    /// Inner `hashing-port` collaborator failure (`"hashing"`).
    Hashing,
    /// Inner `kdf-port` collaborator failure (`"kdf"`).
    Kdf,
    /// Concrete declaration or stage-plan validation error (`"declaration"`).
    Declaration,
    /// Upstream `kem-port` declaration error (`"kem_declaration"`).
    KemDeclaration,
    /// Holder-assisted `DeliveryPurpose::Grant` refused under `IdentityScope::Entitlement` (`"holder_grant_forbidden"`, `CD-08`).
    HolderGrantForbidden,
    /// Concrete input slot byte-frame decoding refusal (`"input_encoding"`).
    InputEncoding,
    /// `BLS12-381` group, pairing, or capsule well-formedness verification refusal (`"pairing_verification"`).
    PairingVerification,
    /// `Keccak256` hash-to-scalar or `BLS12-381` scalar-field arithmetic refusal (`"scalar_arithmetic"`).
    ScalarArithmetic,
    /// Cross-slot runtime digest, deployment/entitlement identity, or scope mismatch (`"cross_slot_binding"`).
    CrossSlotBinding,
    /// Concrete output slot byte-frame encoding refusal (`"output_encoding"`).
    OutputEncoding,
}

/// Closed pre-effect failure disposition for `concrete-kem-bb1-bls12-381-arkworks`, projecting strictly onto pre-effect [`kem_port::error::KemDisposition`] variants (`CR-08`).
///
/// # Examples
///
/// ```
/// // Covers: CR-08, BRANCH-CLASSIFICATION-IDENTIFIER-NAME-AND-DISPLAY, BRANCH-PRE-EFFECT-DISPOSITION-TO-KEM-VALUE-REFUSAL, BRANCH-PRE-EFFECT-DISPOSITION-TO-KEM-PRE-EFFECT, BRANCH-CLOSED-SET-ORDER
/// // Contract: Bb1Bls12_381ArkworksPreEffectDisposition maps ValueRefusal and PreEffectFailure onto their matching pre-effect KemDisposition variants in canonical ascending order.
/// // Arrange: both closed variants from Bb1Bls12_381ArkworksPreEffectDisposition::ALL.
/// // Act: inspect name(), Display, Ord ordering, and to_kem_disposition().
/// // Assert: spellings are "value_refusal" and "pre_effect_failure", ValueRefusal < PreEffectFailure, and to_kem_disposition projects onto KemDisposition::ValueRefusal and KemDisposition::PreEffectFailure.
/// use concrete_kem_bb1_bls12_381_arkworks::error::Bb1Bls12_381ArkworksPreEffectDisposition;
/// use kem_port::error::KemDisposition;
///
/// // Arrange
/// let [value_refusal, pre_effect] = Bb1Bls12_381ArkworksPreEffectDisposition::ALL;
///
/// // Act
/// let kem_dispositions = [
///     value_refusal.to_kem_disposition(),
///     pre_effect.to_kem_disposition(),
/// ];
///
/// // Assert
/// assert_eq!(value_refusal.name(), "value_refusal");
/// assert_eq!(pre_effect.to_string(), "pre_effect_failure");
/// assert!(value_refusal < pre_effect);
/// assert_eq!(
///     kem_dispositions,
///     [
///         KemDisposition::ValueRefusal,
///         KemDisposition::PreEffectFailure,
///     ]
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Bb1Bls12_381ArkworksPreEffectDisposition {
    /// Local or inner value-level refusal with zero irreversible effects (`"value_refusal"`).
    ValueRefusal,
    /// Pre-effect collaborator failure occurring strictly before any irreversible effect (`"pre_effect_failure"`).
    PreEffectFailure,
}

/// Closed `BLS12-381` `G1`/`G2`/`Fp12` pairing and credential/capsule verification refusal classifier confining algebraic failures locally (`CR-08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Bb1Bls12_381ArkworksPairingCheckFailure {
    /// Encoded curve point failed canonical `G1` or `G2` subgroup decoding (`"malformed_group_point"`).
    MalformedGroupPoint,
    /// Decoded group element was the forbidden identity element (`"identity_element"`).
    IdentityElement,
    /// Public pairing credential validity equation did not hold (`"credential_equation"`).
    CredentialEquation,
    /// Public pairing capsule well-formedness check failed (`"capsule_well_formedness"`).
    CapsuleWellFormedness,
    /// `Fp12` target-group element failed canonical `Bls12_381CfrgEip2537` encoding (`"target_group_encoding"`).
    TargetGroupEncoding,
}

/// Closed `Keccak256` hash-to-scalar and `BLS12-381` scalar-field arithmetic refusal classifier confining scalar failures locally (`CR-08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Bb1Bls12_381ArkworksScalarFailure {
    /// Scalar denominator `alpha + h` was zero and non-invertible in `Fr` (`"non_invertible_denominator"`).
    NonInvertibleDenominator,
    /// Sampled blinding scalar reduced to zero in `Fr` (`"zero_blinding_scalar"`).
    ZeroBlindingScalar,
    /// `Keccak256` hash-to-scalar reduction refused the input domain or byte width (`"hash_to_scalar_reduction"`).
    HashToScalarReduction,
}

/// Closed concrete slot byte-frame decoding and encoding refusal classifier (including `576`-byte `Bls12_381CfrgEip2537` encapsulated keys and `833`-byte capsules) (`CR-08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Bb1Bls12_381ArkworksCodecFailure {
    /// Byte frame ended before all required fields were read (`"truncated_payload"`).
    TruncatedPayload,
    /// Byte frame exceeded the fixed slot byte budget (`"oversized_payload"`).
    OversizedPayload,
    /// Byte frame carried an unrecognized version tag (`"unsupported_version_tag"`).
    UnsupportedVersionTag,
    /// Byte frame header failed structural validation (`"malformed_header"`).
    MalformedHeader,
    /// Decoded or encoded slot byte width disagreed with the declared concrete geometry (`"unexpected_byte_width"`).
    UnexpectedByteWidth,
}

/// Closed cross-slot runtime digest, identity, and `Asset`/`Entitlement` scope mismatch classifier (`CR-08`, `CD-08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Bb1Bls12_381ArkworksBindingMismatch {
    /// Parameter-set digest disagreed across bound input slots (`"parameter_set_digest"`).
    ParameterSetDigest,
    /// Deployment identity disagreed across bound input slots (`"deployment_identity"`).
    DeploymentIdentity,
    /// Entitlement identity disagreed across bound input slots (`"entitlement_identity"`).
    EntitlementIdentity,
    /// `Asset` and `Entitlement` scope boundary disagreed across slots (`"scope_boundary"`, `CD-08`).
    ScopeBoundary,
}

/// Uniquely owned move-only member-error cause preserving inner `EntropyError`, `HashingError`, `KdfError`, declaration errors, and local concrete refusals intact (`CR-08`, `CD-08`).
#[derive(Debug, PartialEq, Eq)]
pub enum Bb1Bls12_381ArkworksErrorCause {
    /// Preserved inner `entropy-port` failure alongside member identity and requested draw byte width.
    Entropy {
        /// Selected inner `entropy-port` member identifier.
        member: EntropyIdentifier,
        /// Requested entropy draw byte width.
        requested_bytes: usize,
        /// Unchanged inner [`EntropyError`] from [`entropy_port::error`].
        source: EntropyError,
    },
    /// Preserved inner `hashing-port` failure alongside member identity and hashing operation kind.
    Hashing {
        /// Selected inner `hashing-port` member identifier.
        member: HashingIdentifier,
        /// Invoked `hashing-port` operation kind.
        hashing_operation: HashingOperationKind,
        /// Unchanged inner [`HashingError`] from [`hashing_port::error`].
        source: HashingError,
    },
    /// Preserved inner `kdf-port` failure alongside member identity, operation mode, and domain profile.
    Kdf {
        /// Selected inner `kdf-port` member identifier.
        member: KdfIdentifier,
        /// Invoked `kdf-port` operation mode.
        operation_mode: KdfOperationMode,
        /// Invoked `kdf-port` domain-separation profile.
        domain_profile: KdfDomainProfile,
        /// Unchanged inner [`KdfError`] from [`kdf_port::error`].
        source: KdfError,
    },
    /// Preserved [`Bb1Bls12_381ArkworksDeclarationError`] from [`crate::declaration`].
    Declaration(Bb1Bls12_381ArkworksDeclarationError),
    /// Preserved [`KemDeclarationError`] from [`kem_port::declaration`].
    KemDeclaration(KemDeclarationError),
    /// Holder-assisted `DeliveryPurpose::Grant` refused under `IdentityScope::Entitlement` (`CD-08`).
    HolderGrantForbidden,
    /// Concrete input slot byte-frame decoding refusal.
    InputEncoding {
        /// Input slot whose byte frame failed decoding.
        slot: KemInputSlot,
        /// Closed byte-frame codec failure reason.
        reason: Bb1Bls12_381ArkworksCodecFailure,
    },
    /// Concrete `BLS12-381` pairing or credential/capsule well-formedness verification refusal.
    PairingVerification {
        /// Active concrete verification posture.
        posture: Bb1Bls12_381ArkworksVerificationPosture,
        /// Closed pairing verification refusal reason.
        reason: Bb1Bls12_381ArkworksPairingCheckFailure,
    },
    /// Concrete `Keccak256` hash-to-scalar or `BLS12-381` scalar-field arithmetic refusal.
    ScalarArithmetic {
        /// Closed scalar arithmetic refusal reason.
        reason: Bb1Bls12_381ArkworksScalarFailure,
    },
    /// Cross-slot runtime digest, identity, or scope mismatch on `input_slot`.
    CrossSlotBinding {
        /// Input slot exhibiting the cross-slot binding mismatch.
        input_slot: KemInputSlot,
        /// Closed cross-slot binding mismatch classifier.
        mismatch: Bb1Bls12_381ArkworksBindingMismatch,
    },
    /// Concrete output slot byte-frame encoding refusal.
    OutputEncoding {
        /// Output slot whose byte frame failed encoding.
        slot: KemOutputSlot,
        /// Closed byte-frame codec failure reason.
        reason: Bb1Bls12_381ArkworksCodecFailure,
    },
}

/// Move-only constructor parameters for [`Bb1Bls12_381ArkworksError::new`].
#[derive(Debug, PartialEq, Eq)]
pub struct Bb1Bls12_381ArkworksErrorParams {
    /// Cohesive `kem-port` operation during which the failure occurred.
    pub operation: KemOperation,
    /// Uniquely owned concrete or wrapped inner collaborator error cause.
    pub cause: Bb1Bls12_381ArkworksErrorCause,
}

/// Move-only dismantled parts returned by [`Bb1Bls12_381ArkworksError::into_parts`].
#[derive(Debug, PartialEq, Eq)]
pub struct Bb1Bls12_381ArkworksErrorParts {
    /// Fixed concrete member identifier (`KemIdentifier::Bb1Bls12_381Arkworks`).
    pub member: KemIdentifier,
    /// Cohesive `kem-port` operation during which the failure occurred.
    pub operation: KemOperation,
    /// Uniquely owned concrete or wrapped inner collaborator error cause.
    pub cause: Bb1Bls12_381ArkworksErrorCause,
}

/// Move-only single-use recovery parameters handed to [`Bb1Bls12_381ArkworksError::into_kem_error`], keeping secret-bearing [`KemUnconsumedInput`] outside [`Bb1Bls12_381ArkworksError`] so the concrete error implements unconditional `PartialEq` and `Eq`.
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct Bb1Bls12_381ArkworksRecoveryParams {
    /// Optional unconsumed move-only single-use input wrapper transferred directly into [`kem_port::error::KemError`].
    pub unconsumed_single_use: Option<KemUnconsumedInput>,
}

/// Uniquely owned, thread-safe, secret-safe concrete member error for `concrete-kem-bb1-bls12-381-arkworks` (`CR-08`, `CD-08`).
///
/// # Examples
///
/// ```
/// // Covers: CR-08, CD-08, BRANCH-ERROR-NEW-FIXES-MEMBER-IDENTITY, BRANCH-ERROR-INSPECT-AND-DELEGATE, BRANCH-ERROR-DISPLAY-SECRET-FREE, BRANCH-LIFT-INTO-KEM-ERROR-VALUE-REFUSAL, BRANCH-CAUSE-KIND-PROJECTION, BRANCH-CAUSE-DISPOSITION-LOCAL-VALUE-REFUSAL, BRANCH-CAUSE-LOCAL-NO-INNER-SOURCE, BRANCH-CAUSE-DISPLAY-SECRET-FREE
/// // Contract: Bb1Bls12_381ArkworksError fixes member identity to Bb1Bls12_381Arkworks, formats secret-free diagnostics, and lifts into KemError preserving typed reference downcasting and recovery consistency.
/// // Arrange: Bb1Bls12_381ArkworksErrorParams with KemOperation::Reissue and HolderGrantForbidden.
/// // Act: construct Bb1Bls12_381ArkworksError, inspect accessors and Display, and lift into KemError via into_kem_error.
/// // Assert: member is Bb1Bls12_381Arkworks, kind is HolderGrantForbidden, Error::source is None, Display is secret-free, and KemError downcasts back to &Bb1Bls12_381ArkworksError.
/// use std::error::Error;
///
/// use concrete_kem_bb1_bls12_381_arkworks::error::{
///     Bb1Bls12_381ArkworksError, Bb1Bls12_381ArkworksErrorCause, Bb1Bls12_381ArkworksErrorKind,
///     Bb1Bls12_381ArkworksErrorParams, Bb1Bls12_381ArkworksPreEffectDisposition,
///     Bb1Bls12_381ArkworksRecoveryParams,
/// };
/// use kem_port::declaration::{KemIdentifier, KemOperation};
/// use kem_port::error::KemDisposition;
///
/// // Arrange
/// let error = Bb1Bls12_381ArkworksError::new(Bb1Bls12_381ArkworksErrorParams {
///     operation: KemOperation::Reissue,
///     cause: Bb1Bls12_381ArkworksErrorCause::HolderGrantForbidden,
/// });
///
/// // Act
/// let rendered = error.to_string();
/// assert_eq!(error.member(), KemIdentifier::Bb1Bls12_381Arkworks);
/// assert_eq!(error.operation(), KemOperation::Reissue);
/// assert_eq!(error.kind(), Bb1Bls12_381ArkworksErrorKind::HolderGrantForbidden);
/// assert_eq!(
///     error.pre_effect_disposition(),
///     Bb1Bls12_381ArkworksPreEffectDisposition::ValueRefusal
/// );
/// assert_eq!(error.kem_disposition(), KemDisposition::ValueRefusal);
/// assert!(error.source().is_none());
/// assert!(rendered.contains(KemIdentifier::Bb1Bls12_381Arkworks.name()));
/// assert!(rendered.contains(KemOperation::Reissue.name()));
/// assert!(rendered.contains("holder_grant_forbidden"));
///
/// let kem_error = error.into_kem_error(Bb1Bls12_381ArkworksRecoveryParams {
///     unconsumed_single_use: None,
/// });
///
/// // Assert
/// assert_eq!(kem_error.disposition(), KemDisposition::ValueRefusal);
/// assert!(kem_error.is_recovery_consistent());
/// let recovered = kem_error
///     .downcast_member_source_ref::<Bb1Bls12_381ArkworksError>()
///     .expect("lifted KemError must downcast to Bb1Bls12_381ArkworksError");
/// assert_eq!(recovered.kind(), Bb1Bls12_381ArkworksErrorKind::HolderGrantForbidden);
/// ```
///
/// ```
/// // Covers: CR-08, BRANCH-CAUSE-DISPOSITION-INNER-NON-VALUE-PRE-EFFECT, BRANCH-CAUSE-BORROW-PRESERVED-INNER-ERROR, BRANCH-LIFT-INTO-KEM-ERROR-PRE-EFFECT-FAILURE, BRANCH-ERROR-INTO-PARTS-BY-MOVE
/// // Contract: wrapping a non-ValueRefusal inner EntropyError maps the outer disposition to PreEffectFailure while preserving the inner error unchanged across Error::source, into_parts, and into_kem_error.
/// // Arrange: an EntropyError with SettledPostEffectFailure wrapped in Bb1Bls12_381ArkworksErrorCause::Entropy.
/// // Act: inspect pre_effect_disposition, entropy_error, and Error::source, lift into KemError, and dismantle a second error with into_parts.
/// // Assert: outer disposition is PreEffectFailure while inner EntropyError retains SettledPostEffectFailure, Error::source downcasts to &EntropyError, and into_parts recovers the inner EntropyError by move.
/// use std::error::Error;
///
/// use concrete_kem_bb1_bls12_381_arkworks::error::{
///     Bb1Bls12_381ArkworksError, Bb1Bls12_381ArkworksErrorCause, Bb1Bls12_381ArkworksErrorParams,
///     Bb1Bls12_381ArkworksPreEffectDisposition, Bb1Bls12_381ArkworksRecoveryParams,
/// };
/// use entropy_port::declaration::EntropyIdentifier;
/// use entropy_port::error::{
///     EntropyDisposition, EntropyError, EntropyRefusalDetail, EntropyRefusalParams,
/// };
/// use kem_port::declaration::{KemIdentifier, KemOperation};
/// use kem_port::error::KemDisposition;
///
/// // Arrange
/// let make_error = || {
///     let inner = EntropyError::from_refusal_detail(EntropyRefusalParams {
///         disposition: EntropyDisposition::SettledPostEffectFailure,
///         detail: EntropyRefusalDetail::LiveLeaseConflict,
///     });
///     Bb1Bls12_381ArkworksError::new(Bb1Bls12_381ArkworksErrorParams {
///         operation: KemOperation::Setup,
///         cause: Bb1Bls12_381ArkworksErrorCause::Entropy {
///             member: EntropyIdentifier::Os,
///             requested_bytes: 32,
///             source: inner,
///         },
///     })
/// };
/// let for_lift = make_error();
/// let for_parts = make_error();
///
/// // Act
/// assert_eq!(
///     for_lift.pre_effect_disposition(),
///     Bb1Bls12_381ArkworksPreEffectDisposition::PreEffectFailure
/// );
/// assert_eq!(
///     for_lift.entropy_error().map(EntropyError::disposition),
///     Some(EntropyDisposition::SettledPostEffectFailure)
/// );
/// assert!(for_lift
///     .source()
///     .and_then(|src| src.downcast_ref::<EntropyError>())
///     .is_some());
/// let kem_error = for_lift.into_kem_error(Bb1Bls12_381ArkworksRecoveryParams {
///     unconsumed_single_use: None,
/// });
/// let parts = for_parts.into_parts();
///
/// // Assert
/// assert_eq!(kem_error.disposition(), KemDisposition::PreEffectFailure);
/// assert!(kem_error.is_recovery_consistent());
/// assert_eq!(parts.member, KemIdentifier::Bb1Bls12_381Arkworks);
/// assert_eq!(parts.operation, KemOperation::Setup);
/// assert_eq!(
///     parts.cause.entropy_error().map(EntropyError::disposition),
///     Some(EntropyDisposition::SettledPostEffectFailure)
/// );
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct Bb1Bls12_381ArkworksError {
    pub(super) member: KemIdentifier,
    pub(super) operation: KemOperation,
    pub(super) cause: Box<Bb1Bls12_381ArkworksErrorCause>,
}
