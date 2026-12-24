//! Closed diagnostic classifiers, secret-free failure detail, uniquely owned member error,
//! move-recovery decomposition carriers, and family-lifting parameter types for [`super`].

use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
use kdf_port::declaration::{KdfContextKind, KdfDomainProfile, KdfIdentifier, KdfOperationMode};
use kdf_port::error::{KdfPreEffectDisposition, KdfUnconsumedInputs};

/// Closed transcript-framing stage identifier classifying where classical `BLAKE3` canonical
/// transcript framing refused an input without exposing `canonical-codec` types.
///
/// # Examples
///
/// ```
/// // Covers: CR-05, BRANCH-ERROR-IDENTIFIER-SPELLING, BRANCH-CLOSED-SET-ORDER
/// // Contract: Blake3KeyedFramingStage, Blake3KeyedFramingReason, and Blake3KeyedKdfErrorKind expose strictly ascending ALL slices matching BTreeSet order and distinct canonical snake-case name() spellings.
/// // Arrange: ALL slices of Blake3KeyedFramingStage, Blake3KeyedFramingReason, and Blake3KeyedKdfErrorKind.
/// // Act: project name() spellings and collect each ALL slice into a BTreeSet.
/// // Assert: spellings match canonical snake-case strings and BTreeSet iteration matches ALL order.
/// use std::collections::BTreeSet;
/// use concrete_kdf_blake3_keyed::error::{
///     Blake3KeyedFramingReason, Blake3KeyedFramingStage, Blake3KeyedKdfErrorKind,
/// };
///
/// // Arrange
/// let stages = Blake3KeyedFramingStage::ALL;
/// let reasons = Blake3KeyedFramingReason::ALL;
/// let kinds = Blake3KeyedKdfErrorKind::ALL;
///
/// // Act
/// let stage_names = stages.map(Blake3KeyedFramingStage::name);
/// let reason_names = reasons.map(Blake3KeyedFramingReason::name);
/// let ordered_kinds: Vec<Blake3KeyedKdfErrorKind> = BTreeSet::from(kinds).into_iter().collect();
///
/// // Assert
/// assert_eq!(
///     stage_names,
///     [
///         "domain_customization",
///         "key_material",
///         "public_transcript",
///         "output_descriptor",
///     ]
/// );
/// assert_eq!(
///     reason_names,
///     [
///         "length_prefix_overflow",
///         "buffer_limit_exceeded",
///         "malformed_context_encoding",
///         "field_count_mismatch",
///     ]
/// );
/// assert_eq!(ordered_kinds, kinds.to_vec());
/// assert_eq!(kinds[0].name(), "operation_mode_refused");
/// assert_eq!(kinds[12].name(), "single_use_boundary_custody");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Blake3KeyedFramingStage {
    /// Framing the domain-separation customization label (`"domain_customization"`).
    DomainCustomization,
    /// Framing or validating key material input bounds (`"key_material"`).
    KeyMaterial,
    /// Framing the public derivation-context transcript (`"public_transcript"`).
    PublicTranscript,
    /// Framing the output descriptor and requested width (`"output_descriptor"`).
    OutputDescriptor,
}

/// Closed transcript-framing refusal reason classifying why canonical transcript framing refused
/// an input without retaining raw bytes or vendor/codec error types.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Blake3KeyedFramingReason {
    /// A canonical length prefix overflowed its bounded wire representation (`"length_prefix_overflow"`).
    LengthPrefixOverflow,
    /// The canonical transcript exceeded the bounded framing buffer limit (`"buffer_limit_exceeded"`).
    BufferLimitExceeded,
    /// Public derivation-context bytes violated canonical framing encoding rules (`"malformed_context_encoding"`).
    MalformedContextEncoding,
    /// The canonical transcript carried an unexpected framed field count (`"field_count_mismatch"`).
    FieldCountMismatch,
}

/// Closed failure-kind identifier mirroring every variant of [`Blake3KeyedKdfFailureDetail`] for
/// instrumentation and callers without parsing `Debug` or `Display` text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Blake3KeyedKdfErrorKind {
    /// Operation mode outside classical single-key confinement (`"operation_mode_refused"`).
    OperationModeRefused,
    /// Domain profile outside classical `BLAKE3` confinement (`"domain_profile_refused"`).
    DomainProfileRefused,
    /// Derivation context kind outside classical `BLAKE3` confinement (`"context_kind_refused"`).
    ContextKindRefused,
    /// Forbidden `SecondaryKey` slot supplied to single-key `BLAKE3` derivation (`"secondary_key_forbidden"`).
    SecondaryKeyForbidden,
    /// Primary key byte length outside declared bounds (`"primary_key_length_invalid"`).
    PrimaryKeyLengthInvalid,
    /// Customization label byte length outside declared bounds (`"customization_label_invalid"`).
    CustomizationLabelInvalid,
    /// Required public derivation context was empty (`"derivation_context_empty"`).
    DerivationContextEmpty,
    /// Public derivation context exceeded the maximum byte bound (`"derivation_context_oversized"`).
    DerivationContextOversized,
    /// Requested output width fell outside declared bounds (`"output_width_invalid"`).
    OutputWidthInvalid,
    /// Canonical transcript framing refused an input (`"canonical_framing_failed"`).
    CanonicalFramingFailed,
    /// Key-material schedule or XOF output width diverged from expected length (`"key_material_schedule_failed"`).
    KeyMaterialScheduleFailed,
    /// Underlying [`SecretWrapperError`] from [`boundary_wrappers::secret_wrapper`] (`"secret_boundary_custody"`).
    SecretBoundaryCustody,
    /// Underlying [`SingleUseWrapperError`] from [`boundary_wrappers::single_use_wrapper`] (`"single_use_boundary_custody"`).
    SingleUseBoundaryCustody,
}

/// Owned, `Copy`, secret-free failure detail capturing every classical `BLAKE3` keyed derivation,
/// confinement, byte-bound, canonical-framing, key-schedule, and boundary-wrapper custody refusal
/// with zero `String`, zero `Vec<u8>`, zero `Arc`/`Rc`, and zero raw secret bytes.
///
/// # Examples
///
/// ```
/// // Covers: CR-05, BRANCH-FAILURE-DETAIL-CONFINEMENT-AND-BOUNDS, BRANCH-FAILURE-DETAIL-BOUNDARY-WRAPPER-SOURCE
/// // Contract: Blake3KeyedKdfFailureDetail maps every variant to its Blake3KeyedKdfErrorKind, formats secret-free Display text, returns None from Error::source on confinement/bound/framing/schedule variants, and chains exact upstream boundary-wrapper errors on custody variants.
/// // Arrange: a CanonicalFramingFailed detail and a SecretBoundaryCustody detail wrapping SecretWrapperError::EmptyDigestKey.
/// // Act: inspect kind(), Display output, and std::error::Error::source() on both details.
/// // Assert: CanonicalFramingFailed maps to CanonicalFramingFailed kind with None source and secret-free Display; SecretBoundaryCustody maps to SecretBoundaryCustody kind and chains SecretWrapperError::EmptyDigestKey unchanged.
/// use std::error::Error;
/// use boundary_wrappers::secret_wrapper::SecretWrapperError;
/// use concrete_kdf_blake3_keyed::error::{
///     Blake3KeyedFramingReason, Blake3KeyedFramingStage, Blake3KeyedKdfErrorKind,
///     Blake3KeyedKdfFailureDetail,
/// };
///
/// // Arrange
/// let framing = Blake3KeyedKdfFailureDetail::CanonicalFramingFailed {
///     stage: Blake3KeyedFramingStage::PublicTranscript,
///     reason: Blake3KeyedFramingReason::BufferLimitExceeded,
///     actual_bytes: 512,
///     max_bytes: 256,
/// };
/// let custody = Blake3KeyedKdfFailureDetail::SecretBoundaryCustody {
///     source: SecretWrapperError::EmptyDigestKey,
/// };
///
/// // Act
/// let framing_text = framing.to_string();
/// let custody_text = custody.to_string();
/// let chained = custody
///     .source()
///     .and_then(|err| err.downcast_ref::<SecretWrapperError>())
///     .copied();
///
/// // Assert
/// assert_eq!(framing.kind(), Blake3KeyedKdfErrorKind::CanonicalFramingFailed);
/// assert!(framing.source().is_none());
/// assert!(framing_text.contains("public_transcript"));
/// assert!(framing_text.contains("buffer_limit_exceeded"));
/// assert_eq!(custody.kind(), Blake3KeyedKdfErrorKind::SecretBoundaryCustody);
/// assert_eq!(chained, Some(SecretWrapperError::EmptyDigestKey));
/// assert!(custody_text.contains("secret_boundary_custody"));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Blake3KeyedKdfFailureDetail {
    /// Supplied [`KdfOperationMode`] is outside `BLAKE3_KEYED_ACCEPTED_OPERATION_MODES`.
    OperationModeRefused {
        /// Refused operation mode (e.g., `KdfOperationMode::DualPrfCombine`).
        operation_mode: KdfOperationMode,
    },
    /// Supplied [`KdfDomainProfile`] is outside `BLAKE3_KEYED_ACCEPTED_DOMAIN_PROFILES`.
    DomainProfileRefused {
        /// Refused domain profile.
        domain_profile: KdfDomainProfile,
    },
    /// Supplied [`KdfContextKind`] is outside `BLAKE3_KEYED_ACCEPTED_CONTEXT_KINDS`.
    ContextKindRefused {
        /// Refused context kind.
        context_kind: KdfContextKind,
    },
    /// Non-empty `SecondaryKey` input supplied to classical single-key `BLAKE3` derivation.
    SecondaryKeyForbidden,
    /// Primary key byte length fell outside `[min_bytes, max_bytes]`.
    PrimaryKeyLengthInvalid {
        /// Actual byte length observed on the primary key input.
        actual_bytes: usize,
        /// Minimum permitted key byte length.
        min_bytes: usize,
        /// Maximum permitted key byte length.
        max_bytes: usize,
    },
    /// Domain customization label byte length fell outside `[min_bytes, max_bytes]`.
    CustomizationLabelInvalid {
        /// Actual byte length observed on the customization label.
        actual_bytes: usize,
        /// Minimum permitted customization label byte length.
        min_bytes: usize,
        /// Maximum permitted customization label byte length.
        max_bytes: usize,
    },
    /// Required public derivation context was empty for the given [`KdfContextKind`].
    DerivationContextEmpty {
        /// Context kind requiring non-empty public derivation context.
        context_kind: KdfContextKind,
    },
    /// Public derivation context exceeded `max_bytes`.
    DerivationContextOversized {
        /// Actual byte length observed on the public derivation context.
        actual_bytes: usize,
        /// Maximum permitted derivation context byte length.
        max_bytes: usize,
    },
    /// Requested output byte width fell outside `[expected_min_bytes, expected_max_bytes]`.
    OutputWidthInvalid {
        /// Requested output byte width.
        requested_bytes: usize,
        /// Minimum permitted output byte width for the target slot or declaration.
        expected_min_bytes: usize,
        /// Maximum permitted output byte width for the target slot or declaration.
        expected_max_bytes: usize,
    },
    /// Canonical transcript framing refused an input at `stage` for `reason`.
    CanonicalFramingFailed {
        /// Closed transcript-framing stage where the refusal occurred.
        stage: Blake3KeyedFramingStage,
        /// Closed transcript-framing refusal reason.
        reason: Blake3KeyedFramingReason,
        /// Actual byte length involved in the framing refusal.
        actual_bytes: usize,
        /// Maximum permitted byte bound for the framed stage.
        max_bytes: usize,
    },
    /// Fixed-width key-schedule or XOF output length diverged from `expected_bytes`.
    KeyMaterialScheduleFailed {
        /// Expected byte length for the key-schedule or XOF output.
        expected_bytes: usize,
        /// Actual byte length produced or observed.
        actual_bytes: usize,
    },
    /// Upstream [`SecretWrapperError`] preserved unchanged from [`boundary_wrappers::secret_wrapper`].
    SecretBoundaryCustody {
        /// Preserved secret-wrapper boundary error.
        source: SecretWrapperError,
    },
    /// Upstream [`SingleUseWrapperError`] preserved unchanged from [`boundary_wrappers::single_use_wrapper`].
    SingleUseBoundaryCustody {
        /// Preserved single-use-wrapper boundary error.
        source: SingleUseWrapperError,
    },
}

/// Move-only constructor parameters for [`Blake3KeyedKdfError::new`].
#[derive(Debug)]
pub struct Blake3KeyedKdfErrorParams {
    /// Optional KDF domain profile context in effect when the refusal occurred.
    pub domain_profile: Option<KdfDomainProfile>,
    /// Owned secret-free failure detail describing the refusal.
    pub detail: Blake3KeyedKdfFailureDetail,
    /// Move-only unconsumed single-use key inputs preserved for pre-effect recovery.
    pub unconsumed_inputs: KdfUnconsumedInputs,
}

/// Private heap-allocated state keeping [`Blake3KeyedKdfError`] compact (`<= 64` bytes) while
/// uniquely owning move-only [`KdfUnconsumedInputs`] with zero reference sharing.
pub(super) struct Blake3KeyedKdfErrorState {
    pub(super) member: KdfIdentifier,
    pub(super) domain_profile: Option<KdfDomainProfile>,
    pub(super) detail: Blake3KeyedKdfFailureDetail,
    pub(super) unconsumed_inputs: KdfUnconsumedInputs,
}

/// Uniquely owned, secret-free, thread-safe concrete member error for classical `BLAKE3` keyed
/// derivation ([`KdfIdentifier::Blake3Keyed`]) carrying move-only [`KdfUnconsumedInputs`] for
/// pre-effect recovery and lifting into [`kdf_port::error::KdfError`] as an opaque member source.
///
/// # Examples
///
/// ```
/// // Covers: CR-05, BRANCH-MEMBER-ERROR-CONSTRUCT-AND-ACCESSORS, BRANCH-MEMBER-ERROR-BOUNDARY-SOURCE-PROJECTION, BRANCH-RECOVER-UNCONSUMED-INPUTS-BY-MOVE, BRANCH-LIFT-INTO-KDF-ERROR-WITH-DOWNCAST-AND-RECOVERY, BRANCH-MEMBER-ERROR-DEBUG-DISPLAY-AND-SOURCE, BRANCH-MEMBER-ERROR-OUTER-EQUALITY
/// // Contract: Blake3KeyedKdfError pins member to Blake3Keyed with ValueRefusal disposition, projects boundary-wrapper sources, renders secret-free Debug/Display, compares equal by outer metadata and unconsumed inputs, recovers single-use inputs by move, and lifts into KdfError with reference downcast and input recovery.
/// // Arrange: two 32-byte single-use wrappers carrying sentinel secret bytes and a SecretBoundaryCustody detail.
/// // Act: construct Blake3KeyedKdfError values, inspect accessors/Debug/Display/Error::source/PartialEq, lift one into KdfError and downcast + recover inputs, and recover inputs via into_unconsumed_inputs on a second error.
/// // Assert: identical errors compare equal, Error::source chains ZeroDeclaredByteLength, Debug/Display omit sentinel bytes, lifted KdfError carries Blake3Keyed/ValueRefusal/stage_key None and downcasts to the empty-input member error whose member/disposition/pre_effect_disposition/domain_profile/detail/kind/boundary-source accessors match, and both lifted and direct recovery return 1 single-use input by move.
/// use std::error::Error;
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams, SecretWrapperError,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
/// use concrete_kdf_blake3_keyed::error::{
///     Blake3KeyedKdfError, Blake3KeyedKdfErrorKind, Blake3KeyedKdfErrorParams,
///     Blake3KeyedKdfFailureDetail, IntoKdfErrorParams,
/// };
/// use kdf_port::declaration::{KdfDomainProfile, KdfIdentifier};
/// use kdf_port::error::{
///     KdfDisposition, KdfPreEffectDisposition, KdfUnconsumedInputs, KdfUnconsumedKeyInput,
/// };
///
/// // Arrange
/// let make_inputs = || -> Result<KdfUnconsumedInputs, Box<dyn Error>> {
///     let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
///         form_descriptor: SecretFormDescriptor::PublisherDerivationSeed {
///             declared_byte_length: 32,
///         },
///         secret_bytes: b"DOCTEST_BLAKE3_SECRET_KEY_32BYT!".to_vec(),
///     })?;
///     let single_use = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///         form_descriptor: SingleUseFormDescriptor::Unscoped {
///             secret_form: secret.form_descriptor(),
///         },
///         material: SingleUseMaterial::Secret(secret),
///     })?;
///     Ok(KdfUnconsumedInputs {
///         primary_key: Some(KdfUnconsumedKeyInput::SecretMaterial(single_use)),
///         secondary_key: None,
///     })
/// };
/// let detail = Blake3KeyedKdfFailureDetail::SecretBoundaryCustody {
///     source: SecretWrapperError::ZeroDeclaredByteLength,
/// };
/// let error = Blake3KeyedKdfError::new(Blake3KeyedKdfErrorParams {
///     domain_profile: Some(KdfDomainProfile::PublisherPieceGroupKey),
///     detail,
///     unconsumed_inputs: make_inputs()?,
/// });
/// let second = Blake3KeyedKdfError::new(Blake3KeyedKdfErrorParams {
///     domain_profile: Some(KdfDomainProfile::PublisherPieceGroupKey),
///     detail,
///     unconsumed_inputs: make_inputs()?,
/// });
///
/// // Act
/// let debug_text = format!("{error:?}");
/// let display_text = format!("{error}");
/// let chained = error
///     .source()
///     .and_then(|src| src.downcast_ref::<SecretWrapperError>())
///     .copied();
/// let equal_errors = error == second;
/// let expected_downcast = Blake3KeyedKdfError::new(Blake3KeyedKdfErrorParams {
///     domain_profile: Some(KdfDomainProfile::PublisherPieceGroupKey),
///     detail,
///     unconsumed_inputs: KdfUnconsumedInputs::empty(),
/// });
/// let lifted = error.into_kdf_error(IntoKdfErrorParams {
///     disposition: KdfPreEffectDisposition::ValueRefusal,
/// });
/// let recovered_direct = second.into_unconsumed_inputs();
///
/// // Assert
/// assert!(equal_errors);
/// assert_eq!(chained, Some(SecretWrapperError::ZeroDeclaredByteLength));
/// assert!(!debug_text.contains("DOCTEST_BLAKE3_SECRET"));
/// assert!(!display_text.contains("DOCTEST_BLAKE3_SECRET"));
/// assert_eq!(lifted.member(), Some(KdfIdentifier::Blake3Keyed));
/// assert_eq!(lifted.disposition(), KdfDisposition::ValueRefusal);
/// assert_eq!(lifted.stage_key(), None);
/// let downcast = lifted
///     .downcast_member_source::<Blake3KeyedKdfError>()
///     .expect("opaque member source must downcast to Blake3KeyedKdfError");
/// assert_eq!(downcast, &expected_downcast);
/// assert_eq!(downcast.member(), KdfIdentifier::Blake3Keyed);
/// assert_eq!(downcast.disposition(), KdfDisposition::ValueRefusal);
/// assert_eq!(
///     downcast.pre_effect_disposition(),
///     KdfPreEffectDisposition::ValueRefusal
/// );
/// assert_eq!(
///     downcast.domain_profile(),
///     Some(KdfDomainProfile::PublisherPieceGroupKey)
/// );
/// assert_eq!(downcast.detail(), detail);
/// assert_eq!(downcast.kind(), Blake3KeyedKdfErrorKind::SecretBoundaryCustody);
/// assert_eq!(downcast.secret_wrapper_source(), Some(SecretWrapperError::ZeroDeclaredByteLength));
/// assert_eq!(downcast.single_use_wrapper_source(), None);
/// assert_eq!(lifted.into_unconsumed_inputs().count(), 1_usize);
/// assert_eq!(recovered_direct.count(), 1_usize);
/// # Ok::<(), Box<dyn Error>>(())
/// ```
pub struct Blake3KeyedKdfError {
    pub(super) state: Box<Blake3KeyedKdfErrorState>,
}

const _: () = assert!(std::mem::size_of::<Blake3KeyedKdfError>() <= 64);

/// Decomposed owned fields extracted by move via [`Blake3KeyedKdfError::into_parts`].
#[derive(Debug)]
pub struct Blake3KeyedKdfErrorParts {
    /// Fixed `kdf-port` member identifier ([`KdfIdentifier::Blake3Keyed`]).
    pub member: KdfIdentifier,
    /// Optional KDF domain profile context.
    pub domain_profile: Option<KdfDomainProfile>,
    /// Owned secret-free failure detail.
    pub detail: Blake3KeyedKdfFailureDetail,
    /// Move-only unconsumed single-use key inputs.
    pub unconsumed_inputs: KdfUnconsumedInputs,
}

/// Move-only split product returned by [`Blake3KeyedKdfError::split_unconsumed_inputs`], separating
/// the empty-input member error for [`kdf_port::error::OpaqueKdfMemberError`] boxing from the
/// original moved [`KdfUnconsumedInputs`].
///
/// # Examples
///
/// ```
/// // Covers: CR-05, BRANCH-SPLIT-FOR-OPAQUE-MEMBER-SOURCE
/// // Contract: split_unconsumed_inputs moves unconsumed single-use inputs out while preserving member, domain_profile, and detail on member_error with empty unconsumed_inputs.
/// // Arrange: a Blake3KeyedKdfError carrying one PrimaryKey SingleUseWrapper and SecondaryKeyForbidden detail.
/// // Act: invoke split_unconsumed_inputs on the error.
/// // Assert: split.member_error preserves Blake3Keyed, AssetSeed, and SecondaryKeyForbidden with empty unconsumed_inputs while split.unconsumed_inputs holds the moved key input.
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
/// use concrete_kdf_blake3_keyed::error::{
///     Blake3KeyedKdfError, Blake3KeyedKdfErrorParams, Blake3KeyedKdfFailureDetail,
/// };
/// use kdf_port::declaration::{KdfDomainProfile, KdfIdentifier};
/// use kdf_port::error::{KdfUnconsumedInputs, KdfUnconsumedKeyInput};
///
/// // Arrange
/// let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::WrappingKey {
///         declared_byte_length: 32,
///     },
///     secret_bytes: vec![0x3C_u8; 32],
/// })?;
/// let single_use = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: SingleUseFormDescriptor::Unscoped {
///         secret_form: secret.form_descriptor(),
///     },
///     material: SingleUseMaterial::Secret(secret),
/// })?;
/// let error = Blake3KeyedKdfError::new(Blake3KeyedKdfErrorParams {
///     domain_profile: Some(KdfDomainProfile::AssetSeed),
///     detail: Blake3KeyedKdfFailureDetail::SecondaryKeyForbidden,
///     unconsumed_inputs: KdfUnconsumedInputs {
///         primary_key: Some(KdfUnconsumedKeyInput::SecretMaterial(single_use)),
///         secondary_key: None,
///     },
/// });
///
/// // Act
/// let split = error.split_unconsumed_inputs();
///
/// // Assert
/// assert_eq!(split.member_error.member(), KdfIdentifier::Blake3Keyed);
/// assert_eq!(split.member_error.domain_profile(), Some(KdfDomainProfile::AssetSeed));
/// assert_eq!(split.member_error.detail(), Blake3KeyedKdfFailureDetail::SecondaryKeyForbidden);
/// assert!(split.member_error.unconsumed_inputs().is_empty());
/// assert!(!split.member_error.has_unconsumed_inputs());
/// assert_eq!(split.unconsumed_inputs.count(), 1_usize);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
pub struct Blake3KeyedKdfErrorSplit {
    /// Member error retaining identical `member`, `domain_profile`, and `detail` with empty
    /// `unconsumed_inputs`.
    pub member_error: Blake3KeyedKdfError,
    /// Original move-only unconsumed single-use key inputs extracted by value.
    pub unconsumed_inputs: KdfUnconsumedInputs,
}

/// Parameters controlling [`Blake3KeyedKdfError::into_kdf_error`] lifting into
/// [`kdf_port::error::KdfError`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IntoKdfErrorParams {
    /// Narrowed pre-effect disposition attached to the lifted [`kdf_port::error::KdfError`].
    pub disposition: KdfPreEffectDisposition,
}
