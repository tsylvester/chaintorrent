//! Closed error-domain and refusal-kind identifiers, boundary identifier-admission error, and uniquely owned thread-safe secret-safe `Kmac256Error` for [`super`].

use crate::declaration::Kmac256DeclarationError;
use kdf_port::declaration::{
    KdfContextKind, KdfDomainProfile, KdfInputSlot, KdfKeyInputKind, KdfOutputKind,
    KdfOutputWidthDescriptor,
};
use kdf_port::error::OpaqueKdfMemberError;

pub(super) type InternalIdentifierAdmissionReturn<T> = Result<T, Kmac256IdentifierAdmissionError>;

/// Closed identifier naming every closed-set error identifier domain in [`super`] for typed boundary refusals (`CR-05`).
///
/// # Examples
///
/// ```
/// // Covers: CR-05@v2, BRANCH-ERROR-IDENTIFIER-SPELLING, BRANCH-ERROR-IDENTIFIER-WIRE-CODE, BRANCH-ERROR-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-ERROR-IDENTIFIER-REFUSE-UNRECOGNIZED-NAME, BRANCH-ERROR-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-ERROR-IDENTIFIER-REFUSE-INVALID-WIRE-CODE, BRANCH-CLOSED-SET-ORDER
/// // Contract: Kmac256ErrorDomain maps Domain and RefusalKind to canonical snake-case spellings and nonzero wire codes 1..=2, round-trips known names and wire codes, refuses unrecognized spellings and 0_u8 wire codes closed, and orders Domain before RefusalKind in BTreeSet.
/// // Arrange: Kmac256ErrorDomain::Domain and Kmac256ErrorDomain::RefusalKind alongside boundary inputs "refusal_kind", "unknown_domain", 1_u8, and 0_u8.
/// // Act: inspect name() and wire_code(), admit known and invalid names and wire codes, and collect variants in reverse order into a BTreeSet.
/// // Assert: spellings are "domain" and "refusal_kind", wire codes are 1_u8 and 2_u8, known inputs admit to exact variants, invalid inputs return UnrecognizedName and InvalidWireCode under Kmac256ErrorDomain::Domain, and BTreeSet iterates in ALL order.
/// use std::collections::BTreeSet;
///
/// use concrete_kdf_kmac256::error::{Kmac256ErrorDomain, Kmac256IdentifierAdmissionError};
///
/// // Arrange
/// let domain = Kmac256ErrorDomain::Domain;
/// let refusal_kind = Kmac256ErrorDomain::RefusalKind;
///
/// // Act
/// let admitted_name = Kmac256ErrorDomain::try_from_name("refusal_kind");
/// let refused_name = Kmac256ErrorDomain::try_from("unknown_domain");
/// let admitted_code = Kmac256ErrorDomain::try_from_wire_code(1_u8);
/// let refused_code = Kmac256ErrorDomain::try_from(0_u8);
/// let ordered: Vec<_> = BTreeSet::from([refusal_kind, domain, refusal_kind])
///     .into_iter()
///     .collect();
///
/// // Assert
/// assert_eq!(domain.name(), "domain");
/// assert_eq!(refusal_kind.name(), "refusal_kind");
/// assert_eq!(domain.wire_code(), 1_u8);
/// assert_eq!(refusal_kind.wire_code(), 2_u8);
/// assert_eq!(admitted_name, Ok(Kmac256ErrorDomain::RefusalKind));
/// assert_eq!(
///     refused_name,
///     Err(Kmac256IdentifierAdmissionError::UnrecognizedName {
///         domain: Kmac256ErrorDomain::Domain,
///         unrecognized_name: "unknown_domain".to_owned(),
///     })
/// );
/// assert_eq!(admitted_code, Ok(Kmac256ErrorDomain::Domain));
/// assert_eq!(
///     refused_code,
///     Err(Kmac256IdentifierAdmissionError::InvalidWireCode {
///         domain: Kmac256ErrorDomain::Domain,
///         wire_code: 0_u8,
///     })
/// );
/// assert_eq!(ordered, Kmac256ErrorDomain::ALL);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kmac256ErrorDomain {
    /// Closed error-domain identifier set itself (`"domain"`, wire code `1_u8`).
    Domain,
    /// Closed `KMAC256` member refusal-kind identifier set (`"refusal_kind"`, wire code `2_u8`).
    RefusalKind,
}

/// Named two-arm boundary admission outcome for [`Kmac256ErrorDomain`].
pub type Kmac256ErrorDomainAdmissionReturn =
    Result<Kmac256ErrorDomain, Kmac256IdentifierAdmissionError>;

/// Closed identifier classifying every [`Kmac256Error`] variant as a canonical lowercase snake-case identifier for secret-free structured classification (`CR-05`).
///
/// # Examples
///
/// ```
/// // Covers: CR-05@v2, BRANCH-ERROR-IDENTIFIER-SPELLING, BRANCH-ERROR-IDENTIFIER-WIRE-CODE, BRANCH-ERROR-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-ERROR-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-CLOSED-SET-ORDER
/// // Contract: Kmac256RefusalKind exposes all seventeen refusal variants in strictly ascending Ord and nonzero wire-code order (1_u8..=17_u8) and round-trips canonical snake-case names and wire codes.
/// // Arrange: Kmac256RefusalKind::ALL alongside boundary string "output_bit_length_overflow" and wire code 17_u8.
/// // Act: admit the boundary string and wire code and collect ALL in reverse order into a BTreeSet.
/// // Assert: ALL has 17 variants starting at ("empty_customization", 1_u8) and ending at ("declaration", 17_u8), admissions return OutputBitLengthOverflow and Declaration, and BTreeSet iteration matches ALL.
/// use std::collections::BTreeSet;
///
/// use concrete_kdf_kmac256::error::Kmac256RefusalKind;
///
/// // Arrange
/// let all = Kmac256RefusalKind::ALL;
///
/// // Act
/// let by_name = Kmac256RefusalKind::try_from_name("output_bit_length_overflow")?;
/// let by_code = Kmac256RefusalKind::try_from_wire_code(17_u8)?;
/// let ordered: Vec<_> = all.into_iter().rev().collect::<BTreeSet<_>>().into_iter().collect();
///
/// // Assert
/// assert_eq!(all.len(), 17_usize);
/// assert_eq!(Kmac256RefusalKind::EmptyCustomization.name(), "empty_customization");
/// assert_eq!(Kmac256RefusalKind::EmptyCustomization.wire_code(), 1_u8);
/// assert_eq!(Kmac256RefusalKind::Declaration.name(), "declaration");
/// assert_eq!(Kmac256RefusalKind::Declaration.wire_code(), 17_u8);
/// assert_eq!(by_name, Kmac256RefusalKind::OutputBitLengthOverflow);
/// assert_eq!(by_code, Kmac256RefusalKind::Declaration);
/// assert_eq!(ordered, all);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kmac256RefusalKind {
    /// Domain customization label was empty (`"empty_customization"`, wire code `1_u8`).
    EmptyCustomization,
    /// Domain customization label exceeded [`crate::declaration::KMAC256_MAX_CUSTOMIZATION_BYTES`] (`"customization_exceeds_maximum"`, wire code `2_u8`).
    CustomizationExceedsMaximum,
    /// Domain customization label violated printable non-padded ASCII invariants (`"non_canonical_customization_ascii"`, wire code `3_u8`).
    NonCanonicalCustomizationAscii,
    /// Domain customization policy disagreed with whether the selected [`KdfDomainProfile`] fixes a protocol customization label (`"customization_policy_mismatch"`, wire code `4_u8`).
    CustomizationPolicyMismatch,
    /// Custom domain customization label collided with [`kdf_port::declaration::RESERVED_PROTOCOL_DOMAIN_PREFIX`] or [`kdf_port::declaration::PLAINTEXT_ROOT_KEY_CUSTOMIZATION`] (`"reserved_customization_label"`, wire code `5_u8`).
    ReservedCustomizationLabel,
    /// Requested derived output width fell below [`crate::declaration::KMAC256_MIN_OUTPUT_BYTES`] (`"output_width_below_minimum"`, wire code `6_u8`).
    OutputWidthBelowMinimum,
    /// Requested derived output width exceeded [`crate::declaration::KMAC256_MAX_OUTPUT_BYTES`] (`"output_width_exceeds_maximum"`, wire code `7_u8`).
    OutputWidthExceedsMaximum,
    /// Requested derived output byte width overflowed `right_encode(L)` bit-length framing or exceeded [`crate::declaration::KMAC256_MAX_OUTPUT_BITS`] (`"output_bit_length_overflow"`, wire code `8_u8`).
    OutputBitLengthOverflow,
    /// Requested [`KdfOutputWidthDescriptor`] disagreed with the target output form's declared byte width (`"output_width_form_mismatch"`, wire code `9_u8`).
    OutputWidthFormMismatch,
    /// Decoded input-key byte length fell outside [`crate::declaration::KMAC256_MIN_KEY_BYTES`]..=[`crate::declaration::KMAC256_MAX_KEY_BYTES`] (`"key_length_out_of_bounds"`, wire code `10_u8`).
    KeyLengthOutOfBounds,
    /// Decoded input-key byte length disagreed with the slot's declared key form byte length (`"key_length_form_mismatch"`, wire code `11_u8`).
    KeyLengthFormMismatch,
    /// Structured or pairwise derivation-context slot requiring non-empty bytes was empty (`"empty_required_context"`, wire code `12_u8`).
    EmptyRequiredContext,
    /// Encoded derivation-context byte length exceeded [`crate::declaration::KMAC256_MAX_CONTEXT_BYTES`] (`"context_length_exceeds_maximum"`, wire code `13_u8`).
    ContextLengthExceedsMaximum,
    /// Upstream boundary-product or receipt decoding failed on an input slot (`"input_decode"`, wire code `14_u8`).
    InputDecode,
    /// Dual-PRF or canonical transcript framing failed (`"transcript_framing"`, wire code `15_u8`).
    TranscriptFraming,
    /// Output wrapper or protocol-product encoding failed (`"output_encode"`, wire code `16_u8`).
    OutputEncode,
    /// Static declaration or cross-slot form validation refused the invocation (`"declaration"`, wire code `17_u8`).
    Declaration,
}

/// Named two-arm boundary admission outcome for [`Kmac256RefusalKind`].
pub type Kmac256RefusalKindAdmissionReturn =
    Result<Kmac256RefusalKind, Kmac256IdentifierAdmissionError>;

/// Secret-free boundary identifier-admission error returned when text or a `u8` wire code matches no closed variant in [`Kmac256ErrorDomain`] or [`Kmac256RefusalKind`] (`CR-05`).
///
/// # Examples
///
/// ```
/// // Covers: CR-05@v2, BRANCH-IDENTIFIER-ADMISSION-ERROR-DISPLAY-AND-SOURCE, BRANCH-ERROR-IDENTIFIER-REFUSE-UNRECOGNIZED-NAME, BRANCH-ERROR-IDENTIFIER-REFUSE-INVALID-WIRE-CODE
/// // Contract: Kmac256RefusalKind boundary admissions refuse unrecognized spellings and 0_u8 with Kmac256IdentifierAdmissionError variants that format secret-free diagnostics from canonical domain.name() and the rejected value without Debug identifier text and return None from Error::source.
/// // Arrange: boundary refusals returned by Kmac256RefusalKind::try_from_name("legacy_sha256") and Kmac256RefusalKind::try_from_wire_code(0_u8).
/// // Act: format both refusals via Display and query std::error::Error::source.
/// // Assert: refusals equal UnrecognizedName and InvalidWireCode under Kmac256ErrorDomain::RefusalKind, formatted diagnostics contain canonical "refusal_kind" and the rejected "legacy_sha256" or "0" value, omit Debug PascalCase "RefusalKind", and report None from source().
/// use std::error::Error;
///
/// use concrete_kdf_kmac256::error::{
///     Kmac256ErrorDomain, Kmac256IdentifierAdmissionError, Kmac256RefusalKind,
/// };
///
/// // Arrange
/// let bad_name_err = Kmac256RefusalKind::try_from_name("legacy_sha256").unwrap_err();
/// let bad_code_err = Kmac256RefusalKind::try_from_wire_code(0_u8).unwrap_err();
///
/// // Act
/// let name_text = bad_name_err.to_string();
/// let code_text = bad_code_err.to_string();
///
/// // Assert
/// assert_eq!(
///     bad_name_err,
///     Kmac256IdentifierAdmissionError::UnrecognizedName {
///         domain: Kmac256ErrorDomain::RefusalKind,
///         unrecognized_name: "legacy_sha256".to_owned(),
///     }
/// );
/// assert_eq!(
///     bad_code_err,
///     Kmac256IdentifierAdmissionError::InvalidWireCode {
///         domain: Kmac256ErrorDomain::RefusalKind,
///         wire_code: 0_u8,
///     }
/// );
/// assert!(name_text.contains("refusal_kind"));
/// assert!(name_text.contains("legacy_sha256"));
/// assert!(!name_text.contains("RefusalKind"));
/// assert!(code_text.contains("refusal_kind"));
/// assert!(code_text.contains('0'));
/// assert!(!code_text.contains("RefusalKind"));
/// assert!(bad_name_err.source().is_none());
/// assert!(bad_code_err.source().is_none());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kmac256IdentifierAdmissionError {
    /// Boundary string matched no canonical spelling in `domain`.
    UnrecognizedName {
        /// Closed error identifier domain that refused the spelling.
        domain: Kmac256ErrorDomain,
        /// Rejected boundary spelling string.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code matched no declared nonzero code in `domain` (including reserved `0_u8`).
    InvalidWireCode {
        /// Closed error identifier domain that refused the wire code.
        domain: Kmac256ErrorDomain,
        /// Rejected `u8` wire code.
        wire_code: u8,
    },
}

/// Uniquely owned, thread-safe, secret-safe member error for `NIST SP 800-185` `KMAC256` (`KdfIdentifier::Kmac256`) with zero vendor type leakage (`CR-05`).
///
/// # Examples
///
/// ```
/// // Covers: CR-05@v2, BRANCH-KMAC256-ERROR-KIND-MEMBER-AND-DISPOSITION, BRANCH-KMAC256-ERROR-DOMAIN-PROFILE-AND-SLOT-PROJECTIONS, BRANCH-KMAC256-ERROR-INNER-SOURCE-DOWNCAST-HIT, BRANCH-KMAC256-ERROR-INNER-SOURCE-DOWNCAST-MISS-OR-ABSENT, BRANCH-KMAC256-ERROR-FROM-DECLARATION-ERRORS, BRANCH-KMAC256-ERROR-INTO-OPAQUE-KDF-MEMBER-AND-CAUSE, BRANCH-KMAC256-ERROR-DOWNCAST-FROM-KDF-ERROR-HIT, BRANCH-KMAC256-ERROR-DOWNCAST-FROM-KDF-ERROR-MISS, BRANCH-KMAC256-ERROR-OUTER-EQUALITY, BRANCH-KMAC256-ERROR-DISPLAY-SECRET-FREE, BRANCH-KMAC256-ERROR-SOURCE-DELEGATE, BRANCH-KMAC256-ERROR-SOURCE-NONE
/// // Contract: Kmac256Error classifies every refusal under KdfIdentifier::Kmac256 and pre-effect ValueRefusal, projects domain_profile/affected_slot/declaration_error, recovers nested opaque sources by reference, converts declaration errors losslessly, packages into KdfError and KdfErrorCause with reference downcasting confined to KdfIdentifier::Kmac256, implements outer PartialEq, formats secret-free Display, and delegates Error::source solely on opaque and declaration variants.
/// // Arrange: a direct EmptyRequiredContext error, two InputDecode errors wrapping distinct KdfDeclarationError inner sources on PrimaryKey, converted Kmac256DeclarationError and KdfDeclarationError refusals, and a mismatched Blake3Keyed KdfError.
/// // Act: inspect classification, metadata projections, opaque_inner_source, and inner-source downcasts, package into KdfErrorCause and KdfError::pre_effect_member_source, attempt reference downcasts across cause, Kmac256, and Blake3Keyed outer errors, compare outer equality, format Display, and query Error::source.
/// // Assert: kind/member/disposition match, direct and declaration projections and Error::source downcasts match exact expected values, opaque_inner_source is None on direct errors, inner-source downcast hits KdfDeclarationError and misses Kmac256IdentifierAdmissionError, outer equality ignores distinct opaque boxed sources on matching slots, downcast_from_cause and downcast_from_kdf_error recover exact whole Kmac256Error values (including nested inner source) on Kmac256 and return None on Blake3Keyed, and Display emits canonical snake-case spellings.
/// use std::error::Error;
///
/// use concrete_kdf_kmac256::declaration::Kmac256DeclarationError;
/// use concrete_kdf_kmac256::error::{
///     Kmac256Error, Kmac256IdentifierAdmissionError, Kmac256RefusalKind,
/// };
/// use kdf_port::declaration::{
///     KdfContextKind, KdfDeclarationError, KdfDomainProfile, KdfIdentifier, KdfInputSlot,
/// };
/// use kdf_port::error::{
///     KdfDisposition, KdfError, KdfPreEffectDisposition, KdfPreEffectMemberErrorParams,
///     KdfUnconsumedInputs,
/// };
///
/// // Arrange
/// let direct = Kmac256Error::EmptyRequiredContext {
///     domain_profile: KdfDomainProfile::Q17gHybridKem,
///     context_kind: KdfContextKind::PairwiseSessionTranscript,
/// };
/// let decode_a = Kmac256Error::InputDecode {
///     slot: KdfInputSlot::PrimaryKey,
///     source: Box::new(KdfDeclarationError::EmptyCustomDomainLabel),
/// };
/// let decode_b = Kmac256Error::InputDecode {
///     slot: KdfInputSlot::PrimaryKey,
///     source: Box::new(KdfDeclarationError::PublicSingleUseOutputForbidden),
/// };
/// let from_decl = Kmac256Error::from(Kmac256DeclarationError::MissingSecondaryKeySlot {
///     domain_profile: KdfDomainProfile::AlternativeDDualKem,
/// });
/// let from_port_decl = Kmac256Error::from(KdfDeclarationError::EmptyCustomDomainLabel);
///
/// // Act
/// let direct_display = direct.to_string();
/// let inner_hit = decode_a
///     .downcast_inner_source::<KdfDeclarationError>()
///     .cloned();
/// let inner_miss = decode_a
///     .downcast_inner_source::<Kmac256IdentifierAdmissionError>()
///     .cloned();
/// let direct_inner_absent = direct.opaque_inner_source();
/// let outer_eq = decode_a == decode_b;
/// let cause = from_port_decl.into_kdf_error_cause();
/// let cause_hit = Kmac256Error::downcast_from_cause(&cause);
/// let kmac_kdf_err = KdfError::pre_effect_member_source(KdfPreEffectMemberErrorParams {
///     disposition: decode_a.pre_effect_disposition(),
///     member: decode_a.member(),
///     domain_profile: Some(KdfDomainProfile::PublisherRoot),
///     stage_key: None,
///     source: decode_a.into_opaque_member_error(),
///     unconsumed_inputs: KdfUnconsumedInputs::empty(),
/// });
/// let blake3_kdf_err = KdfError::pre_effect_member_source(KdfPreEffectMemberErrorParams {
///     disposition: KdfPreEffectDisposition::ValueRefusal,
///     member: KdfIdentifier::Blake3Keyed,
///     domain_profile: None,
///     stage_key: None,
///     source: decode_b.into_opaque_member_error(),
///     unconsumed_inputs: KdfUnconsumedInputs::empty(),
/// });
///
/// let kmac_hit = Kmac256Error::downcast_from_kdf_error(&kmac_kdf_err);
/// let blake3_miss = Kmac256Error::downcast_from_kdf_error(&blake3_kdf_err);
/// let expected_decl_err = Kmac256DeclarationError::MissingSecondaryKeySlot {
///     domain_profile: KdfDomainProfile::AlternativeDDualKem,
/// };
/// let expected_kmac_err = Kmac256Error::InputDecode {
///     slot: KdfInputSlot::PrimaryKey,
///     source: Box::new(KdfDeclarationError::PublicSingleUseOutputForbidden),
/// };
///
/// // Assert
/// assert_eq!(direct.kind(), Kmac256RefusalKind::EmptyRequiredContext);
/// assert_eq!(direct.member(), KdfIdentifier::Kmac256);
/// assert_eq!(direct.pre_effect_disposition(), KdfPreEffectDisposition::ValueRefusal);
/// assert_eq!(direct.disposition(), KdfDisposition::ValueRefusal);
/// assert_eq!(direct.domain_profile(), Some(KdfDomainProfile::Q17gHybridKem));
/// assert_eq!(direct.affected_slot(), Some(KdfInputSlot::DerivationContext));
/// assert_eq!(direct.declaration_error(), None);
/// assert!(direct_inner_absent.is_none());
/// assert!(direct.source().is_none());
/// assert!(direct_display.contains("q17g_hybrid_kem"));
/// assert!(direct_display.contains("pairwise_session_transcript"));
/// assert_eq!(inner_hit, Some(KdfDeclarationError::EmptyCustomDomainLabel));
/// assert_eq!(inner_miss, None);
/// assert!(outer_eq);
/// assert_eq!(from_decl.domain_profile(), Some(KdfDomainProfile::AlternativeDDualKem));
/// assert_eq!(from_decl.affected_slot(), Some(KdfInputSlot::SecondaryKey));
/// assert_eq!(from_decl.declaration_error(), Some(&expected_decl_err));
/// assert_eq!(
///     from_decl
///         .source()
///         .and_then(|src| src.downcast_ref::<Kmac256DeclarationError>()),
///     Some(&expected_decl_err)
/// );
/// assert_eq!(
///     cause_hit,
///     Some(&Kmac256Error::Declaration(Kmac256DeclarationError::PortDeclaration(
///         KdfDeclarationError::EmptyCustomDomainLabel,
///     )))
/// );
/// assert_eq!(kmac_hit, Some(&expected_kmac_err));
/// assert_eq!(
///     kmac_hit.and_then(Kmac256Error::downcast_inner_source::<KdfDeclarationError>),
///     Some(&KdfDeclarationError::EmptyCustomDomainLabel)
/// );
/// assert_eq!(blake3_miss, None);
/// ```
#[derive(Debug)]
pub enum Kmac256Error {
    /// Domain customization label was empty (`<` [`crate::declaration::KMAC256_MIN_CUSTOMIZATION_BYTES`]).
    EmptyCustomization {
        /// Active protocol or custom KDF domain profile.
        domain_profile: KdfDomainProfile,
    },
    /// Domain customization label exceeded [`crate::declaration::KMAC256_MAX_CUSTOMIZATION_BYTES`].
    CustomizationExceedsMaximum {
        /// Active protocol or custom KDF domain profile.
        domain_profile: KdfDomainProfile,
        /// Actual supplied customization byte length.
        actual_bytes: usize,
        /// Maximum permitted customization byte length.
        max_bytes: usize,
    },
    /// Domain customization label contained non-printable ASCII bytes or leading/trailing ASCII spaces.
    NonCanonicalCustomizationAscii {
        /// Active protocol or custom KDF domain profile.
        domain_profile: KdfDomainProfile,
    },
    /// Customization policy disagreed with whether `domain_profile` requires a fixed protocol customization label or an explicit custom label.
    CustomizationPolicyMismatch {
        /// Active protocol or custom KDF domain profile.
        domain_profile: KdfDomainProfile,
    },
    /// Custom customization label collided with [`kdf_port::declaration::RESERVED_PROTOCOL_DOMAIN_PREFIX`] or [`kdf_port::declaration::PLAINTEXT_ROOT_KEY_CUSTOMIZATION`].
    ReservedCustomizationLabel {
        /// Active custom KDF domain profile refusing the reserved label.
        domain_profile: KdfDomainProfile,
    },
    /// Requested derived output width fell below [`crate::declaration::KMAC256_MIN_OUTPUT_BYTES`].
    OutputWidthBelowMinimum {
        /// Actual requested output byte width.
        actual_bytes: usize,
        /// Minimum permitted output byte width.
        min_bytes: usize,
    },
    /// Requested derived output width exceeded [`crate::declaration::KMAC256_MAX_OUTPUT_BYTES`].
    OutputWidthExceedsMaximum {
        /// Actual requested output byte width.
        actual_bytes: usize,
        /// Maximum permitted output byte width.
        max_bytes: usize,
    },
    /// Requested output byte width overflowed `right_encode(L)` bit multiplication or exceeded [`crate::declaration::KMAC256_MAX_OUTPUT_BITS`].
    OutputBitLengthOverflow {
        /// Requested output byte width that overflowed or exceeded `max_bits`.
        requested_bytes: usize,
        /// Maximum permitted `right_encode(L)` bit length.
        max_bits: usize,
    },
    /// Requested [`KdfOutputWidthDescriptor`] disagreed with the target output form's declared byte length.
    OutputWidthFormMismatch {
        /// Active protocol or custom KDF domain profile.
        domain_profile: KdfDomainProfile,
        /// Requested output byte- and bit-width descriptor.
        requested_width: KdfOutputWidthDescriptor,
        /// Target output product form kind.
        output_kind: KdfOutputKind,
        /// Declared output byte length on the target output form descriptor.
        declared_form_bytes: usize,
    },
    /// Decoded key byte length fell outside [`crate::declaration::KMAC256_MIN_KEY_BYTES`]..=[`crate::declaration::KMAC256_MAX_KEY_BYTES`].
    KeyLengthOutOfBounds {
        /// Key input slot carrying the out-of-bounds key length.
        slot: KdfInputSlot,
        /// Key input form kind on `slot`.
        key_kind: KdfKeyInputKind,
        /// Actual decoded key byte length.
        actual_bytes: usize,
        /// Minimum permitted key byte length.
        min_bytes: usize,
        /// Maximum permitted key byte length.
        max_bytes: usize,
    },
    /// Decoded key byte length disagreed with the slot form descriptor's declared key byte length.
    KeyLengthFormMismatch {
        /// Key input slot whose decoded length disagreed with its declared form.
        slot: KdfInputSlot,
        /// Key input form kind on `slot`.
        key_kind: KdfKeyInputKind,
        /// Declared key byte length on the slot form descriptor.
        declared_form_bytes: usize,
        /// Actual decoded key byte length.
        actual_bytes: usize,
    },
    /// Derivation-context slot requiring non-empty bytes was empty.
    EmptyRequiredContext {
        /// Active KDF domain profile requiring non-empty context bytes.
        domain_profile: KdfDomainProfile,
        /// Derivation-context form kind requiring non-empty context bytes.
        context_kind: KdfContextKind,
    },
    /// Encoded derivation-context byte length exceeded [`crate::declaration::KMAC256_MAX_CONTEXT_BYTES`].
    ContextLengthExceedsMaximum {
        /// Derivation-context form kind whose encoded length exceeded `max_bytes`.
        context_kind: KdfContextKind,
        /// Actual encoded derivation-context byte length.
        actual_bytes: usize,
        /// Maximum permitted derivation-context byte length.
        max_bytes: usize,
    },
    /// Upstream boundary-product or receipt decoding failed on `slot`.
    InputDecode {
        /// Input slot whose boundary product or receipt failed decoding.
        slot: KdfInputSlot,
        /// Uniquely owned thread-safe opaque upstream decode error source.
        source: OpaqueKdfMemberError,
    },
    /// Canonical or dual-PRF transcript framing failed under `domain_profile`.
    TranscriptFraming {
        /// Active protocol or custom KDF domain profile.
        domain_profile: KdfDomainProfile,
        /// Uniquely owned thread-safe opaque canonical-codec or framing error source.
        source: OpaqueKdfMemberError,
    },
    /// Output wrapper or protocol-product encoding failed for `output_kind`.
    OutputEncode {
        /// Target output product form kind whose encoding failed.
        output_kind: KdfOutputKind,
        /// Uniquely owned thread-safe opaque output-encoding error source.
        source: OpaqueKdfMemberError,
    },
    /// Static declaration or cross-slot invocation-form refusal surfaced intact from [`crate::declaration`].
    Declaration(Kmac256DeclarationError),
}

/// Borrowed non-opaque projection of [`Kmac256Error`] enforcing exhaustive outer equality across all seventeen variants without comparing opaque boxed sources.
#[derive(PartialEq, Eq)]
pub(super) enum Kmac256ErrorOuterKey<'a> {
    /// Non-opaque projection of [`Kmac256Error::EmptyCustomization`].
    EmptyCustomization { domain_profile: KdfDomainProfile },
    /// Non-opaque projection of [`Kmac256Error::CustomizationExceedsMaximum`].
    CustomizationExceedsMaximum {
        domain_profile: KdfDomainProfile,
        actual_bytes: usize,
        max_bytes: usize,
    },
    /// Non-opaque projection of [`Kmac256Error::NonCanonicalCustomizationAscii`].
    NonCanonicalCustomizationAscii { domain_profile: KdfDomainProfile },
    /// Non-opaque projection of [`Kmac256Error::CustomizationPolicyMismatch`].
    CustomizationPolicyMismatch { domain_profile: KdfDomainProfile },
    /// Non-opaque projection of [`Kmac256Error::ReservedCustomizationLabel`].
    ReservedCustomizationLabel { domain_profile: KdfDomainProfile },
    /// Non-opaque projection of [`Kmac256Error::OutputWidthBelowMinimum`].
    OutputWidthBelowMinimum {
        actual_bytes: usize,
        min_bytes: usize,
    },
    /// Non-opaque projection of [`Kmac256Error::OutputWidthExceedsMaximum`].
    OutputWidthExceedsMaximum {
        actual_bytes: usize,
        max_bytes: usize,
    },
    /// Non-opaque projection of [`Kmac256Error::OutputBitLengthOverflow`].
    OutputBitLengthOverflow {
        requested_bytes: usize,
        max_bits: usize,
    },
    /// Non-opaque projection of [`Kmac256Error::OutputWidthFormMismatch`].
    OutputWidthFormMismatch {
        domain_profile: KdfDomainProfile,
        requested_width: KdfOutputWidthDescriptor,
        output_kind: KdfOutputKind,
        declared_form_bytes: usize,
    },
    /// Non-opaque projection of [`Kmac256Error::KeyLengthOutOfBounds`].
    KeyLengthOutOfBounds {
        slot: KdfInputSlot,
        key_kind: KdfKeyInputKind,
        actual_bytes: usize,
        min_bytes: usize,
        max_bytes: usize,
    },
    /// Non-opaque projection of [`Kmac256Error::KeyLengthFormMismatch`].
    KeyLengthFormMismatch {
        slot: KdfInputSlot,
        key_kind: KdfKeyInputKind,
        declared_form_bytes: usize,
        actual_bytes: usize,
    },
    /// Non-opaque projection of [`Kmac256Error::EmptyRequiredContext`].
    EmptyRequiredContext {
        domain_profile: KdfDomainProfile,
        context_kind: KdfContextKind,
    },
    /// Non-opaque projection of [`Kmac256Error::ContextLengthExceedsMaximum`].
    ContextLengthExceedsMaximum {
        context_kind: KdfContextKind,
        actual_bytes: usize,
        max_bytes: usize,
    },
    /// Non-opaque slot projection of [`Kmac256Error::InputDecode`].
    InputDecode { slot: KdfInputSlot },
    /// Non-opaque domain-profile projection of [`Kmac256Error::TranscriptFraming`].
    TranscriptFraming { domain_profile: KdfDomainProfile },
    /// Non-opaque output-kind projection of [`Kmac256Error::OutputEncode`].
    OutputEncode { output_kind: KdfOutputKind },
    /// Borrowed declaration-error projection of [`Kmac256Error::Declaration`].
    Declaration(&'a Kmac256DeclarationError),
}
