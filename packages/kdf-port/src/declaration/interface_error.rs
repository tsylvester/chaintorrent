//! Uniquely owned secret-free thread-safe `KdfDeclarationError` surface for [`super`].

use protocol_products::capsule_and_key_forms::{CapsuleFormDescriptor, SidecarWrapSuiteIdentifier};
use protocol_products::credential_forms::CredentialForm;

use super::interface::{
    KdfCrashRepetition, KdfDeclarationDomain, KdfDomainProfile, KdfFinalityDeclaration,
    KdfIdentifier, KdfKeyInputKind, KdfOperationMode, KdfOutputKind,
};

/// Uniquely owned secret-free thread-safe error for `kdf-port` boundary-identifier, form, plan-parameter, and member-declaration refusals.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KdfDeclarationError {
    /// Boundary text matched no closed identifier spelling in `domain`.
    UnknownIdentifierName {
        /// Closed identifier domain searched.
        domain: KdfDeclarationDomain,
        /// Unrecognized boundary name string.
        unrecognized_name: String,
    },
    /// Boundary wire code matched no closed variant in `domain` (including `0_u8`).
    UnknownWireCode {
        /// Closed identifier domain searched.
        domain: KdfDeclarationDomain,
        /// Unrecognized or zero wire code.
        wire_code: u8,
    },
    /// Custom domain customization label was empty (`< MIN_KDF_CUSTOMIZATION_BYTES`).
    EmptyCustomDomainLabel,
    /// Custom domain customization label exceeded `MAX_KDF_CUSTOMIZATION_BYTES`.
    CustomDomainLabelExceedsMaximum {
        /// Actual byte length supplied.
        actual_bytes: usize,
        /// Maximum permitted customization byte length.
        max_bytes: usize,
    },
    /// Custom domain customization label contained non-printable-ASCII bytes or leading/trailing ASCII spaces.
    InvalidCustomDomainLabelAscii,
    /// Custom domain customization label collided with `RESERVED_PROTOCOL_DOMAIN_PREFIX` or `PLAINTEXT_ROOT_KEY_CUSTOMIZATION`.
    ReservedProtocolDomainLabel {
        /// Attempted reserved domain label.
        attempted_label: String,
    },
    /// Requested output stream width fell below `MIN_KDF_OUTPUT_BYTES`.
    OutputWidthBelowMinimum {
        /// Actual requested byte width.
        actual_bytes: usize,
        /// Minimum permitted output byte width.
        min_bytes: usize,
    },
    /// Requested output stream width exceeded `MAX_KDF_OUTPUT_BYTES`.
    OutputWidthExceedsMaximum {
        /// Actual requested byte width.
        actual_bytes: usize,
        /// Maximum permitted output byte width.
        max_bytes: usize,
    },
    /// Requested output stream width overflowed `usize::checked_mul(8)` bit-length framing.
    OutputBitLengthOverflow {
        /// Actual requested byte width that overflowed bit multiplication.
        actual_bytes: usize,
    },
    /// Non-secret `PublicUnscoped` single-use material was supplied as a cryptographic KDF key input.
    PublicSingleUseKeyMaterialForbidden {
        /// Key input slot kind carrying the rejected public single-use form.
        slot_kind: KdfKeyInputKind,
    },
    /// Key input form byte length fell outside `MIN_KDF_KEY_BYTES..=MAX_KDF_KEY_BYTES`.
    KeyLengthOutOfBounds {
        /// Declared key byte length of the rejected form.
        actual_bytes: usize,
        /// Minimum permitted key byte length.
        min_bytes: usize,
        /// Maximum permitted key byte length.
        max_bytes: usize,
    },
    /// `DualKemCapsuleTranscript` carried a non-dual capsule form other than `AlternativeDDualEntitlement`.
    InvalidDualKemCapsuleForm {
        /// Rejected capsule form descriptor.
        actual_form: CapsuleFormDescriptor,
    },
    /// `SidecarParameterSetGroup` paired an incompatible `CredentialForm` and `SidecarWrapSuiteIdentifier`.
    IncompatibleSidecarWrapSuite {
        /// Declared credential form.
        credential_form: CredentialForm,
        /// Incompatible sidecar wrap suite identifier.
        wrap_suite: SidecarWrapSuiteIdentifier,
    },
    /// Non-secret `PublicUnscoped` single-use form was targeted as secret KDF output.
    PublicSingleUseOutputForbidden,
    /// `SecretMaterialKind::DecryptedCredential` was targeted as KDF output material.
    DecryptedCredentialOutputForbidden,
    /// Output form declared byte length fell outside `MIN_KDF_OUTPUT_BYTES..=MAX_KDF_OUTPUT_BYTES`.
    OutputFormByteLengthOutOfBounds {
        /// Declared output byte length of the rejected form.
        actual_bytes: usize,
        /// Minimum permitted output byte length.
        min_bytes: usize,
        /// Maximum permitted output byte length.
        max_bytes: usize,
    },
    /// Plan `operation_mode` disagreed with `domain_profile.operation_mode()`.
    OperationModeProfileMismatch {
        /// Supplied operation mode.
        operation_mode: KdfOperationMode,
        /// Supplied domain profile.
        domain_profile: KdfDomainProfile,
    },
    /// Plan `customization_policy` disagreed with whether `domain_profile` has a fixed protocol customization label.
    CustomizationPolicyProfileMismatch {
        /// Domain profile whose customization policy requirement was violated.
        domain_profile: KdfDomainProfile,
    },
    /// Plan `output_width.byte_length()` disagreed with `target_output_form.declared_output_byte_length()`.
    OutputWidthFormLengthMismatch {
        /// Byte length of `output_width`.
        declared_width_bytes: usize,
        /// Declared byte length of `target_output_form`.
        output_form_bytes: usize,
    },
    /// Plan `domain_profile` was incompatible with `target_output_form` or `output_width`.
    ProfileOutputFormIncompatible {
        /// Domain profile enforcing output form or width constraints.
        domain_profile: KdfDomainProfile,
        /// Target output form kind.
        output_kind: KdfOutputKind,
        /// Requested output byte width.
        output_bytes: usize,
    },
    /// Member declaration left a mandatory capability `BTreeSet` empty.
    EmptyDeclarationCapabilitySet {
        /// Closed domain of the empty mandatory capability set.
        domain: KdfDeclarationDomain,
    },
    /// Member declaration included an operation mode not admitted by `member`.
    UnsupportedMemberOperationMode {
        /// Member identifier rejecting the operation mode.
        member: KdfIdentifier,
        /// Unsupported operation mode.
        operation_mode: KdfOperationMode,
    },
    /// Member declaration's `accepted_secondary_key_kinds` emptiness disagreed with `DualPrfCombine` presence.
    SecondaryKeySetInconsistentWithMode {
        /// Member identifier with inconsistent secondary-key capability set.
        member: KdfIdentifier,
    },
    /// Member declaration included a domain profile whose mode is unaccepted or which requires post-quantum capability on a classical member.
    UnsupportedMemberDomainProfile {
        /// Member identifier rejecting the domain profile.
        member: KdfIdentifier,
        /// Unsupported domain profile.
        domain_profile: KdfDomainProfile,
    },
    /// Member declaration byte bounds inverted `min > max`, fell below `MIN_KDF_*` (`1` for `max_context_bytes`), or exceeded `MAX_KDF_*`.
    InvalidDeclarationByteBounds {
        /// Supplied minimum byte bound (`1` for `max_context_bytes`).
        min_bytes: usize,
        /// Supplied maximum byte bound.
        max_bytes: usize,
        /// Protocol ceiling for the violated byte bound.
        ceiling_bytes: usize,
    },
    /// Member declaration specified an irreversible-effect finality mode other than `NoIrreversibleEffect`.
    IrreversibleEffectForbiddenOnKdfPort {
        /// Rejected irreversible finality declaration.
        finality: KdfFinalityDeclaration,
    },
    /// Member declaration specified crash-repetition behavior other than `StatelessDeterministic`.
    InvalidCrashRepetitionForPureKdf {
        /// Rejected crash-repetition identifier.
        crash_repetition: KdfCrashRepetition,
    },
    /// Member declaration specified invalid `can_raise_post_admission_refusal` or `post_effect_refusal_possible` flags.
    InvalidPostAdmissionRefusalFlags {
        /// Supplied `can_raise_post_admission_refusal` flag (must be `true`).
        can_raise_post_admission_refusal: bool,
        /// Supplied `post_effect_refusal_possible` flag (must be `false`).
        post_effect_refusal_possible: bool,
    },
}
