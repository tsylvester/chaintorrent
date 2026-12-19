//! Secret-free uniquely owned thread-safe [`SidecarStageDeclarationError`] and two-arm return aliases for [`super`].

use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
use protocol_products::capsule_and_key_forms::{
    CapsuleAndKeyFormsError, CapsuleProduct, CapsuleView, SidecarEntryFormDescriptor,
    SidecarEntryProduct, SidecarWrapSuiteIdentifier,
};
#[cfg(any(test, feature = "test-support"))]
use protocol_products::compatibility_suite::CompatibilityStatementProduct;
use protocol_products::compatibility_suite::CompatibilitySuiteError;
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, CredentialFormsError, IdentityScope,
};
#[cfg(any(test, feature = "test-support"))]
use protocol_products::deployment_identity::CompatibilitySuiteId;
use protocol_products::deployment_identity::{
    DeploymentId, DeploymentIdentityError, ParameterSetDigest,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCommitmentError, MerkleOutboardView, MerkleRoot,
    PlaintextRootDisclosureMode,
};
use protocol_products::piece_geometry::{PieceGeometry, PieceGeometryError};
use protocol_products::swarm_locators::{SwarmLocatorView, SwarmLocatorsError};

use crate::derivation_context::{DerivationContextError, DerivationRole};

use super::interface::{
    HeaderSidecarBundle, HeaderSidecarBundleForm, KeyedVerificationSidecarEntry,
    KeyedVerificationSidecarEntryView, SidecarDeclarationSetField, SidecarInputSlot,
    SidecarObjectEncodingVersion, SidecarStageIdentifier, SidecarStageInputForm,
    SidecarStageMemberDeclaration, SidecarStageOperationKind, SidecarStageOutputForm,
    SidecarStagePlanParams, SidecarValidationPhase, ValidatedSidecarGateForm,
    ValidatedSidecarGateProduct, ValidatedSidecarGateView,
};
use super::interface_products::HeaderSidecarBundleView;

/// Uniquely owned secret-free thread-safe error surface for [`super`] holding zero `Arc`/`Rc` handles and zero raw secret bytes.
///
/// # Examples
///
/// ```
/// // Covers: CR-11, EC-01, BRANCH-FORM-OR-PLAN-POSTURE-AND-OPTION-H1-REFUSAL, BRANCH-CUSTODY-CARRIER-PROJECTIONS-RECOVERY-AND-DIAGNOSTICS
/// // Contract: HeaderSidecarBundleForm::validate refuses post-quantum C12-MP paired with Blake3Bao1k commitment scheme and Display formats canonical identifiers without secrets.
/// // Arrange: HeaderSidecarBundleForm pairing C12MpCat5AssetKmac256 with CommitmentSchemeId::Blake3Bao1k.
/// // Act: call validate() and render the returned SidecarStageDeclarationError via Display.
/// // Assert: returns DisallowedCommitmentSchemeForCapability and Display names "blake3_bao_1k" and "module_lwe_cat5".
/// use protocol_products::capsule_and_key_forms::SidecarEntryFormDescriptor;
/// use protocol_products::compatibility_suite::DeploymentAuthorityPosture;
/// use protocol_products::credential_forms::AlgebraicCapabilityChoice;
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MerkleCodecKind, PlaintextRootDisclosureMode,
/// };
/// use protocol_products::piece_geometry::{CounterLayout, ExtentWireWidth, PieceGeometryForm};
/// use sidecar_stage_port::declaration::{
///     HeaderSidecarBundleForm, SidecarStageDeclarationError,
/// };
///
/// // Arrange
/// let invalid_form = HeaderSidecarBundleForm {
///     authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
///     entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
///     piece_geometry_form: PieceGeometryForm::EvmAbi {
///         counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///         extent_width: ExtentWireWidth::SixtyFour,
///     },
///     deployment_commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
///     merkle_codec_kind: MerkleCodecKind::EvmAbi,
///     plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
/// };
///
/// // Act
/// let refusal = invalid_form.validate();
///
/// // Assert
/// let expected = SidecarStageDeclarationError::DisallowedCommitmentSchemeForCapability {
///     scheme_id: CommitmentSchemeId::Blake3Bao1k,
///     capability_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
/// };
/// assert_eq!(refusal, Err(expected.clone()));
/// assert!(expected.to_string().contains("blake3_bao_1k"));
/// assert!(expected.to_string().contains("module_lwe_cat5"));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SidecarStageDeclarationError {
    /// Underlying [`crate::derivation_context`] failure surfaced intact.
    DerivationContext(DerivationContextError),
    /// Underlying [`boundary_wrappers::secret_wrapper`] failure surfaced intact.
    SecretWrapper(SecretWrapperError),
    /// Underlying [`boundary_wrappers::single_use_wrapper`] failure surfaced intact.
    SingleUseWrapper(SingleUseWrapperError),
    /// Underlying [`protocol_products::deployment_identity`] failure surfaced intact.
    DeploymentIdentity(DeploymentIdentityError),
    /// Underlying [`protocol_products::piece_geometry`] failure surfaced intact.
    PieceGeometry(PieceGeometryError),
    /// Underlying [`protocol_products::merkle_commitment`] failure surfaced intact.
    MerkleCommitment(MerkleCommitmentError),
    /// Underlying [`protocol_products::swarm_locators`] failure surfaced intact.
    SwarmLocators(SwarmLocatorsError),
    /// Underlying [`protocol_products::credential_forms`] failure surfaced intact.
    CredentialForms(CredentialFormsError),
    /// Underlying [`protocol_products::capsule_and_key_forms`] failure surfaced intact.
    CapsuleAndKeyForms(CapsuleAndKeyFormsError),
    /// Underlying [`protocol_products::compatibility_suite`] failure surfaced intact.
    CompatibilitySuite(CompatibilitySuiteError),
    /// Boundary text matched no closed [`SidecarStageIdentifier`] spelling.
    UnknownMemberIdentifierName {
        /// Unrecognized boundary member identifier text.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code matched no closed [`SidecarStageIdentifier`] discriminant.
    UnknownMemberIdentifierWireCode {
        /// Unrecognized or zero member identifier wire code.
        wire_code: u8,
    },
    /// Boundary text matched no closed [`SidecarObjectEncodingVersion`] spelling.
    UnknownEncodingVersionName {
        /// Unrecognized boundary encoding-version text.
        unrecognized_name: String,
    },
    /// Product wrapper carried a `0`-byte canonical encoding lacking the leading version wire tag.
    EmptyCanonicalEncoding,
    /// Product wrapper or boundary wire tag matched no closed [`SidecarObjectEncodingVersion`].
    UnsupportedEncodingVersion {
        /// Unrecognized or zero encoding-version wire tag.
        wire_tag: u8,
    },
    /// Canonical `u32le`-length-delimited frame was truncated, oversized, carried trailing bytes, or held an invalid tag.
    MalformedCanonicalFrame,
    /// Canonical re-encoding of a decoded view differed byte-for-byte from the stored wire bytes.
    NonCanonicalReencoding,
    /// [`SidecarStageMemberDeclaration::try_new`] received an empty `BTreeSet` on `set_field`.
    EmptyAcceptedDeclarationSet {
        /// Closed set field identifier naming the empty declaration set.
        set_field: SidecarDeclarationSetField,
    },
    /// [`SidecarStageMemberDeclaration::try_new`] received `max_groups_per_build` outside `1..=MAX_SIDECAR_GROUPS_PER_BUILD`.
    MaxGroupsPerBuildOutOfBounds {
        /// Rejected `max_groups_per_build` value.
        declared_groups: usize,
        /// Inclusive upper bound (`MAX_SIDECAR_GROUPS_PER_BUILD`).
        max_groups: usize,
    },
    /// Member declaration admitted a [`CredentialForm`] incompatible with every declared [`SidecarWrapSuiteIdentifier`].
    DeclarationAdmitsDisallowedOptionH1Combination {
        /// Admitted [`CredentialForm`] lacking an Option-H1-compatible declared wrap suite.
        credential_form: CredentialForm,
        /// Declared [`SidecarWrapSuiteIdentifier`] rejecting `credential_form`.
        wrap_suite: SidecarWrapSuiteIdentifier,
    },
    /// `DerivationContextForm` carried a [`DerivationRole`] other than the slot's required role.
    InvalidWrapContextRole {
        /// Required [`DerivationRole`] for the derivation-context slot.
        expected_role: DerivationRole,
        /// Actual [`DerivationRole`] projected by the supplied `DerivationContextForm`.
        actual_role: DerivationRole,
    },
    /// Deterministic publisher capsule-coin derivation was paired with `DeploymentAuthorityPosture::FirstFinderEscrow`.
    PublisherCapsuleDerivationForbiddenUnderEscrow,
    /// `DeploymentAuthorityPosture::FirstFinderEscrow` violated mandatory `IdentityScope::Asset` and `PlaintextRootDisclosureMode::Public` posture.
    FirstFinderEscrowRequiresAssetScopeAndPublicDisclosure {
        /// Actual [`IdentityScope`] supplied under `FirstFinderEscrow`.
        actual_scope: IdentityScope,
        /// Actual [`PlaintextRootDisclosureMode`] supplied under `FirstFinderEscrow`.
        actual_mode: PlaintextRootDisclosureMode,
    },
    /// Confidential (`Keyed` or `Absent`) plaintext disclosure was paired with a non-lattice [`AlgebraicCapabilityChoice`].
    ConfidentialDisclosureRequiresLatticeCapability {
        /// Requested confidential [`PlaintextRootDisclosureMode`].
        disclosure_mode: PlaintextRootDisclosureMode,
        /// Non-lattice [`AlgebraicCapabilityChoice`].
        capability_choice: AlgebraicCapabilityChoice,
    },
    /// `(credential_form, wrap_suite)` violated Option H1 post-quantum key-wrapping capability bounds.
    DisallowedOptionH1WrapSuite {
        /// Governing [`CredentialForm`].
        credential_form: CredentialForm,
        /// Disallowed [`SidecarWrapSuiteIdentifier`].
        wrap_suite: SidecarWrapSuiteIdentifier,
    },
    /// [`CommitmentSchemeId`] violated Option H1 post-quantum commitment bounds for `capability_choice`.
    DisallowedCommitmentSchemeForCapability {
        /// Rejected [`CommitmentSchemeId`].
        scheme_id: CommitmentSchemeId,
        /// Governing [`AlgebraicCapabilityChoice`].
        capability_choice: AlgebraicCapabilityChoice,
    },
    /// `SidecarStagePlanParams::operation_kind()` disagreed with `SidecarStageInputForm::operation_kind()`.
    OperationKindMismatch {
        /// Expected [`SidecarStageOperationKind`] from `SidecarStagePlanParams`.
        expected_operation: SidecarStageOperationKind,
        /// Actual [`SidecarStageOperationKind`] from `SidecarStageInputForm`.
        actual_operation: SidecarStageOperationKind,
    },
    /// Two [`SidecarInputSlot`] descriptors disagreed on a shared closed form property.
    InputSlotDescriptorDisagreement {
        /// Primary disagreeing [`SidecarInputSlot`].
        left_slot: SidecarInputSlot,
        /// Secondary disagreeing [`SidecarInputSlot`].
        right_slot: SidecarInputSlot,
    },
    /// [`KeyedVerificationSidecarEntry`] form descriptor disagreed with `accepted_form` or view capability.
    KeyedVerificationReceiptFormDisagreement {
        /// Expected [`SidecarEntryFormDescriptor`].
        expected_form: SidecarEntryFormDescriptor,
        /// Actual [`SidecarEntryFormDescriptor`].
        actual_form: SidecarEntryFormDescriptor,
    },
    /// `KeyedVerificationSidecarEntry` carried an all-zero `32`-byte wrapped verification-secret mask.
    ZeroKeyedVerificationWrappedMask,
    /// `KeyedVerificationSidecarEntry` `ParameterSetDigest` disagreed with its capsule or sidecar header digest.
    KeyedVerificationParameterSetDisagreement,
    /// Presence of `keyed_verification_entry` disagreed with Option C1 `PlaintextRootDisclosureMode`.
    KeyedVerificationPresenceDisagreement {
        /// Governing [`PlaintextRootDisclosureMode`].
        disclosure_mode: PlaintextRootDisclosureMode,
        /// Whether a `KeyedVerificationSidecarEntry` was present.
        has_keyed_entry: bool,
    },
    /// Per-group sidecar entry count exceeded [`super::MAX_SIDECAR_GROUPS_PER_BUILD`].
    GroupEntryCountExceedsBuildCeiling {
        /// Observed entry count.
        actual_entries: usize,
        /// Maximum permitted per-build group count.
        max_entries: usize,
    },
    /// Per-group sidecar entry count disagreed with `PieceGeometry::group_count()`.
    GroupEntryCountDisagreesWithGeometry {
        /// Group count derived from `PieceGeometry`.
        expected_groups: u64,
        /// Actual `entries.len()`.
        actual_entries: usize,
    },
    /// Sidecar entry at slot `expected_group_index` carried `actual_group_index`.
    NonContiguousOrMismatchedGroupEntry {
        /// Expected contiguous zero-based group index (`0..group_count`).
        expected_group_index: u64,
        /// Actual `GroupIndex::index()` decoded from the entry.
        actual_group_index: u64,
    },
    /// Sidecar entry at `group_index` disagreed with the header's `DeploymentId`, `ParameterSetDigest`, `CounterLayout`, or `SidecarWrapSuiteIdentifier`.
    EntryBindingDisagreesWithSidecarHeader {
        /// Zero-based group index whose header bindings disagreed.
        group_index: u64,
    },
    /// Checked integer sizing (`checked_add`, `u32::try_from`, or `u64::try_from`) overflowed during canonical framing.
    SidecarCanonicalByteLengthOverflow,
    /// Canonical per-parameter-set sidecar Merkle byte stream exceeded [`super::MAX_SIDECAR_SWARM_OBJECT_BYTES`].
    SidecarCanonicalBytesExceedCeiling {
        /// Actual canonical byte length.
        actual_bytes: usize,
        /// Maximum permitted in-memory swarm object byte length.
        max_bytes: usize,
    },
    /// `sidecar_outboard` root or `total_byte_length` disagreed with `sidecar_root` and `canonical_merkle_bytes.len()`.
    OutboardRootOrLengthDisagreement {
        /// Expected `u64` byte length of `canonical_merkle_bytes`.
        expected_bytes: u64,
        /// Actual `total_byte_length` carried by `sidecar_outboard`.
        actual_bytes: u64,
    },
    /// [`HeaderSidecarBundle`] form descriptor disagreed with `accepted_form` on `decode_receipt`.
    BundleReceiptFormDisagreement {
        /// Expected [`HeaderSidecarBundleForm`] accepted by the consumer.
        expected_form: HeaderSidecarBundleForm,
        /// Actual [`HeaderSidecarBundleForm`] carried by the bundle wrapper.
        actual_form: HeaderSidecarBundleForm,
    },
    /// [`ValidatedSidecarGateProduct`] form descriptor disagreed with `accepted_form` on `decode_receipt`.
    GateReceiptFormDisagreement {
        /// Expected [`ValidatedSidecarGateForm`] accepted by the consumer.
        expected_form: ValidatedSidecarGateForm,
        /// Actual [`ValidatedSidecarGateForm`] carried by the gate wrapper.
        actual_form: ValidatedSidecarGateForm,
    },
    /// Pre-decapsulation validation failed an invariant in `phase` before any credential exercise.
    ValidationPhaseInvariantFailed {
        /// Strict pre-decapsulation [`SidecarValidationPhase`] in which the invariant failed.
        phase: SidecarValidationPhase,
    },
}

/// Two-arm boundary admission return type for [`SidecarStageIdentifier`].
pub type SidecarStageIdentifierAdmissionReturn =
    Result<SidecarStageIdentifier, SidecarStageDeclarationError>;

/// Two-arm boundary admission return type for [`SidecarObjectEncodingVersion`].
pub type SidecarObjectEncodingVersionAdmissionReturn =
    Result<SidecarObjectEncodingVersion, SidecarStageDeclarationError>;

/// Two-arm validation return type for [`SidecarStagePlanParams::validate`].
pub type SidecarPlanParamsValidateReturn =
    Result<SidecarStagePlanParams, SidecarStageDeclarationError>;

/// Two-arm output-form resolution return type for [`SidecarStagePlanParams::resolve_output_form`].
pub type SidecarResolveOutputFormReturn =
    Result<SidecarStageOutputForm, SidecarStageDeclarationError>;

/// Two-arm validation return type for [`SidecarStageInputForm::validate`].
pub type SidecarStageInputFormValidateReturn =
    Result<SidecarStageInputForm, SidecarStageDeclarationError>;

/// Two-arm validation return type for [`HeaderSidecarBundleForm::validate`].
pub type HeaderSidecarBundleFormValidateReturn =
    Result<HeaderSidecarBundleForm, SidecarStageDeclarationError>;

/// Two-arm validation return type for [`ValidatedSidecarGateForm::validate`].
pub type ValidatedSidecarGateFormValidateReturn =
    Result<ValidatedSidecarGateForm, SidecarStageDeclarationError>;

/// Two-arm validation return type for [`SidecarStageOutputForm::validate`].
pub type SidecarStageOutputFormValidateReturn =
    Result<SidecarStageOutputForm, SidecarStageDeclarationError>;

/// Two-arm constructor return type for [`SidecarStageMemberDeclaration::try_new`].
pub type SidecarStageMemberDeclarationTryNewReturn =
    Result<SidecarStageMemberDeclaration, SidecarStageDeclarationError>;

/// Two-arm form-encoder return type for [`KeyedVerificationSidecarEntry::try_new`].
pub type KeyedVerificationSidecarEntryTryNewReturn =
    Result<KeyedVerificationSidecarEntry, SidecarStageDeclarationError>;

/// Two-arm receipt-decoder return type for [`KeyedVerificationSidecarEntry::decode_receipt`].
pub type DecodeKeyedVerificationSidecarEntryReturn =
    Result<KeyedVerificationSidecarEntryView, SidecarStageDeclarationError>;

/// Two-arm canonical Merkle byte-stream return type for [`HeaderSidecarBundleView::encode_canonical_merkle_bytes`].
pub type CanonicalSidecarMerkleBytesReturn = Result<Vec<u8>, SidecarStageDeclarationError>;

/// Two-arm form-encoder return type for [`HeaderSidecarBundle::try_new`].
pub type HeaderSidecarBundleTryNewReturn =
    Result<HeaderSidecarBundle, SidecarStageDeclarationError>;

/// Two-arm receipt-decoder return type for [`HeaderSidecarBundle::decode_receipt`].
pub type DecodeHeaderSidecarBundleReturn =
    Result<HeaderSidecarBundleView, SidecarStageDeclarationError>;

/// Two-arm form-encoder return type for [`ValidatedSidecarGateProduct::try_new`].
pub type ValidatedSidecarGateTryNewReturn =
    Result<ValidatedSidecarGateProduct, SidecarStageDeclarationError>;

/// Two-arm receipt-decoder return type for [`ValidatedSidecarGateProduct::decode_receipt`].
pub type DecodeValidatedSidecarGateReturn =
    Result<ValidatedSidecarGateView, SidecarStageDeclarationError>;

pub(super) type InternalUnitCheckReturn = Result<(), SidecarStageDeclarationError>;
pub(super) type InternalBytesReturn = Result<Vec<u8>, SidecarStageDeclarationError>;
pub(super) type InternalAdmissionReturn<T> = Result<T, SidecarStageDeclarationError>;

pub(super) struct DecodedCapsuleSubframe {
    pub(super) view: CapsuleView,
    pub(super) product: CapsuleProduct,
}

pub(super) struct EncodedPieceGeometrySubframe {
    pub(super) geometry: PieceGeometry,
    pub(super) bytes: Vec<u8>,
}

pub(super) struct EncodedSidecarRootSubframe {
    pub(super) root: MerkleRoot,
    pub(super) bytes: Vec<u8>,
}

pub(super) struct EncodedSidecarOutboardSubframe {
    pub(super) view: MerkleOutboardView,
    pub(super) bytes: Vec<u8>,
}

pub(super) struct EncodedSidecarLocatorSubframe {
    pub(super) view: SwarmLocatorView,
    pub(super) bytes: Vec<u8>,
}

pub(super) struct DecodedMerkleStreamParts {
    pub(super) deployment_id: DeploymentId,
    pub(super) parameter_set_digest: ParameterSetDigest,
    pub(super) entries: Vec<SidecarEntryProduct>,
    pub(super) keyed_verification_entry: Option<KeyedVerificationSidecarEntry>,
}

#[cfg(any(test, feature = "test-support"))]
pub(super) struct BuiltGateStatementFixture {
    pub(super) suite_id: CompatibilitySuiteId,
    pub(super) statement: CompatibilityStatementProduct,
}
