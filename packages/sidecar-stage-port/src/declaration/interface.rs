//! Public framing constants, closed member/version/operation/custody/phase/slot identifiers, and re-exports for [`super`].

pub use super::interface_error::{
    CanonicalSidecarMerkleBytesReturn, DecodeHeaderSidecarBundleReturn,
    DecodeKeyedVerificationSidecarEntryReturn, DecodeValidatedSidecarGateReturn,
    HeaderSidecarBundleFormValidateReturn, HeaderSidecarBundleTryNewReturn,
    KeyedVerificationSidecarEntryTryNewReturn, SidecarObjectEncodingVersionAdmissionReturn,
    SidecarPlanParamsValidateReturn, SidecarResolveOutputFormReturn, SidecarStageDeclarationError,
    SidecarStageIdentifierAdmissionReturn, SidecarStageInputFormValidateReturn,
    SidecarStageMemberDeclarationTryNewReturn, SidecarStageOutputFormValidateReturn,
    ValidatedSidecarGateFormValidateReturn, ValidatedSidecarGateTryNewReturn,
};
pub use super::interface_forms::{
    HeaderSidecarBundleForm, SidecarBuildInputForm, SidecarBuildPlanParams,
    SidecarBuildSourceSlotForm, SidecarInnerCapabilityExpectations, SidecarKeySlotForm,
    SidecarOutputFieldInheritance, SidecarPieceGroupKeySlotForm, SidecarReleaseAdmissionPolicy,
    SidecarStageInputForm, SidecarStageMemberDeclaration,
    SidecarStageMemberDeclarationConstructorParams, SidecarStageOutputForm, SidecarStagePlanParams,
    SidecarUnwrapInputForm, SidecarUnwrapOutputForm, SidecarUnwrapPlanParams,
    SidecarUnwrapSourceSlotForm, SidecarValidateInputForm, SidecarValidatePlanParams,
    SidecarVerificationCarrierForm, SidecarWrapInputForm, SidecarWrapOutputForm,
    SidecarWrapPlanParams, ValidatedSidecarGateForm,
};
pub use super::interface_products::{
    DecodeHeaderSidecarBundleParams, DecodeKeyedVerificationSidecarEntryParams,
    DecodeValidatedSidecarGateParams, HeaderSidecarBundle, HeaderSidecarBundleConstructorParams,
    HeaderSidecarBundleView, KeyedVerificationSidecarEntry,
    KeyedVerificationSidecarEntryConstructorParams, KeyedVerificationSidecarEntryView,
    SidecarCapsuleCoinInput, SidecarDeploymentIdentityInput, SidecarEncapsulatedKeyInput,
    SidecarPieceGroupKeyInput, SidecarPieceGroupKeyOutput, SidecarUnconsumedSingleUseItem,
    ValidatedSidecarGateConstructorParams, ValidatedSidecarGateProduct, ValidatedSidecarGateView,
};
#[cfg(any(test, feature = "test-support"))]
pub use super::interface_products::{
    HeaderSidecarBundleFormStrategy, HeaderSidecarBundleStrategy,
    KeyedVerificationSidecarEntryStrategy, SidecarStagePlanParamsStrategy,
    ValidatedSidecarGateFormStrategy, ValidatedSidecarGateStrategy,
};

/// Single leading `u8` [`SidecarObjectEncodingVersion`] tag prepended ahead of every canonical sidecar Merkle byte stream and owned boundary-product encoding (`1`).
pub const SIDECAR_OBJECT_VERSION_TAG_BYTES: usize = 1;

/// Fixed `149`-byte canonical per-parameter-set header binding `[version_tag, entry_form_code, counter_layout_code, commitment_scheme_code, disclosure_mode_code]`, `64`-byte `DeploymentId`, `64`-byte `ParameterSetDigest`, `u64le` `group_count`, and `u64le` `entry_table_byte_length`.
pub const SIDECAR_OBJECT_HEADER_FIXED_BYTES: usize = 149;

/// Target-width-independent `4`-byte `u32` little-endian length prefix framing per-group entries, optional `Keyed` entry, and constituent product sub-frames (`4`).
pub const SIDECAR_ENTRY_LENGTH_PREFIX_BYTES: usize = 4;

/// Maximum per-call in-memory `SidecarEntryProduct` group count (`16_384`, enclosing `64 GiB` at `4 MiB` post-quantum groups and `256 MiB` at `16 KiB` classical groups while admitting `0` groups on `0`-byte assets).
pub const MAX_SIDECAR_GROUPS_PER_BUILD: usize = 16_384;

/// `64 MiB` pre-hash ceiling (`67_108_864`) on an in-memory canonical per-parameter-set header-sidecar Merkle byte buffer.
pub const MAX_SIDECAR_SWARM_OBJECT_BYTES: usize = 67_108_864;

/// Pre-parse byte ceiling (`136_384`) on a `1`-byte `V1`-prefixed [`KeyedVerificationSidecarEntry`] canonical frame.
pub const MAX_KEYED_VERIFICATION_ENTRY_ENCODED_BYTES: usize = 136_384;

/// `68 MiB` pre-parse byte ceiling (`71_303_168`) on a `1`-byte `V1`-prefixed [`HeaderSidecarBundle`] canonical frame.
pub const MAX_HEADER_SIDECAR_BUNDLE_ENCODED_BYTES: usize = 71_303_168;

/// `68 MiB` pre-parse byte ceiling (`71_303_168`) on a `1`-byte `V1`-prefixed [`ValidatedSidecarGateProduct`] canonical frame.
pub const MAX_VALIDATED_SIDECAR_GATE_ENCODED_BYTES: usize = 71_303_168;

/// Closed member identifier for the `sidecar-stage-port` family.
///
/// # Examples
///
/// ```
/// // Covers: CR-06, CR-11, EC-01, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-DISCRIMINANT, BRANCH-MEMBER-IDENTIFIER-ADMIT-KNOWN, BRANCH-MEMBER-IDENTIFIER-REFUSE-UNKNOWN
/// // Contract: SidecarStageIdentifier and SidecarObjectEncodingVersion admit canonical spellings and nonzero wire discriminants and refuse zero or unknown values.
/// // Arrange: SidecarStageIdentifier::SidecarStage and SidecarObjectEncodingVersion::V1.
/// // Act: inspect name and wire discriminant, admit known text/bytes, and refuse 0_u8 and unknown text.
/// // Assert: known admissions return Ok(...) and unknown text / 0_u8 wire discriminants return whole expected SidecarStageDeclarationError values.
/// use sidecar_stage_port::declaration::{
///     SidecarObjectEncodingVersion, SidecarStageDeclarationError, SidecarStageIdentifier,
/// };
///
/// // Arrange
/// let member = SidecarStageIdentifier::SidecarStage;
/// let version = SidecarObjectEncodingVersion::V1;
///
/// // Act
/// let admitted_member = SidecarStageIdentifier::try_from_name(member.name())?;
/// let admitted_code = SidecarStageIdentifier::try_from_wire_code(member.wire_code())?;
/// let admitted_ver = SidecarObjectEncodingVersion::try_from_wire_tag(version.wire_tag())?;
/// let zero_refusal = SidecarObjectEncodingVersion::try_from_wire_tag(0_u8);
/// let name_refusal = SidecarStageIdentifier::try_from_name("unknown_stage");
///
/// // Assert
/// assert_eq!(admitted_member, SidecarStageIdentifier::SidecarStage);
/// assert_eq!(admitted_code, SidecarStageIdentifier::SidecarStage);
/// assert_eq!(admitted_ver, SidecarObjectEncodingVersion::V1);
/// assert_eq!(
///     zero_refusal,
///     Err(SidecarStageDeclarationError::UnsupportedEncodingVersion { wire_tag: 0_u8 })
/// );
/// assert_eq!(
///     name_refusal,
///     Err(SidecarStageDeclarationError::UnknownMemberIdentifierName {
///         unrecognized_name: String::from("unknown_stage"),
///     })
/// );
/// # Ok::<(), SidecarStageDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SidecarStageIdentifier {
    /// Canonical sidecar stage member (`"sidecar_stage"`, wire code `1_u8`).
    SidecarStage,
}

/// Closed additive canonical encoding-version identifier hashed into `sidecar_root` and prepended ahead of every owned boundary-product encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SidecarObjectEncodingVersion {
    /// Initial `1`-byte versioned canonical framing (`"v1"`, wire tag `1_u8`).
    V1,
}

/// Closed operation kind across the cohesive `sidecar-stage-port` family.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SidecarStageOperationKind {
    /// Wraps a symmetric piece-group key under a per-set encapsulated key (`"wrap_piece_group_key"`, wire code `1_u8`).
    WrapPieceGroupKey,
    /// Unwraps a symmetric piece-group key from a sidecar entry or standalone wrapped key (`"unwrap_piece_group_key"`, wire code `2_u8`).
    UnwrapPieceGroupKey,
    /// Builds a per-live-parameter-set header-sidecar bundle (`"build_header_sidecar"`, wire code `3_u8`).
    BuildHeaderSidecar,
    /// Validates hash-card, manifest geometry, live parameter set, `sidecar_root`, and entries ahead of credential exercise (`"validate_manifest_and_sidecar"`, wire code `4_u8`).
    ValidateManifestAndSidecar,
}

/// Closed key and identity custody lifecycle classification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KeyCustodyLifecycleMode {
    /// Multi-use in-memory wrapper (`"multi_use_in_memory"`, wire code `1_u8`).
    MultiUseInMemory,
    /// Move-only `!Clone` single-use wrapper with pre-effect move recovery (`"single_use_move_only"`, wire code `2_u8`).
    SingleUseMoveOnly,
}

/// Closed source carrier classification for [`SidecarStageOperationKind::UnwrapPieceGroupKey`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SidecarUnwrapSourceKind {
    /// Wrapped key carried inside a per-group `SidecarEntryProduct` (`"sidecar_entry"`, wire code `1_u8`).
    SidecarEntry,
    /// Wrapped key carried inside a standalone `WrappedPieceGroupKeyProduct` (`"standalone_wrapped_key"`, wire code `2_u8`).
    StandaloneWrappedKey,
}

/// Closed per-group input mode for [`SidecarStageOperationKind::BuildHeaderSidecar`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SidecarBuildSourceMode {
    /// Encapsulates per-group capsules and wraps supplied piece-group keys (`"encapsulate_and_wrap"`, wire code `1_u8`).
    EncapsulateAndWrap,
    /// Assembles pre-wrapped per-group `SidecarEntryProduct` instances (`"pre_wrapped_entries"`, wire code `2_u8`).
    PreWrappedEntries,
}

/// Closed capsule coin derivation mode mapping onto [`crate::derivation_context::DerivationRole`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SidecarCapsuleDerivationMode {
    /// Deterministic publisher capsule coins (`"publisher_capsule_coins"`, wire code `1_u8`).
    PublisherCapsuleCoins,
    /// Fresh KEM encapsulation entropy (`"kem_encapsulation"`, wire code `2_u8`).
    KemEncapsulation,
}

/// Closed transport-locator set classification for per-live-set header sidecars.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SidecarLocatorSetKind {
    /// BitTorrent v1 BTIH/magnet sidecar locators only (`"bittorrent_v1_only"`, wire code `1_u8`).
    BitTorrentV1Only,
    /// Merkle-streaming-native `bytes64` sidecar locators only (`"merkle_stream_native_only"`, wire code `2_u8`).
    MerkleStreamNativeOnly,
    /// Multi-homed BitTorrent v1 and Merkle-streaming-native sidecar locators (`"multi_homed_bittorrent_and_merkle_stream"`, wire code `3_u8`).
    MultiHomedBitTorrentAndMerkleStream,
}

/// Closed validation target scope distinguishing complete bundle verification from streaming single-group verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SidecarValidationTargetScope {
    /// Complete per-set header-sidecar bundle verification (`"full_sidecar_bundle"`, wire code `1_u8`).
    FullSidecarBundle,
    /// Streaming single-group verified-slice verification (`"single_group_verified_slice"`, wire code `2_u8`).
    SingleGroupVerifiedSlice,
}

/// Closed pre-decapsulation fail-closed validation phase sequence (`CR-06`, `EC-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SidecarValidationPhase {
    /// Hash-card receipt, optional `IC-09` release-set admission, and suite/posture/disclosure parity (`"release_and_hash_card_admission"`, wire code `1_u8`).
    ReleaseAndHashCardAdmission,
    /// Manifest `PieceGeometry` receipt, `CounterLayout` parity, and `target_group_index` bounds (`"manifest_geometry_and_extent_bounds"`, wire code `2_u8`).
    ManifestGeometryAndExtentBounds,
    /// Live `ParameterSetProduct` receipt, `live_sidecars` membership, `bytes64` `sidecar_root` parity, and sidecar locator checks (`"live_parameter_set_and_sidecar_root"`, wire code `3_u8`).
    LiveParameterSetAndSidecarRoot,
    /// Per-group `SidecarEntryProduct` / `CapsuleProduct` receipts, group coverage, and Option C1 `Keyed` entry parity (`"entry_and_capsule_well_formedness"`, wire code `4_u8`).
    EntryAndCapsuleWellFormedness,
}

/// Closed inner capability-family identifier required by a concrete `sidecar-stage-port` member without coupling to sibling family crates.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SidecarRequiredInnerFamily {
    /// Verified-streaming and transcript hashing family (`"hashing"`, wire code `1_u8`).
    Hashing,
    /// Domain-separated key-derivation family (`"kdf"`, wire code `2_u8`).
    Kdf,
    /// Credential-KEM encapsulation/decapsulation family (`"kem"`, wire code `3_u8`).
    Kem,
    /// Symmetric payload stream-cipher family (`"payload_cipher"`, wire code `4_u8`).
    PayloadCipher,
}

/// Closed cross-slot invariant relation identifier declared by [`super::SidecarStageMemberDeclaration`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SidecarCrossSlotRelation {
    /// Option H1 key-wrapping suite capability alignment (`"option_h1_wrap_suite_capability"`, wire code `1_u8`).
    OptionH1WrapSuiteCapability,
    /// Option C1 commitment-scheme and plaintext-disclosure alignment (`"option_c1_commitment_and_disclosure"`, wire code `2_u8`).
    OptionC1CommitmentAndDisclosure,
    /// `DeploymentId`, `ParameterSetDigest`, and `GroupIndex` parity (`"deployment_parameter_set_and_group_parity"`, wire code `3_u8`).
    DeploymentParameterSetAndGroupParity,
    /// Contiguous `0..group_count` group and `Keyed` verification slot coverage (`"contiguous_group_and_keyed_slot_coverage"`, wire code `4_u8`).
    ContiguousGroupAndKeyedSlotCoverage,
    /// Strict 4-phase pre-decapsulation validation sequence (`"strict_pre_decapsulation_phase_order"`, wire code `5_u8`).
    StrictPreDecapsulationPhaseOrder,
    /// Live parameter-set membership in `live_sidecars` and sidecar locator parity (`"live_set_membership_and_sidecar_locators"`, wire code `6_u8`).
    LiveSetMembershipAndSidecarLocators,
    /// Pre-effect move recovery of unconsumed single-use inputs (`"pre_effect_single_use_move_recovery"`, wire code `7_u8`).
    PreEffectSingleUseMoveRecovery,
}

/// Closed declaration set-field identifier typing empty-set declaration refusals without holding closed-set names as text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SidecarDeclarationSetField {
    /// `accepted_operations` set (`"operations"`, wire code `1_u8`).
    Operations,
    /// `accepted_credential_forms` set (`"credential_forms"`, wire code `2_u8`).
    CredentialForms,
    /// `accepted_wrap_suites` set (`"wrap_suites"`, wire code `3_u8`).
    WrapSuites,
    /// `accepted_counter_layouts` set (`"counter_layouts"`, wire code `4_u8`).
    CounterLayouts,
    /// `accepted_commitment_schemes` set (`"commitment_schemes"`, wire code `5_u8`).
    CommitmentSchemes,
    /// `accepted_plaintext_disclosure_modes` set (`"plaintext_disclosure_modes"`, wire code `6_u8`).
    PlaintextDisclosureModes,
    /// `accepted_authority_postures` set (`"authority_postures"`, wire code `7_u8`).
    AuthorityPostures,
    /// `accepted_hash_card_forms` set (`"hash_card_forms"`, wire code `8_u8`).
    HashCardForms,
    /// `accepted_release_set_forms` set (`"release_set_forms"`, wire code `9_u8`).
    ReleaseSetForms,
    /// `accepted_merkle_codecs` set (`"merkle_codecs"`, wire code `10_u8`).
    MerkleCodecs,
    /// `accepted_geometry_wire_encodings` set (`"geometry_wire_encodings"`, wire code `11_u8`).
    GeometryWireEncodings,
    /// `accepted_extent_wire_widths` set (`"extent_wire_widths"`, wire code `12_u8`).
    ExtentWireWidths,
    /// `accepted_swarm_locator_kinds` set (`"swarm_locator_kinds"`, wire code `13_u8`).
    SwarmLocatorKinds,
    /// `inner_capabilities.required_inner_families` set (`"required_inner_families"`, wire code `14_u8`).
    RequiredInnerFamilies,
    /// `required_cross_slot_relations` set (`"cross_slot_relations"`, wire code `15_u8`).
    CrossSlotRelations,
    /// `inner_capabilities.supported_kem_constructions` set (`"kem_constructions"`, wire code `16_u8`).
    KemConstructions,
    /// `inner_capabilities.supported_kdfs` set (`"suite_kdfs"`, wire code `17_u8`).
    SuiteKdfs,
    /// `inner_capabilities.supported_payload_ciphers` set (`"payload_ciphers"`, wire code `18_u8`).
    PayloadCiphers,
}

/// Closed named input slot identifier across `sidecar-stage-port` operations and plan parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SidecarInputSlot {
    /// `SidecarKeyWrap` derivation-context slot (`"wrap_context"`, wire code `1_u8`).
    WrapContext,
    /// Capsule-coin or `KemEncapsulation` derivation-context slot (`"kem_encapsulation_context"`, wire code `2_u8`).
    KemEncapsulationContext,
    /// Encapsulated KEM shared-secret key slot (`"encapsulated_key"`, wire code `3_u8`).
    EncapsulatedKey,
    /// Per-group KEM capsule slot (`"capsule"`, wire code `4_u8`).
    Capsule,
    /// Symmetric piece-group key slot (`"piece_group_key"`, wire code `5_u8`).
    PieceGroupKey,
    /// Sidecar-entry or standalone wrapped-key unwrap source slot (`"unwrap_source"`, wire code `6_u8`).
    UnwrapSource,
    /// Immutable compatibility-statement slot (`"compatibility_statement"`, wire code `7_u8`).
    CompatibilityStatement,
    /// Deployment-identifier slot (`"deployment_identity"`, wire code `8_u8`).
    DeploymentIdentity,
    /// Live public parameter-set slot (`"parameter_set"`, wire code `9_u8`).
    ParameterSet,
    /// Manifest piece-geometry slot (`"piece_geometry"`, wire code `10_u8`).
    PieceGeometry,
    /// Piece-group-index slot (`"group_index"`, wire code `11_u8`).
    GroupIndex,
    /// Ciphertext Merkle-root slot (`"ciphertext_root"`, wire code `12_u8`).
    CiphertextRoot,
    /// Option C1 plaintext-commitment Merkle-root slot (`"plaintext_commitment"`, wire code `13_u8`).
    PlaintextCommitment,
    /// Option C1 `Keyed` verification-secret slot (`"keyed_verification_secret"`, wire code `14_u8`).
    KeyedVerificationSecret,
    /// Authenticated deployment hash-card slot (`"hash_card"`, wire code `15_u8`).
    HashCard,
    /// `IC-09` release compatibility-set slot (`"release_compatibility_set"`, wire code `16_u8`).
    ReleaseCompatibilitySet,
    /// Per-live-set `sidecar_root` Merkle-root slot (`"sidecar_root"`, wire code `17_u8`).
    SidecarRoot,
    /// Per-live-set sidecar `SwarmLocatorProduct` slot (`"sidecar_locator"`, wire code `18_u8`).
    SidecarLocator,
    /// Full-bundle or single-group verified-slice verification carrier slot (`"verification_carrier"`, wire code `19_u8`).
    VerificationCarrier,
    /// Stage plan-parameters slot (`"plan_parameters"`, wire code `20_u8`).
    PlanParameters,
}

/// Closed output-form property identifier fixed by explicit [`super::SidecarOutputFieldInheritance`] slot bindings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SidecarInheritedProperty {
    /// Deployment authority posture (`"authority_posture"`, wire code `1_u8`).
    AuthorityPosture,
    /// Governing credential-KEM form (`"credential_form"`, wire code `2_u8`).
    CredentialForm,
    /// Option H1 key-wrapping suite (`"wrap_suite"`, wire code `3_u8`).
    WrapSuite,
    /// `AES-256-CTR` IV/counter layout (`"counter_layout"`, wire code `4_u8`).
    CounterLayout,
    /// Piece-geometry canonical wire encoding (`"geometry_wire_encoding"`, wire code `5_u8`).
    GeometryWireEncoding,
    /// Piece-geometry extent wire width (`"extent_wire_width"`, wire code `6_u8`).
    ExtentWireWidth,
    /// Active deployment commitment scheme (`"deployment_commitment_scheme"`, wire code `7_u8`).
    DeploymentCommitmentScheme,
    /// Merkle commitment canonical wire codec (`"merkle_codec"`, wire code `8_u8`).
    MerkleCodec,
    /// Swarm locator canonical wire codec (`"swarm_codec"`, wire code `9_u8`).
    SwarmCodec,
    /// Option C1 plaintext-root disclosure mode (`"plaintext_disclosure"`, wire code `10_u8`).
    PlaintextDisclosure,
    /// Sidecar locator set classification (`"locator_set_kind"`, wire code `11_u8`).
    LocatorSetKind,
    /// Emitted piece-group-key lifecycle custody mode (`"piece_group_key_custody"`, wire code `12_u8`).
    PieceGroupKeyCustody,
    /// Validation target scope (`"validation_scope"`, wire code `13_u8`).
    ValidationScope,
    /// `IC-09` release-compatibility-set admission policy (`"release_admission"`, wire code `14_u8`).
    ReleaseAdmission,
}
