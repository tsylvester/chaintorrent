//! Static member identity, Option C1 capability arrays, bounded capacity ceilings, and standalone
//! four-slot declaration signature types for [`super`].

use boundary_wrappers::secret_wrapper::{MAX_SECRET_BYTE_LENGTH, MIN_SECRET_BYTE_LENGTH};
use boundary_wrappers::single_use_wrapper::{
    MAX_SINGLE_USE_BYTE_LENGTH, MIN_SINGLE_USE_BYTE_LENGTH,
};
use hashing_port::declaration::{
    HashingByteInputRole, HashingCrossSlotRelation, HashingCustomizationMode,
    HashingDeclarationError, HashingIdentifier, HashingMemberDeclaration, HashingSecurityTier,
    MAX_HASHING_DOMAIN_TAG_BYTES, MAX_HASHING_PUBLIC_INPUT_BYTES, MAX_HASHING_SECRET_INPUT_BYTES,
    MAX_HASHING_SECRET_XOF_OUTPUT_BYTES, MAX_HASHING_SINGLE_USE_INPUT_BYTES,
    MAX_HASHING_XOF_OUTPUT_BYTES,
};
use protocol_products::merkle_commitment::{
    BLAKE3_BAO_1K_LEAF_BYTES, BLAKE3_BAO_CHAINING_VALUE_BYTES, BLAKE3_BAO_PARENT_NODE_BYTES,
    CommitmentSchemeId, MAX_VERIFIED_SLICE_BYTES, MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind,
    MerkleObjectRole, PlaintextRootDisclosureMode,
};

use crate::settings::Blake3BaoSettings;

/// Static closed member identifier for the classical `BLAKE3`/`Bao` hashing concrete
/// ([`HashingIdentifier::Blake3Bao`]).
pub const BLAKE3_BAO_IDENTIFIER: HashingIdentifier = HashingIdentifier::Blake3Bao;

/// Static verified-streaming Merkle commitment scheme identifier
/// ([`CommitmentSchemeId::Blake3Bao1k`]: `1 KiB` leaves, `32`-byte chaining values, `64`-byte
/// parent nodes with `6.25%` outboard overhead, and zero-right-padded `64`-byte roots).
pub const BLAKE3_BAO_COMMITMENT_SCHEME_ID: CommitmentSchemeId = CommitmentSchemeId::Blake3Bao1k;

/// Static hashing security tier ([`HashingSecurityTier::Classical128`]), confining this concrete
/// to classical `128`-bit `Base` suites so the DAG fold refuses selecting it on
/// `PostQuantumCategory5` stages.
pub const BLAKE3_BAO_SECURITY_TIER: HashingSecurityTier = HashingSecurityTier::Classical128;

/// Accepted [`MerkleObjectRole`] variants in strictly ascending `Ord` order, omitting
/// [`MerkleObjectRole::ClaimSet`] under Option C1 universal `CtMerkle512_4kV1` ownership.
pub const BLAKE3_BAO_ACCEPTED_OBJECT_ROLES: [MerkleObjectRole; 3] = [
    MerkleObjectRole::Plaintext,
    MerkleObjectRole::Ciphertext,
    MerkleObjectRole::Sidecar,
];

/// Accepted [`PlaintextRootDisclosureMode`] variants in strictly ascending `Ord` order, omitting
/// [`PlaintextRootDisclosureMode::Public`] under Option C1 so `PlaintextPublic` roots and local
/// CAS remain universally `CtMerkle512_4kV1`.
pub const BLAKE3_BAO_ACCEPTED_DISCLOSURE_MODES: [PlaintextRootDisclosureMode; 2] = [
    PlaintextRootDisclosureMode::Keyed,
    PlaintextRootDisclosureMode::Absent,
];

/// Accepted canonical wire-codec kinds ([`MerkleCodecKind::ALL`]: `FieldFrame` and `EvmAbi`).
pub const BLAKE3_BAO_ACCEPTED_CODEC_KINDS: [MerkleCodecKind; 2] = MerkleCodecKind::ALL;

/// Accepted [`HashingByteInputRole`] variants in strictly ascending `Ord` order, omitting
/// [`HashingByteInputRole::ClaimSetTranscript`] under Option C1 because `ClaimSet` transcripts
/// belong exclusively to `CtMerkle512_4kV1`.
pub const BLAKE3_BAO_ACCEPTED_BYTE_INPUT_ROLES: [HashingByteInputRole; 4] = [
    HashingByteInputRole::AsServedPlaintext,
    HashingByteInputRole::EncryptedPayload,
    HashingByteInputRole::HeaderSidecar,
    HashingByteInputRole::DomainMessage,
];

/// Accepted domain-customization modes ([`HashingCustomizationMode::ALL`]: `Uncustomized` and
/// `DomainSeparated`).
pub const BLAKE3_BAO_ACCEPTED_CUSTOMIZATION_MODES: [HashingCustomizationMode; 2] =
    HashingCustomizationMode::ALL;

/// Enforced cross-slot acceptance and runtime relations ([`HashingCrossSlotRelation::ALL`]).
pub const BLAKE3_BAO_CROSS_SLOT_RELATIONS: [HashingCrossSlotRelation; 4] =
    HashingCrossSlotRelation::ALL;

/// Maximum public byte payload length admitted by `BLAKE3`/`Bao`
/// ([`MAX_HASHING_PUBLIC_INPUT_BYTES`], `16_777_216`).
pub const BLAKE3_BAO_MAX_PUBLIC_INPUT_BYTES: usize = MAX_HASHING_PUBLIC_INPUT_BYTES;

/// Maximum multi-use secret byte payload length admitted by `BLAKE3`/`Bao`
/// ([`MAX_HASHING_SECRET_INPUT_BYTES`], `65_536`).
pub const BLAKE3_BAO_MAX_SECRET_INPUT_BYTES: usize = MAX_HASHING_SECRET_INPUT_BYTES;

/// Maximum move-only single-use byte payload length admitted by `BLAKE3`/`Bao`
/// ([`MAX_HASHING_SINGLE_USE_INPUT_BYTES`], `65_536`).
pub const BLAKE3_BAO_MAX_SINGLE_USE_INPUT_BYTES: usize = MAX_HASHING_SINGLE_USE_INPUT_BYTES;

/// Maximum verified Bao slice payload length admitted by `BLAKE3`/`Bao`
/// ([`MAX_VERIFIED_SLICE_BYTES`], `1_048_576`).
pub const BLAKE3_BAO_MAX_VERIFIED_SLICE_BYTES: usize = MAX_VERIFIED_SLICE_BYTES;

/// Maximum explicit domain-separation tag length admitted by `BLAKE3`/`Bao`
/// ([`MAX_HASHING_DOMAIN_TAG_BYTES`], `256`).
pub const BLAKE3_BAO_MAX_DOMAIN_TAG_BYTES: usize = MAX_HASHING_DOMAIN_TAG_BYTES;

/// Maximum public extendable-output (`XOF`) length admitted by `BLAKE3`/`Bao`
/// ([`MAX_HASHING_XOF_OUTPUT_BYTES`], `262_144`).
pub const BLAKE3_BAO_MAX_XOF_OUTPUT_BYTES: usize = MAX_HASHING_XOF_OUTPUT_BYTES;

/// Maximum secret extendable-output (`XOF`) length admitted by `BLAKE3`/`Bao`
/// ([`MAX_HASHING_SECRET_XOF_OUTPUT_BYTES`], `262_144`).
pub const BLAKE3_BAO_MAX_SECRET_XOF_OUTPUT_BYTES: usize = MAX_HASHING_SECRET_XOF_OUTPUT_BYTES;

const _: () =
    assert!(BLAKE3_BAO_COMMITMENT_SCHEME_ID.leaf_byte_length() == BLAKE3_BAO_1K_LEAF_BYTES);
const _: () = assert!(
    BLAKE3_BAO_COMMITMENT_SCHEME_ID.chaining_value_byte_length() == BLAKE3_BAO_CHAINING_VALUE_BYTES
);
const _: () = assert!(
    BLAKE3_BAO_COMMITMENT_SCHEME_ID.parent_node_byte_length() == BLAKE3_BAO_PARENT_NODE_BYTES
);
const _: () = assert!(BLAKE3_BAO_CHAINING_VALUE_BYTES < MERKLE_ROOT_BYTE_LENGTH);
const _: () = assert!(BLAKE3_BAO_PARENT_NODE_BYTES == MERKLE_ROOT_BYTE_LENGTH);

const _: () = assert!(
    BLAKE3_BAO_MAX_PUBLIC_INPUT_BYTES > 0
        && BLAKE3_BAO_MAX_PUBLIC_INPUT_BYTES <= MAX_HASHING_PUBLIC_INPUT_BYTES
);
const _: () = assert!(
    BLAKE3_BAO_MAX_SECRET_INPUT_BYTES > 0
        && BLAKE3_BAO_MAX_SECRET_INPUT_BYTES <= MAX_HASHING_SECRET_INPUT_BYTES
);
const _: () = assert!(
    BLAKE3_BAO_MAX_SINGLE_USE_INPUT_BYTES > 0
        && BLAKE3_BAO_MAX_SINGLE_USE_INPUT_BYTES <= MAX_HASHING_SINGLE_USE_INPUT_BYTES
);
const _: () = assert!(
    BLAKE3_BAO_MAX_VERIFIED_SLICE_BYTES > 0
        && BLAKE3_BAO_MAX_VERIFIED_SLICE_BYTES <= MAX_VERIFIED_SLICE_BYTES
);
const _: () = assert!(
    BLAKE3_BAO_MAX_DOMAIN_TAG_BYTES > 0
        && BLAKE3_BAO_MAX_DOMAIN_TAG_BYTES <= MAX_HASHING_DOMAIN_TAG_BYTES
);
const _: () = assert!(
    BLAKE3_BAO_MAX_XOF_OUTPUT_BYTES > 0
        && BLAKE3_BAO_MAX_XOF_OUTPUT_BYTES <= MAX_HASHING_XOF_OUTPUT_BYTES
);
const _: () = assert!(
    BLAKE3_BAO_MAX_SECRET_XOF_OUTPUT_BYTES > 0
        && BLAKE3_BAO_MAX_SECRET_XOF_OUTPUT_BYTES <= MAX_HASHING_SECRET_XOF_OUTPUT_BYTES
);

const _: () = assert!(
    BLAKE3_BAO_MAX_SECRET_INPUT_BYTES >= MIN_SECRET_BYTE_LENGTH
        && BLAKE3_BAO_MAX_SECRET_INPUT_BYTES <= MAX_SECRET_BYTE_LENGTH
);
const _: () = assert!(
    BLAKE3_BAO_MAX_SECRET_XOF_OUTPUT_BYTES >= MIN_SECRET_BYTE_LENGTH
        && BLAKE3_BAO_MAX_SECRET_XOF_OUTPUT_BYTES <= MAX_SECRET_BYTE_LENGTH
);
const _: () = assert!(
    BLAKE3_BAO_MAX_SINGLE_USE_INPUT_BYTES >= MIN_SINGLE_USE_BYTE_LENGTH
        && BLAKE3_BAO_MAX_SINGLE_USE_INPUT_BYTES <= MAX_SINGLE_USE_BYTE_LENGTH
);

/// Fieldless collaborator slot for [`super::blake3_bao_declaration`] holding zero injected ports
/// or inner family calls because static member-declaration assembly is pure and in-process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Blake3BaoDeclarationDeps {}

/// Fieldless trusted parameter slot for [`super::blake3_bao_declaration`] because every declared
/// capability set, security tier, commitment scheme, and byte ceiling for
/// [`HashingIdentifier::Blake3Bao`] is fixed statically by this per-identifier concrete package.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Blake3BaoDeclarationParams {}

/// Trusted payload slot for [`super::blake3_bao_declaration`] requiring an already-admitted
/// [`Blake3BaoSettings`] token (omitting `Default` to prove pre-fold zero-setting admission ran).
///
/// # Examples
///
/// ```
/// // Covers: CR-02@v2, CR-11, BRANCH-DECLARE-BLAKE3-BAO-MEMBER@v2
/// // Contract: Blake3BaoDeclarationPayload carries a pre-fold admitted Blake3BaoSettings token into blake3_bao_declaration, returning a Classical128 Blake3Bao1k HashingMemberDeclaration enforcing Option C1 exclusions.
/// // Arrange: admit empty JSON settings {} into Blake3BaoSettings and construct Blake3BaoDeclarationDeps, Blake3BaoDeclarationParams, and Blake3BaoDeclarationPayload.
/// // Act: call blake3_bao_declaration(&deps, params, payload).
/// // Assert: returns Ok with Blake3Bao identifier, Blake3Bao1k scheme, Classical128 tier, and Option C1 exclusions for ClaimSet, Public disclosure, and ClaimSetTranscript.
/// use concrete_hashing_blake3_bao::declaration::{
///     Blake3BaoDeclarationDeps, Blake3BaoDeclarationParams, Blake3BaoDeclarationPayload,
///     blake3_bao_declaration,
/// };
/// use concrete_hashing_blake3_bao::settings::{
///     AdmitBlake3BaoSettingsDeps, AdmitBlake3BaoSettingsParams, admit_blake3_bao_settings,
/// };
/// use hashing_port::declaration::{
///     HashingByteInputRole, HashingIdentifier, HashingSecurityTier,
/// };
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MerkleObjectRole, PlaintextRootDisclosureMode,
/// };
///
/// // Arrange
/// let settings = admit_blake3_bao_settings(
///     &AdmitBlake3BaoSettingsDeps {},
///     AdmitBlake3BaoSettingsParams {},
///     serde_json::json!({}),
/// )?
/// .settings;
/// let deps = Blake3BaoDeclarationDeps {};
/// let params = Blake3BaoDeclarationParams {};
/// let payload = Blake3BaoDeclarationPayload { settings };
///
/// // Act
/// let outcome = blake3_bao_declaration(&deps, params, payload)?;
/// let declaration = outcome.declaration;
///
/// // Assert
/// assert_eq!(declaration.identifier(), HashingIdentifier::Blake3Bao);
/// assert_eq!(declaration.commitment_scheme_id(), CommitmentSchemeId::Blake3Bao1k);
/// assert_eq!(declaration.security_tier(), HashingSecurityTier::Classical128);
/// assert!(!declaration.accepted_object_roles().contains(&MerkleObjectRole::ClaimSet));
/// assert!(!declaration.accepted_disclosure_modes().contains(&PlaintextRootDisclosureMode::Public));
/// assert!(!declaration.accepted_byte_input_roles().contains(&HashingByteInputRole::ClaimSetTranscript));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Blake3BaoDeclarationPayload {
    /// Pre-fold admitted zero-setting configuration token fixed to [`HashingIdentifier::Blake3Bao`].
    pub settings: Blake3BaoSettings,
}

/// Success arm returned by [`super::blake3_bao_declaration`] carrying the validated static
/// [`HashingMemberDeclaration`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Blake3BaoDeclarationSuccessReturn {
    /// Validated static `HashingMemberDeclaration` for [`HashingIdentifier::Blake3Bao`].
    pub declaration: HashingMemberDeclaration,
}

/// Error arm alias returned by [`super::blake3_bao_declaration`], propagating
/// [`HashingMemberDeclaration::try_new`]'s typed [`HashingDeclarationError`] intact.
pub type Blake3BaoDeclarationErrorReturn = HashingDeclarationError;

/// Two-arm return alias for [`super::blake3_bao_declaration`].
pub type Blake3BaoDeclarationReturn =
    Result<Blake3BaoDeclarationSuccessReturn, Blake3BaoDeclarationErrorReturn>;

/// Standalone four-slot trusted function-pointer signature for [`super::blake3_bao_declaration`].
pub type Blake3BaoDeclarationFn = fn(
    &Blake3BaoDeclarationDeps,
    Blake3BaoDeclarationParams,
    Blake3BaoDeclarationPayload,
) -> Blake3BaoDeclarationReturn;
