//! Public constants, closed domain and wrapping-suite identifiers, closed bounded form descriptors, and internal return aliases for [`super`].

use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use canonical_codec::field_frame::{FieldFrame, FieldFrameSchema, FieldValue};

use crate::deployment_identity::{BYTES64_IDENTIFIER_BYTES, DeploymentId, ParameterSetDigest};
use crate::piece_geometry::GroupIndex;

use super::interface_error::CapsuleAndKeyFormsError;

/// Inclusive minimum byte length of a `C12-MP` (`[MP12]` `Module-LWE`) capsule component `c_a` (`4_096`).
pub const MIN_C12_MP_CAPSULE_C_A_BYTES: usize = 4_096;
/// Inclusive maximum byte length of a `C12-MP` (`[MP12]` `Module-LWE`) capsule component `c_a` (`131_072`).
pub const MAX_C12_MP_CAPSULE_C_A_BYTES: usize = 131_072;
/// Inclusive minimum byte length of a `C12-MP` (`[MP12]` `Module-LWE`) capsule component `c_u` (`128`).
pub const MIN_C12_MP_CAPSULE_C_U_BYTES: usize = 128;
/// Inclusive maximum byte length of a `C12-MP` (`[MP12]` `Module-LWE`) capsule component `c_u` (`4_096`).
pub const MAX_C12_MP_CAPSULE_C_U_BYTES: usize = 4_096;

/// Canonical byte width of a derived `C12-MP` encapsulated key (`64`).
pub const C12_MP_ENCAPSULATED_KEY_BYTES: usize = 64;
/// Canonical byte width of a `BLS12-381` `GT` encapsulated key (`576`, `12 * 48`-byte unpadded big-endian `Fp12` coefficients).
pub const BLS12_381_GT_ENCAPSULATED_KEY_BYTES: usize = 576;
/// Canonical byte width of a `BN254` `GT` encapsulated key (`384`, `12 * 32`-byte unpadded big-endian `Fp12` coefficients).
pub const BN254_GT_ENCAPSULATED_KEY_BYTES: usize = 384;
/// Canonical byte width of a combined `Alternative D` dual encapsulated key (`64`).
pub const ALTERNATIVE_D_ENCAPSULATED_KEY_BYTES: usize = 64;
/// Canonical byte width of a `256`-bit symmetric AES piece-group key (`32`).
pub const AES_256_PIECE_GROUP_KEY_BYTES: usize = 32;

/// Maximum canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `C12-MP` capsule material (`135_424`).
pub const MAX_C12_MP_CAPSULE_ENCODED_BYTES: usize = 135_424;
/// Exact canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `BLS12-381` `BonehBoyen` capsule material (`832`).
pub const BLS12_381_CAPSULE_ENCODED_BYTES: usize = 832;
/// Exact canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `BN254` `BonehBoyen` capsule material (`576`).
pub const BN254_CAPSULE_ENCODED_BYTES: usize = 576;
/// Maximum canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `Alternative D` dual capsule material (`136_128`).
pub const MAX_ALTERNATIVE_D_CAPSULE_ENCODED_BYTES: usize = 136_128;
/// Exact canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `64`-byte encapsulated keys (`192`).
pub const BYTES64_ENCAPSULATED_KEY_ENCODED_BYTES: usize = 192;
/// Exact canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `BLS12-381` `GT` encapsulated keys (`768`).
pub const BLS12_381_ENCAPSULATED_KEY_ENCODED_BYTES: usize = 768;
/// Exact canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `BN254` `GT` encapsulated keys (`576`).
pub const BN254_ENCAPSULATED_KEY_ENCODED_BYTES: usize = 576;
/// Exact canonical `32`-byte-word `EvmAbiCodec` frame ceiling for symmetric piece-group keys (`160`).
pub const PIECE_GROUP_KEY_ENCODED_BYTES: usize = 160;
/// Exact canonical `32`-byte-word `EvmAbiCodec` frame ceiling for public XOR-wrapped piece-group keys (`256`).
pub const WRAPPED_PIECE_GROUP_KEY_ENCODED_BYTES: usize = 256;
/// Maximum canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `C12-MP` header-sidecar entries (`135_616`).
pub const MAX_C12_MP_SIDECAR_ENTRY_ENCODED_BYTES: usize = 135_616;
/// Exact canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `BLS12-381` `BonehBoyen` header-sidecar entries (`1_024`).
pub const BLS12_381_SIDECAR_ENTRY_ENCODED_BYTES: usize = 1_024;
/// Exact canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `BN254` `BonehBoyen` header-sidecar entries (`768`).
pub const BN254_SIDECAR_ENTRY_ENCODED_BYTES: usize = 768;
/// Maximum canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `Alternative D` dual header-sidecar entries (`136_320`).
pub const MAX_ALTERNATIVE_D_SIDECAR_ENTRY_ENCODED_BYTES: usize = 136_320;

/// Maximum caller-supplied public `context` byte length accepted by `<Product>::keyed_digest` (`32_768`).
pub const MAX_CAPSULE_AND_KEY_FORMS_DIGEST_CONTEXT_BYTES: usize = 32_768;
/// Domain-separation `NIST SP 800-185` `KMAC256` customization string `S` folding `32_768`-byte slices of public product encodings.
pub const CAPSULE_AND_KEY_FORMS_ENCODING_CHUNK_DIGEST_CUSTOMIZATION: &[u8] =
    b"chaintorrent.capsule-and-key-forms.encoding-chunk.v1";
/// Domain-separation `NIST SP 800-185` `KMAC256` customization string `S` passed to `SecretWrapper::keyed_digest` and `SingleUseWrapper::keyed_digest`.
pub const CAPSULE_AND_KEY_FORMS_KEYED_DIGEST_CUSTOMIZATION: &[u8] =
    b"chaintorrent.capsule-and-key-forms.digest.v1";

pub(super) struct SerializedCapsuleTail {
    pub(super) digest_bytes: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) tail_fields: Vec<FieldValue>,
}

pub(super) type InternalAdmissionReturn<T> = Result<T, CapsuleAndKeyFormsError>;
pub(super) type InternalUnitReturn = Result<(), CapsuleAndKeyFormsError>;
pub(super) type InternalBytesReturn = Result<Vec<u8>, CapsuleAndKeyFormsError>;
pub(super) type InternalBytes64Return =
    Result<[u8; BYTES64_IDENTIFIER_BYTES], CapsuleAndKeyFormsError>;
pub(super) type InternalFixedBytesReturn<const N: usize> = Result<[u8; N], CapsuleAndKeyFormsError>;
pub(super) type InternalFrameReturn = Result<FieldFrame, CapsuleAndKeyFormsError>;
pub(super) type InternalCapsuleTailReturn = Result<SerializedCapsuleTail, CapsuleAndKeyFormsError>;
pub(super) type InternalDeploymentIdReturn = Result<DeploymentId, CapsuleAndKeyFormsError>;
pub(super) type InternalDigestReturn = Result<ParameterSetDigest, CapsuleAndKeyFormsError>;
pub(super) type InternalGroupIndexReturn = Result<GroupIndex, CapsuleAndKeyFormsError>;
pub(super) type InternalSecretWrapperReturn = Result<SecretWrapper, CapsuleAndKeyFormsError>;
pub(super) type InternalSingleUseWrapperReturn = Result<SingleUseWrapper, CapsuleAndKeyFormsError>;

/// Closed identifier naming every identifier and form-descriptor domain in [`super`] for typed boundary refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CapsuleAndKeyFormsDomain {
    /// Domain identifier set itself (`"domain"`, wire code `1`).
    Domain,
    /// Sidecar wrapping-suite identifier set (`"sidecar_wrap_suite"`, wire code `2`).
    SidecarWrapSuite,
    /// Capsule form-descriptor set (`"capsule_form"`, wire code `3`).
    CapsuleForm,
    /// Encapsulated-key form-descriptor set (`"encapsulated_key_form"`, wire code `4`).
    EncapsulatedKeyForm,
    /// Piece-group key form-descriptor set (`"piece_group_key_form"`, wire code `5`).
    PieceGroupKeyForm,
    /// Wrapped piece-group key form-descriptor set (`"wrapped_piece_group_key_form"`, wire code `6`).
    WrappedPieceGroupKeyForm,
    /// Header-sidecar entry form-descriptor set (`"sidecar_entry_form"`, wire code `7`).
    SidecarEntryForm,
}

/// Two-arm boundary admission return type for [`CapsuleAndKeyFormsDomain`].
pub type CapsuleAndKeyFormsDomainAdmissionReturn =
    Result<CapsuleAndKeyFormsDomain, CapsuleAndKeyFormsError>;

/// Closed sidecar key-wrapping suite identifier distinguishing Option H1 `KMAC256` from classical `BLAKE3` keyed wrapping.
///
/// # Examples
///
/// ```
/// // Covers: CR-06, CR-08, BRANCH-DOMAIN-IDENTIFIER-SPELLING, BRANCH-WRAP-SUITE-ADMITS-CREDENTIAL-FORM, BRANCH-WRAP-SUITE-REFUSES-LATTICE-UNDER-BLAKE3
/// // Contract: SidecarWrapSuiteIdentifier maps variants to canonical snake-case spellings, admits all credential forms under Kmac256OptionH1, and refuses lattice-bearing forms under Blake3KeyedClassical.
/// // Arrange: Kmac256OptionH1 and Blake3KeyedClassical alongside C12MpAsset and BonehBoyenBls12_381Asset.
/// // Act: query name() and admits_credential_form() across both wrapping suites.
/// // Assert: spellings equal "kmac256_option_h1" and "blake3_keyed_classical"; Kmac256OptionH1 admits C12MpAsset; Blake3KeyedClassical admits BonehBoyenBls12_381Asset and refuses C12MpAsset.
/// use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
/// use protocol_products::credential_forms::CredentialForm;
///
/// // Arrange
/// let kmac_suite = SidecarWrapSuiteIdentifier::Kmac256OptionH1;
/// let blake3_suite = SidecarWrapSuiteIdentifier::Blake3KeyedClassical;
///
/// // Act
/// let kmac_lattice = kmac_suite.admits_credential_form(CredentialForm::C12MpAsset);
/// let blake3_pairing = blake3_suite.admits_credential_form(CredentialForm::BonehBoyenBls12_381Asset);
/// let blake3_lattice = blake3_suite.admits_credential_form(CredentialForm::C12MpAsset);
///
/// // Assert
/// assert_eq!(kmac_suite.name(), "kmac256_option_h1");
/// assert_eq!(blake3_suite.name(), "blake3_keyed_classical");
/// assert!(kmac_lattice);
/// assert!(blake3_pairing);
/// assert!(!blake3_lattice);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SidecarWrapSuiteIdentifier {
    /// Post-quantum Category 5 `NIST SP 800-185` Option H1 `KMAC256` wrapping (`"kmac256_option_h1"`, wire code `1`).
    Kmac256OptionH1,
    /// Legacy classical `BLAKE3` keyed wrapping restricted to pairing-only `BonehBoyen*` forms (`"blake3_keyed_classical"`, wire code `2`).
    Blake3KeyedClassical,
}

/// Two-arm boundary admission return type for [`SidecarWrapSuiteIdentifier`].
pub type SidecarWrapSuiteIdentifierAdmissionReturn =
    Result<SidecarWrapSuiteIdentifier, CapsuleAndKeyFormsError>;

/// Two-arm return type for `<*FormDescriptor>::schema`.
pub type FormDescriptorSchemaReturn = Result<FieldFrameSchema, CapsuleAndKeyFormsError>;

/// Closed bounded form descriptor for [`super::interface_products::CapsuleProduct`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CapsuleFormDescriptor {
    /// `C12-MP` asset-scoped public capsule form (`"capsule_c12_mp_asset"`, wire code `1`).
    C12MpAsset,
    /// `BonehBoyen` `BLS12-381` asset-scoped public capsule form (`"capsule_boneh_boyen_bls12_381_asset"`, wire code `2`).
    BonehBoyenBls12_381Asset,
    /// `BonehBoyen` `BLS12-381` entitlement-scoped public capsule form (`"capsule_boneh_boyen_bls12_381_entitlement"`, wire code `3`).
    BonehBoyenBls12_381Entitlement,
    /// `BonehBoyen` `BN254` asset-scoped public capsule form (`"capsule_boneh_boyen_bn254_asset"`, wire code `4`).
    BonehBoyenBn254Asset,
    /// `BonehBoyen` `BN254` entitlement-scoped public capsule form (`"capsule_boneh_boyen_bn254_entitlement"`, wire code `5`).
    BonehBoyenBn254Entitlement,
    /// `Alternative D` dual entitlement-scoped public capsule form (`"capsule_alternative_d_dual_entitlement"`, wire code `6`).
    AlternativeDDualEntitlement,
}

/// Two-arm boundary admission return type for [`CapsuleFormDescriptor`].
pub type CapsuleFormDescriptorAdmissionReturn =
    Result<CapsuleFormDescriptor, CapsuleAndKeyFormsError>;

/// Closed bounded form descriptor for [`super::interface_products::EncapsulatedKeyProduct`] and [`super::interface_products::SingleUseEncapsulatedKeyProduct`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EncapsulatedKeyFormDescriptor {
    /// `C12-MP` asset-scoped `64`-byte encapsulated-key form (`"encapsulated_key_c12_mp_asset"`, wire code `1`).
    C12MpAsset,
    /// `BonehBoyen` `BLS12-381` asset-scoped `576`-byte `GT` encapsulated-key form (`"encapsulated_key_boneh_boyen_bls12_381_asset"`, wire code `2`).
    BonehBoyenBls12_381Asset,
    /// `BonehBoyen` `BLS12-381` entitlement-scoped `576`-byte `GT` encapsulated-key form (`"encapsulated_key_boneh_boyen_bls12_381_entitlement"`, wire code `3`).
    BonehBoyenBls12_381Entitlement,
    /// `BonehBoyen` `BN254` asset-scoped `384`-byte `GT` encapsulated-key form (`"encapsulated_key_boneh_boyen_bn254_asset"`, wire code `4`).
    BonehBoyenBn254Asset,
    /// `BonehBoyen` `BN254` entitlement-scoped `384`-byte `GT` encapsulated-key form (`"encapsulated_key_boneh_boyen_bn254_entitlement"`, wire code `5`).
    BonehBoyenBn254Entitlement,
    /// `Alternative D` dual entitlement-scoped `64`-byte encapsulated-key form (`"encapsulated_key_alternative_d_dual_entitlement"`, wire code `6`).
    AlternativeDDualEntitlement,
}

/// Two-arm boundary admission return type for [`EncapsulatedKeyFormDescriptor`].
pub type EncapsulatedKeyFormDescriptorAdmissionReturn =
    Result<EncapsulatedKeyFormDescriptor, CapsuleAndKeyFormsError>;

/// Closed bounded form descriptor for [`super::interface_keys_and_error::PieceGroupKeyProduct`] and [`super::interface_keys_and_error::SingleUsePieceGroupKeyProduct`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PieceGroupKeyFormDescriptor {
    /// `AES-256-CTR` `64`-bit IV + `64`-bit block counter piece-group key form (`"piece_group_key_aes256_ctr_64_iv_64_block"`, wire code `1`).
    Aes256Ctr64Iv64Block,
    /// `AES-256-CTR` `96`-bit IV + `32`-bit block counter piece-group key form (`"piece_group_key_aes256_ctr_96_iv_32_block"`, wire code `2`).
    Aes256Ctr96Iv32Block,
}

/// Two-arm boundary admission return type for [`PieceGroupKeyFormDescriptor`].
pub type PieceGroupKeyFormDescriptorAdmissionReturn =
    Result<PieceGroupKeyFormDescriptor, CapsuleAndKeyFormsError>;

/// Closed bounded form descriptor for [`super::interface_keys_and_error::WrappedPieceGroupKeyProduct`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WrappedPieceGroupKeyFormDescriptor {
    /// `KMAC256` Option H1 wrapped `AES-256-CTR` `64`/`64` piece-group key form (`"wrapped_piece_group_key_kmac256_aes256_ctr_64_iv_64_block"`, wire code `1`).
    Kmac256Aes256Ctr64Iv64Block,
    /// `KMAC256` Option H1 wrapped `AES-256-CTR` `96`/`32` piece-group key form (`"wrapped_piece_group_key_kmac256_aes256_ctr_96_iv_32_block"`, wire code `2`).
    Kmac256Aes256Ctr96Iv32Block,
    /// Classical `BLAKE3` keyed wrapped `AES-256-CTR` `64`/`64` piece-group key form (`"wrapped_piece_group_key_blake3_keyed_aes256_ctr_64_iv_64_block"`, wire code `3`).
    Blake3KeyedAes256Ctr64Iv64Block,
    /// Classical `BLAKE3` keyed wrapped `AES-256-CTR` `96`/`32` piece-group key form (`"wrapped_piece_group_key_blake3_keyed_aes256_ctr_96_iv_32_block"`, wire code `4`).
    Blake3KeyedAes256Ctr96Iv32Block,
}

/// Two-arm boundary admission return type for [`WrappedPieceGroupKeyFormDescriptor`].
pub type WrappedPieceGroupKeyFormDescriptorAdmissionReturn =
    Result<WrappedPieceGroupKeyFormDescriptor, CapsuleAndKeyFormsError>;

/// Closed bounded form descriptor for [`super::interface_keys_and_error::SidecarEntryProduct`].
///
/// # Examples
///
/// ```
/// // Covers: CR-06, CR-08, BRANCH-SIDECAR-ENTRY-FORM-RESOLVE-ADMITTED, BRANCH-SIDECAR-ENTRY-FORM-RESOLVE-UNSUPPORTED
/// // Contract: SidecarEntryFormDescriptor::resolve admits supported (credential_form, wrap_suite) pairs and refuses lattice-bearing forms paired with Blake3KeyedClassical.
/// // Arrange: (BonehBoyenBls12_381Asset, Blake3KeyedClassical) and (AlternativeDDualEntitlement, Blake3KeyedClassical).
/// // Act: invoke SidecarEntryFormDescriptor::resolve on both pairs.
/// // Assert: pairing form resolves to Ok(BonehBoyenBls12_381AssetBlake3Keyed) and hybrid lattice form fails with UnsupportedCredentialWrapSuiteCombination.
/// use protocol_products::capsule_and_key_forms::{
///     CapsuleAndKeyFormsError, SidecarEntryFormDescriptor, SidecarWrapSuiteIdentifier,
/// };
/// use protocol_products::credential_forms::CredentialForm;
///
/// // Arrange
/// let suite = SidecarWrapSuiteIdentifier::Blake3KeyedClassical;
///
/// // Act
/// let admitted = SidecarEntryFormDescriptor::resolve(CredentialForm::BonehBoyenBls12_381Asset, suite);
/// let refused = SidecarEntryFormDescriptor::resolve(CredentialForm::AlternativeDDualEntitlement, suite);
///
/// // Assert
/// assert_eq!(admitted, Ok(SidecarEntryFormDescriptor::BonehBoyenBls12_381AssetBlake3Keyed));
/// assert_eq!(
///     refused,
///     Err(CapsuleAndKeyFormsError::UnsupportedCredentialWrapSuiteCombination {
///         credential_form: CredentialForm::AlternativeDDualEntitlement,
///         wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
///     })
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SidecarEntryFormDescriptor {
    /// `C12-MP` asset-scoped header-sidecar entry under `Kmac256OptionH1` (`"sidecar_entry_c12_mp_asset_kmac256"`, wire code `1`).
    C12MpAssetKmac256,
    /// `BonehBoyen` `BLS12-381` asset-scoped header-sidecar entry under `Kmac256OptionH1` (`"sidecar_entry_boneh_boyen_bls12_381_asset_kmac256"`, wire code `2`).
    BonehBoyenBls12_381AssetKmac256,
    /// `BonehBoyen` `BLS12-381` asset-scoped header-sidecar entry under `Blake3KeyedClassical` (`"sidecar_entry_boneh_boyen_bls12_381_asset_blake3_keyed"`, wire code `3`).
    BonehBoyenBls12_381AssetBlake3Keyed,
    /// `BonehBoyen` `BLS12-381` entitlement-scoped header-sidecar entry under `Kmac256OptionH1` (`"sidecar_entry_boneh_boyen_bls12_381_entitlement_kmac256"`, wire code `4`).
    BonehBoyenBls12_381EntitlementKmac256,
    /// `BonehBoyen` `BLS12-381` entitlement-scoped header-sidecar entry under `Blake3KeyedClassical` (`"sidecar_entry_boneh_boyen_bls12_381_entitlement_blake3_keyed"`, wire code `5`).
    BonehBoyenBls12_381EntitlementBlake3Keyed,
    /// `BonehBoyen` `BN254` asset-scoped header-sidecar entry under `Kmac256OptionH1` (`"sidecar_entry_boneh_boyen_bn254_asset_kmac256"`, wire code `6`).
    BonehBoyenBn254AssetKmac256,
    /// `BonehBoyen` `BN254` asset-scoped header-sidecar entry under `Blake3KeyedClassical` (`"sidecar_entry_boneh_boyen_bn254_asset_blake3_keyed"`, wire code `7`).
    BonehBoyenBn254AssetBlake3Keyed,
    /// `BonehBoyen` `BN254` entitlement-scoped header-sidecar entry under `Kmac256OptionH1` (`"sidecar_entry_boneh_boyen_bn254_entitlement_kmac256"`, wire code `8`).
    BonehBoyenBn254EntitlementKmac256,
    /// `BonehBoyen` `BN254` entitlement-scoped header-sidecar entry under `Blake3KeyedClassical` (`"sidecar_entry_boneh_boyen_bn254_entitlement_blake3_keyed"`, wire code `9`).
    BonehBoyenBn254EntitlementBlake3Keyed,
    /// `Alternative D` dual entitlement-scoped header-sidecar entry under `Kmac256OptionH1` (`"sidecar_entry_alternative_d_dual_entitlement_kmac256"`, wire code `10`).
    AlternativeDDualEntitlementKmac256,
}

/// Two-arm boundary admission return type for [`SidecarEntryFormDescriptor`].
pub type SidecarEntryFormDescriptorAdmissionReturn =
    Result<SidecarEntryFormDescriptor, CapsuleAndKeyFormsError>;
/// Two-arm resolution return type for [`SidecarEntryFormDescriptor::resolve`].
pub type SidecarEntryFormResolveReturn =
    Result<SidecarEntryFormDescriptor, CapsuleAndKeyFormsError>;
