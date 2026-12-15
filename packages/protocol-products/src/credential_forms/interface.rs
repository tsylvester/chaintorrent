//! Public constants, closed domain/scope/capability/form/origin identifiers, closed bounded form descriptors, and internal return aliases for [`super`].

use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use canonical_codec::field_frame::{FieldFrame, FieldFrameSchema, FieldValue};

use crate::deployment_identity::{BYTES64_IDENTIFIER_BYTES, ParameterSetDigest};

use super::interface_witness_and_error::CredentialFormsError;

/// Single leading `u8` encoding-version wire discriminant byte prepended ahead of every `EvmAbiCodec` frame (`1`).
pub const ENCODING_VERSION_TAG_BYTES: usize = 1;
/// Canonical byte width of a pairing scalar (`BLS12-381` or `BN254` `Fr`, `32`).
pub const PAIRING_SCALAR_BYTES: usize = 32;
/// Canonical byte width of an `EIP-2537` `BLS12-381` base-field `Fp` coordinate word (`64`).
pub const EIP2537_FP_WORD_BYTES: usize = 64;
/// Canonical zero-padded top byte width of an `EIP-2537` `64`-byte `BLS12-381` `Fp` coordinate word (`16`).
pub const EIP2537_FP_ZERO_PAD_BYTES: usize = 16;
/// Canonical byte width of an `EIP-2537` uncompressed `BLS12-381` `G1` point (`128`).
pub const BLS12_381_EIP2537_G1_BYTES: usize = 128;
/// Canonical byte width of an `EIP-2537` uncompressed `BLS12-381` `G2` point (`256`).
pub const BLS12_381_EIP2537_G2_BYTES: usize = 256;
/// Canonical byte width of an `EIP-196` uncompressed `BN254` `G1` point (`64`).
pub const BN254_EIP196_G1_BYTES: usize = 64;
/// Canonical byte width of an `EIP-197` uncompressed `BN254` `G2` point (`128`).
pub const BN254_EIP197_G2_BYTES: usize = 128;

/// Inclusive minimum byte length of a `C12-MP` (`[MP12]` `Module-LWE`) public matrix `A` (`2_048`).
pub const MIN_C12_MP_MATRIX_A_BYTES: usize = 2_048;
/// Inclusive maximum byte length of a `C12-MP` (`[MP12]` `Module-LWE`) public matrix `A` (`655_360`).
pub const MAX_C12_MP_MATRIX_A_BYTES: usize = 655_360;
/// Inclusive minimum byte length of a `C12-MP` target syndrome `u` (`1_024`).
pub const MIN_C12_MP_SYNDROME_U_BYTES: usize = 1_024;
/// Inclusive maximum byte length of a `C12-MP` target syndrome `u` (`24_576`).
pub const MAX_C12_MP_SYNDROME_U_BYTES: usize = 24_576;
/// Inclusive minimum byte length of a `C12-MP` public hint `z_pub` (`1_024`).
pub const MIN_C12_MP_HINT_Z_PUB_BYTES: usize = 1_024;
/// Inclusive maximum byte length of a `C12-MP` public hint `z_pub` (`131_072`).
pub const MAX_C12_MP_HINT_Z_PUB_BYTES: usize = 131_072;
/// Inclusive minimum byte length of a `C12-MP` issuance secret trapdoor `T_0` (`1_024`).
pub const MIN_C12_MP_TRAPDOOR_T0_BYTES: usize = 1_024;
/// Inclusive maximum byte length of a `C12-MP` issuance secret trapdoor `T_0` (`262_144`).
pub const MAX_C12_MP_TRAPDOOR_T0_BYTES: usize = 262_144;
/// Inclusive minimum byte length of a `C12-MP` secret credential preimage `e_rest` (`4_096`).
pub const MIN_C12_MP_CREDENTIAL_E_REST_BYTES: usize = 4_096;
/// Inclusive maximum byte length of a `C12-MP` secret credential preimage `e_rest` (`131_072`).
pub const MAX_C12_MP_CREDENTIAL_E_REST_BYTES: usize = 131_072;
/// Inclusive minimum byte length of a `C12-MP` transfer coset perturbation `r` (`256`).
pub const MIN_C12_MP_COSET_PERTURBATION_R_BYTES: usize = 256;
/// Inclusive maximum byte length of a `C12-MP` transfer coset perturbation `r` (`4_096`).
pub const MAX_C12_MP_COSET_PERTURBATION_R_BYTES: usize = 4_096;

/// Maximum canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `C12-MP` parameter-set material (`811_328`).
pub const MAX_C12_MP_PARAMETER_SET_ABI_BYTES: usize = 811_328;
/// Maximum `1`-byte-prefixed versioned product ceiling for `C12-MP` parameter-set material (`811_329`).
pub const MAX_C12_MP_PARAMETER_SET_ENCODED_BYTES: usize = 811_329;
/// Exact canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `BLS12-381` `BonehBoyen` parameter-set material (`1_344`).
pub const BLS12_381_PARAMETER_SET_ABI_BYTES: usize = 1_344;
/// Exact `1`-byte-prefixed versioned product ceiling for `BLS12-381` `BonehBoyen` parameter-set material (`1_345`).
pub const BLS12_381_PARAMETER_SET_ENCODED_BYTES: usize = 1_345;
/// Exact canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `BN254` `BonehBoyen` parameter-set material (`896`).
pub const BN254_PARAMETER_SET_ABI_BYTES: usize = 896;
/// Exact `1`-byte-prefixed versioned product ceiling for `BN254` `BonehBoyen` parameter-set material (`897`).
pub const BN254_PARAMETER_SET_ENCODED_BYTES: usize = 897;
/// Maximum canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `Alternative D` dual parameter-set material (`812_544`).
pub const MAX_ALTERNATIVE_D_PARAMETER_SET_ABI_BYTES: usize = 812_544;
/// Maximum `1`-byte-prefixed versioned product ceiling for `Alternative D` dual parameter-set material (`812_545`).
pub const MAX_ALTERNATIVE_D_PARAMETER_SET_ENCODED_BYTES: usize = 812_545;
/// Maximum canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `C12-MP` issuance-secret material (`262_336`).
pub const MAX_C12_MP_ISSUANCE_SECRET_ABI_BYTES: usize = 262_336;
/// Maximum `1`-byte-prefixed versioned product ceiling for `C12-MP` issuance-secret material (`262_337`).
pub const MAX_C12_MP_ISSUANCE_SECRET_ENCODED_BYTES: usize = 262_337;
/// Exact canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `BonehBoyen` issuance-secret material (`160`).
pub const BONEH_BOYEN_ISSUANCE_SECRET_ABI_BYTES: usize = 160;
/// Exact `1`-byte-prefixed versioned product ceiling for `BonehBoyen` issuance-secret material (`161`).
pub const BONEH_BOYEN_ISSUANCE_SECRET_ENCODED_BYTES: usize = 161;
/// Maximum canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `Alternative D` dual issuance-secret material (`262_368`).
pub const MAX_ALTERNATIVE_D_ISSUANCE_SECRET_ABI_BYTES: usize = 262_368;
/// Maximum `1`-byte-prefixed versioned product ceiling for `Alternative D` dual issuance-secret material (`262_369`).
pub const MAX_ALTERNATIVE_D_ISSUANCE_SECRET_ENCODED_BYTES: usize = 262_369;
/// Maximum canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `C12-MP` credential material (`131_264`).
pub const MAX_C12_MP_CREDENTIAL_ABI_BYTES: usize = 131_264;
/// Maximum `1`-byte-prefixed versioned product ceiling for `C12-MP` credential material (`131_265`).
pub const MAX_C12_MP_CREDENTIAL_ENCODED_BYTES: usize = 131_265;
/// Exact canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `BLS12-381` `BonehBoyen` credential material (`640`).
pub const BLS12_381_CREDENTIAL_ABI_BYTES: usize = 640;
/// Exact `1`-byte-prefixed versioned product ceiling for `BLS12-381` `BonehBoyen` credential material (`641`).
pub const BLS12_381_CREDENTIAL_ENCODED_BYTES: usize = 641;
/// Exact canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `BN254` `BonehBoyen` credential material (`448`).
pub const BN254_CREDENTIAL_ABI_BYTES: usize = 448;
/// Exact `1`-byte-prefixed versioned product ceiling for `BN254` `BonehBoyen` credential material (`449`).
pub const BN254_CREDENTIAL_ENCODED_BYTES: usize = 449;
/// Maximum canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `Alternative D` dual credential material (`131_776`).
pub const MAX_ALTERNATIVE_D_CREDENTIAL_ABI_BYTES: usize = 131_776;
/// Maximum `1`-byte-prefixed versioned product ceiling for `Alternative D` dual credential material (`131_777`).
pub const MAX_ALTERNATIVE_D_CREDENTIAL_ENCODED_BYTES: usize = 131_777;

/// Maximum canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `C12-MP` mint witness material (`131_296`).
pub const MAX_C12_MP_MINT_WITNESS_ABI_BYTES: usize = 131_296;
/// Maximum `1`-byte-prefixed versioned product ceiling for `C12-MP` mint witness material (`131_297`).
pub const MAX_C12_MP_MINT_WITNESS_ENCODED_BYTES: usize = 131_297;
/// Maximum canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `C12-MP` transfer witness material (`135_456`).
pub const MAX_C12_MP_TRANSFER_WITNESS_ABI_BYTES: usize = 135_456;
/// Maximum `1`-byte-prefixed versioned product ceiling for `C12-MP` transfer witness material (`135_457`).
pub const MAX_C12_MP_TRANSFER_WITNESS_ENCODED_BYTES: usize = 135_457;
/// Exact canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `BonehBoyen` mint witness material (`224`).
pub const BONEH_BOYEN_MINT_WITNESS_ABI_BYTES: usize = 224;
/// Exact `1`-byte-prefixed versioned product ceiling for `BonehBoyen` mint witness material (`225`).
pub const BONEH_BOYEN_MINT_WITNESS_ENCODED_BYTES: usize = 225;
/// Exact canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `BonehBoyen` transfer witness material (`192`).
pub const BONEH_BOYEN_TRANSFER_WITNESS_ABI_BYTES: usize = 192;
/// Exact `1`-byte-prefixed versioned product ceiling for `BonehBoyen` transfer witness material (`193`).
pub const BONEH_BOYEN_TRANSFER_WITNESS_ENCODED_BYTES: usize = 193;
/// Maximum canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `Alternative D` dual mint witness material (`131_360`).
pub const MAX_ALTERNATIVE_D_MINT_WITNESS_ABI_BYTES: usize = 131_360;
/// Maximum `1`-byte-prefixed versioned product ceiling for `Alternative D` dual mint witness material (`131_361`).
pub const MAX_ALTERNATIVE_D_MINT_WITNESS_ENCODED_BYTES: usize = 131_361;
/// Maximum canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `Alternative D` dual transfer witness material (`135_488`).
pub const MAX_ALTERNATIVE_D_TRANSFER_WITNESS_ABI_BYTES: usize = 135_488;
/// Maximum `1`-byte-prefixed versioned product ceiling for `Alternative D` dual transfer witness material (`135_489`).
pub const MAX_ALTERNATIVE_D_TRANSFER_WITNESS_ENCODED_BYTES: usize = 135_489;

/// Maximum caller-supplied public `context` byte length accepted by `<Product>::keyed_digest` (`32_768`).
pub const MAX_CREDENTIAL_FORMS_DIGEST_CONTEXT_BYTES: usize = 32_768;
/// Domain-separation `NIST SP 800-185` `KMAC256` customization string `S` folding `32_768`-byte slices of public `ParameterSetProduct` encodings.
pub const CREDENTIAL_FORMS_ENCODING_CHUNK_DIGEST_CUSTOMIZATION: &[u8] =
    b"chaintorrent.credential-forms.encoding-chunk.v1";
/// Domain-separation `NIST SP 800-185` `KMAC256` customization string `S` passed to `SecretWrapper::keyed_digest` and `SingleUseWrapper::keyed_digest`.
pub const CREDENTIAL_FORMS_KEYED_DIGEST_CUSTOMIZATION: &[u8] =
    b"chaintorrent.credential-forms.digest.v1";

pub(super) const PRODUCT_DIGEST_HEADER_BYTES: usize = 2;
pub(super) const PRODUCT_DIGEST_LENGTH_PREFIX_BYTES: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct SecretDigestTranscriptDimensions {
    pub(super) context_len_u32: u32,
    pub(super) transcript_capacity: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct PublicDigestTranscriptDimensions {
    pub(super) context_len_u32: u32,
    pub(super) encoding_len_u32: u32,
    pub(super) outer_transcript_capacity: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct PublicDigestChunkDimensions {
    pub(super) chunk_index_u32: u32,
    pub(super) chunk_capacity: usize,
}

pub(super) type InternalAdmissionReturn<T> = Result<T, CredentialFormsError>;
pub(super) type InternalUnitReturn = Result<(), CredentialFormsError>;
pub(super) type InternalBytesReturn = Result<Vec<u8>, CredentialFormsError>;
pub(super) type InternalBytes64Return =
    Result<[u8; BYTES64_IDENTIFIER_BYTES], CredentialFormsError>;
pub(super) type InternalFieldValueReturn = Result<FieldValue, CredentialFormsError>;
pub(super) type InternalFieldValuesReturn = Result<Vec<FieldValue>, CredentialFormsError>;
pub(super) type InternalFrameReturn = Result<FieldFrame, CredentialFormsError>;
pub(super) type InternalDigestReturn = Result<ParameterSetDigest, CredentialFormsError>;
pub(super) type InternalFixedBytesReturn<const N: usize> = Result<[u8; N], CredentialFormsError>;
pub(super) type InternalSecretWrapperReturn = Result<SecretWrapper, CredentialFormsError>;
pub(super) type InternalSingleUseWrapperReturn = Result<SingleUseWrapper, CredentialFormsError>;
pub(super) type InternalSecretTranscriptDimensionsReturn =
    Result<SecretDigestTranscriptDimensions, CredentialFormsError>;
pub(super) type InternalPublicTranscriptDimensionsReturn =
    Result<PublicDigestTranscriptDimensions, CredentialFormsError>;
pub(super) type InternalPublicChunkDimensionsReturn =
    Result<PublicDigestChunkDimensions, CredentialFormsError>;

/// Closed identifier naming every identifier and form-descriptor domain in [`super`] for typed boundary refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CredentialFormsDomain {
    /// Domain identifier set itself (`"domain"`, wire code `1`).
    Domain,
    /// Additive private canonical encoding-version identifier set (`"encoding_version"`, wire code `2`).
    EncodingVersion,
    /// Identity-scope identifier set (`"identity_scope"`, wire code `3`).
    IdentityScope,
    /// Algebraic-capability choice identifier set (`"algebraic_capability_choice"`, wire code `4`).
    AlgebraicCapabilityChoice,
    /// Credential-form identifier set (`"credential_form"`, wire code `5`).
    CredentialForm,
    /// Witness-origin identifier set (`"witness_origin"`, wire code `6`).
    WitnessOrigin,
    /// Parameter-set form-descriptor set (`"parameter_set_form"`, wire code `7`).
    ParameterSetForm,
    /// Issuance-secret form-descriptor set (`"issuance_secret_form"`, wire code `8`).
    IssuanceSecretForm,
    /// Credential product form-descriptor set (`"credential_product_form"`, wire code `9`).
    CredentialProductForm,
    /// Reissue-witness form-descriptor set (`"reissue_witness_form"`, wire code `10`).
    ReissueWitnessForm,
}

/// Two-arm boundary admission return type for [`CredentialFormsDomain`].
pub type CredentialFormsDomainAdmissionReturn = Result<CredentialFormsDomain, CredentialFormsError>;

/// Closed additive private canonical encoding-version identifier prepended ahead of every product wrapper's `EvmAbiCodec` frame (`XA-01@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CredentialFormsEncodingVersion {
    /// Initial `1`-byte versioned `32`-byte-word `EvmAbiCodec` encoding (`"v1"`, wire code `1_u8`).
    V1,
}

/// Two-arm boundary admission return type for [`CredentialFormsEncodingVersion`].
pub type CredentialFormsEncodingVersionAdmissionReturn =
    Result<CredentialFormsEncodingVersion, CredentialFormsError>;

/// Closed identity-scope classification (`CD-08@v2`) distinguishing asset-scoped and entitlement-scoped credential-KEM suites.
///
/// # Examples
///
/// ```
/// // Covers: CD-08@v2, BRANCH-DOMAIN-IDENTIFIER-SPELLING@v2, BRANCH-IDENTITY-SCOPE-ADMITS-HOLDER-GRANT-ASSET@v2, BRANCH-IDENTITY-SCOPE-REFUSES-HOLDER-GRANT-ENTITLEMENT@v2
/// // Contract: IdentityScope maps Asset and Entitlement to canonical spellings and admits holder-assisted grants only for Asset.
/// // Arrange: IdentityScope::Asset and IdentityScope::Entitlement.
/// // Act: query name() and admits_holder_assisted_grant() on both scopes.
/// // Assert: spellings equal "asset_scope" and "entitlement_scope"; Asset returns true and Entitlement returns false.
/// use protocol_products::credential_forms::IdentityScope;
///
/// // Arrange
/// let asset = IdentityScope::Asset;
/// let entitlement = IdentityScope::Entitlement;
///
/// // Act
/// let asset_grant = asset.admits_holder_assisted_grant();
/// let entitlement_grant = entitlement.admits_holder_assisted_grant();
///
/// // Assert
/// assert_eq!(asset.name(), "asset_scope");
/// assert_eq!(entitlement.name(), "entitlement_scope");
/// assert!(asset_grant);
/// assert!(!entitlement_grant);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityScope {
    /// Asset-scoped credential-KEM suite admitting holder-assisted zero-price grant authorship (`"asset_scope"`, wire code `1`).
    Asset,
    /// Entitlement-scoped credential-KEM suite refusing holder-assisted grant authorship (`"entitlement_scope"`, wire code `2`).
    Entitlement,
}

/// Two-arm boundary admission return type for [`IdentityScope`].
pub type IdentityScopeAdmissionReturn = Result<IdentityScope, CredentialFormsError>;
/// Two-arm conversion return type for [`IdentityScope::try_from_single_use_scope`].
pub type IdentityScopeFromSingleUseReturn = Result<IdentityScope, CredentialFormsError>;

/// Closed algebraic-capability choice governing credential-KEM material representation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AlgebraicCapabilityChoice {
    /// Pure post-quantum `Module-LWE` Category 5 (`C12-MP` / `[MP12]`, `"module_lwe_cat5"`, wire code `1`).
    ModuleLweCat5,
    /// Classical pairing over `BLS12-381` (`EIP-2537`, `"bls12_381"`, wire code `2`).
    Bls12_381,
    /// Classical pairing over `BN254` (`EIP-196`/`EIP-197`, `"bn254"`, wire code `3`).
    Bn254,
    /// Dual post-quantum + classical combiner over `Module-LWE` Category 5 and `BLS12-381` (`Alternative D`, `"dual_module_lwe_bls12_381"`, wire code `4`).
    DualModuleLweBls12_381,
    /// Pure post-quantum `Module-LWE` Category 3 (`C12-MP` / `[MP12]`, `"module_lwe_cat3"`, wire code `5`).
    ModuleLweCat3,
}

/// Two-arm boundary admission return type for [`AlgebraicCapabilityChoice`].
pub type AlgebraicCapabilityChoiceAdmissionReturn =
    Result<AlgebraicCapabilityChoice, CredentialFormsError>;

/// Closed credential-KEM suite realization pairing an [`AlgebraicCapabilityChoice`] with an admitted [`IdentityScope`].
///
/// # Examples
///
/// ```
/// // Covers: CD-08@v2, CR-08@v2, BRANCH-CREDENTIAL-FORM-RESOLVE-ADMITTED@v2, BRANCH-CREDENTIAL-FORM-RESOLVE-UNSUPPORTED-COMBINATION@v2
/// // Contract: CredentialForm::resolve admits supported (capability_choice, identity_scope) pairs and refuses (ModuleLweCat5, IdentityScope::Entitlement).
/// // Arrange: (ModuleLweCat5, IdentityScope::Asset), (ModuleLweCat3, IdentityScope::Asset), and (ModuleLweCat5, IdentityScope::Entitlement).
/// // Act: call CredentialForm::resolve on all three pairs.
/// // Assert: asset pairs resolve to C12MpCat5Asset and C12MpCat3Asset while the entitlement pair fails with UnsupportedCapabilityScopeCombination.
/// use protocol_products::credential_forms::{
///     AlgebraicCapabilityChoice, CredentialForm, CredentialFormsError, IdentityScope,
/// };
///
/// // Arrange
/// let cat5 = AlgebraicCapabilityChoice::ModuleLweCat5;
/// let cat3 = AlgebraicCapabilityChoice::ModuleLweCat3;
///
/// // Act
/// let admitted_cat5 = CredentialForm::resolve(cat5, IdentityScope::Asset);
/// let admitted_cat3 = CredentialForm::resolve(cat3, IdentityScope::Asset);
/// let refused = CredentialForm::resolve(cat5, IdentityScope::Entitlement);
///
/// // Assert
/// assert_eq!(admitted_cat5, Ok(CredentialForm::C12MpCat5Asset));
/// assert_eq!(admitted_cat3, Ok(CredentialForm::C12MpCat3Asset));
/// assert_eq!(
///     refused,
///     Err(CredentialFormsError::UnsupportedCapabilityScopeCombination {
///         capability_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
///         identity_scope: IdentityScope::Entitlement,
///     })
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CredentialForm {
    /// Pure post-quantum `C12-MP` Category 5 asset-scoped credential suite (`"c12_mp_cat5_asset"`, wire code `1`).
    C12MpCat5Asset,
    /// `BonehBoyen` `BLS12-381` asset-scoped credential suite (`"boneh_boyen_bls12_381_asset"`, wire code `2`).
    BonehBoyenBls12_381Asset,
    /// `BonehBoyen` `BLS12-381` entitlement-scoped credential suite (`"boneh_boyen_bls12_381_entitlement"`, wire code `3`).
    BonehBoyenBls12_381Entitlement,
    /// `BonehBoyen` `BN254` asset-scoped credential suite (`"boneh_boyen_bn254_asset"`, wire code `4`).
    BonehBoyenBn254Asset,
    /// `BonehBoyen` `BN254` entitlement-scoped credential suite (`"boneh_boyen_bn254_entitlement"`, wire code `5`).
    BonehBoyenBn254Entitlement,
    /// `Alternative D` dual (`Module-LWE` + `BLS12-381`) entitlement-scoped credential suite (`"alternative_d_dual_entitlement"`, wire code `6`).
    AlternativeDDualEntitlement,
    /// Pure post-quantum `C12-MP` Category 3 asset-scoped credential suite (`"c12_mp_cat3_asset"`, wire code `7`).
    C12MpCat3Asset,
}

/// Two-arm boundary admission return type for [`CredentialForm`].
pub type CredentialFormAdmissionReturn = Result<CredentialForm, CredentialFormsError>;
/// Two-arm capability/scope resolution return type for [`CredentialForm::resolve`].
pub type CredentialFormResolveReturn = Result<CredentialForm, CredentialFormsError>;

/// Closed witness-origin classification distinguishing mint/replacement issuance from secondary transfer/grant reissue.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WitnessOrigin {
    /// Primary mint or replacement witness emitted by `issue` (`"mint_issuance"`, wire code `1`).
    MintIssuance,
    /// Secondary resale or holder-assisted grant witness emitted by `reissue` (`"transfer_reissue"`, wire code `2`).
    TransferReissue,
}

/// Two-arm boundary admission return type for [`WitnessOrigin`].
pub type WitnessOriginAdmissionReturn = Result<WitnessOrigin, CredentialFormsError>;

/// Two-arm return type for `<*FormDescriptor>::schema`.
pub type FormDescriptorSchemaReturn = Result<FieldFrameSchema, CredentialFormsError>;

/// Closed bounded form descriptor for [`super::interface_products::ParameterSetProduct`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ParameterSetFormDescriptor {
    /// `C12-MP` Category 5 asset-scoped public parameter-set form (`"parameter_set_c12_mp_cat5_asset"`, wire code `1`).
    C12MpCat5Asset,
    /// `BonehBoyen` `BLS12-381` asset-scoped public parameter-set form (`"parameter_set_boneh_boyen_bls12_381_asset"`, wire code `2`).
    BonehBoyenBls12_381Asset,
    /// `BonehBoyen` `BLS12-381` entitlement-scoped public parameter-set form (`"parameter_set_boneh_boyen_bls12_381_entitlement"`, wire code `3`).
    BonehBoyenBls12_381Entitlement,
    /// `BonehBoyen` `BN254` asset-scoped public parameter-set form (`"parameter_set_boneh_boyen_bn254_asset"`, wire code `4`).
    BonehBoyenBn254Asset,
    /// `BonehBoyen` `BN254` entitlement-scoped public parameter-set form (`"parameter_set_boneh_boyen_bn254_entitlement"`, wire code `5`).
    BonehBoyenBn254Entitlement,
    /// `Alternative D` dual entitlement-scoped public parameter-set form (`"parameter_set_alternative_d_dual_entitlement"`, wire code `6`).
    AlternativeDDualEntitlement,
    /// `C12-MP` Category 3 asset-scoped public parameter-set form (`"parameter_set_c12_mp_cat3_asset"`, wire code `7`).
    C12MpCat3Asset,
}

/// Two-arm boundary admission return type for [`ParameterSetFormDescriptor`].
pub type ParameterSetFormDescriptorAdmissionReturn =
    Result<ParameterSetFormDescriptor, CredentialFormsError>;

/// Closed bounded form descriptor for [`super::interface_products::IssuanceSecretProduct`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IssuanceSecretFormDescriptor {
    /// `C12-MP` Category 5 asset-scoped issuance-secret form (`"issuance_secret_c12_mp_cat5_asset"`, wire code `1`).
    C12MpCat5Asset,
    /// `BonehBoyen` `BLS12-381` asset-scoped issuance-secret form (`"issuance_secret_boneh_boyen_bls12_381_asset"`, wire code `2`).
    BonehBoyenBls12_381Asset,
    /// `BonehBoyen` `BLS12-381` entitlement-scoped issuance-secret form (`"issuance_secret_boneh_boyen_bls12_381_entitlement"`, wire code `3`).
    BonehBoyenBls12_381Entitlement,
    /// `BonehBoyen` `BN254` asset-scoped issuance-secret form (`"issuance_secret_boneh_boyen_bn254_asset"`, wire code `4`).
    BonehBoyenBn254Asset,
    /// `BonehBoyen` `BN254` entitlement-scoped issuance-secret form (`"issuance_secret_boneh_boyen_bn254_entitlement"`, wire code `5`).
    BonehBoyenBn254Entitlement,
    /// `Alternative D` dual entitlement-scoped issuance-secret form (`"issuance_secret_alternative_d_dual_entitlement"`, wire code `6`).
    AlternativeDDualEntitlement,
    /// `C12-MP` Category 3 asset-scoped issuance-secret form (`"issuance_secret_c12_mp_cat3_asset"`, wire code `7`).
    C12MpCat3Asset,
}

/// Two-arm boundary admission return type for [`IssuanceSecretFormDescriptor`].
pub type IssuanceSecretFormDescriptorAdmissionReturn =
    Result<IssuanceSecretFormDescriptor, CredentialFormsError>;

/// Closed bounded form descriptor for [`super::interface_products::CredentialProduct`] and [`super::interface_products::SingleUseCredentialProduct`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CredentialProductFormDescriptor {
    /// `C12-MP` Category 5 asset-scoped credential form (`"credential_c12_mp_cat5_asset"`, wire code `1`).
    C12MpCat5Asset,
    /// `BonehBoyen` `BLS12-381` asset-scoped credential form (`"credential_boneh_boyen_bls12_381_asset"`, wire code `2`).
    BonehBoyenBls12_381Asset,
    /// `BonehBoyen` `BLS12-381` entitlement-scoped credential form (`"credential_boneh_boyen_bls12_381_entitlement"`, wire code `3`).
    BonehBoyenBls12_381Entitlement,
    /// `BonehBoyen` `BN254` asset-scoped credential form (`"credential_boneh_boyen_bn254_asset"`, wire code `4`).
    BonehBoyenBn254Asset,
    /// `BonehBoyen` `BN254` entitlement-scoped credential form (`"credential_boneh_boyen_bn254_entitlement"`, wire code `5`).
    BonehBoyenBn254Entitlement,
    /// `Alternative D` dual entitlement-scoped credential form (`"credential_alternative_d_dual_entitlement"`, wire code `6`).
    AlternativeDDualEntitlement,
    /// `C12-MP` Category 3 asset-scoped credential form (`"credential_c12_mp_cat3_asset"`, wire code `7`).
    C12MpCat3Asset,
}

/// Two-arm boundary admission return type for [`CredentialProductFormDescriptor`].
pub type CredentialProductFormDescriptorAdmissionReturn =
    Result<CredentialProductFormDescriptor, CredentialFormsError>;

/// Closed bounded form descriptor for [`super::interface_witness_and_error::ReissueWitnessProduct`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ReissueWitnessFormDescriptor {
    /// `C12-MP` Category 5 asset-scoped mint witness form (`"reissue_witness_c12_mp_cat5_asset_mint"`, wire code `1`).
    C12MpCat5AssetMint,
    /// `C12-MP` Category 5 asset-scoped transfer witness form (`"reissue_witness_c12_mp_cat5_asset_transfer"`, wire code `2`).
    C12MpCat5AssetTransfer,
    /// `BonehBoyen` `BLS12-381` asset-scoped mint witness form (`"reissue_witness_boneh_boyen_bls12_381_asset_mint"`, wire code `3`).
    BonehBoyenBls12_381AssetMint,
    /// `BonehBoyen` `BLS12-381` asset-scoped transfer witness form (`"reissue_witness_boneh_boyen_bls12_381_asset_transfer"`, wire code `4`).
    BonehBoyenBls12_381AssetTransfer,
    /// `BonehBoyen` `BLS12-381` entitlement-scoped mint witness form (`"reissue_witness_boneh_boyen_bls12_381_entitlement_mint"`, wire code `5`).
    BonehBoyenBls12_381EntitlementMint,
    /// `BonehBoyen` `BLS12-381` entitlement-scoped transfer witness form (`"reissue_witness_boneh_boyen_bls12_381_entitlement_transfer"`, wire code `6`).
    BonehBoyenBls12_381EntitlementTransfer,
    /// `BonehBoyen` `BN254` asset-scoped mint witness form (`"reissue_witness_boneh_boyen_bn254_asset_mint"`, wire code `7`).
    BonehBoyenBn254AssetMint,
    /// `BonehBoyen` `BN254` asset-scoped transfer witness form (`"reissue_witness_boneh_boyen_bn254_asset_transfer"`, wire code `8`).
    BonehBoyenBn254AssetTransfer,
    /// `BonehBoyen` `BN254` entitlement-scoped mint witness form (`"reissue_witness_boneh_boyen_bn254_entitlement_mint"`, wire code `9`).
    BonehBoyenBn254EntitlementMint,
    /// `BonehBoyen` `BN254` entitlement-scoped transfer witness form (`"reissue_witness_boneh_boyen_bn254_entitlement_transfer"`, wire code `10`).
    BonehBoyenBn254EntitlementTransfer,
    /// `Alternative D` dual entitlement-scoped mint witness form (`"reissue_witness_alternative_d_dual_entitlement_mint"`, wire code `11`).
    AlternativeDDualEntitlementMint,
    /// `Alternative D` dual entitlement-scoped transfer witness form (`"reissue_witness_alternative_d_dual_entitlement_transfer"`, wire code `12`).
    AlternativeDDualEntitlementTransfer,
    /// `C12-MP` Category 3 asset-scoped mint witness form (`"reissue_witness_c12_mp_cat3_asset_mint"`, wire code `13`).
    C12MpCat3AssetMint,
    /// `C12-MP` Category 3 asset-scoped transfer witness form (`"reissue_witness_c12_mp_cat3_asset_transfer"`, wire code `14`).
    C12MpCat3AssetTransfer,
}

/// Two-arm boundary admission return type for [`ReissueWitnessFormDescriptor`].
pub type ReissueWitnessFormDescriptorAdmissionReturn =
    Result<ReissueWitnessFormDescriptor, CredentialFormsError>;
