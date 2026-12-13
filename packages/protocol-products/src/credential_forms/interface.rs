//! Public constants, closed domain/scope/capability/form/origin identifiers, closed bounded form descriptors, and internal return aliases for [`super`].

use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use canonical_codec::field_frame::{FieldFrame, FieldFrameSchema, FieldValue};

use crate::deployment_identity::{BYTES64_IDENTIFIER_BYTES, ParameterSetDigest};

use super::interface_witness_and_error::CredentialFormsError;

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
pub const MAX_C12_MP_PARAMETER_SET_ENCODED_BYTES: usize = 811_328;
/// Exact canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `BLS12-381` `BonehBoyen` parameter-set material (`1_344`).
pub const BLS12_381_PARAMETER_SET_ENCODED_BYTES: usize = 1_344;
/// Exact canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `BN254` `BonehBoyen` parameter-set material (`896`).
pub const BN254_PARAMETER_SET_ENCODED_BYTES: usize = 896;
/// Maximum canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `Alternative D` dual parameter-set material (`812_544`).
pub const MAX_ALTERNATIVE_D_PARAMETER_SET_ENCODED_BYTES: usize = 812_544;
/// Maximum canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `C12-MP` issuance-secret material (`262_336`).
pub const MAX_C12_MP_ISSUANCE_SECRET_ENCODED_BYTES: usize = 262_336;
/// Exact canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `BonehBoyen` issuance-secret material (`160`).
pub const BONEH_BOYEN_ISSUANCE_SECRET_ENCODED_BYTES: usize = 160;
/// Maximum canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `Alternative D` dual issuance-secret material (`262_368`).
pub const MAX_ALTERNATIVE_D_ISSUANCE_SECRET_ENCODED_BYTES: usize = 262_368;
/// Maximum canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `C12-MP` credential material (`131_264`).
pub const MAX_C12_MP_CREDENTIAL_ENCODED_BYTES: usize = 131_264;
/// Exact canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `BLS12-381` `BonehBoyen` credential material (`640`).
pub const BLS12_381_CREDENTIAL_ENCODED_BYTES: usize = 640;
/// Exact canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `BN254` `BonehBoyen` credential material (`448`).
pub const BN254_CREDENTIAL_ENCODED_BYTES: usize = 448;
/// Maximum canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `Alternative D` dual credential material (`131_776`).
pub const MAX_ALTERNATIVE_D_CREDENTIAL_ENCODED_BYTES: usize = 131_776;

/// Maximum canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `C12-MP` mint witness material (`131_296`).
pub const MAX_C12_MP_MINT_WITNESS_ENCODED_BYTES: usize = 131_296;
/// Maximum canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `C12-MP` transfer witness material (`135_456`).
pub const MAX_C12_MP_TRANSFER_WITNESS_ENCODED_BYTES: usize = 135_456;
/// Exact canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `BonehBoyen` mint witness material (`224`).
pub const BONEH_BOYEN_MINT_WITNESS_ENCODED_BYTES: usize = 224;
/// Exact canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `BonehBoyen` transfer witness material (`192`).
pub const BONEH_BOYEN_TRANSFER_WITNESS_ENCODED_BYTES: usize = 192;
/// Maximum canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `Alternative D` dual mint witness material (`131_360`).
pub const MAX_ALTERNATIVE_D_MINT_WITNESS_ENCODED_BYTES: usize = 131_360;
/// Maximum canonical `32`-byte-word `EvmAbiCodec` frame ceiling for `Alternative D` dual transfer witness material (`135_488`).
pub const MAX_ALTERNATIVE_D_TRANSFER_WITNESS_ENCODED_BYTES: usize = 135_488;

/// Maximum caller-supplied public `context` byte length accepted by `<Product>::keyed_digest` (`32_768`).
pub const MAX_CREDENTIAL_FORMS_DIGEST_CONTEXT_BYTES: usize = 32_768;
/// Domain-separation `NIST SP 800-185` `KMAC256` customization string `S` folding `32_768`-byte slices of public `ParameterSetProduct` encodings.
pub const CREDENTIAL_FORMS_ENCODING_CHUNK_DIGEST_CUSTOMIZATION: &[u8] =
    b"chaintorrent.credential-forms.encoding-chunk.v1";
/// Domain-separation `NIST SP 800-185` `KMAC256` customization string `S` passed to `SecretWrapper::keyed_digest` and `SingleUseWrapper::keyed_digest`.
pub const CREDENTIAL_FORMS_KEYED_DIGEST_CUSTOMIZATION: &[u8] =
    b"chaintorrent.credential-forms.digest.v1";

pub(super) type InternalAdmissionReturn<T> = Result<T, CredentialFormsError>;
pub(super) type InternalUnitReturn = Result<(), CredentialFormsError>;
pub(super) type InternalBytesReturn = Result<Vec<u8>, CredentialFormsError>;
pub(super) type InternalBytes64Return =
    Result<[u8; BYTES64_IDENTIFIER_BYTES], CredentialFormsError>;
pub(super) type InternalFieldValueReturn = Result<FieldValue, CredentialFormsError>;
pub(super) type InternalFrameReturn = Result<FieldFrame, CredentialFormsError>;
pub(super) type InternalDigestReturn = Result<ParameterSetDigest, CredentialFormsError>;
pub(super) type InternalFixedBytesReturn<const N: usize> = Result<[u8; N], CredentialFormsError>;
pub(super) type InternalSecretWrapperReturn = Result<SecretWrapper, CredentialFormsError>;
pub(super) type InternalSingleUseWrapperReturn = Result<SingleUseWrapper, CredentialFormsError>;

/// Closed identifier naming every identifier and form-descriptor domain in [`super`] for typed boundary refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CredentialFormsDomain {
    /// Domain identifier set itself (`"domain"`, wire code `1`).
    Domain,
    /// Identity-scope identifier set (`"identity_scope"`, wire code `2`).
    IdentityScope,
    /// Algebraic-capability choice identifier set (`"algebraic_capability_choice"`, wire code `3`).
    AlgebraicCapabilityChoice,
    /// Credential-form identifier set (`"credential_form"`, wire code `4`).
    CredentialForm,
    /// Witness-origin identifier set (`"witness_origin"`, wire code `5`).
    WitnessOrigin,
    /// Parameter-set form-descriptor set (`"parameter_set_form"`, wire code `6`).
    ParameterSetForm,
    /// Issuance-secret form-descriptor set (`"issuance_secret_form"`, wire code `7`).
    IssuanceSecretForm,
    /// Credential product form-descriptor set (`"credential_product_form"`, wire code `8`).
    CredentialProductForm,
    /// Reissue-witness form-descriptor set (`"reissue_witness_form"`, wire code `9`).
    ReissueWitnessForm,
}

/// Two-arm boundary admission return type for [`CredentialFormsDomain`].
pub type CredentialFormsDomainAdmissionReturn = Result<CredentialFormsDomain, CredentialFormsError>;

/// Closed identity-scope classification (`CD-08`) distinguishing asset-scoped and entitlement-scoped credential-KEM suites.
///
/// # Examples
///
/// ```
/// // Covers: CD-08, BRANCH-DOMAIN-IDENTIFIER-SPELLING, BRANCH-IDENTITY-SCOPE-ADMITS-HOLDER-GRANT-ASSET, BRANCH-IDENTITY-SCOPE-REFUSES-HOLDER-GRANT-ENTITLEMENT
/// // Contract: IdentityScope maps AssetScope and EntitlementScope to canonical spellings and admits holder-assisted grants only for AssetScope.
/// // Arrange: IdentityScope::AssetScope and IdentityScope::EntitlementScope.
/// // Act: query name() and admits_holder_assisted_grant() on both scopes.
/// // Assert: spellings equal "asset_scope" and "entitlement_scope"; AssetScope returns true and EntitlementScope returns false.
/// use protocol_products::credential_forms::IdentityScope;
///
/// // Arrange
/// let asset = IdentityScope::AssetScope;
/// let entitlement = IdentityScope::EntitlementScope;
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
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IdentityScope {
    /// Asset-scoped credential-KEM suite admitting holder-assisted zero-price grant authorship (`"asset_scope"`, wire code `1`).
    AssetScope,
    /// Entitlement-scoped credential-KEM suite refusing holder-assisted grant authorship (`"entitlement_scope"`, wire code `2`).
    EntitlementScope,
}

/// Two-arm boundary admission return type for [`IdentityScope`].
pub type IdentityScopeAdmissionReturn = Result<IdentityScope, CredentialFormsError>;
/// Two-arm conversion return type for [`IdentityScope::try_from_single_use_scope`].
pub type IdentityScopeFromSingleUseReturn = Result<IdentityScope, CredentialFormsError>;

/// Closed algebraic-capability choice governing credential-KEM material representation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AlgebraicCapabilityChoice {
    /// Pure post-quantum `Module-LWE` Category 5 (`C12-MP` / `[MP12]`, `"module_lwe_cat5"`, wire code `1`).
    ModuleLweCat5,
    /// Classical pairing over `BLS12-381` (`EIP-2537`, `"bls12_381"`, wire code `2`).
    Bls12_381,
    /// Classical pairing over `BN254` (`EIP-196`/`EIP-197`, `"bn254"`, wire code `3`).
    Bn254,
    /// Dual post-quantum + classical combiner over `Module-LWE` Category 5 and `BLS12-381` (`Alternative D`, `"dual_module_lwe_bls12_381"`, wire code `4`).
    DualModuleLweBls12_381,
}

/// Two-arm boundary admission return type for [`AlgebraicCapabilityChoice`].
pub type AlgebraicCapabilityChoiceAdmissionReturn =
    Result<AlgebraicCapabilityChoice, CredentialFormsError>;

/// Closed credential-KEM suite realization pairing an [`AlgebraicCapabilityChoice`] with an admitted [`IdentityScope`].
///
/// # Examples
///
/// ```
/// // Covers: CD-08, CR-08, BRANCH-CREDENTIAL-FORM-RESOLVE-ADMITTED, BRANCH-CREDENTIAL-FORM-RESOLVE-UNSUPPORTED-COMBINATION
/// // Contract: CredentialForm::resolve admits supported (capability_choice, identity_scope) pairs and refuses (ModuleLweCat5, EntitlementScope).
/// // Arrange: (ModuleLweCat5, AssetScope) and (ModuleLweCat5, EntitlementScope).
/// // Act: call CredentialForm::resolve on both pairs.
/// // Assert: asset pair resolves to Ok(CredentialForm::C12MpAsset) and entitlement pair fails with UnsupportedCapabilityScopeCombination.
/// use protocol_products::credential_forms::{
///     AlgebraicCapabilityChoice, CredentialForm, CredentialFormsError, IdentityScope,
/// };
///
/// // Arrange
/// let capability = AlgebraicCapabilityChoice::ModuleLweCat5;
///
/// // Act
/// let admitted = CredentialForm::resolve(capability, IdentityScope::AssetScope);
/// let refused = CredentialForm::resolve(capability, IdentityScope::EntitlementScope);
///
/// // Assert
/// assert_eq!(admitted, Ok(CredentialForm::C12MpAsset));
/// assert_eq!(
///     refused,
///     Err(CredentialFormsError::UnsupportedCapabilityScopeCombination {
///         capability_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
///         identity_scope: IdentityScope::EntitlementScope,
///     })
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CredentialForm {
    /// Pure post-quantum `C12-MP` asset-scoped credential suite (`"c12_mp_asset"`, wire code `1`).
    C12MpAsset,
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
}

/// Two-arm boundary admission return type for [`CredentialForm`].
pub type CredentialFormAdmissionReturn = Result<CredentialForm, CredentialFormsError>;
/// Two-arm capability/scope resolution return type for [`CredentialForm::resolve`].
pub type CredentialFormResolveReturn = Result<CredentialForm, CredentialFormsError>;

/// Closed witness-origin classification distinguishing mint/replacement issuance from secondary transfer/grant reissue.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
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
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ParameterSetFormDescriptor {
    /// `C12-MP` asset-scoped public parameter-set form (`"parameter_set_c12_mp_asset"`, wire code `1`).
    C12MpAsset,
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
}

/// Two-arm boundary admission return type for [`ParameterSetFormDescriptor`].
pub type ParameterSetFormDescriptorAdmissionReturn =
    Result<ParameterSetFormDescriptor, CredentialFormsError>;

/// Closed bounded form descriptor for [`super::interface_products::IssuanceSecretProduct`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IssuanceSecretFormDescriptor {
    /// `C12-MP` asset-scoped issuance-secret form (`"issuance_secret_c12_mp_asset"`, wire code `1`).
    C12MpAsset,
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
}

/// Two-arm boundary admission return type for [`IssuanceSecretFormDescriptor`].
pub type IssuanceSecretFormDescriptorAdmissionReturn =
    Result<IssuanceSecretFormDescriptor, CredentialFormsError>;

/// Closed bounded form descriptor for [`super::interface_products::CredentialProduct`] and [`super::interface_products::SingleUseCredentialProduct`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CredentialProductFormDescriptor {
    /// `C12-MP` asset-scoped credential form (`"credential_c12_mp_asset"`, wire code `1`).
    C12MpAsset,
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
}

/// Two-arm boundary admission return type for [`CredentialProductFormDescriptor`].
pub type CredentialProductFormDescriptorAdmissionReturn =
    Result<CredentialProductFormDescriptor, CredentialFormsError>;

/// Closed bounded form descriptor for [`super::interface_witness_and_error::ReissueWitnessProduct`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ReissueWitnessFormDescriptor {
    /// `C12-MP` asset-scoped mint witness form (`"reissue_witness_c12_mp_asset_mint"`, wire code `1`).
    C12MpAssetMint,
    /// `C12-MP` asset-scoped transfer witness form (`"reissue_witness_c12_mp_asset_transfer"`, wire code `2`).
    C12MpAssetTransfer,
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
}

/// Two-arm boundary admission return type for [`ReissueWitnessFormDescriptor`].
pub type ReissueWitnessFormDescriptorAdmissionReturn =
    Result<ReissueWitnessFormDescriptor, CredentialFormsError>;
