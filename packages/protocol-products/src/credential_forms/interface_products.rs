//! Typed material views, constructor/receipt/digest parameter structs, return aliases, and owned boundary product wrappers for public parameter sets, single-use issuance secrets, and secret/single-use credentials.

use boundary_wrappers::secret_wrapper::{KeyedDigest, SecretWrapper};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitReceipt, SingleUseWrapper};

use crate::deployment_identity::ParameterSetDigest;

use super::interface::{
    BLS12_381_EIP2537_G1_BYTES, BLS12_381_EIP2537_G2_BYTES, BN254_EIP196_G1_BYTES,
    BN254_EIP197_G2_BYTES, CredentialProductFormDescriptor, IssuanceSecretFormDescriptor,
    ParameterSetFormDescriptor,
};
use super::interface_witness_and_error::CredentialFormsError;

/// Domain-separated `NIST SP 800-185` `KMAC256` fingerprinting input parameters for public [`ParameterSetProduct::keyed_digest`].
#[derive(Clone, Copy, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct CredentialPublicKeyedDigestParams<'a> {
    /// Zeroize-on-drop secret wrapper delegating `KMAC256` computation without exposing raw secret bytes.
    pub secret: &'a SecretWrapper,
    /// `KMAC256` PRF key slice delegated to [`SecretWrapper::keyed_digest`].
    pub digest_key: &'a [u8],
    /// Public caller transcript context bounded to `0..=MAX_CREDENTIAL_FORMS_DIGEST_CONTEXT_BYTES`.
    pub context: &'a [u8],
}

/// Domain-separated `NIST SP 800-185` `KMAC256` fingerprinting input parameters for secret and single-use credential products.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CredentialSecretKeyedDigestParams<'a> {
    /// `KMAC256` PRF key slice delegated to the underlying secret or single-use wrapper.
    pub digest_key: &'a [u8],
    /// Public caller transcript context bounded to `0..=MAX_CREDENTIAL_FORMS_DIGEST_CONTEXT_BYTES`.
    pub context: &'a [u8],
}

/// Two-arm `64`-byte `KMAC256` digest outcome returned by `<Product>::keyed_digest`.
pub type CredentialKeyedDigestReturn = Result<KeyedDigest, CredentialFormsError>;

/// Two-arm custody byte-slice outcome returned by `<Product>::expose_for_custody`.
pub type CredentialCustodyBytesReturn<'a> = Result<&'a [u8], CredentialFormsError>;

/// Decoded public `C12-MP` (`[MP12]` `Module-LWE`) parameter-set material view.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct C12MpParameterSetMaterialView {
    /// Non-zero `bytes64` [`ParameterSetDigest`] bound into the frame header.
    pub parameter_set_digest: ParameterSetDigest,
    /// Non-zero `C12-MP` public matrix `A` (`MIN_C12_MP_MATRIX_A_BYTES..=MAX_C12_MP_MATRIX_A_BYTES`).
    pub matrix_a_bytes: Vec<u8>,
    /// Non-zero `C12-MP` target syndrome `u` (`MIN_C12_MP_SYNDROME_U_BYTES..=MAX_C12_MP_SYNDROME_U_BYTES`).
    pub target_syndrome_u_bytes: Vec<u8>,
    /// Non-zero `C12-MP` public hint `z_pub` (`MIN_C12_MP_HINT_Z_PUB_BYTES..=MAX_C12_MP_HINT_Z_PUB_BYTES`).
    pub public_hint_z_pub_bytes: Vec<u8>,
}

/// Decoded public `BLS12-381` `BonehBoyen` parameter-set material view with canonical `EIP-2537` coordinate words.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct BonehBoyenBls12_381ParameterSetMaterialView {
    /// Non-zero `bytes64` [`ParameterSetDigest`] bound into the frame header.
    pub parameter_set_digest: ParameterSetDigest,
    /// Non-zero `128`-byte `EIP-2537` `BLS12-381` `G1` generator `g1`.
    pub g1: [u8; BLS12_381_EIP2537_G1_BYTES],
    /// Non-zero `128`-byte `EIP-2537` `BLS12-381` `G1` generator `u0`.
    pub u0: [u8; BLS12_381_EIP2537_G1_BYTES],
    /// Non-zero `128`-byte `EIP-2537` `BLS12-381` `G1` generator `u1`.
    pub u1: [u8; BLS12_381_EIP2537_G1_BYTES],
    /// Non-zero `256`-byte `EIP-2537` `BLS12-381` `G2` generator `g2`.
    pub g2: [u8; BLS12_381_EIP2537_G2_BYTES],
    /// Non-zero `256`-byte `EIP-2537` `BLS12-381` `G2` verification key `hpub`.
    pub hpub: [u8; BLS12_381_EIP2537_G2_BYTES],
}

/// Decoded public `BN254` `BonehBoyen` parameter-set material view (`EIP-196`/`EIP-197` point widths).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct BonehBoyenBn254ParameterSetMaterialView {
    /// Non-zero `bytes64` [`ParameterSetDigest`] bound into the frame header.
    pub parameter_set_digest: ParameterSetDigest,
    /// Non-zero `64`-byte `EIP-196` `BN254` `G1` generator `g1`.
    pub g1: [u8; BN254_EIP196_G1_BYTES],
    /// Non-zero `64`-byte `EIP-196` `BN254` `G1` generator `u0`.
    pub u0: [u8; BN254_EIP196_G1_BYTES],
    /// Non-zero `64`-byte `EIP-196` `BN254` `G1` generator `u1`.
    pub u1: [u8; BN254_EIP196_G1_BYTES],
    /// Non-zero `128`-byte `EIP-197` `BN254` `G2` generator `g2`.
    pub g2: [u8; BN254_EIP197_G2_BYTES],
    /// Non-zero `128`-byte `EIP-197` `BN254` `G2` verification key `hpub`.
    pub hpub: [u8; BN254_EIP197_G2_BYTES],
}

/// Decoded public `Alternative D` dual (`Module-LWE` + `BLS12-381`) parameter-set material view.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AlternativeDParameterSetMaterialView {
    /// Non-zero `bytes64` [`ParameterSetDigest`] bound into the frame header.
    pub parameter_set_digest: ParameterSetDigest,
    /// Non-zero `C12-MP` public matrix `A`.
    pub matrix_a_bytes: Vec<u8>,
    /// Non-zero `C12-MP` target syndrome `u`.
    pub target_syndrome_u_bytes: Vec<u8>,
    /// Non-zero `C12-MP` public hint `z_pub`.
    pub public_hint_z_pub_bytes: Vec<u8>,
    /// Non-zero `128`-byte `EIP-2537` `BLS12-381` `G1` generator `g1`.
    pub g1: [u8; BLS12_381_EIP2537_G1_BYTES],
    /// Non-zero `128`-byte `EIP-2537` `BLS12-381` `G1` generator `u0`.
    pub u0: [u8; BLS12_381_EIP2537_G1_BYTES],
    /// Non-zero `128`-byte `EIP-2537` `BLS12-381` `G1` generator `u1`.
    pub u1: [u8; BLS12_381_EIP2537_G1_BYTES],
    /// Non-zero `256`-byte `EIP-2537` `BLS12-381` `G2` generator `g2`.
    pub g2: [u8; BLS12_381_EIP2537_G2_BYTES],
    /// Non-zero `256`-byte `EIP-2537` `BLS12-381` `G2` verification key `hpub`.
    pub hpub: [u8; BLS12_381_EIP2537_G2_BYTES],
}

/// Closed decoded typed view for [`ParameterSetProduct`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ParameterSetView {
    /// Asset-scoped `C12-MP` Category 5 parameter-set material ([`ParameterSetFormDescriptor::C12MpCat5Asset`]).
    C12MpCat5Asset(C12MpParameterSetMaterialView),
    /// Asset-scoped `C12-MP` Category 3 parameter-set material ([`ParameterSetFormDescriptor::C12MpCat3Asset`]).
    C12MpCat3Asset(C12MpParameterSetMaterialView),
    /// Asset-scoped `BLS12-381` `BonehBoyen` parameter-set material ([`ParameterSetFormDescriptor::BonehBoyenBls12_381Asset`]).
    BonehBoyenBls12_381Asset(BonehBoyenBls12_381ParameterSetMaterialView),
    /// Entitlement-scoped `BLS12-381` `BonehBoyen` parameter-set material ([`ParameterSetFormDescriptor::BonehBoyenBls12_381Entitlement`]).
    BonehBoyenBls12_381Entitlement(BonehBoyenBls12_381ParameterSetMaterialView),
    /// Asset-scoped `BN254` `BonehBoyen` parameter-set material ([`ParameterSetFormDescriptor::BonehBoyenBn254Asset`]).
    BonehBoyenBn254Asset(BonehBoyenBn254ParameterSetMaterialView),
    /// Entitlement-scoped `BN254` `BonehBoyen` parameter-set material ([`ParameterSetFormDescriptor::BonehBoyenBn254Entitlement`]).
    BonehBoyenBn254Entitlement(BonehBoyenBn254ParameterSetMaterialView),
    /// Entitlement-scoped `Alternative D` dual parameter-set material ([`ParameterSetFormDescriptor::AlternativeDDualEntitlement`]).
    AlternativeDDualEntitlement(AlternativeDParameterSetMaterialView),
}

/// Form-encoder input parameters for [`ParameterSetProduct::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ParameterSetProductConstructorParams {
    /// Expected closed [`ParameterSetFormDescriptor`].
    pub form_descriptor: ParameterSetFormDescriptor,
    /// Typed public parameter-set view matching `form_descriptor`.
    pub view: ParameterSetView,
}

/// Receipt-decoder conformance parameters for [`ParameterSetProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ParameterSetProductReceiptParams {
    /// Accepted [`ParameterSetFormDescriptor`] checked before wire decoding.
    pub accepted_form: ParameterSetFormDescriptor,
}

/// Two-arm form-encoder return type for [`ParameterSetProduct::try_new`].
pub type ParameterSetProductTryNewReturn = Result<ParameterSetProduct, CredentialFormsError>;
/// Two-arm receipt-decoder return type for [`ParameterSetProduct::decode_receipt`].
pub type ParameterSetProductDecodeReceiptReturn = Result<ParameterSetView, CredentialFormsError>;

/// Owned public parameter-set boundary product pairing [`ParameterSetFormDescriptor`] with a private `1`-byte versioned canonical `EvmAbiCodec` encoding.
///
/// # Examples
///
/// ```
/// // Covers: CR-08@v2, XA-01@v2, BRANCH-PARAMETER-SET-ENCODE-VALID@v2, BRANCH-PARAMETER-SET-DECODE-VALID@v2, BRANCH-PRODUCT-INSPECT-FORM-DESCRIPTOR
/// // Contract: ParameterSetProduct::try_new encodes V1-prefixed canonical EIP-2537 BLS12-381 public parameter-set material and round-trips through decode_receipt.
/// // Arrange: canonical non-zero ParameterSetDigest and EIP-2537 BLS12-381 G1/G2 group elements under BonehBoyenBls12_381Asset.
/// // Act: encode ParameterSetProduct via try_new, read form_descriptor, and decode via decode_receipt.
/// // Assert: form_descriptor equals BonehBoyenBls12_381Asset and decoded view equals the input ParameterSetView.
/// use protocol_products::credential_forms::{
///     BLS12_381_EIP2537_G1_BYTES, BLS12_381_EIP2537_G2_BYTES,
///     BonehBoyenBls12_381ParameterSetMaterialView, CredentialFormsError, EIP2537_FP_WORD_BYTES,
///     EIP2537_FP_ZERO_PAD_BYTES, ParameterSetFormDescriptor, ParameterSetProduct,
///     ParameterSetProductConstructorParams, ParameterSetProductReceiptParams, ParameterSetView,
/// };
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, ParameterSetDigest, ParameterSetDigestConstructorParams,
///     ParameterSetDigestFormDescriptor, ParameterSetDigestView,
/// };
///
/// // Arrange
/// let digest = ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
///     form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
///     view: ParameterSetDigestView { bytes: [0x33_u8; BYTES64_IDENTIFIER_BYTES] },
/// })
/// .map_err(CredentialFormsError::DeploymentIdentity)?;
/// let mut g1 = [0_u8; BLS12_381_EIP2537_G1_BYTES];
/// g1[EIP2537_FP_ZERO_PAD_BYTES..EIP2537_FP_WORD_BYTES].fill(0x54);
/// g1[EIP2537_FP_WORD_BYTES + EIP2537_FP_ZERO_PAD_BYTES..].fill(0x54);
/// let mut g2 = [0_u8; BLS12_381_EIP2537_G2_BYTES];
/// for word in g2.as_chunks_mut::<EIP2537_FP_WORD_BYTES>().0 {
///     word[EIP2537_FP_ZERO_PAD_BYTES..].fill(0x67);
/// }
/// let expected_view = ParameterSetView::BonehBoyenBls12_381Asset(
///     BonehBoyenBls12_381ParameterSetMaterialView {
///         parameter_set_digest: digest,
///         g1,
///         u0: g1,
///         u1: g1,
///         g2,
///         hpub: g2,
///     },
/// );
///
/// // Act
/// let product = ParameterSetProduct::try_new(ParameterSetProductConstructorParams {
///     form_descriptor: ParameterSetFormDescriptor::BonehBoyenBls12_381Asset,
///     view: expected_view.clone(),
/// })?;
/// let decoded = product.decode_receipt(ParameterSetProductReceiptParams {
///     accepted_form: ParameterSetFormDescriptor::BonehBoyenBls12_381Asset,
/// })?;
///
/// // Assert
/// assert_eq!(product.form_descriptor(), ParameterSetFormDescriptor::BonehBoyenBls12_381Asset);
/// assert_eq!(decoded, expected_view);
/// # Ok::<(), CredentialFormsError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ParameterSetProduct {
    pub(super) form_descriptor: ParameterSetFormDescriptor,
    pub(super) encoding: Vec<u8>,
}

/// Decoded `C12-MP` issuance-secret material view (`SecretMaterialKind::IssuanceSecret`, `CustodyProtected`).
#[derive(Clone, Debug)]
pub struct C12MpIssuanceSecretMaterialView {
    /// Non-zero `bytes64` [`ParameterSetDigest`] bound into the issuance-secret frame header.
    pub parameter_set_digest: ParameterSetDigest,
    /// Secret `C12-MP` trapdoor `T_0` held in [`SecretWrapper`] (`1_024..=262_144` B).
    pub trapdoor_t0: SecretWrapper,
}

/// Decoded `BonehBoyen` issuance-secret material view (`SecretMaterialKind::IssuanceSecret`, `CustodyProtected`).
#[derive(Clone, Debug)]
pub struct BonehBoyenIssuanceSecretMaterialView {
    /// Non-zero `bytes64` [`ParameterSetDigest`] bound into the issuance-secret frame header.
    pub parameter_set_digest: ParameterSetDigest,
    /// Secret `32`-byte Boneh-Boyen master scalar `alpha` held in [`SecretWrapper`].
    pub master_scalar_alpha: SecretWrapper,
}

/// Decoded `Alternative D` dual issuance-secret material view (`SecretMaterialKind::IssuanceSecret`, `CustodyProtected`).
#[derive(Clone, Debug)]
pub struct AlternativeDIssuanceSecretMaterialView {
    /// Non-zero `bytes64` [`ParameterSetDigest`] bound into the issuance-secret frame header.
    pub parameter_set_digest: ParameterSetDigest,
    /// Secret `C12-MP` lattice trapdoor `T_0` held in [`SecretWrapper`] (`1_024..=262_144` B).
    pub trapdoor_t0: SecretWrapper,
    /// Secret `32`-byte Boneh-Boyen master scalar `alpha` held in [`SecretWrapper`].
    pub master_scalar_alpha: SecretWrapper,
}

/// Closed decoded typed view for [`IssuanceSecretProduct`].
#[derive(Clone, Debug)]
pub enum IssuanceSecretView {
    /// Asset-scoped `C12-MP` Category 5 issuance-secret material ([`IssuanceSecretFormDescriptor::C12MpCat5Asset`]).
    C12MpCat5Asset(C12MpIssuanceSecretMaterialView),
    /// Asset-scoped `C12-MP` Category 3 issuance-secret material ([`IssuanceSecretFormDescriptor::C12MpCat3Asset`]).
    C12MpCat3Asset(C12MpIssuanceSecretMaterialView),
    /// Asset-scoped `BLS12-381` `BonehBoyen` issuance-secret material ([`IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset`]).
    BonehBoyenBls12_381Asset(BonehBoyenIssuanceSecretMaterialView),
    /// Entitlement-scoped `BLS12-381` `BonehBoyen` issuance-secret material ([`IssuanceSecretFormDescriptor::BonehBoyenBls12_381Entitlement`]).
    BonehBoyenBls12_381Entitlement(BonehBoyenIssuanceSecretMaterialView),
    /// Asset-scoped `BN254` `BonehBoyen` issuance-secret material ([`IssuanceSecretFormDescriptor::BonehBoyenBn254Asset`]).
    BonehBoyenBn254Asset(BonehBoyenIssuanceSecretMaterialView),
    /// Entitlement-scoped `BN254` `BonehBoyen` issuance-secret material ([`IssuanceSecretFormDescriptor::BonehBoyenBn254Entitlement`]).
    BonehBoyenBn254Entitlement(BonehBoyenIssuanceSecretMaterialView),
    /// Entitlement-scoped `Alternative D` dual issuance-secret material ([`IssuanceSecretFormDescriptor::AlternativeDDualEntitlement`]).
    AlternativeDDualEntitlement(AlternativeDIssuanceSecretMaterialView),
}

/// Form-encoder input parameters for [`IssuanceSecretProduct::try_new`].
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct IssuanceSecretProductConstructorParams {
    /// Expected closed [`IssuanceSecretFormDescriptor`].
    pub form_descriptor: IssuanceSecretFormDescriptor,
    /// Secret-wrapped issuance-secret view matching `form_descriptor`.
    pub view: IssuanceSecretView,
}

/// Receipt-decoder conformance parameters for [`IssuanceSecretProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IssuanceSecretProductReceiptParams {
    /// Accepted [`IssuanceSecretFormDescriptor`] checked before non-consuming wrapper inspection and wire decoding.
    pub accepted_form: IssuanceSecretFormDescriptor,
}

/// Two-arm form-encoder return type for [`IssuanceSecretProduct::try_new`].
pub type IssuanceSecretProductTryNewReturn = Result<IssuanceSecretProduct, CredentialFormsError>;
/// Two-arm receipt-decoder return type for [`IssuanceSecretProduct::decode_receipt`].
pub type IssuanceSecretProductDecodeReceiptReturn =
    Result<IssuanceSecretView, CredentialFormsError>;
/// Two-arm consuming commit return type for [`IssuanceSecretProduct::commit`].
pub type IssuanceSecretCommitReturn = Result<SingleUseCommitReceipt, IssuanceSecretCommitError>;

/// Move-only `!Clone` single-use custody-protected issuance-secret boundary product (`SecretMaterialKind::IssuanceSecret`, `CustodyProtected`).
///
/// # Examples
///
/// ```
/// // Covers: CR-07@v2, CR-08@v2, BRANCH-ISSUANCE-SECRET-ENCODE-VALID@v2, BRANCH-ISSUANCE-SECRET-EXPOSE-FOR-CUSTODY-ADMITTED@v2, BRANCH-ISSUANCE-SECRET-COMMIT-SUCCESS@v2
/// // Contract: IssuanceSecretProduct admits encrypted custody exposure without consuming self and commits once under DurableStoreCustody.
/// // Arrange: non-zero 32-byte Boneh-Boyen master_scalar_alpha SecretWrapper and ParameterSetDigest under BonehBoyenBls12_381Asset.
/// // Act: encode IssuanceSecretProduct, borrow custody bytes via expose_for_custody, and consume via commit(DurableStoreCustody).
/// // Assert: custody byte length equals BONEH_BOYEN_ISSUANCE_SECRET_ENCODED_BYTES (161) and commit returns SingleUseCommitReceipt for DurableStoreCustody.
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
/// use protocol_products::credential_forms::{
///     BONEH_BOYEN_ISSUANCE_SECRET_ENCODED_BYTES, BonehBoyenIssuanceSecretMaterialView,
///     IssuanceSecretFormDescriptor, IssuanceSecretProduct,
///     IssuanceSecretProductConstructorParams, IssuanceSecretView, PAIRING_SCALAR_BYTES,
/// };
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, ParameterSetDigest, ParameterSetDigestConstructorParams,
///     ParameterSetDigestFormDescriptor, ParameterSetDigestView,
/// };
///
/// // Arrange
/// let digest = ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
///     form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
///     view: ParameterSetDigestView { bytes: [0x44_u8; BYTES64_IDENTIFIER_BYTES] },
/// })?;
/// let alpha = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::IssuanceSecret {
///         declared_byte_length: PAIRING_SCALAR_BYTES,
///     },
///     secret_bytes: vec![0xA7_u8; PAIRING_SCALAR_BYTES],
/// })?;
/// let product = IssuanceSecretProduct::try_new(IssuanceSecretProductConstructorParams {
///     form_descriptor: IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
///     view: IssuanceSecretView::BonehBoyenBls12_381Asset(BonehBoyenIssuanceSecretMaterialView {
///         parameter_set_digest: digest,
///         master_scalar_alpha: alpha,
///     }),
/// })?;
///
/// // Act
/// let custody_len = product.expose_for_custody()?.len();
/// let receipt = product.commit(SingleUseCommitParams {
///     mode: SingleUseCommitMode::DurableStoreCustody,
/// })?;
///
/// // Assert
/// assert_eq!(custody_len, BONEH_BOYEN_ISSUANCE_SECRET_ENCODED_BYTES);
/// assert_eq!(receipt.commit_mode, SingleUseCommitMode::DurableStoreCustody);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct IssuanceSecretProduct {
    pub(super) form_descriptor: IssuanceSecretFormDescriptor,
    pub(super) encoding: SingleUseWrapper,
}

/// Move-only pre-effect commit refusal pairing a secret-free [`CredentialFormsError`] reason with the intact unconsumed [`IssuanceSecretProduct`] (privately boxed to bound `IssuanceSecretCommitReturn`'s stack size).
pub struct IssuanceSecretCommitError {
    pub(super) reason: CredentialFormsError,
    pub(super) unconsumed: Box<IssuanceSecretProduct>,
}

/// Decoded `C12-MP` secret credential material view (`SecretMaterialKind::DecryptedCredential`, `MemoryOnly`).
#[derive(Clone, Debug)]
pub struct C12MpCredentialMaterialView {
    /// Non-zero `bytes64` [`ParameterSetDigest`] bound into the credential frame header.
    pub parameter_set_digest: ParameterSetDigest,
    /// Secret `C12-MP` credential preimage `e_rest` held in [`SecretWrapper`] (`4_096..=131_072` B).
    pub e_rest: SecretWrapper,
}

/// Decoded `BLS12-381` `BonehBoyen` secret credential material view (`SecretMaterialKind::DecryptedCredential`, `MemoryOnly`).
#[derive(Clone, Debug)]
pub struct BonehBoyenBls12_381CredentialMaterialView {
    /// Non-zero `bytes64` [`ParameterSetDigest`] bound into the credential frame header.
    pub parameter_set_digest: ParameterSetDigest,
    /// Secret `128`-byte `EIP-2537` `BLS12-381` `G1` credential point `A` held in [`SecretWrapper`].
    pub point_a_g1: SecretWrapper,
    /// Secret `256`-byte `EIP-2537` `BLS12-381` `G2` credential point `B` held in [`SecretWrapper`].
    pub point_b_g2: SecretWrapper,
}

/// Decoded `BN254` `BonehBoyen` secret credential material view (`SecretMaterialKind::DecryptedCredential`, `MemoryOnly`).
#[derive(Clone, Debug)]
pub struct BonehBoyenBn254CredentialMaterialView {
    /// Non-zero `bytes64` [`ParameterSetDigest`] bound into the credential frame header.
    pub parameter_set_digest: ParameterSetDigest,
    /// Secret `64`-byte `EIP-196` `BN254` `G1` credential point `A` held in [`SecretWrapper`].
    pub point_a_g1: SecretWrapper,
    /// Secret `128`-byte `EIP-197` `BN254` `G2` credential point `B` held in [`SecretWrapper`].
    pub point_b_g2: SecretWrapper,
}

/// Decoded `Alternative D` dual secret credential material view (`SecretMaterialKind::DecryptedCredential`, `MemoryOnly`).
#[derive(Clone, Debug)]
pub struct AlternativeDCredentialMaterialView {
    /// Non-zero `bytes64` [`ParameterSetDigest`] bound into the credential frame header.
    pub parameter_set_digest: ParameterSetDigest,
    /// Secret `C12-MP` credential preimage `e_rest` held in [`SecretWrapper`] (`4_096..=131_072` B).
    pub e_rest: SecretWrapper,
    /// Secret `128`-byte `EIP-2537` `BLS12-381` `G1` credential point `A` held in [`SecretWrapper`].
    pub point_a_g1: SecretWrapper,
    /// Secret `256`-byte `EIP-2537` `BLS12-381` `G2` credential point `B` held in [`SecretWrapper`].
    pub point_b_g2: SecretWrapper,
}

/// Closed decoded typed view for [`CredentialProduct`] and [`SingleUseCredentialProduct`].
#[derive(Clone, Debug)]
pub enum CredentialView {
    /// Asset-scoped `C12-MP` Category 5 credential material ([`CredentialProductFormDescriptor::C12MpCat5Asset`]).
    C12MpCat5Asset(C12MpCredentialMaterialView),
    /// Asset-scoped `C12-MP` Category 3 credential material ([`CredentialProductFormDescriptor::C12MpCat3Asset`]).
    C12MpCat3Asset(C12MpCredentialMaterialView),
    /// Asset-scoped `BLS12-381` `BonehBoyen` credential material ([`CredentialProductFormDescriptor::BonehBoyenBls12_381Asset`]).
    BonehBoyenBls12_381Asset(BonehBoyenBls12_381CredentialMaterialView),
    /// Entitlement-scoped `BLS12-381` `BonehBoyen` credential material ([`CredentialProductFormDescriptor::BonehBoyenBls12_381Entitlement`]).
    BonehBoyenBls12_381Entitlement(BonehBoyenBls12_381CredentialMaterialView),
    /// Asset-scoped `BN254` `BonehBoyen` credential material ([`CredentialProductFormDescriptor::BonehBoyenBn254Asset`]).
    BonehBoyenBn254Asset(BonehBoyenBn254CredentialMaterialView),
    /// Entitlement-scoped `BN254` `BonehBoyen` credential material ([`CredentialProductFormDescriptor::BonehBoyenBn254Entitlement`]).
    BonehBoyenBn254Entitlement(BonehBoyenBn254CredentialMaterialView),
    /// Entitlement-scoped `Alternative D` dual credential material ([`CredentialProductFormDescriptor::AlternativeDDualEntitlement`]).
    AlternativeDDualEntitlement(AlternativeDCredentialMaterialView),
}

/// Form-encoder input parameters for [`CredentialProduct::try_new`].
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct CredentialProductConstructorParams {
    /// Expected closed [`CredentialProductFormDescriptor`].
    pub form_descriptor: CredentialProductFormDescriptor,
    /// Secret-wrapped credential material view matching `form_descriptor`.
    pub view: CredentialView,
}

/// Receipt-decoder conformance parameters for [`CredentialProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CredentialProductReceiptParams {
    /// Accepted [`CredentialProductFormDescriptor`] checked before wire decoding.
    pub accepted_form: CredentialProductFormDescriptor,
}

/// Two-arm form-encoder return type for [`CredentialProduct::try_new`].
pub type CredentialProductTryNewReturn = Result<CredentialProduct, CredentialFormsError>;
/// Two-arm receipt-decoder return type for [`CredentialProduct::decode_receipt`].
pub type CredentialProductDecodeReceiptReturn = Result<CredentialView, CredentialFormsError>;

/// Multi-use in-memory secret credential boundary product (`Clone` with independent zeroizing allocation, `SecretMaterialKind::DecryptedCredential`, `MemoryOnly`).
#[derive(Clone)]
pub struct CredentialProduct {
    pub(super) form_descriptor: CredentialProductFormDescriptor,
    pub(super) encoding: SecretWrapper,
}

/// Form-encoder input parameters for [`SingleUseCredentialProduct::try_new`].
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct SingleUseCredentialProductConstructorParams {
    /// Expected closed [`CredentialProductFormDescriptor`].
    pub form_descriptor: CredentialProductFormDescriptor,
    /// Secret-wrapped credential material view matching `form_descriptor`.
    pub view: CredentialView,
}

/// Receipt-decoder conformance parameters for [`SingleUseCredentialProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SingleUseCredentialProductReceiptParams {
    /// Accepted [`CredentialProductFormDescriptor`] checked before non-consuming wrapper inspection and wire decoding.
    pub accepted_form: CredentialProductFormDescriptor,
}

/// Two-arm form-encoder return type for [`SingleUseCredentialProduct::try_new`].
pub type SingleUseCredentialProductTryNewReturn =
    Result<SingleUseCredentialProduct, CredentialFormsError>;
/// Two-arm receipt-decoder return type for [`SingleUseCredentialProduct::decode_receipt`].
pub type SingleUseCredentialProductDecodeReceiptReturn =
    Result<CredentialView, CredentialFormsError>;
/// Two-arm scope-gating grant-admission return type for [`SingleUseCredentialProduct::admit_holder_assisted_grant`].
pub type SingleUseCredentialGrantAdmissionReturn =
    Result<CredentialProductFormDescriptor, CredentialFormsError>;
/// Two-arm consuming commit return type for [`SingleUseCredentialProduct::commit`].
pub type SingleUseCredentialCommitReturn =
    Result<SingleUseCommitReceipt, SingleUseCredentialCommitError>;

/// Move-only `!Clone` single-use memory-only secret credential handle (`SecretMaterialKind::DecryptedCredential`, `MemoryOnly`).
pub struct SingleUseCredentialProduct {
    pub(super) form_descriptor: CredentialProductFormDescriptor,
    pub(super) encoding: SingleUseWrapper,
}

/// Move-only pre-effect commit refusal pairing a secret-free [`CredentialFormsError`] reason with the intact unconsumed [`SingleUseCredentialProduct`] (privately boxed to bound `SingleUseCredentialCommitReturn`'s stack size).
pub struct SingleUseCredentialCommitError {
    pub(super) reason: CredentialFormsError,
    pub(super) unconsumed: Box<SingleUseCredentialProduct>,
}
