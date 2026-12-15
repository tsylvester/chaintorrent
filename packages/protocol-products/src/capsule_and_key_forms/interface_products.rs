//! Typed capsule and encapsulated-key material views, constructor/receipt/digest parameter structs, return aliases, and owned boundary product wrappers (`CapsuleProduct`, `EncapsulatedKeyProduct`, and `SingleUseEncapsulatedKeyProduct`).

use boundary_wrappers::secret_wrapper::{KeyedDigest, SecretWrapper};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitReceipt, SingleUseWrapper};

use crate::credential_forms::{
    BLS12_381_EIP2537_G1_BYTES, BLS12_381_EIP2537_G2_BYTES, BN254_EIP196_G1_BYTES,
    BN254_EIP197_G2_BYTES,
};
use crate::deployment_identity::ParameterSetDigest;

use super::interface::{CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor};
use super::interface_error::CapsuleAndKeyFormsError;

/// Domain-separated `NIST SP 800-185` `KMAC256` fingerprinting input parameters for public [`CapsuleProduct`], [`super::interface_keys_and_error::WrappedPieceGroupKeyProduct`], and [`super::interface_keys_and_error::SidecarEntryProduct`].
#[derive(Clone, Copy, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct CapsulePublicKeyedDigestParams<'a> {
    /// Zeroize-on-drop secret wrapper delegating `KMAC256` computation without exposing raw secret bytes.
    pub secret: &'a SecretWrapper,
    /// `KMAC256` PRF key slice delegated to [`SecretWrapper::keyed_digest`].
    pub digest_key: &'a [u8],
    /// Public caller transcript context bounded to `0..=MAX_CAPSULE_AND_KEY_FORMS_DIGEST_CONTEXT_BYTES`.
    pub context: &'a [u8],
}

/// Domain-separated `NIST SP 800-185` `KMAC256` fingerprinting input parameters for secret and single-use encapsulated-key and piece-group-key products.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CapsuleSecretKeyedDigestParams<'a> {
    /// `KMAC256` PRF key slice delegated to the underlying secret or single-use wrapper.
    pub digest_key: &'a [u8],
    /// Public caller transcript context bounded to `0..=MAX_CAPSULE_AND_KEY_FORMS_DIGEST_CONTEXT_BYTES`.
    pub context: &'a [u8],
}

/// Two-arm `64`-byte `KMAC256` digest outcome returned by `<Product>::keyed_digest`.
pub type CapsuleKeyedDigestReturn = Result<KeyedDigest, CapsuleAndKeyFormsError>;

/// Two-arm custody byte-slice outcome returned by `<Product>::expose_for_custody`.
pub type CapsuleCustodyBytesReturn<'a> = Result<&'a [u8], CapsuleAndKeyFormsError>;

/// Decoded public `C12-MP` (`[MP12]` `Module-LWE`) capsule material view.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct C12MpCapsuleMaterialView {
    /// Non-zero `bytes64` [`ParameterSetDigest`] bound into the capsule frame header.
    pub parameter_set_digest: ParameterSetDigest,
    /// Non-zero `C12-MP` capsule component `c_a` (`MIN_C12_MP_CAPSULE_C_A_BYTES..=MAX_C12_MP_CAPSULE_C_A_BYTES`).
    pub c_a_bytes: Vec<u8>,
    /// Non-zero `C12-MP` capsule component `c_u` (`MIN_C12_MP_CAPSULE_C_U_BYTES..=MAX_C12_MP_CAPSULE_C_U_BYTES`).
    pub c_u_bytes: Vec<u8>,
}

/// Decoded public `BLS12-381` `BonehBoyen` capsule material view with canonical `EIP-2537` coordinate words.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct BonehBoyenBls12_381CapsuleMaterialView {
    /// Non-zero `bytes64` [`ParameterSetDigest`] bound into the capsule frame header.
    pub parameter_set_digest: ParameterSetDigest,
    /// Non-zero `256`-byte `EIP-2537` `BLS12-381` `G2` capsule point `U`.
    pub point_u_g2: [u8; BLS12_381_EIP2537_G2_BYTES],
    /// Non-zero `128`-byte `EIP-2537` `BLS12-381` `G1` capsule point `V`.
    pub point_v_g1: [u8; BLS12_381_EIP2537_G1_BYTES],
    /// Non-zero `128`-byte `EIP-2537` `BLS12-381` `G1` capsule point `W`.
    pub point_w_g1: [u8; BLS12_381_EIP2537_G1_BYTES],
}

/// Decoded public `BN254` `BonehBoyen` capsule material view (`EIP-196`/`EIP-197` point widths).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct BonehBoyenBn254CapsuleMaterialView {
    /// Non-zero `bytes64` [`ParameterSetDigest`] bound into the capsule frame header.
    pub parameter_set_digest: ParameterSetDigest,
    /// Non-zero `128`-byte `EIP-197` `BN254` `G2` capsule point `U`.
    pub point_u_g2: [u8; BN254_EIP197_G2_BYTES],
    /// Non-zero `64`-byte `EIP-196` `BN254` `G1` capsule point `V`.
    pub point_v_g1: [u8; BN254_EIP196_G1_BYTES],
    /// Non-zero `64`-byte `EIP-196` `BN254` `G1` capsule point `W`.
    pub point_w_g1: [u8; BN254_EIP196_G1_BYTES],
}

/// Decoded public `Alternative D` dual (`Module-LWE` + `BLS12-381`) capsule material view.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AlternativeDCapsuleMaterialView {
    /// Non-zero `bytes64` [`ParameterSetDigest`] bound into the capsule frame header.
    pub parameter_set_digest: ParameterSetDigest,
    /// Non-zero `C12-MP` capsule component `c_a` (`MIN_C12_MP_CAPSULE_C_A_BYTES..=MAX_C12_MP_CAPSULE_C_A_BYTES`).
    pub c_a_bytes: Vec<u8>,
    /// Non-zero `C12-MP` capsule component `c_u` (`MIN_C12_MP_CAPSULE_C_U_BYTES..=MAX_C12_MP_CAPSULE_C_U_BYTES`).
    pub c_u_bytes: Vec<u8>,
    /// Non-zero `256`-byte `EIP-2537` `BLS12-381` `G2` capsule point `U`.
    pub point_u_g2: [u8; BLS12_381_EIP2537_G2_BYTES],
    /// Non-zero `128`-byte `EIP-2537` `BLS12-381` `G1` capsule point `V`.
    pub point_v_g1: [u8; BLS12_381_EIP2537_G1_BYTES],
    /// Non-zero `128`-byte `EIP-2537` `BLS12-381` `G1` capsule point `W`.
    pub point_w_g1: [u8; BLS12_381_EIP2537_G1_BYTES],
}

/// Closed decoded typed view for [`CapsuleProduct`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum CapsuleView {
    /// Asset-scoped `C12-MP` Category 5 capsule material ([`CapsuleFormDescriptor::C12MpCat5Asset`]).
    C12MpCat5Asset(C12MpCapsuleMaterialView),
    /// Asset-scoped `C12-MP` Category 3 capsule material ([`CapsuleFormDescriptor::C12MpCat3Asset`]).
    C12MpCat3Asset(C12MpCapsuleMaterialView),
    /// Asset-scoped `BLS12-381` `BonehBoyen` capsule material ([`CapsuleFormDescriptor::BonehBoyenBls12_381Asset`]).
    BonehBoyenBls12_381Asset(BonehBoyenBls12_381CapsuleMaterialView),
    /// Entitlement-scoped `BLS12-381` `BonehBoyen` capsule material ([`CapsuleFormDescriptor::BonehBoyenBls12_381Entitlement`]).
    BonehBoyenBls12_381Entitlement(BonehBoyenBls12_381CapsuleMaterialView),
    /// Asset-scoped `BN254` `BonehBoyen` capsule material ([`CapsuleFormDescriptor::BonehBoyenBn254Asset`]).
    BonehBoyenBn254Asset(BonehBoyenBn254CapsuleMaterialView),
    /// Entitlement-scoped `BN254` `BonehBoyen` capsule material ([`CapsuleFormDescriptor::BonehBoyenBn254Entitlement`]).
    BonehBoyenBn254Entitlement(BonehBoyenBn254CapsuleMaterialView),
    /// Entitlement-scoped `Alternative D` dual capsule material ([`CapsuleFormDescriptor::AlternativeDDualEntitlement`]).
    AlternativeDDualEntitlement(AlternativeDCapsuleMaterialView),
}

/// Form-encoder input parameters for [`CapsuleProduct::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CapsuleProductConstructorParams {
    /// Expected closed [`CapsuleFormDescriptor`].
    pub form_descriptor: CapsuleFormDescriptor,
    /// Typed public capsule view matching `form_descriptor`.
    pub view: CapsuleView,
}

/// Receipt-decoder conformance parameters for [`CapsuleProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CapsuleProductReceiptParams {
    /// Accepted [`CapsuleFormDescriptor`] checked before wire decoding.
    pub accepted_form: CapsuleFormDescriptor,
}

/// Two-arm form-encoder return type for [`CapsuleProduct::try_new`].
pub type CapsuleProductTryNewReturn = Result<CapsuleProduct, CapsuleAndKeyFormsError>;
/// Two-arm receipt-decoder return type for [`CapsuleProduct::decode_receipt`].
pub type CapsuleProductDecodeReceiptReturn = Result<CapsuleView, CapsuleAndKeyFormsError>;

/// Owned public capsule boundary product pairing [`CapsuleFormDescriptor`] with a private `1`-byte-versioned canonical `EvmAbiCodec` encoding.
///
/// # Examples
///
/// ```
/// // Covers: CR-06@v2, CR-08@v2, R01, XA-01@v2, BRANCH-CAPSULE-ENCODE-VALID@v2, BRANCH-CAPSULE-DECODE-VALID@v2, BRANCH-PRODUCT-INSPECT-FORM-DESCRIPTOR
/// // Contract: CapsuleProduct::try_new canonically version-frames and ABI-encodes EIP-2537 BLS12-381 capsule material and round-trips through decode_receipt.
/// // Arrange: non-zero ParameterSetDigest and canonical EIP-2537 BLS12-381 G2/G1 points under BonehBoyenBls12_381Asset.
/// // Act: encode CapsuleProduct via try_new, inspect form_descriptor, and decode via decode_receipt.
/// // Assert: form_descriptor equals BonehBoyenBls12_381Asset and decoded view equals the input CapsuleView.
/// use protocol_products::capsule_and_key_forms::{
///     BonehBoyenBls12_381CapsuleMaterialView, CapsuleAndKeyFormsError, CapsuleFormDescriptor,
///     CapsuleProduct, CapsuleProductConstructorParams, CapsuleProductReceiptParams, CapsuleView,
/// };
/// use protocol_products::credential_forms::{
///     BLS12_381_EIP2537_G1_BYTES, BLS12_381_EIP2537_G2_BYTES, EIP2537_FP_WORD_BYTES,
///     EIP2537_FP_ZERO_PAD_BYTES,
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
/// .map_err(CapsuleAndKeyFormsError::DeploymentIdentity)?;
/// let mut point_u_g2 = [0_u8; BLS12_381_EIP2537_G2_BYTES];
/// for word in point_u_g2.as_chunks_mut::<EIP2537_FP_WORD_BYTES>().0 {
///     word[EIP2537_FP_ZERO_PAD_BYTES..].fill(0x52);
/// }
/// let mut point_v_g1 = [0_u8; BLS12_381_EIP2537_G1_BYTES];
/// for word in point_v_g1.as_chunks_mut::<EIP2537_FP_WORD_BYTES>().0 {
///     word[EIP2537_FP_ZERO_PAD_BYTES..].fill(0x63);
/// }
/// let expected_view = CapsuleView::BonehBoyenBls12_381Asset(
///     BonehBoyenBls12_381CapsuleMaterialView {
///         parameter_set_digest: digest,
///         point_u_g2,
///         point_v_g1,
///         point_w_g1: point_v_g1,
///     },
/// );
///
/// // Act
/// let capsule = CapsuleProduct::try_new(CapsuleProductConstructorParams {
///     form_descriptor: CapsuleFormDescriptor::BonehBoyenBls12_381Asset,
///     view: expected_view.clone(),
/// })?;
/// let decoded = capsule.decode_receipt(CapsuleProductReceiptParams {
///     accepted_form: CapsuleFormDescriptor::BonehBoyenBls12_381Asset,
/// })?;
///
/// // Assert
/// assert_eq!(capsule.form_descriptor(), CapsuleFormDescriptor::BonehBoyenBls12_381Asset);
/// assert_eq!(decoded, expected_view);
/// # Ok::<(), CapsuleAndKeyFormsError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CapsuleProduct {
    pub(super) form_descriptor: CapsuleFormDescriptor,
    pub(super) encoding: Vec<u8>,
}

/// Decoded memory-only secret encapsulated-key view (`SecretMaterialKind::DerivedKeyMaterial`, `SecretCustodyClass::MemoryOnly`).
#[derive(Clone, Debug)]
pub struct EncapsulatedKeyView {
    /// Closed [`EncapsulatedKeyFormDescriptor`] fixing capability choice, identity scope, and exact key byte width (`64`, `576`, or `384`).
    pub form_descriptor: EncapsulatedKeyFormDescriptor,
    /// Non-zero `bytes64` [`ParameterSetDigest`] bound into the encapsulated-key frame header.
    pub parameter_set_digest: ParameterSetDigest,
    /// Memory-only derived encapsulated-key bytes held in [`SecretWrapper`].
    pub key_material: SecretWrapper,
}

/// Form-encoder input parameters for [`EncapsulatedKeyProduct::try_new`].
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct EncapsulatedKeyProductConstructorParams {
    /// Expected closed [`EncapsulatedKeyFormDescriptor`].
    pub form_descriptor: EncapsulatedKeyFormDescriptor,
    /// Secret-wrapped encapsulated-key view matching `form_descriptor`.
    pub view: EncapsulatedKeyView,
}

/// Receipt-decoder conformance parameters for [`EncapsulatedKeyProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EncapsulatedKeyProductReceiptParams {
    /// Accepted [`EncapsulatedKeyFormDescriptor`] checked before wire decoding.
    pub accepted_form: EncapsulatedKeyFormDescriptor,
}

/// Two-arm form-encoder return type for [`EncapsulatedKeyProduct::try_new`].
pub type EncapsulatedKeyProductTryNewReturn =
    Result<EncapsulatedKeyProduct, CapsuleAndKeyFormsError>;
/// Two-arm receipt-decoder return type for [`EncapsulatedKeyProduct::decode_receipt`].
pub type EncapsulatedKeyProductDecodeReceiptReturn =
    Result<EncapsulatedKeyView, CapsuleAndKeyFormsError>;

/// Multi-use in-memory secret encapsulated-key boundary product (`Clone` with independent zeroizing allocation, `SecretMaterialKind::DerivedKeyMaterial`, `MemoryOnly`).
#[derive(Clone)]
pub struct EncapsulatedKeyProduct {
    pub(super) form_descriptor: EncapsulatedKeyFormDescriptor,
    pub(super) encoding: SecretWrapper,
}

/// Form-encoder input parameters for [`SingleUseEncapsulatedKeyProduct::try_new`].
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct SingleUseEncapsulatedKeyProductConstructorParams {
    /// Expected closed [`EncapsulatedKeyFormDescriptor`].
    pub form_descriptor: EncapsulatedKeyFormDescriptor,
    /// Secret-wrapped encapsulated-key view matching `form_descriptor`.
    pub view: EncapsulatedKeyView,
}

/// Receipt-decoder conformance parameters for [`SingleUseEncapsulatedKeyProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SingleUseEncapsulatedKeyProductReceiptParams {
    /// Accepted [`EncapsulatedKeyFormDescriptor`] checked before non-consuming wrapper inspection and wire decoding.
    pub accepted_form: EncapsulatedKeyFormDescriptor,
}

/// Two-arm form-encoder return type for [`SingleUseEncapsulatedKeyProduct::try_new`].
pub type SingleUseEncapsulatedKeyProductTryNewReturn =
    Result<SingleUseEncapsulatedKeyProduct, CapsuleAndKeyFormsError>;
/// Two-arm receipt-decoder return type for [`SingleUseEncapsulatedKeyProduct::decode_receipt`].
pub type SingleUseEncapsulatedKeyProductDecodeReceiptReturn =
    Result<EncapsulatedKeyView, CapsuleAndKeyFormsError>;

/// Move-only pre-effect commit refusal pairing a secret-free [`CapsuleAndKeyFormsError`] reason with the intact unconsumed [`SingleUseEncapsulatedKeyProduct`].
pub struct SingleUseEncapsulatedKeyCommitError {
    pub(super) reason: CapsuleAndKeyFormsError,
    pub(super) unconsumed: Box<SingleUseEncapsulatedKeyProduct>,
}

/// Two-arm consuming commit return type for [`SingleUseEncapsulatedKeyProduct::commit`].
pub type SingleUseEncapsulatedKeyCommitReturn =
    Result<SingleUseCommitReceipt, SingleUseEncapsulatedKeyCommitError>;

/// Move-only `!Clone` single-use memory-only encapsulated-key boundary product (`SecretMaterialKind::DerivedKeyMaterial`, `MemoryOnly`).
///
/// # Examples
///
/// ```
/// // Covers: CR-07@v2, CR-08@v2, BRANCH-ENCAPSULATED-KEY-ENCODE-VALID@v2, BRANCH-ENCAPSULATED-KEY-EXPOSE-FOR-CUSTODY-REFUSED-MEMORY-ONLY, BRANCH-SINGLE-USE-ENCAPSULATED-KEY-COMMIT-REFUSED@v2, BRANCH-SINGLE-USE-ENCAPSULATED-KEY-COMMIT-ERROR-INTO-UNCONSUMED, BRANCH-SINGLE-USE-ENCAPSULATED-KEY-COMMIT-SUCCESS@v2
/// // Contract: SingleUseEncapsulatedKeyProduct refuses persistent custody exposure and DurableStoreCustody commits while preserving the unconsumed product for OutputEmission consumption.
/// // Arrange: 64-byte DerivedKeyMaterial SecretWrapper and ParameterSetDigest under C12MpCat5Asset.
/// // Act: encode SingleUseEncapsulatedKeyProduct, check expose_for_custody, attempt commit(DurableStoreCustody), inspect reason() and recover via into_unconsumed, and commit(OutputEmission).
/// // Assert: expose_for_custody and DurableStoreCustody refuse MemoryOnly DerivedKeyMaterial, and recovered product commits under OutputEmission.
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretMaterialKind, SecretWrapper, SecretWrapperConstructorParams,
///     SecretWrapperError,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseCommitMode, SingleUseCommitParams, SingleUseWrapperError,
/// };
/// use protocol_products::capsule_and_key_forms::{
///     C12_MP_ENCAPSULATED_KEY_BYTES, CapsuleAndKeyFormsError, EncapsulatedKeyFormDescriptor,
///     EncapsulatedKeyView, SingleUseEncapsulatedKeyProduct,
///     SingleUseEncapsulatedKeyProductConstructorParams,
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
/// let key_material = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::DerivedKeyMaterial {
///         declared_byte_length: C12_MP_ENCAPSULATED_KEY_BYTES,
///     },
///     secret_bytes: vec![0x9A_u8; C12_MP_ENCAPSULATED_KEY_BYTES],
/// })?;
/// let product = SingleUseEncapsulatedKeyProduct::try_new(
///     SingleUseEncapsulatedKeyProductConstructorParams {
///         form_descriptor: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
///         view: EncapsulatedKeyView {
///             form_descriptor: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
///             parameter_set_digest: digest,
///             key_material,
///         },
///     },
/// )?;
///
/// // Act
/// let custody_refusal = product.expose_for_custody().map(<[u8]>::to_vec);
/// let refused_commit = product
///     .commit(SingleUseCommitParams { mode: SingleUseCommitMode::DurableStoreCustody })
///     .expect_err("MemoryOnly DerivedKeyMaterial refuses DurableStoreCustody");
/// let refusal_reason = refused_commit.reason().clone();
/// let recovered = refused_commit.into_unconsumed();
/// let receipt = recovered
///     .commit(SingleUseCommitParams { mode: SingleUseCommitMode::OutputEmission })
///     .map_err(|err| err.reason().clone())?;
///
/// // Assert
/// assert_eq!(
///     custody_refusal,
///     Err(CapsuleAndKeyFormsError::SingleUseWrapper(
///         SingleUseWrapperError::SecretWrapper(
///             SecretWrapperError::MemoryOnlySecretPersistenceRefused {
///                 material_kind: SecretMaterialKind::DerivedKeyMaterial,
///             }
///         )
///     ))
/// );
/// assert_eq!(
///     refusal_reason,
///     CapsuleAndKeyFormsError::SingleUseWrapper(
///         SingleUseWrapperError::SecretWrapper(
///             SecretWrapperError::MemoryOnlySecretPersistenceRefused {
///                 material_kind: SecretMaterialKind::DerivedKeyMaterial,
///             }
///         )
///     )
/// );
/// assert_eq!(receipt.commit_mode, SingleUseCommitMode::OutputEmission);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct SingleUseEncapsulatedKeyProduct {
    pub(super) form_descriptor: EncapsulatedKeyFormDescriptor,
    pub(super) encoding: SingleUseWrapper,
}
