//! Public constants, closed domain and policy identifiers, closed bounded form descriptors, typed views, owned boundary product wrappers, return aliases, and secret-free error surface for [`super`].

use boundary_wrappers::secret_wrapper::{KeyedDigest, SecretWrapper};
use canonical_codec::field_frame::{FieldFrame, FieldFrameSchema};

pub use super::interface_single_use::{
    DeploymentIdentityError, SingleUseDeploymentId, SingleUseDeploymentIdCommitError,
    SingleUseDeploymentIdCommitOutcome, SingleUseDeploymentIdCommitReturn,
    SingleUseDeploymentIdConstructorParams, SingleUseDeploymentIdTryNewReturn,
};

/// Single leading `u8` encoding-version wire discriminant byte prepended ahead of every `EvmAbiCodec` frame (`1`).
pub const ENCODING_VERSION_TAG_BYTES: usize = 1;
/// Canonical byte width of `bytes64` identifiers and digests (`64`).
pub const BYTES64_IDENTIFIER_BYTES: usize = 64;
/// Canonical byte width of an EVM `bytes20` principal address (`20`).
pub const EVM_PRINCIPAL_ID_BYTES: usize = 20;
/// Canonical byte width of an EVM `uint256` big-endian entitlement token identifier (`32`).
pub const EVM_UINT256_ENTITLEMENT_ID_BYTES: usize = 32;
/// Versioned encoded byte length of a single-word `32`-byte `EvmAbiCodec` product (`33`).
pub const VERSIONED_SINGLE_WORD_PRODUCT_ENCODED_BYTES: usize = 33;
/// Versioned encoded byte length of a two-word `64`-byte `EvmAbiCodec` `bytes64` product (`65`).
pub const VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES: usize = 65;
/// Inclusive minimum byte length of a `CAIP-19` asset-type string (`11`).
pub const MIN_CAIP19_ASSET_TYPE_BYTES: usize = 11;
/// Inclusive maximum byte length of a `CAIP-19` asset-type string (`179`).
pub const MAX_CAIP19_ASSET_TYPE_BYTES: usize = 179;
/// Maximum canonical `32`-byte-word EVM ABI frame byte length of a `CAIP-19` [`PaymentAssetId`] (`352`).
pub const MAX_CAIP19_PAYMENT_ASSET_ABI_BYTES: usize = 352;
/// Maximum versioned encoded byte length of a `CAIP-19` [`PaymentAssetId`] (`353`).
pub const MAX_CAIP19_PAYMENT_ASSET_ENCODED_BYTES: usize = 353;
/// Inclusive minimum byte length of a `ContentTermsView::spdx_or_license_id` identifier (`1`).
pub const MIN_LICENSE_IDENTIFIER_BYTES: usize = 1;
/// Inclusive maximum byte length of a `ContentTermsView::spdx_or_license_id` identifier (`128`).
pub const MAX_LICENSE_IDENTIFIER_BYTES: usize = 128;
/// Inclusive minimum UTF-8 byte length of `ContentTermsView::terms_text` (`1`).
pub const MIN_CONTENT_TERMS_TEXT_BYTES: usize = 1;
/// Inclusive maximum UTF-8 byte length of `ContentTermsView::terms_text` (`16_384`).
pub const MAX_CONTENT_TERMS_TEXT_BYTES: usize = 16_384;
/// Maximum canonical `32`-byte-word EVM ABI frame byte length of a [`ContentTermsProduct`] (`16_800`).
pub const MAX_CONTENT_TERMS_ABI_BYTES: usize = 16_800;
/// Maximum versioned encoded byte length of a [`ContentTermsProduct`] (`16_801`).
pub const MAX_CONTENT_TERMS_ENCODED_BYTES: usize = 16_801;
/// Header byte width `[product_kind_tag, form_descriptor.wire_code()]` in keyed-digest transcripts (`2`).
pub const PRODUCT_DIGEST_HEADER_BYTES: usize = 2;
/// Little-endian `u32` length-prefix byte width in keyed-digest transcripts (`4`).
pub const PRODUCT_DIGEST_LENGTH_PREFIX_BYTES: usize = 4;
/// Maximum caller-supplied `context` byte length accepted by `<Product>::keyed_digest` (`32_768`).
pub const MAX_PRODUCT_DIGEST_CONTEXT_BYTES: usize = 32_768;
/// Domain-separation `NIST SP 800-185` `KMAC256` customization string `S` passed to [`SecretWrapper::keyed_digest`].
pub const DEPLOYMENT_IDENTITY_KEYED_DIGEST_CUSTOMIZATION: &[u8] =
    b"chaintorrent.deployment-identity.digest.v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct CheckedTranscriptDimensions {
    pub(super) context_len_u32: u32,
    pub(super) encoding_len_u32: u32,
    pub(super) capacity: usize,
}

pub(super) type InternalTranscriptDimensionsReturn =
    Result<CheckedTranscriptDimensions, DeploymentIdentityError>;
pub(super) type InternalAdmissionReturn<T> = Result<T, DeploymentIdentityError>;
pub(super) type InternalBytesReturn = Result<Vec<u8>, DeploymentIdentityError>;
pub(super) type InternalBytes20Return =
    Result<[u8; EVM_PRINCIPAL_ID_BYTES], DeploymentIdentityError>;
pub(super) type InternalBytes32Return =
    Result<[u8; EVM_UINT256_ENTITLEMENT_ID_BYTES], DeploymentIdentityError>;
pub(super) type InternalBytes64Return =
    Result<[u8; BYTES64_IDENTIFIER_BYTES], DeploymentIdentityError>;
pub(super) type InternalU64Return = Result<u64, DeploymentIdentityError>;
pub(super) type InternalFrameReturn = Result<FieldFrame, DeploymentIdentityError>;
pub(super) type InternalStringReturn = Result<String, DeploymentIdentityError>;

/// Closed identifier naming every identifier and form-descriptor domain in [`super`] for typed boundary refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeploymentIdentityDomain {
    Domain,
    EncodingVersion,
    SettlementTier,
    PaymentAssetKind,
    ContentTermsPolicy,
    DeploymentIdForm,
    CompatibilitySuiteIdForm,
    ParameterSetDigestForm,
    PrincipalIdForm,
    EntitlementIdForm,
    IntervalIndexForm,
    PaymentAssetIdForm,
    ContentTermsForm,
}

/// Two-arm boundary admission return type for [`DeploymentIdentityDomain`].
pub type DeploymentIdentityDomainAdmissionReturn =
    Result<DeploymentIdentityDomain, DeploymentIdentityError>;

/// Closed additive canonical encoding-version identifier prepended ahead of every product wrapper's `EvmAbiCodec` frame (`XA-01@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeploymentIdentityEncodingVersion {
    /// Initial `1`-byte versioned `32`-byte-word `EvmAbiCodec` encoding (`"v1"`, wire code `1_u8`).
    V1,
}

/// Two-arm boundary admission return type for [`DeploymentIdentityEncodingVersion`].
pub type DeploymentIdentityEncodingVersionAdmissionReturn =
    Result<DeploymentIdentityEncodingVersion, DeploymentIdentityError>;

/// Closed ordered settlement finality tier (`Included < Soft < Hard < Settled`, `LC-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SettlementTierIdentifier {
    Included,
    Soft,
    Hard,
    Settled,
}

/// Two-arm boundary admission return type for [`SettlementTierIdentifier`].
pub type SettlementTierIdentifierAdmissionReturn =
    Result<SettlementTierIdentifier, DeploymentIdentityError>;
/// Two-arm return type for [`SettlementTierIdentifier::validate_for_deployment_pricing`].
pub type SettlementTierPricingCheckReturn =
    Result<SettlementTierIdentifier, DeploymentIdentityError>;

/// Closed payment-asset classification distinguishing native chain assets from contract tokens (`LC-10`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PaymentAssetKindIdentifier {
    Native,
    ContractAsset,
}

/// Two-arm boundary admission return type for [`PaymentAssetKindIdentifier`].
pub type PaymentAssetKindIdentifierAdmissionReturn =
    Result<PaymentAssetKindIdentifier, DeploymentIdentityError>;

/// Closed content-terms policy identifier distinguishing rights-holder asset terms from project-package terms (`LI-01@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ContentTermsPolicyIdentifier {
    RightsHolder,
    ProjectPackage,
}

/// Two-arm boundary admission return type for [`ContentTermsPolicyIdentifier`].
pub type ContentTermsPolicyIdentifierAdmissionReturn =
    Result<ContentTermsPolicyIdentifier, DeploymentIdentityError>;

/// Two-arm return type for `<*FormDescriptor>::schema`.
pub type FormDescriptorSchemaReturn = Result<FieldFrameSchema, DeploymentIdentityError>;

/// Closed bounded form descriptor for [`DeploymentId`] (`IC-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeploymentIdFormDescriptor {
    CanonicalBytes64,
}

/// Two-arm boundary admission return type for [`DeploymentIdFormDescriptor`].
pub type DeploymentIdFormDescriptorAdmissionReturn =
    Result<DeploymentIdFormDescriptor, DeploymentIdentityError>;

/// Closed bounded form descriptor for [`CompatibilitySuiteId`] (`IC-09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CompatibilitySuiteIdFormDescriptor {
    CanonicalBytes64,
}

/// Two-arm boundary admission return type for [`CompatibilitySuiteIdFormDescriptor`].
pub type CompatibilitySuiteIdFormDescriptorAdmissionReturn =
    Result<CompatibilitySuiteIdFormDescriptor, DeploymentIdentityError>;

/// Closed bounded form descriptor for [`ParameterSetDigest`] (`IC-05`, `IC-09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ParameterSetDigestFormDescriptor {
    CanonicalBytes64,
}

/// Two-arm boundary admission return type for [`ParameterSetDigestFormDescriptor`].
pub type ParameterSetDigestFormDescriptorAdmissionReturn =
    Result<ParameterSetDigestFormDescriptor, DeploymentIdentityError>;

/// Closed bounded form descriptor for [`PrincipalId`] (`IC-05`, `XA-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PrincipalIdFormDescriptor {
    EvmBytes20,
    ProtocolBytes64,
}

/// Two-arm boundary admission return type for [`PrincipalIdFormDescriptor`].
pub type PrincipalIdFormDescriptorAdmissionReturn =
    Result<PrincipalIdFormDescriptor, DeploymentIdentityError>;

/// Closed bounded form descriptor for [`EntitlementId`] (`IC-05`, `XA-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EntitlementIdFormDescriptor {
    EvmUint256,
    ProtocolBytes64,
}

/// Two-arm boundary admission return type for [`EntitlementIdFormDescriptor`].
pub type EntitlementIdFormDescriptorAdmissionReturn =
    Result<EntitlementIdFormDescriptor, DeploymentIdentityError>;

/// Closed bounded form descriptor for [`IntervalIndex`] (`IC-05`, `XA-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IntervalIndexFormDescriptor {
    GenesisZero,
    PostGenesisPositive,
    UnconstrainedU64,
}

/// Two-arm boundary admission return type for [`IntervalIndexFormDescriptor`].
pub type IntervalIndexFormDescriptorAdmissionReturn =
    Result<IntervalIndexFormDescriptor, DeploymentIdentityError>;

/// Closed bounded form descriptor for [`PaymentAssetId`] (`LC-10@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PaymentAssetIdFormDescriptor {
    Digest,
    Caip19Native,
    Caip19ContractAsset,
}

/// Two-arm boundary admission return type for [`PaymentAssetIdFormDescriptor`].
pub type PaymentAssetIdFormDescriptorAdmissionReturn =
    Result<PaymentAssetIdFormDescriptor, DeploymentIdentityError>;

/// Closed bounded form descriptor for [`ContentTermsProduct`] (`LI-01@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ContentTermsFormDescriptor {
    RightsHolder,
    ProjectPackage,
}

/// Two-arm boundary admission return type for [`ContentTermsFormDescriptor`].
pub type ContentTermsFormDescriptorAdmissionReturn =
    Result<ContentTermsFormDescriptor, DeploymentIdentityError>;

/// Domain-separated `NIST SP 800-185` `KMAC256` fingerprinting input parameters shared across all owned boundary product wrappers.
#[derive(Clone, Copy, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct ProductKeyedDigestParams<'a> {
    /// Zeroize-on-drop secret wrapper delegating `KMAC256` computation without exposing raw secret bytes.
    pub secret: &'a SecretWrapper,
    /// `KMAC256` PRF key slice delegated to [`SecretWrapper::keyed_digest`].
    pub digest_key: &'a [u8],
    /// Public caller transcript context bounded to `0..=MAX_PRODUCT_DIGEST_CONTEXT_BYTES`.
    pub context: &'a [u8],
}

/// Two-arm `64`-byte `KMAC256` digest outcome returned by `<Product>::keyed_digest`.
pub type ProductKeyedDigestReturn = Result<KeyedDigest, DeploymentIdentityError>;

/// Decoded typed view for [`DeploymentId`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DeploymentIdView {
    pub bytes: [u8; BYTES64_IDENTIFIER_BYTES],
}

/// Form-encoder input parameters for [`DeploymentId::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DeploymentIdConstructorParams {
    pub form_descriptor: DeploymentIdFormDescriptor,
    pub view: DeploymentIdView,
}

/// Receipt-decoder conformance parameters for [`DeploymentId::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DeploymentIdReceiptParams {
    pub accepted_form: DeploymentIdFormDescriptor,
}

/// Two-arm form-encoder and receipt-decoder return types for [`DeploymentId`].
pub type DeploymentIdTryNewReturn = Result<DeploymentId, DeploymentIdentityError>;
/// Two-arm receipt-decoder return type for [`DeploymentId::decode_receipt`].
pub type DeploymentIdDecodeReceiptReturn = Result<DeploymentIdView, DeploymentIdentityError>;

/// Owned deployment-identifier boundary product pairing [`DeploymentIdFormDescriptor`] with a private canonical `EvmAbiCodec` encoding.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DeploymentId {
    pub(super) form_descriptor: DeploymentIdFormDescriptor,
    pub(super) encoding: Vec<u8>,
}

/// Decoded typed view for [`CompatibilitySuiteId`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CompatibilitySuiteIdView {
    pub bytes: [u8; BYTES64_IDENTIFIER_BYTES],
}

/// Form-encoder input parameters for [`CompatibilitySuiteId::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CompatibilitySuiteIdConstructorParams {
    pub form_descriptor: CompatibilitySuiteIdFormDescriptor,
    pub view: CompatibilitySuiteIdView,
}

/// Receipt-decoder conformance parameters for [`CompatibilitySuiteId::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CompatibilitySuiteIdReceiptParams {
    pub accepted_form: CompatibilitySuiteIdFormDescriptor,
}

/// Two-arm form-encoder return type for [`CompatibilitySuiteId::try_new`].
pub type CompatibilitySuiteIdTryNewReturn = Result<CompatibilitySuiteId, DeploymentIdentityError>;
/// Two-arm receipt-decoder return type for [`CompatibilitySuiteId::decode_receipt`].
pub type CompatibilitySuiteIdDecodeReceiptReturn =
    Result<CompatibilitySuiteIdView, DeploymentIdentityError>;

/// Owned compatibility-suite-identifier boundary product pairing [`CompatibilitySuiteIdFormDescriptor`] with a private canonical `EvmAbiCodec` encoding.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CompatibilitySuiteId {
    pub(super) form_descriptor: CompatibilitySuiteIdFormDescriptor,
    pub(super) encoding: Vec<u8>,
}

/// Decoded typed view for [`ParameterSetDigest`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ParameterSetDigestView {
    pub bytes: [u8; BYTES64_IDENTIFIER_BYTES],
}

/// Form-encoder input parameters for [`ParameterSetDigest::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ParameterSetDigestConstructorParams {
    pub form_descriptor: ParameterSetDigestFormDescriptor,
    pub view: ParameterSetDigestView,
}

/// Receipt-decoder conformance parameters for [`ParameterSetDigest::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ParameterSetDigestReceiptParams {
    pub accepted_form: ParameterSetDigestFormDescriptor,
}

/// Two-arm form-encoder return type for [`ParameterSetDigest::try_new`].
pub type ParameterSetDigestTryNewReturn = Result<ParameterSetDigest, DeploymentIdentityError>;
/// Two-arm receipt-decoder return type for [`ParameterSetDigest::decode_receipt`].
pub type ParameterSetDigestDecodeReceiptReturn =
    Result<ParameterSetDigestView, DeploymentIdentityError>;

/// Owned parameter-set-digest boundary product pairing [`ParameterSetDigestFormDescriptor`] with a private canonical `EvmAbiCodec` encoding.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ParameterSetDigest {
    pub(super) form_descriptor: ParameterSetDigestFormDescriptor,
    pub(super) encoding: Vec<u8>,
}

/// Typed `20`-byte EVM principal address view variant of [`PrincipalIdView`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EvmBytes20PrincipalView {
    pub bytes: [u8; EVM_PRINCIPAL_ID_BYTES],
}

/// Typed `64`-byte protocol principal identifier view variant of [`PrincipalIdView`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ProtocolBytes64PrincipalView {
    pub bytes: [u8; BYTES64_IDENTIFIER_BYTES],
}

/// Decoded typed view for [`PrincipalId`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PrincipalIdView {
    /// `20`-byte EVM address form ([`PrincipalIdFormDescriptor::EvmBytes20`]).
    EvmBytes20(EvmBytes20PrincipalView),
    /// `64`-byte protocol principal form ([`PrincipalIdFormDescriptor::ProtocolBytes64`]).
    ProtocolBytes64(ProtocolBytes64PrincipalView),
}

/// Form-encoder input parameters for [`PrincipalId::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PrincipalIdConstructorParams {
    pub form_descriptor: PrincipalIdFormDescriptor,
    pub view: PrincipalIdView,
}

/// Receipt-decoder conformance parameters for [`PrincipalId::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PrincipalIdReceiptParams {
    pub accepted_form: PrincipalIdFormDescriptor,
}

/// Two-arm form-encoder return type for [`PrincipalId::try_new`].
pub type PrincipalIdTryNewReturn = Result<PrincipalId, DeploymentIdentityError>;
/// Two-arm receipt-decoder return type for [`PrincipalId::decode_receipt`].
pub type PrincipalIdDecodeReceiptReturn = Result<PrincipalIdView, DeploymentIdentityError>;

/// Owned principal-identifier boundary product pairing [`PrincipalIdFormDescriptor`] with a private canonical `EvmAbiCodec` encoding (`IC-05@v3`, `LC-04@v2`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05@v3, LC-04@v2, BRANCH-PRINCIPAL-ID-CANONICAL-ORDER
/// // Contract: derived PartialOrd and Ord on PrincipalId order EvmBytes20 strictly before ProtocolBytes64, order same-form principals by big-endian principal bytes, and deduplicate and sort deterministically in BTreeSet<PrincipalId> with subset containment.
/// // Arrange: two EvmBytes20 principals ([0x10; 20] and [0xFF; 20]), a duplicate [0x10; 20] EvmBytes20 principal, and two ProtocolBytes64 principals ([0x01; 64] and [0x80; 64]).
/// // Act: insert the principals in reverse and duplicate order into a BTreeSet<PrincipalId> and check subset containment for a two-member BTreeSet<PrincipalId>.
/// // Assert: evm_high < proto_low holds, BTreeSet deduplicates to 4 principals in canonical ascending order, and subset.is_subset(&allowlist) is true.
/// use std::collections::BTreeSet;
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, DeploymentIdentityError, EVM_PRINCIPAL_ID_BYTES,
///     EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
///     PrincipalIdFormDescriptor, PrincipalIdView, ProtocolBytes64PrincipalView,
/// };
///
/// // Arrange
/// let evm_low = PrincipalId::try_new(PrincipalIdConstructorParams { form_descriptor: PrincipalIdFormDescriptor::EvmBytes20, view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes: [0x10_u8; EVM_PRINCIPAL_ID_BYTES] }) })?;
/// let evm_dup = PrincipalId::try_new(PrincipalIdConstructorParams { form_descriptor: PrincipalIdFormDescriptor::EvmBytes20, view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes: [0x10_u8; EVM_PRINCIPAL_ID_BYTES] }) })?;
/// let evm_high = PrincipalId::try_new(PrincipalIdConstructorParams { form_descriptor: PrincipalIdFormDescriptor::EvmBytes20, view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes: [0xFF_u8; EVM_PRINCIPAL_ID_BYTES] }) })?;
/// let proto_low = PrincipalId::try_new(PrincipalIdConstructorParams { form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64, view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView { bytes: [0x01_u8; BYTES64_IDENTIFIER_BYTES] }) })?;
/// let proto_high = PrincipalId::try_new(PrincipalIdConstructorParams { form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64, view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView { bytes: [0x80_u8; BYTES64_IDENTIFIER_BYTES] }) })?;
///
/// // Act
/// let allowlist = BTreeSet::from([proto_high.clone(), evm_high.clone(), proto_low.clone(), evm_dup, evm_low.clone()]);
/// let subset = BTreeSet::from([evm_low.clone(), proto_low.clone()]);
/// let ordered: Vec<PrincipalId> = allowlist.iter().cloned().collect();
///
/// // Assert
/// assert!(evm_high < proto_low);
/// assert_eq!(ordered, vec![evm_low, evm_high, proto_low, proto_high]);
/// assert!(subset.is_subset(&allowlist));
/// # Ok::<(), DeploymentIdentityError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PrincipalId {
    pub(super) form_descriptor: PrincipalIdFormDescriptor,
    pub(super) encoding: Vec<u8>,
}

/// Typed `32`-byte big-endian EVM `uint256` entitlement view variant of [`EntitlementIdView`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EvmUint256EntitlementView {
    pub bytes: [u8; EVM_UINT256_ENTITLEMENT_ID_BYTES],
}

/// Typed `64`-byte protocol entitlement view variant of [`EntitlementIdView`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ProtocolBytes64EntitlementView {
    pub bytes: [u8; BYTES64_IDENTIFIER_BYTES],
}

/// Decoded typed view for [`EntitlementId`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EntitlementIdView {
    /// `32`-byte EVM `uint256` entitlement form ([`EntitlementIdFormDescriptor::EvmUint256`]).
    EvmUint256(EvmUint256EntitlementView),
    /// `64`-byte protocol entitlement form ([`EntitlementIdFormDescriptor::ProtocolBytes64`]).
    ProtocolBytes64(ProtocolBytes64EntitlementView),
}

/// Form-encoder input parameters for [`EntitlementId::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EntitlementIdConstructorParams {
    pub form_descriptor: EntitlementIdFormDescriptor,
    pub view: EntitlementIdView,
}

/// Receipt-decoder conformance parameters for [`EntitlementId::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EntitlementIdReceiptParams {
    pub accepted_form: EntitlementIdFormDescriptor,
}

/// Two-arm form-encoder return type for [`EntitlementId::try_new`].
pub type EntitlementIdTryNewReturn = Result<EntitlementId, DeploymentIdentityError>;
/// Two-arm receipt-decoder return type for [`EntitlementId::decode_receipt`].
pub type EntitlementIdDecodeReceiptReturn = Result<EntitlementIdView, DeploymentIdentityError>;

/// Owned entitlement-identifier boundary product pairing [`EntitlementIdFormDescriptor`] with a private canonical `EvmAbiCodec` encoding.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EntitlementId {
    pub(super) form_descriptor: EntitlementIdFormDescriptor,
    pub(super) encoding: Vec<u8>,
}

/// Decoded typed view for [`IntervalIndex`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IntervalIndexView {
    pub interval: u64,
}

/// Form-encoder input parameters for [`IntervalIndex::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IntervalIndexConstructorParams {
    pub form_descriptor: IntervalIndexFormDescriptor,
    pub view: IntervalIndexView,
}

/// Receipt-decoder conformance parameters for [`IntervalIndex::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IntervalIndexReceiptParams {
    pub accepted_form: IntervalIndexFormDescriptor,
}

/// Two-arm form-encoder return type for [`IntervalIndex::try_new`].
pub type IntervalIndexTryNewReturn = Result<IntervalIndex, DeploymentIdentityError>;
/// Two-arm receipt-decoder return type for [`IntervalIndex::decode_receipt`].
pub type IntervalIndexDecodeReceiptReturn = Result<IntervalIndexView, DeploymentIdentityError>;

/// Owned interval-index boundary product pairing [`IntervalIndexFormDescriptor`] with a private canonical `EvmAbiCodec` encoding.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct IntervalIndex {
    pub(super) form_descriptor: IntervalIndexFormDescriptor,
    pub(super) encoding: Vec<u8>,
}

/// Typed digest-only `64`-byte payment-asset view variant of [`PaymentAssetIdView`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DigestBytes64PaymentAssetView {
    pub asset_id: [u8; BYTES64_IDENTIFIER_BYTES],
}

/// Typed `CAIP-19`-bound payment-asset view carried by [`PaymentAssetIdView::Caip19Native`] and [`PaymentAssetIdView::Caip19ContractAsset`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Caip19PaymentAssetView {
    pub asset_kind: PaymentAssetKindIdentifier,
    pub asset_id: [u8; BYTES64_IDENTIFIER_BYTES],
    pub caip19_asset_type: String,
}

/// Decoded typed view for [`PaymentAssetId`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum PaymentAssetIdView {
    /// Digest-only `64`-byte payment-asset form ([`PaymentAssetIdFormDescriptor::Digest`]).
    Digest(DigestBytes64PaymentAssetView),
    /// Native chain payment-asset `CAIP-19` form ([`PaymentAssetIdFormDescriptor::Caip19Native`]).
    Caip19Native(Caip19PaymentAssetView),
    /// Contract-token payment-asset `CAIP-19` form ([`PaymentAssetIdFormDescriptor::Caip19ContractAsset`]).
    Caip19ContractAsset(Caip19PaymentAssetView),
}

/// Form-encoder input parameters for [`PaymentAssetId::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PaymentAssetIdConstructorParams {
    pub form_descriptor: PaymentAssetIdFormDescriptor,
    pub view: PaymentAssetIdView,
}

/// Receipt-decoder conformance parameters for [`PaymentAssetId::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PaymentAssetIdReceiptParams {
    pub accepted_form: PaymentAssetIdFormDescriptor,
}

/// Two-arm form-encoder return type for [`PaymentAssetId::try_new`].
pub type PaymentAssetIdTryNewReturn = Result<PaymentAssetId, DeploymentIdentityError>;
/// Two-arm receipt-decoder return type for [`PaymentAssetId::decode_receipt`].
pub type PaymentAssetIdDecodeReceiptReturn = Result<PaymentAssetIdView, DeploymentIdentityError>;

/// Owned payment-asset boundary product pairing [`PaymentAssetIdFormDescriptor`] with a private canonical `EvmAbiCodec` encoding.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PaymentAssetId {
    pub(super) form_descriptor: PaymentAssetIdFormDescriptor,
    pub(super) encoding: Vec<u8>,
}

/// Decoded typed view for [`ContentTermsProduct`] (`LI-01`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ContentTermsView {
    pub policy: ContentTermsPolicyIdentifier,
    pub spdx_or_license_id: String,
    pub terms_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    pub terms_text: String,
    pub obligates_entitlement_for_use: bool,
    pub obligates_license_per_distributed_copy: bool,
}

/// Form-encoder input parameters for [`ContentTermsProduct::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ContentTermsProductConstructorParams {
    pub form_descriptor: ContentTermsFormDescriptor,
    pub view: ContentTermsView,
}

/// Receipt-decoder conformance parameters for [`ContentTermsProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ContentTermsProductReceiptParams {
    pub accepted_form: ContentTermsFormDescriptor,
}

/// Two-arm form-encoder return type for [`ContentTermsProduct::try_new`].
pub type ContentTermsProductTryNewReturn = Result<ContentTermsProduct, DeploymentIdentityError>;
/// Two-arm receipt-decoder return type for [`ContentTermsProduct::decode_receipt`].
pub type ContentTermsProductDecodeReceiptReturn = Result<ContentTermsView, DeploymentIdentityError>;

/// Owned content-terms boundary product pairing [`ContentTermsFormDescriptor`] with a private canonical `EvmAbiCodec` encoding.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ContentTermsProduct {
    pub(super) form_descriptor: ContentTermsFormDescriptor,
    pub(super) encoding: Vec<u8>,
}
