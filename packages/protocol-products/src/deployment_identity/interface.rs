//! Public constants, closed domain and policy identifiers, closed bounded form descriptors, typed views, owned boundary product wrappers, return aliases, and secret-free error surface for [`super`].

use boundary_wrappers::secret_wrapper::{KeyedDigest, SecretWrapper, SecretWrapperError};
use canonical_codec::field_frame::{CanonicalCodecError, FieldFrame, FieldFrameSchema};

/// Canonical byte width of `bytes64` identifiers and digests (`64`).
pub const BYTES64_IDENTIFIER_BYTES: usize = 64;
/// Canonical byte width of an EVM `bytes20` principal address (`20`).
pub const EVM_PRINCIPAL_ID_BYTES: usize = 20;
/// Canonical byte width of an EVM `uint256` big-endian entitlement token identifier (`32`).
pub const EVM_UINT256_ENTITLEMENT_ID_BYTES: usize = 32;
/// Inclusive minimum byte length of a `CAIP-19` asset-type string (`11`).
pub const MIN_CAIP19_ASSET_TYPE_BYTES: usize = 11;
/// Inclusive maximum byte length of a `CAIP-19` asset-type string (`179`).
pub const MAX_CAIP19_ASSET_TYPE_BYTES: usize = 179;
/// Maximum canonical `32`-byte-word EVM ABI encoded byte length of a `CAIP-19` [`PaymentAssetId`] frame (`352`).
pub const MAX_CAIP19_PAYMENT_ASSET_ENCODED_BYTES: usize = 352;
/// Inclusive minimum byte length of a `ContentTermsView::spdx_or_license_id` identifier (`1`).
pub const MIN_LICENSE_IDENTIFIER_BYTES: usize = 1;
/// Inclusive maximum byte length of a `ContentTermsView::spdx_or_license_id` identifier (`128`).
pub const MAX_LICENSE_IDENTIFIER_BYTES: usize = 128;
/// Inclusive minimum UTF-8 byte length of `ContentTermsView::terms_text` (`1`).
pub const MIN_CONTENT_TERMS_TEXT_BYTES: usize = 1;
/// Inclusive maximum UTF-8 byte length of `ContentTermsView::terms_text` (`16_384`).
pub const MAX_CONTENT_TERMS_TEXT_BYTES: usize = 16_384;
/// Maximum canonical `32`-byte-word EVM ABI encoded byte length of a [`ContentTermsProduct`] frame (`16_832`).
pub const MAX_CONTENT_TERMS_ENCODED_BYTES: usize = 16_832;
/// Maximum caller-supplied `context` byte length accepted by `<Product>::keyed_digest` (`32_768`).
pub const MAX_PRODUCT_DIGEST_CONTEXT_BYTES: usize = 32_768;
/// Domain-separation `NIST SP 800-185` `KMAC256` customization string `S` passed to [`SecretWrapper::keyed_digest`].
pub const DEPLOYMENT_IDENTITY_KEYED_DIGEST_CUSTOMIZATION: &[u8] =
    b"chaintorrent.deployment-identity.digest.v1";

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
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DeploymentIdentityDomain {
    Domain,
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

/// Closed ordered settlement finality tier (`Included < Soft < Hard < Settled`, `LC-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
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
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PaymentAssetKindIdentifier {
    Native,
    ContractAsset,
}

/// Two-arm boundary admission return type for [`PaymentAssetKindIdentifier`].
pub type PaymentAssetKindIdentifierAdmissionReturn =
    Result<PaymentAssetKindIdentifier, DeploymentIdentityError>;

/// Closed content-terms policy identifier distinguishing rights-holder asset terms from project-package terms (`LI-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ContentTermsPolicyIdentifier {
    RightsHolderTerms,
    ProjectPackageTerms,
}

/// Two-arm boundary admission return type for [`ContentTermsPolicyIdentifier`].
pub type ContentTermsPolicyIdentifierAdmissionReturn =
    Result<ContentTermsPolicyIdentifier, DeploymentIdentityError>;

/// Two-arm return type for `<*FormDescriptor>::schema`.
pub type FormDescriptorSchemaReturn = Result<FieldFrameSchema, DeploymentIdentityError>;

/// Closed bounded form descriptor for [`DeploymentId`] (`IC-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DeploymentIdFormDescriptor {
    CanonicalBytes64,
}

/// Two-arm boundary admission return type for [`DeploymentIdFormDescriptor`].
pub type DeploymentIdFormDescriptorAdmissionReturn =
    Result<DeploymentIdFormDescriptor, DeploymentIdentityError>;

/// Closed bounded form descriptor for [`CompatibilitySuiteId`] (`IC-09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CompatibilitySuiteIdFormDescriptor {
    CanonicalBytes64,
}

/// Two-arm boundary admission return type for [`CompatibilitySuiteIdFormDescriptor`].
pub type CompatibilitySuiteIdFormDescriptorAdmissionReturn =
    Result<CompatibilitySuiteIdFormDescriptor, DeploymentIdentityError>;

/// Closed bounded form descriptor for [`ParameterSetDigest`] (`IC-05`, `IC-09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ParameterSetDigestFormDescriptor {
    CanonicalBytes64,
}

/// Two-arm boundary admission return type for [`ParameterSetDigestFormDescriptor`].
pub type ParameterSetDigestFormDescriptorAdmissionReturn =
    Result<ParameterSetDigestFormDescriptor, DeploymentIdentityError>;

/// Closed bounded form descriptor for [`PrincipalId`] (`IC-05`, `XA-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PrincipalIdFormDescriptor {
    EvmBytes20,
    ProtocolBytes64,
}

/// Two-arm boundary admission return type for [`PrincipalIdFormDescriptor`].
pub type PrincipalIdFormDescriptorAdmissionReturn =
    Result<PrincipalIdFormDescriptor, DeploymentIdentityError>;

/// Closed bounded form descriptor for [`EntitlementId`] (`IC-05`, `XA-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EntitlementIdFormDescriptor {
    EvmUint256,
    ProtocolBytes64,
}

/// Two-arm boundary admission return type for [`EntitlementIdFormDescriptor`].
pub type EntitlementIdFormDescriptorAdmissionReturn =
    Result<EntitlementIdFormDescriptor, DeploymentIdentityError>;

/// Closed bounded form descriptor for [`IntervalIndex`] (`IC-05`, `XA-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IntervalIndexFormDescriptor {
    GenesisZero,
    PostGenesisPositive,
    UnconstrainedU64,
}

/// Two-arm boundary admission return type for [`IntervalIndexFormDescriptor`].
pub type IntervalIndexFormDescriptorAdmissionReturn =
    Result<IntervalIndexFormDescriptor, DeploymentIdentityError>;

/// Closed bounded form descriptor for [`PaymentAssetId`] (`LC-10`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PaymentAssetIdFormDescriptor {
    DigestBytes64,
    Caip19NativeBytes64,
    Caip19ContractAssetBytes64,
}

/// Two-arm boundary admission return type for [`PaymentAssetIdFormDescriptor`].
pub type PaymentAssetIdFormDescriptorAdmissionReturn =
    Result<PaymentAssetIdFormDescriptor, DeploymentIdentityError>;

/// Closed bounded form descriptor for [`ContentTermsProduct`] (`LI-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ContentTermsFormDescriptor {
    RightsHolderTerms,
    ProjectPackageTerms,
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

/// Owned principal-identifier boundary product pairing [`PrincipalIdFormDescriptor`] with a private canonical `EvmAbiCodec` encoding.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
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

/// Typed `CAIP-19`-bound payment-asset view carried by [`PaymentAssetIdView::Caip19NativeBytes64`] and [`PaymentAssetIdView::Caip19ContractAssetBytes64`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Caip19PaymentAssetView {
    pub asset_kind: PaymentAssetKindIdentifier,
    pub asset_id: [u8; BYTES64_IDENTIFIER_BYTES],
    pub caip19_asset_type: String,
}

/// Decoded typed view for [`PaymentAssetId`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum PaymentAssetIdView {
    /// Digest-only `64`-byte payment-asset form ([`PaymentAssetIdFormDescriptor::DigestBytes64`]).
    DigestBytes64(DigestBytes64PaymentAssetView),
    /// Native chain payment-asset `CAIP-19` form ([`PaymentAssetIdFormDescriptor::Caip19NativeBytes64`]).
    Caip19NativeBytes64(Caip19PaymentAssetView),
    /// Contract-token payment-asset `CAIP-19` form ([`PaymentAssetIdFormDescriptor::Caip19ContractAssetBytes64`]).
    Caip19ContractAssetBytes64(Caip19PaymentAssetView),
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

/// Uniquely owned thread-safe secret-free error surface for [`super`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeploymentIdentityError {
    CanonicalCodec(CanonicalCodecError),
    SecretWrapper(SecretWrapperError),
    UnknownIdentifierName {
        domain: DeploymentIdentityDomain,
        unrecognized_name: String,
    },
    UnknownWireCode {
        domain: DeploymentIdentityDomain,
        wire_code: u8,
    },
    PricedDeploymentRequiresSoftOrHigherTier {
        attempted_tier: SettlementTierIdentifier,
    },
    DigestContextExceedsMaximum {
        actual_bytes: usize,
        max_bytes: usize,
    },
    ZeroDeploymentId,
    ZeroCompatibilitySuiteId,
    ZeroParameterSetDigest,
    PrincipalIdFormMismatch {
        expected_form: PrincipalIdFormDescriptor,
        actual_form: PrincipalIdFormDescriptor,
    },
    ZeroPrincipalId {
        form_descriptor: PrincipalIdFormDescriptor,
    },
    EntitlementIdFormMismatch {
        expected_form: EntitlementIdFormDescriptor,
        actual_form: EntitlementIdFormDescriptor,
    },
    ZeroEntitlementId {
        form_descriptor: EntitlementIdFormDescriptor,
    },
    IntervalIndexFormMismatch {
        expected_form: IntervalIndexFormDescriptor,
        actual_form: IntervalIndexFormDescriptor,
    },
    NonZeroGenesisInterval {
        actual_interval: u64,
    },
    ZeroPostGenesisInterval,
    PaymentAssetIdFormMismatch {
        expected_form: PaymentAssetIdFormDescriptor,
        actual_form: PaymentAssetIdFormDescriptor,
    },
    PaymentAssetKindMismatch {
        expected_kind: PaymentAssetKindIdentifier,
        actual_kind: PaymentAssetKindIdentifier,
    },
    ZeroPaymentAssetId,
    InvalidCaip19AssetType {
        byte_length: usize,
    },
    ContentTermsFormMismatch {
        expected_form: ContentTermsFormDescriptor,
        actual_form: ContentTermsFormDescriptor,
    },
    ContentTermsPolicyMismatch {
        expected_policy: ContentTermsPolicyIdentifier,
        actual_policy: ContentTermsPolicyIdentifier,
    },
    InvalidLicenseIdentifier {
        byte_length: usize,
    },
    ZeroContentTermsDigest,
    InvalidContentTermsText {
        byte_length: usize,
    },
    ProjectContentTermsMissingObligations {
        obligates_entitlement_for_use: bool,
        obligates_license_per_distributed_copy: bool,
    },
}
