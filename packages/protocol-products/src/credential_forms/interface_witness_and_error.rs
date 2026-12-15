//! Typed reissue-witness material views, `ReissueWitnessProduct`, uniquely owned secret-free `CredentialFormsError`, and `test-support` form-conformance types and aliases for [`super`].

use boundary_wrappers::secret_wrapper::{SecretMaterialKind, SecretWrapper, SecretWrapperError};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitReceipt, SingleUseWrapper, SingleUseWrapperError,
};
use canonical_codec::field_frame::CanonicalCodecError;

use crate::deployment_identity::{DeploymentIdentityError, ParameterSetDigest};

use super::interface::{
    AlgebraicCapabilityChoice, CredentialForm, CredentialFormsDomain,
    CredentialProductFormDescriptor, IdentityScope, IssuanceSecretFormDescriptor,
    ParameterSetFormDescriptor, ReissueWitnessFormDescriptor, WitnessOrigin,
};
#[cfg(any(test, feature = "test-support"))]
use super::interface_products::{
    CredentialProduct, IssuanceSecretProduct, ParameterSetProduct, SingleUseCredentialProduct,
};

/// Decoded `C12-MP` mint-issuance witness material view (`SecretMaterialKind::ProtocolWitness`, `MemoryOnly`).
#[derive(Clone, Debug)]
pub struct C12MpMintWitnessMaterialView {
    /// Non-zero `bytes64` [`ParameterSetDigest`] bound into the witness frame header.
    pub parameter_set_digest: ParameterSetDigest,
    /// Secret `C12-MP` credential preimage `e_rest` held in [`SecretWrapper`] (`4_096..=131_072` B).
    pub credential_e_rest: SecretWrapper,
}

/// Decoded `C12-MP` transfer-reissue witness material view (`SecretMaterialKind::ProtocolWitness`, `MemoryOnly`).
#[derive(Clone, Debug)]
pub struct C12MpTransferWitnessMaterialView {
    /// Non-zero `bytes64` [`ParameterSetDigest`] bound into the witness frame header.
    pub parameter_set_digest: ParameterSetDigest,
    /// Secret `C12-MP` credential preimage `e_rest` held in [`SecretWrapper`] (`4_096..=131_072` B).
    pub credential_e_rest: SecretWrapper,
    /// Secret `C12-MP` coset perturbation `r` held in [`SecretWrapper`] (`256..=4_096` B).
    pub coset_perturbation_r: SecretWrapper,
}

/// Decoded `BonehBoyen` mint-issuance witness material view (`SecretMaterialKind::ProtocolWitness`, `MemoryOnly`).
#[derive(Clone, Debug)]
pub struct BonehBoyenMintWitnessMaterialView {
    /// Non-zero `bytes64` [`ParameterSetDigest`] bound into the witness frame header.
    pub parameter_set_digest: ParameterSetDigest,
    /// Secret `32`-byte Boneh-Boyen master scalar `alpha` held in [`SecretWrapper`].
    pub master_scalar_alpha: SecretWrapper,
    /// Secret `32`-byte Boneh-Boyen issuance scalar `r` held in [`SecretWrapper`].
    pub issuance_scalar_r: SecretWrapper,
}

/// Decoded `BonehBoyen` transfer-reissue witness material view (`SecretMaterialKind::ProtocolWitness`, `MemoryOnly`).
#[derive(Clone, Debug)]
pub struct BonehBoyenTransferWitnessMaterialView {
    /// Non-zero `bytes64` [`ParameterSetDigest`] bound into the witness frame header.
    pub parameter_set_digest: ParameterSetDigest,
    /// Secret `32`-byte Boneh-Boyen rerandomization scalar `s` held in [`SecretWrapper`].
    pub rerandomization_scalar_s: SecretWrapper,
}

/// Decoded `Alternative D` dual mint-issuance witness material view (`SecretMaterialKind::ProtocolWitness`, `MemoryOnly`).
#[derive(Clone, Debug)]
pub struct AlternativeDMintWitnessMaterialView {
    /// Non-zero `bytes64` [`ParameterSetDigest`] bound into the witness frame header.
    pub parameter_set_digest: ParameterSetDigest,
    /// Secret `C12-MP` credential preimage `e_rest` held in [`SecretWrapper`] (`4_096..=131_072` B).
    pub credential_e_rest: SecretWrapper,
    /// Secret `32`-byte Boneh-Boyen master scalar `alpha` held in [`SecretWrapper`].
    pub master_scalar_alpha: SecretWrapper,
    /// Secret `32`-byte Boneh-Boyen issuance scalar `r` held in [`SecretWrapper`].
    pub issuance_scalar_r: SecretWrapper,
}

/// Decoded `Alternative D` dual transfer-reissue witness material view (`SecretMaterialKind::ProtocolWitness`, `MemoryOnly`).
#[derive(Clone, Debug)]
pub struct AlternativeDTransferWitnessMaterialView {
    /// Non-zero `bytes64` [`ParameterSetDigest`] bound into the witness frame header.
    pub parameter_set_digest: ParameterSetDigest,
    /// Secret `C12-MP` credential preimage `e_rest` held in [`SecretWrapper`] (`4_096..=131_072` B).
    pub credential_e_rest: SecretWrapper,
    /// Secret `C12-MP` coset perturbation `r` held in [`SecretWrapper`] (`256..=4_096` B).
    pub coset_perturbation_r: SecretWrapper,
    /// Secret `32`-byte Boneh-Boyen rerandomization scalar `s` held in [`SecretWrapper`].
    pub rerandomization_scalar_s: SecretWrapper,
}

/// Closed decoded typed view for [`ReissueWitnessProduct`].
#[derive(Clone, Debug)]
pub enum ReissueWitnessView {
    /// Asset-scoped `C12-MP` Category 5 mint witness ([`ReissueWitnessFormDescriptor::C12MpCat5AssetMint`]).
    C12MpCat5AssetMint(C12MpMintWitnessMaterialView),
    /// Asset-scoped `C12-MP` Category 5 transfer witness ([`ReissueWitnessFormDescriptor::C12MpCat5AssetTransfer`]).
    C12MpCat5AssetTransfer(C12MpTransferWitnessMaterialView),
    /// Asset-scoped `C12-MP` Category 3 mint witness ([`ReissueWitnessFormDescriptor::C12MpCat3AssetMint`]).
    C12MpCat3AssetMint(C12MpMintWitnessMaterialView),
    /// Asset-scoped `C12-MP` Category 3 transfer witness ([`ReissueWitnessFormDescriptor::C12MpCat3AssetTransfer`]).
    C12MpCat3AssetTransfer(C12MpTransferWitnessMaterialView),
    /// Asset-scoped `BLS12-381` `BonehBoyen` mint witness ([`ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetMint`]).
    BonehBoyenBls12_381AssetMint(BonehBoyenMintWitnessMaterialView),
    /// Asset-scoped `BLS12-381` `BonehBoyen` transfer witness ([`ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetTransfer`]).
    BonehBoyenBls12_381AssetTransfer(BonehBoyenTransferWitnessMaterialView),
    /// Entitlement-scoped `BLS12-381` `BonehBoyen` mint witness ([`ReissueWitnessFormDescriptor::BonehBoyenBls12_381EntitlementMint`]).
    BonehBoyenBls12_381EntitlementMint(BonehBoyenMintWitnessMaterialView),
    /// Entitlement-scoped `BLS12-381` `BonehBoyen` transfer witness ([`ReissueWitnessFormDescriptor::BonehBoyenBls12_381EntitlementTransfer`]).
    BonehBoyenBls12_381EntitlementTransfer(BonehBoyenTransferWitnessMaterialView),
    /// Asset-scoped `BN254` `BonehBoyen` mint witness ([`ReissueWitnessFormDescriptor::BonehBoyenBn254AssetMint`]).
    BonehBoyenBn254AssetMint(BonehBoyenMintWitnessMaterialView),
    /// Asset-scoped `BN254` `BonehBoyen` transfer witness ([`ReissueWitnessFormDescriptor::BonehBoyenBn254AssetTransfer`]).
    BonehBoyenBn254AssetTransfer(BonehBoyenTransferWitnessMaterialView),
    /// Entitlement-scoped `BN254` `BonehBoyen` mint witness ([`ReissueWitnessFormDescriptor::BonehBoyenBn254EntitlementMint`]).
    BonehBoyenBn254EntitlementMint(BonehBoyenMintWitnessMaterialView),
    /// Entitlement-scoped `BN254` `BonehBoyen` transfer witness ([`ReissueWitnessFormDescriptor::BonehBoyenBn254EntitlementTransfer`]).
    BonehBoyenBn254EntitlementTransfer(BonehBoyenTransferWitnessMaterialView),
    /// Entitlement-scoped `Alternative D` dual mint witness ([`ReissueWitnessFormDescriptor::AlternativeDDualEntitlementMint`]).
    AlternativeDDualEntitlementMint(AlternativeDMintWitnessMaterialView),
    /// Entitlement-scoped `Alternative D` dual transfer witness ([`ReissueWitnessFormDescriptor::AlternativeDDualEntitlementTransfer`]).
    AlternativeDDualEntitlementTransfer(AlternativeDTransferWitnessMaterialView),
}

/// Form-encoder input parameters for [`ReissueWitnessProduct::try_new`].
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct ReissueWitnessProductConstructorParams {
    /// Expected closed [`ReissueWitnessFormDescriptor`].
    pub form_descriptor: ReissueWitnessFormDescriptor,
    /// Secret-wrapped witness material view matching `form_descriptor`.
    pub view: ReissueWitnessView,
}

/// Receipt-decoder conformance parameters for [`ReissueWitnessProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ReissueWitnessProductReceiptParams {
    /// Accepted [`ReissueWitnessFormDescriptor`] checked before non-consuming wrapper inspection and wire decoding.
    pub accepted_form: ReissueWitnessFormDescriptor,
}

/// Two-arm form-encoder return type for [`ReissueWitnessProduct::try_new`].
pub type ReissueWitnessProductTryNewReturn = Result<ReissueWitnessProduct, CredentialFormsError>;
/// Two-arm receipt-decoder return type for [`ReissueWitnessProduct::decode_receipt`].
pub type ReissueWitnessProductDecodeReceiptReturn =
    Result<ReissueWitnessView, CredentialFormsError>;
/// Two-arm scope-gating grant-admission return type for [`ReissueWitnessProduct::admit_holder_assisted_grant`].
pub type ReissueWitnessGrantAdmissionReturn =
    Result<ReissueWitnessFormDescriptor, CredentialFormsError>;
/// Two-arm consuming commit return type for [`ReissueWitnessProduct::commit`].
pub type ReissueWitnessCommitReturn = Result<SingleUseCommitReceipt, ReissueWitnessCommitError>;

/// Move-only `!Clone` single-use memory-only mint/transfer witness boundary product (`SecretMaterialKind::ProtocolWitness`, `MemoryOnly`).
///
/// # Examples
///
/// ```
/// // Covers: CD-08@v2, CR-07@v2, CR-08@v2, BRANCH-REISSUE-WITNESS-ENCODE-VALID@v2, BRANCH-REISSUE-WITNESS-EXPOSE-FOR-CUSTODY-REFUSED-MEMORY-ONLY, BRANCH-REISSUE-WITNESS-GRANT-REFUSED-ENTITLEMENT-SCOPE@v2
/// // Contract: entitlement-scoped ReissueWitnessProduct refuses persistent custody exposure and holder-assisted grant admission without consuming self.
/// // Arrange: BonehBoyenTransferWitnessMaterialView under BonehBoyenBn254EntitlementTransfer.
/// // Act: invoke expose_for_custody and admit_holder_assisted_grant by shared reference.
/// // Assert: expose_for_custody fails with MemoryOnlySecretPersistenceRefused and admit_holder_assisted_grant fails with HolderAssistedGrantRefusedForScope.
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretMaterialKind, SecretWrapper, SecretWrapperConstructorParams,
///     SecretWrapperError,
/// };
/// use boundary_wrappers::single_use_wrapper::{SingleUseScope, SingleUseWrapperError};
/// use protocol_products::credential_forms::{
///     BonehBoyenTransferWitnessMaterialView, CredentialFormsError, PAIRING_SCALAR_BYTES,
///     ReissueWitnessFormDescriptor, ReissueWitnessProduct,
///     ReissueWitnessProductConstructorParams, ReissueWitnessView,
/// };
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, ParameterSetDigest, ParameterSetDigestConstructorParams,
///     ParameterSetDigestFormDescriptor, ParameterSetDigestView,
/// };
///
/// // Arrange
/// let digest = ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
///     form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
///     view: ParameterSetDigestView { bytes: [0x55_u8; BYTES64_IDENTIFIER_BYTES] },
/// })?;
/// let scalar_s = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::ProtocolWitness {
///         declared_byte_length: PAIRING_SCALAR_BYTES,
///     },
///     secret_bytes: vec![0xEB_u8; PAIRING_SCALAR_BYTES],
/// })?;
/// let witness = ReissueWitnessProduct::try_new(ReissueWitnessProductConstructorParams {
///     form_descriptor: ReissueWitnessFormDescriptor::BonehBoyenBn254EntitlementTransfer,
///     view: ReissueWitnessView::BonehBoyenBn254EntitlementTransfer(
///         BonehBoyenTransferWitnessMaterialView {
///             parameter_set_digest: digest,
///             rerandomization_scalar_s: scalar_s,
///         },
///     ),
/// })?;
///
/// // Act
/// let custody_refusal = witness.expose_for_custody();
/// let grant_refusal = witness.admit_holder_assisted_grant();
///
/// // Assert
/// assert_eq!(
///     custody_refusal,
///     Err(CredentialFormsError::SingleUseWrapper(
///         SingleUseWrapperError::SecretWrapper(
///             SecretWrapperError::MemoryOnlySecretPersistenceRefused {
///                 material_kind: SecretMaterialKind::ProtocolWitness,
///             }
///         )
///     ))
/// );
/// assert_eq!(
///     grant_refusal,
///     Err(CredentialFormsError::SingleUseWrapper(
///         SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
///             scope: SingleUseScope::EntitlementScope,
///         }
///     ))
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct ReissueWitnessProduct {
    pub(super) form_descriptor: ReissueWitnessFormDescriptor,
    pub(super) encoding: SingleUseWrapper,
}

/// Move-only pre-effect commit refusal pairing a secret-free [`CredentialFormsError`] reason with the intact unconsumed [`ReissueWitnessProduct`] (privately boxed to bound `ReissueWitnessCommitReturn`'s stack size).
pub struct ReissueWitnessCommitError {
    pub(super) reason: CredentialFormsError,
    pub(super) unconsumed: Box<ReissueWitnessProduct>,
}

/// Uniquely owned thread-safe secret-free error surface for [`super`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CredentialFormsError {
    /// Underlying canonical frame or `EvmAbiCodec` refusal.
    CanonicalCodec(CanonicalCodecError),
    /// Underlying [`SecretWrapper`] bound or custody refusal.
    SecretWrapper(SecretWrapperError),
    /// Underlying [`SingleUseWrapper`] scope, receipt-form, or custody refusal.
    SingleUseWrapper(SingleUseWrapperError),
    /// Underlying [`crate::deployment_identity::ParameterSetDigest`] refusal.
    DeploymentIdentity(DeploymentIdentityError),
    /// Product encoding buffer was empty and lacked the leading `1`-byte [`super::interface::CredentialFormsEncodingVersion`] tag.
    EmptyProductEncoding,
    /// Leading `1`-byte product encoding-version wire byte was unrecognized or unsupported (`XA-01@v2`).
    UnsupportedEncodingVersion {
        /// Unrecognized `u8` encoding-version wire byte.
        wire_code: u8,
    },
    /// Boundary text matched no closed variant in `domain`.
    UnknownIdentifierName {
        /// Closed identifier or form-descriptor domain that rejected `unrecognized_name`.
        domain: CredentialFormsDomain,
        /// Unrecognized boundary spelling.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code matched no closed variant in `domain`.
    UnknownWireCode {
        /// Closed identifier or form-descriptor domain that rejected `wire_code`.
        domain: CredentialFormsDomain,
        /// Unrecognized `u8` wire code.
        wire_code: u8,
    },
    /// [`boundary_wrappers::single_use_wrapper::SingleUseScope::Unscoped`] was supplied where an explicit [`IdentityScope`] is required (`CD-08@v2`).
    UnscopedSingleUseScopeNotAdmitted,
    /// `(capability_choice, identity_scope)` has no admitted [`CredentialForm`] (`CD-08@v2`, `CR-08@v2`).
    UnsupportedCapabilityScopeCombination {
        /// Requested algebraic capability choice.
        capability_choice: AlgebraicCapabilityChoice,
        /// Requested identity scope.
        identity_scope: IdentityScope,
    },
    /// Caller-supplied keyed-digest `context` exceeded [`super::interface::MAX_CREDENTIAL_FORMS_DIGEST_CONTEXT_BYTES`].
    DigestContextExceedsMaximum {
        /// Actual `context` byte length supplied.
        actual_bytes: usize,
        /// Maximum permitted `context` byte length (`32_768`).
        max_bytes: usize,
    },
    /// Checked `u32::try_from` or `usize::checked_add` transcript or chunk framing overflowed.
    DigestTranscriptLengthOverflow {
        /// Public caller `context` byte length.
        context_bytes: usize,
        /// Canonical product `encoding` byte length.
        encoding_bytes: usize,
    },
    /// Parameter-set form descriptor disagreed with the view or accepted receipt form.
    ParameterSetFormMismatch {
        /// Expected parameter-set form descriptor.
        expected_form: ParameterSetFormDescriptor,
        /// Actual parameter-set form descriptor encountered.
        actual_form: ParameterSetFormDescriptor,
    },
    /// Issuance-secret form descriptor disagreed with the view or accepted receipt form.
    IssuanceSecretFormMismatch {
        /// Expected issuance-secret form descriptor.
        expected_form: IssuanceSecretFormDescriptor,
        /// Actual issuance-secret form descriptor encountered.
        actual_form: IssuanceSecretFormDescriptor,
    },
    /// Credential product form descriptor disagreed with the view or accepted receipt form.
    CredentialProductFormMismatch {
        /// Expected credential product form descriptor.
        expected_form: CredentialProductFormDescriptor,
        /// Actual credential product form descriptor encountered.
        actual_form: CredentialProductFormDescriptor,
    },
    /// Reissue-witness form descriptor disagreed with the view or accepted receipt form.
    ReissueWitnessFormMismatch {
        /// Expected reissue-witness form descriptor.
        expected_form: ReissueWitnessFormDescriptor,
        /// Actual reissue-witness form descriptor encountered.
        actual_form: ReissueWitnessFormDescriptor,
    },
    /// Decoded wire header [`CredentialForm`] disagreed with the accepted form descriptor.
    CredentialFormMismatch {
        /// Expected [`CredentialForm`] projected by the accepted form descriptor.
        expected_form: CredentialForm,
        /// Actual [`CredentialForm`] decoded from the wire header.
        actual_form: CredentialForm,
    },
    /// Decoded wire header [`IdentityScope`] disagreed with the accepted form descriptor.
    IdentityScopeMismatch {
        /// Expected [`IdentityScope`] projected by the accepted form descriptor.
        expected_scope: IdentityScope,
        /// Actual [`IdentityScope`] decoded from the wire header.
        actual_scope: IdentityScope,
    },
    /// Decoded wire header [`WitnessOrigin`] disagreed with the accepted witness form descriptor.
    WitnessOriginMismatch {
        /// Expected [`WitnessOrigin`] projected by the accepted witness form descriptor.
        expected_origin: WitnessOrigin,
        /// Actual [`WitnessOrigin`] decoded from the wire header.
        actual_origin: WitnessOrigin,
    },
    /// At least one public parameter-set slice or group element was all-zero.
    ZeroParameterSetComponent,
    /// A `64`-byte `EIP-2537` `BLS12-381` coordinate word had non-zero leading bytes in `word[0..16]` (`XA-01`).
    NonCanonicalEip2537CoordinatePadding,
    /// An issuance-secret `SecretWrapper` carried a `SecretMaterialKind` other than `SecretMaterialKind::IssuanceSecret` (`CR-07`).
    IssuanceSecretMaterialMismatch {
        /// Expected material kind (`SecretMaterialKind::IssuanceSecret`).
        expected_kind: SecretMaterialKind,
        /// Actual material kind encountered.
        actual_kind: SecretMaterialKind,
    },
    /// An issuance-secret component violated its declared byte-length bounds.
    IssuanceSecretByteLengthOutOfBounds {
        /// Inclusive minimum permitted byte length.
        min_bytes: usize,
        /// Inclusive maximum permitted byte length.
        max_bytes: usize,
        /// Actual declared byte length encountered.
        actual_bytes: usize,
    },
    /// An issuance-secret trapdoor or master scalar was all-zero (`CR-08`).
    ZeroIssuanceSecretComponent,
    /// A credential `SecretWrapper` carried a `SecretMaterialKind` other than `SecretMaterialKind::DecryptedCredential` (`CR-07`).
    CredentialMaterialMismatch {
        /// Expected material kind (`SecretMaterialKind::DecryptedCredential`).
        expected_kind: SecretMaterialKind,
        /// Actual material kind encountered.
        actual_kind: SecretMaterialKind,
    },
    /// A credential component violated its declared byte-length bounds.
    CredentialByteLengthOutOfBounds {
        /// Inclusive minimum permitted byte length.
        min_bytes: usize,
        /// Inclusive maximum permitted byte length.
        max_bytes: usize,
        /// Actual declared byte length encountered.
        actual_bytes: usize,
    },
    /// A credential preimage or curve point was all-zero (`CR-08`).
    ZeroCredentialComponent,
    /// A witness `SecretWrapper` carried a `SecretMaterialKind` other than `SecretMaterialKind::ProtocolWitness` (`CR-07`).
    ReissueWitnessMaterialMismatch {
        /// Expected material kind (`SecretMaterialKind::ProtocolWitness`).
        expected_kind: SecretMaterialKind,
        /// Actual material kind encountered.
        actual_kind: SecretMaterialKind,
    },
    /// A witness component violated its declared byte-length bounds.
    ReissueWitnessByteLengthOutOfBounds {
        /// Inclusive minimum permitted byte length.
        min_bytes: usize,
        /// Inclusive maximum permitted byte length.
        max_bytes: usize,
        /// Actual declared byte length encountered.
        actual_bytes: usize,
    },
    /// A mint or transfer witness component was all-zero (`CR-08`).
    ZeroReissueWitnessComponent,
}

/// Closed identifier naming every valid round-trip and malformed-refusal conformance check across [`super`]'s five boundary products.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CredentialFormsConformanceCheck {
    /// Valid [`ParameterSetProduct`] decode round-trip and deterministic re-encoding check.
    ParameterSetValidRoundTrip,
    /// Malformed [`ParameterSetProduct`] receipt-decoder refusal check.
    ParameterSetMalformedRefusal,
    /// Valid [`IssuanceSecretProduct`] custody-class, decode round-trip, and deterministic re-encoding check.
    IssuanceSecretValidRoundTrip,
    /// Malformed [`IssuanceSecretProduct`] receipt-decoder refusal check.
    IssuanceSecretMalformedRefusal,
    /// Valid [`CredentialProduct`] memory-only custody-refusal, decode round-trip, and deterministic re-encoding check.
    CredentialValidRoundTrip,
    /// Malformed [`CredentialProduct`] receipt-decoder refusal check.
    CredentialMalformedRefusal,
    /// Valid [`SingleUseCredentialProduct`] memory-only custody-refusal, `CD-08` grant-scope, decode round-trip, and deterministic re-encoding check.
    SingleUseCredentialValidRoundTrip,
    /// Malformed [`SingleUseCredentialProduct`] receipt-decoder refusal check.
    SingleUseCredentialMalformedRefusal,
    /// Valid [`ReissueWitnessProduct`] memory-only custody-refusal, `CD-08` grant-scope, decode round-trip, and deterministic re-encoding check.
    ReissueWitnessValidRoundTrip,
    /// Malformed [`ReissueWitnessProduct`] receipt-decoder refusal check.
    ReissueWitnessMalformedRefusal,
}

/// Closed boundary-product sample carried by move inside a [`CredentialFormsRegressionCase`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, PartialEq, Eq)]
pub enum CredentialFormsProductSample {
    /// Owned [`ParameterSetProduct`] fixture.
    ParameterSet(ParameterSetProduct),
    /// Move-only [`IssuanceSecretProduct`] fixture.
    IssuanceSecret(IssuanceSecretProduct),
    /// Owned [`CredentialProduct`] fixture.
    Credential(CredentialProduct),
    /// Move-only [`SingleUseCredentialProduct`] fixture.
    SingleUseCredential(SingleUseCredentialProduct),
    /// Move-only [`ReissueWitnessProduct`] fixture.
    ReissueWitness(ReissueWitnessProduct),
}

/// Persisted product-form regression fixture replayed ahead of seeded `proptest` generation in [`super::run_credential_forms_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, PartialEq, Eq)]
pub struct CredentialFormsRegressionCase {
    /// Target [`CredentialFormsConformanceCheck`] governing expected round-trip vs refusal behavior.
    pub check: CredentialFormsConformanceCheck,
    /// Product wrapper instance replayed by move against `check`.
    pub sample: CredentialFormsProductSample,
}

/// Stateless collaborator dependencies slot for [`super::run_credential_forms_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CredentialFormsConformanceDeps;

/// Seed and sample-count control parameters for [`super::run_credential_forms_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CredentialFormsConformanceParams {
    /// Number of seeded `proptest` cases executed per closed form-descriptor strategy.
    pub proptest_cases: u32,
    /// Deterministic `32`-byte ChaCha seed driving `proptest` generation.
    pub seed: [u8; 32],
}

/// Persisted regression-replay payload for [`super::run_credential_forms_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, PartialEq, Eq)]
pub struct CredentialFormsConformancePayload {
    /// In-package persisted regression fixtures replayed before `proptest` generation.
    pub regression_cases: Vec<CredentialFormsRegressionCase>,
}

/// Success return value of [`super::run_credential_forms_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CredentialFormsConformanceSuccessReturn {
    /// Total number of persisted regressions, boundary fixtures, and `proptest` samples verified.
    pub cases_verified: usize,
}

/// Typed conformance violation returned by [`super::run_credential_forms_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, PartialEq, Eq)]
pub enum CredentialFormsConformanceError {
    /// A valid-form sample failed `decode_receipt` or `try_new` re-encoding.
    ValidSampleDecodeFailed {
        /// Violated [`CredentialFormsConformanceCheck`].
        check: CredentialFormsConformanceCheck,
        /// Shrunk or replayed failing regression fixture.
        minimized_regression: Box<CredentialFormsRegressionCase>,
        /// Underlying [`CredentialFormsError`] returned by `decode_receipt` or `try_new`.
        error: CredentialFormsError,
    },
    /// Re-encoding the decoded typed view produced different canonical bytes.
    NonDeterministicReencode {
        /// Violated [`CredentialFormsConformanceCheck`].
        check: CredentialFormsConformanceCheck,
        /// Shrunk or replayed failing regression fixture.
        minimized_regression: Box<CredentialFormsRegressionCase>,
        /// Original encoded byte length.
        first_byte_length: usize,
        /// Re-encoded byte length.
        second_byte_length: usize,
    },
    /// A secret or single-use product violated its `CR-07` custody-class persistence invariant (`expose_for_custody`).
    CustodyClassViolation {
        /// Violated [`CredentialFormsConformanceCheck`].
        check: CredentialFormsConformanceCheck,
        /// Shrunk or replayed failing regression fixture.
        minimized_regression: Box<CredentialFormsRegressionCase>,
    },
    /// A single-use credential or witness product violated its `CD-08` holder-assisted grant scope invariant (`admit_holder_assisted_grant`).
    GrantScopeViolation {
        /// Violated [`CredentialFormsConformanceCheck`].
        check: CredentialFormsConformanceCheck,
        /// Shrunk or replayed failing regression fixture.
        minimized_regression: Box<CredentialFormsRegressionCase>,
    },
    /// A malformed-encoding sample unexpectedly succeeded under `decode_receipt` (or mismatched check vs sample variant).
    MalformedSampleAccepted {
        /// Violated [`CredentialFormsConformanceCheck`].
        check: CredentialFormsConformanceCheck,
        /// Shrunk or replayed failing regression fixture.
        minimized_regression: Box<CredentialFormsRegressionCase>,
    },
}

/// Two-arm return type for [`super::run_credential_forms_conformance`].
#[cfg(any(test, feature = "test-support"))]
pub type CredentialFormsConformanceReturn =
    Result<CredentialFormsConformanceSuccessReturn, CredentialFormsConformanceError>;

/// Four-slot standalone function type for [`super::run_credential_forms_conformance`].
#[cfg(any(test, feature = "test-support"))]
pub type CredentialFormsConformanceFn = fn(
    &CredentialFormsConformanceDeps,
    CredentialFormsConformanceParams,
    CredentialFormsConformancePayload,
) -> CredentialFormsConformanceReturn;
