//! Boundary evidence and verdict typed views, product wrappers, constructor/receipt/digest parameter structs, and return aliases for [`super`].

use boundary_wrappers::secret_wrapper::{KeyedDigest, SecretWrapper};
use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, UpstreamAttestationPresence,
};
use protocol_products::deployment_identity::PrincipalId;
use protocol_products::intent_and_voucher_forms::ClaimProofClassIdentifier;
use protocol_products::key_commitment::SignatureSchemeId;
use protocol_products::merkle_commitment::CtMerkle512Root;

use super::interface::{
    OAuthProviderScope, PublisherProofEvidenceFormDescriptor, PublisherProofPurpose,
    PublisherProofVerdictFormDescriptor, SigstoreTransparencyPolicy,
};
use super::interface_error::PublisherProofDeclarationError;

/// Decoded typed view for a `SigstoreProvenance` evidence boundary product (`PC-01`, `PC-03`).
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct SigstoreProvenanceEvidenceView {
    /// Explicit publishing or escrow claim verification purpose.
    pub purpose: PublisherProofPurpose,
    /// Required Fulcio and Rekor transparency verification policy.
    pub transparency_policy: SigstoreTransparencyPolicy,
    /// Claimant principal identifier (`EvmBytes20` or `ProtocolBytes64`).
    pub claimant_principal: PrincipalId,
    /// Canonical lowercase package namespace (`[a-z0-9._-]`, `1..=64` bytes).
    pub package_namespace: String,
    /// Canonical printable non-whitespace ASCII package name (`1..=214` bytes).
    pub package_name: String,
    /// `CT-MERKLE-512-4K-V1` commitment root for the target version range.
    pub target_version_range_digest: CtMerkle512Root,
    /// Must be [`UpstreamAttestationPresence::SignedSourceStatement`] for provenance evidence.
    pub upstream_attestation_presence: UpstreamAttestationPresence,
    /// Admitted Sigstore signature scheme (`EcdsaP256`, `EcdsaP384`, `Ed25519`, or `MlDsa87`).
    pub sigstore_signature_scheme: SignatureSchemeId,
    /// Raw Sigstore bundle payload bounded to `1..=65_536` bytes.
    pub sigstore_bundle_bytes: Vec<u8>,
    /// Canonical `https://` repository URI bounded to `9..=512` bytes.
    pub repository_uri: String,
    /// Ephemeral GitHub OAuth token in `MemoryOnly` `VerificationSecret` custody (`1..=4_096` bytes).
    pub github_oauth_token: SecretWrapper,
    /// Non-zero Unix presentation timestamp in seconds.
    pub presented_at_unix_seconds: u64,
}

/// Decoded typed view for an `NpmMaintainerOauth` evidence boundary product (`PC-02`, `PC-03`).
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct MaintainerOauthEvidenceView {
    /// Explicit publishing or escrow claim verification purpose.
    pub purpose: PublisherProofPurpose,
    /// Claimant principal identifier (`EvmBytes20` or `ProtocolBytes64`).
    pub claimant_principal: PrincipalId,
    /// Canonical lowercase package namespace (`[a-z0-9._-]`, `1..=64` bytes).
    pub package_namespace: String,
    /// Canonical printable non-whitespace ASCII package name (`1..=214` bytes).
    pub package_name: String,
    /// `CT-MERKLE-512-4K-V1` commitment root for the target version range.
    pub target_version_range_digest: CtMerkle512Root,
    /// Upstream attestation presence admitting either `RecordedAbsence` or `SignedSourceStatement` (`PC-02`).
    pub upstream_attestation_presence: UpstreamAttestationPresence,
    /// Must be [`OAuthProviderScope::NpmMaintainerListing`].
    pub oauth_provider_scope: OAuthProviderScope,
    /// Ephemeral npm maintainer OAuth token in `MemoryOnly` `VerificationSecret` custody (`1..=4_096` bytes).
    pub maintainer_oauth_token: SecretWrapper,
    /// Non-zero Unix presentation timestamp in seconds.
    pub presented_at_unix_seconds: u64,
}

/// Closed typed view enumerating every decoded [`PublisherProofEvidenceProduct`] payload.
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum PublisherProofEvidenceView {
    /// Sigstore provenance plus GitHub repository-control evidence view.
    SigstoreProvenance(SigstoreProvenanceEvidenceView),
    /// Ephemeral npm maintainer OAuth fallback evidence view.
    MaintainerOauth(MaintainerOauthEvidenceView),
}

/// Form-encoder constructor parameters for [`PublisherProofEvidenceProduct::try_new`].
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct PublisherProofEvidenceConstructorParams {
    /// Declared closed evidence form descriptor expected to match `view.form_descriptor()`.
    pub form_descriptor: PublisherProofEvidenceFormDescriptor,
    /// Typed evidence view to validate and canonically serialize into `MemoryOnly` secret custody.
    pub view: PublisherProofEvidenceView,
}

/// Receipt-decoder conformance parameters for [`PublisherProofEvidenceProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PublisherProofEvidenceReceiptParams {
    /// Accepted evidence form descriptor required to match the product and its canonical frame header.
    pub accepted_form: PublisherProofEvidenceFormDescriptor,
}

/// Keyed-digest parameters for [`PublisherProofEvidenceProduct::keyed_digest`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PublisherProofEvidenceKeyedDigestParams<'a> {
    /// `KMAC256` PRF key slice delegated to [`SecretWrapper::keyed_digest`].
    pub digest_key: &'a [u8],
    /// Public caller context slice bounded to `0..=MAX_PRODUCT_DIGEST_CONTEXT_BYTES`.
    pub context: &'a [u8],
}

/// Two-arm form-encoder return type for [`PublisherProofEvidenceProduct::try_new`].
pub type PublisherProofEvidenceTryNewReturn =
    Result<PublisherProofEvidenceProduct, PublisherProofDeclarationError>;

/// Two-arm receipt-decoder return type for [`PublisherProofEvidenceProduct::decode_receipt`].
pub type PublisherProofEvidenceDecodeReceiptReturn =
    Result<PublisherProofEvidenceView, PublisherProofDeclarationError>;

/// Two-arm `64`-byte `KMAC256` keyed-digest return type for evidence and verdict boundary products.
pub type PublisherProofKeyedDigestReturn = Result<KeyedDigest, PublisherProofDeclarationError>;

/// Owned secret-wrapped evidence boundary product holding a private `MemoryOnly` [`SecretWrapper`] canonical encoding (`PC-01`, `PC-02`, `PC-03`).
///
/// # Examples
///
/// ```
/// // Covers: PC-01, PC-03, BRANCH-EVIDENCE-ENCODE-PROVENANCE-ADMITTED, BRANCH-EVIDENCE-DECODE-SUCCESS, BRANCH-EVIDENCE-DEBUG-AND-DISPLAY-DESCRIPTOR-ONLY
/// // Contract: PublisherProofEvidenceProduct encodes Sigstore provenance evidence into MemoryOnly secret custody, decodes identically via decode_receipt, and renders only form_descriptor in Debug/Display.
/// // Arrange: valid SigstoreProvenanceEvidenceView carrying an ASCII sentinel OAuth token.
/// // Act: construct PublisherProofEvidenceProduct::try_new, format with Debug and Display, and decode with decode_receipt.
/// // Assert: form_descriptor matches, Debug/Display omit the sentinel token, and decode_receipt returns the original fields.
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use protocol_products::compatibility_suite::UpstreamAttestationPresence;
/// use protocol_products::deployment_identity::{
///     EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
///     PrincipalIdFormDescriptor, PrincipalIdView,
/// };
/// use protocol_products::key_commitment::SignatureSchemeId;
/// use protocol_products::merkle_commitment::{
///     CtMerkle512Root, CtMerkle512RootConstructorParams, MERKLE_ROOT_BYTE_LENGTH,
/// };
/// use publisher_proof_port::declaration::{
///     PublisherProofDeclarationError, PublisherProofEvidenceConstructorParams,
///     PublisherProofEvidenceFormDescriptor, PublisherProofEvidenceProduct,
///     PublisherProofEvidenceReceiptParams, PublisherProofEvidenceView, PublisherProofPurpose,
///     SigstoreProvenanceEvidenceView, SigstoreTransparencyPolicy,
/// };
///
/// // Arrange
/// let principal = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///         bytes: [0x22_u8; EVM_PRINCIPAL_ID_BYTES],
///     }),
/// })
/// .map_err(PublisherProofDeclarationError::DeploymentIdentity)?;
/// let range_digest = CtMerkle512Root::try_new(CtMerkle512RootConstructorParams {
///     bytes: [0x33_u8; MERKLE_ROOT_BYTE_LENGTH],
/// })
/// .map_err(PublisherProofDeclarationError::MerkleCommitment)?;
/// let token = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::VerificationSecret {
///         declared_byte_length: 20,
///     },
///     secret_bytes: b"SECRET_GH_TOKEN_0001".to_vec(),
/// })
/// .map_err(PublisherProofDeclarationError::SecretWrapper)?;
/// let form = PublisherProofEvidenceFormDescriptor::SigstoreProvenance {
///     purpose: PublisherProofPurpose::ExplicitPublishing,
///     principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///     transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
/// };
/// let view = PublisherProofEvidenceView::SigstoreProvenance(SigstoreProvenanceEvidenceView {
///     purpose: PublisherProofPurpose::ExplicitPublishing,
///     transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
///     claimant_principal: principal,
///     package_namespace: "npm".to_owned(),
///     package_name: "@scope/pkg".to_owned(),
///     target_version_range_digest: range_digest,
///     upstream_attestation_presence: UpstreamAttestationPresence::SignedSourceStatement,
///     sigstore_signature_scheme: SignatureSchemeId::EcdsaP256,
///     sigstore_bundle_bytes: vec![0xAB_u8; 32],
///     repository_uri: "https://github.com/org/repo".to_owned(),
///     github_oauth_token: token,
///     presented_at_unix_seconds: 1_700_000_000,
/// });
///
/// // Act
/// let product = PublisherProofEvidenceProduct::try_new(PublisherProofEvidenceConstructorParams {
///     form_descriptor: form,
///     view,
/// })?;
/// let debug_text = format!("{product:?}");
/// let display_text = format!("{product}");
/// let decoded = product.decode_receipt(PublisherProofEvidenceReceiptParams {
///     accepted_form: form,
/// })?;
///
/// // Assert
/// assert_eq!(product.form_descriptor(), form);
/// assert!(!debug_text.contains("SECRET_GH_TOKEN"));
/// assert!(!display_text.contains("SECRET_GH_TOKEN"));
/// assert_eq!(decoded.form_descriptor(), form);
/// # Ok::<(), PublisherProofDeclarationError>(())
/// ```
#[derive(Clone)]
pub struct PublisherProofEvidenceProduct {
    pub(super) form_descriptor: PublisherProofEvidenceFormDescriptor,
    pub(super) encoding: SecretWrapper,
}

/// Decoded non-secret typed view for a verified Sigstore provenance verdict (`PC-01`, `PC-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedProvenanceVerdictView {
    /// Explicit publishing or escrow claim verification purpose.
    pub purpose: PublisherProofPurpose,
    /// Verified Fulcio and Rekor transparency policy.
    pub transparency_policy: SigstoreTransparencyPolicy,
    /// Authority posture required to match `purpose.required_authority_posture()`.
    pub authority_posture: DeploymentAuthorityPosture,
    /// Proof class required to equal [`ClaimProofClassIdentifier::Provenance`].
    pub proof_class: ClaimProofClassIdentifier,
    /// Claimant principal identifier (`EvmBytes20` or `ProtocolBytes64`).
    pub claimant_principal: PrincipalId,
    /// Canonical lowercase package namespace (`[a-z0-9._-]`, `1..=64` bytes).
    pub package_namespace: String,
    /// Canonical printable non-whitespace ASCII package name (`1..=214` bytes).
    pub package_name: String,
    /// `CT-MERKLE-512-4K-V1` commitment root over the verified claim set.
    pub claim_set_root: CtMerkle512Root,
    /// Covered version count (`1` for `ExplicitPublishing`, `1..=MAX_COVERED_VERSION_COUNT` for `EscrowClaim`).
    pub covered_version_count: u32,
    /// Must be [`UpstreamAttestationPresence::SignedSourceStatement`].
    pub upstream_attestation_presence: UpstreamAttestationPresence,
    /// Verified canonical `https://` repository URI (`9..=512` bytes).
    pub verified_repository_uri: String,
    /// `CT-MERKLE-512-4K-V1` digest of the verified Sigstore bundle.
    pub sigstore_bundle_digest: CtMerkle512Root,
    /// Non-zero Unix verification timestamp in seconds.
    pub verified_at_unix_seconds: u64,
    /// Unix expiration timestamp satisfying `expires_at - verified_at` in `1..=86_400`.
    pub expires_at_unix_seconds: u64,
}

/// Decoded non-secret typed view for a verified maintainer OAuth verdict (`PC-02`, `PC-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedMaintainerOauthVerdictView {
    /// Explicit publishing or escrow claim verification purpose.
    pub purpose: PublisherProofPurpose,
    /// Authority posture required to match `purpose.required_authority_posture()`.
    pub authority_posture: DeploymentAuthorityPosture,
    /// Proof class required to equal [`ClaimProofClassIdentifier::MaintainerOauth`].
    pub proof_class: ClaimProofClassIdentifier,
    /// Claimant principal identifier (`EvmBytes20` or `ProtocolBytes64`).
    pub claimant_principal: PrincipalId,
    /// Canonical lowercase package namespace (`[a-z0-9._-]`, `1..=64` bytes).
    pub package_namespace: String,
    /// Canonical printable non-whitespace ASCII package name (`1..=214` bytes).
    pub package_name: String,
    /// `CT-MERKLE-512-4K-V1` commitment root over the verified claim set.
    pub claim_set_root: CtMerkle512Root,
    /// Covered version count (`1` for `ExplicitPublishing`, `1..=MAX_COVERED_VERSION_COUNT` for `EscrowClaim`).
    pub covered_version_count: u32,
    /// Upstream attestation presence admitting `RecordedAbsence` or `SignedSourceStatement` (`PC-02`).
    pub upstream_attestation_presence: UpstreamAttestationPresence,
    /// Non-secret `CT-MERKLE-512-4K-V1` digest of the ephemeral verification exchange.
    pub maintainer_verification_digest: CtMerkle512Root,
    /// Non-zero Unix verification timestamp in seconds.
    pub verified_at_unix_seconds: u64,
    /// Unix expiration timestamp satisfying `expires_at - verified_at` in `1..=86_400`.
    pub expires_at_unix_seconds: u64,
}

/// Closed non-secret typed view enumerating every decoded [`PublisherProofVerdictProduct`] payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublisherProofVerdictView {
    /// Verified Sigstore provenance verdict view.
    Provenance(VerifiedProvenanceVerdictView),
    /// Verified maintainer OAuth verdict view.
    MaintainerOauth(VerifiedMaintainerOauthVerdictView),
}

/// Form-encoder constructor parameters for [`PublisherProofVerdictProduct::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublisherProofVerdictConstructorParams {
    /// Declared closed verdict form descriptor expected to match `view.form_descriptor()`.
    pub form_descriptor: PublisherProofVerdictFormDescriptor,
    /// Non-secret verdict view to validate and canonically serialize.
    pub view: PublisherProofVerdictView,
}

/// Receipt-decoder conformance parameters for [`PublisherProofVerdictProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PublisherProofVerdictReceiptParams {
    /// Accepted verdict form descriptor required to match the product and its canonical frame header.
    pub accepted_form: PublisherProofVerdictFormDescriptor,
}

/// Two-arm form-encoder return type for [`PublisherProofVerdictProduct::try_new`].
pub type PublisherProofVerdictTryNewReturn =
    Result<PublisherProofVerdictProduct, PublisherProofDeclarationError>;

/// Two-arm receipt-decoder return type for [`PublisherProofVerdictProduct::decode_receipt`].
pub type PublisherProofVerdictDecodeReceiptReturn =
    Result<PublisherProofVerdictView, PublisherProofDeclarationError>;

/// Owned non-secret verdict boundary product carrying zero raw OAuth tokens or maintainer commitments (`PC-01`, `PC-02`, `PC-03`).
///
/// # Examples
///
/// ```
/// // Covers: PC-02, PC-03, BRANCH-VERDICT-ENCODE-MAINTAINER-OAUTH-ADMITTED, BRANCH-VERDICT-DECODE-SUCCESS
/// // Contract: PublisherProofVerdictProduct encodes non-secret MaintainerOauth verdicts with RecordedAbsence and round-trips identically through decode_receipt.
/// // Arrange: valid VerifiedMaintainerOauthVerdictView for EscrowClaim with RecordedAbsence and 3 covered versions.
/// // Act: construct PublisherProofVerdictProduct::try_new and decode via decode_receipt.
/// // Assert: form_descriptor matches and decoded view equals the original view.
/// use protocol_products::compatibility_suite::{
///     DeploymentAuthorityPosture, UpstreamAttestationPresence,
/// };
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, PrincipalId, PrincipalIdConstructorParams,
///     PrincipalIdFormDescriptor, PrincipalIdView, ProtocolBytes64PrincipalView,
/// };
/// use protocol_products::intent_and_voucher_forms::ClaimProofClassIdentifier;
/// use protocol_products::merkle_commitment::{
///     CtMerkle512Root, CtMerkle512RootConstructorParams, MERKLE_ROOT_BYTE_LENGTH,
/// };
/// use publisher_proof_port::declaration::{
///     PublisherProofDeclarationError, PublisherProofPurpose, PublisherProofVerdictConstructorParams,
///     PublisherProofVerdictFormDescriptor, PublisherProofVerdictProduct,
///     PublisherProofVerdictReceiptParams, PublisherProofVerdictView,
///     VerifiedMaintainerOauthVerdictView,
/// };
///
/// // Arrange
/// let principal = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
///     view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
///         bytes: [0x44_u8; BYTES64_IDENTIFIER_BYTES],
///     }),
/// })
/// .map_err(PublisherProofDeclarationError::DeploymentIdentity)?;
/// let claim_root = CtMerkle512Root::try_new(CtMerkle512RootConstructorParams {
///     bytes: [0x55_u8; MERKLE_ROOT_BYTE_LENGTH],
/// })
/// .map_err(PublisherProofDeclarationError::MerkleCommitment)?;
/// let digest = CtMerkle512Root::try_new(CtMerkle512RootConstructorParams {
///     bytes: [0x66_u8; MERKLE_ROOT_BYTE_LENGTH],
/// })
/// .map_err(PublisherProofDeclarationError::MerkleCommitment)?;
/// let form = PublisherProofVerdictFormDescriptor::MaintainerOauth {
///     purpose: PublisherProofPurpose::EscrowClaim,
///     principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
/// };
/// let view = PublisherProofVerdictView::MaintainerOauth(VerifiedMaintainerOauthVerdictView {
///     purpose: PublisherProofPurpose::EscrowClaim,
///     authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
///     proof_class: ClaimProofClassIdentifier::MaintainerOauth,
///     claimant_principal: principal,
///     package_namespace: "npm".to_owned(),
///     package_name: "example-pkg".to_owned(),
///     claim_set_root: claim_root,
///     covered_version_count: 3,
///     upstream_attestation_presence: UpstreamAttestationPresence::RecordedAbsence,
///     maintainer_verification_digest: digest,
///     verified_at_unix_seconds: 1_700_000_000,
///     expires_at_unix_seconds: 1_700_003_600,
/// });
///
/// // Act
/// let product = PublisherProofVerdictProduct::try_new(PublisherProofVerdictConstructorParams {
///     form_descriptor: form,
///     view: view.clone(),
/// })?;
/// let decoded = product.decode_receipt(PublisherProofVerdictReceiptParams {
///     accepted_form: form,
/// })?;
///
/// // Assert
/// assert_eq!(product.form_descriptor(), form);
/// assert_eq!(decoded, view);
/// # Ok::<(), PublisherProofDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PublisherProofVerdictProduct {
    pub(super) form_descriptor: PublisherProofVerdictFormDescriptor,
    pub(super) encoding: Vec<u8>,
}
