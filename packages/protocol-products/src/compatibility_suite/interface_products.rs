//! Auxiliary value objects, hash-card sub-views, typed compatibility-statement, release-set, and deployment hash-card views, boundary constructor/receipt/admission parameter structs, return aliases, and owned boundary product wrappers for [`super`].

use crate::credential_forms::{AlgebraicCapabilityChoice, CredentialForm, IdentityScope};
use crate::delivery_statements::{DeliveryStatementVersion, VerifierForm};
use crate::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, ParameterSetDigest,
};
use crate::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;
use crate::key_commitment::SignatureSchemeId;
use crate::merkle_commitment::{CommitmentSchemeId, MerkleRoot};
use crate::piece_geometry::CounterLayout;
use crate::swarm_locators::SwarmLocatorProduct;

use super::interface::{
    AES_CTR_64_IV_BYTES, AES_CTR_96_IV_BYTES, CompatibilityStatementFormDescriptor,
    DeploymentHashCardFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
    SuiteCanonicalCodecIdentifier, SuiteChainFormsIdentifier, SuiteEnvelopeConstructionIdentifier,
    SuiteHashToScalarIdentifier, SuiteKdfIdentifier, SuiteKemConstructionIdentifier,
    SuitePayloadCipherIdentifier, SuiteProofConstructionIdentifier,
    SuiteTargetGroupEncodingIdentifier,
};
use super::interface_error::CompatibilitySuiteError;
use super::interface_hash_card::{DeploymentHashCardProduct, DeploymentHashCardView};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum PayloadCipherIvRepr {
    AesCtr64([u8; AES_CTR_64_IV_BYTES]),
    AesCtr96([u8; AES_CTR_96_IV_BYTES]),
}

/// Borrowed constructor parameters for [`PayloadCipherIv::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PayloadCipherIvConstructorParams<'a> {
    /// Declared `AES-256-CTR` counter layout fixing the required `8`-byte or `12`-byte IV width.
    pub counter_layout: CounterLayout,
    /// Candidate non-zero initialization-vector bytes matching `counter_layout`.
    pub bytes: &'a [u8],
}

/// Two-arm return type for [`PayloadCipherIv::try_new`].
pub type PayloadCipherIvTryNewReturn = Result<PayloadCipherIv, CompatibilitySuiteError>;

/// Validated non-zero deployment payload-cipher initialization vector (`8` B under `64/64` or `12` B under `96/32`, `CR-06@v2`, `XA-01@v2`).
///
/// # Examples
///
/// ```
/// // Covers: CR-06@v2, XA-01@v2, BRANCH-CIPHER-IV-LENGTH-MISMATCH@v2, BRANCH-CIPHER-IV-ALL-ZERO-REFUSED@v2, BRANCH-CIPHER-IV-AND-AUXILIARY-VIEW-PROJECTIONS@v2
/// // Contract: PayloadCipherIv::try_new admits non-zero 8-byte and 12-byte IVs matching CounterLayout while refusing wrong lengths and all-zero slices.
/// // Arrange: CounterLayout::SixtyFourIvSixtyFour with an 8-byte non-zero slice, a 12-byte mismatched slice, and an 8-byte all-zero slice.
/// // Act: call PayloadCipherIv::try_new on all three inputs and inspect counter_layout() and as_bytes() on the valid IV.
/// // Assert: valid IV preserves layout and slice, 12-byte slice fails with InvalidInitializationVectorLength, and all-zero slice fails with ZeroInitializationVector.
/// use protocol_products::compatibility_suite::{
///     AES_CTR_64_IV_BYTES, CompatibilitySuiteError, PayloadCipherIv,
///     PayloadCipherIvConstructorParams,
/// };
/// use protocol_products::piece_geometry::CounterLayout;
///
/// // Arrange
/// let valid_bytes = [0x4B_u8; AES_CTR_64_IV_BYTES];
/// let wrong_len_bytes = [0x4B_u8; 12];
/// let zero_bytes = [0_u8; AES_CTR_64_IV_BYTES];
///
/// // Act
/// let valid_iv = PayloadCipherIv::try_new(PayloadCipherIvConstructorParams {
///     counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///     bytes: &valid_bytes,
/// })?;
/// let wrong_len = PayloadCipherIv::try_new(PayloadCipherIvConstructorParams {
///     counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///     bytes: &wrong_len_bytes,
/// });
/// let all_zero = PayloadCipherIv::try_new(PayloadCipherIvConstructorParams {
///     counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///     bytes: &zero_bytes,
/// });
///
/// // Assert
/// assert_eq!(valid_iv.counter_layout(), CounterLayout::SixtyFourIvSixtyFour);
/// assert_eq!(valid_iv.as_bytes(), &valid_bytes);
/// assert_eq!(
///     wrong_len,
///     Err(CompatibilitySuiteError::InvalidInitializationVectorLength {
///         counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///         expected_bytes: AES_CTR_64_IV_BYTES,
///         actual_bytes: 12,
///     })
/// );
/// assert_eq!(all_zero, Err(CompatibilitySuiteError::ZeroInitializationVector));
/// # Ok::<(), CompatibilitySuiteError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PayloadCipherIv {
    pub(super) repr: PayloadCipherIvRepr,
}

/// Signed upstream source-attestation payload and scheme-tagged signature view (`XA-01`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SignedUpstreamAttestationView {
    /// Non-zero `64`-byte upstream source key commitment or identifier.
    pub source_key_id: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Closed signature scheme governing `signature_bytes` width bounds.
    pub attestation_scheme: SignatureSchemeId,
    /// Non-empty non-zero attested statement bytes (`MIN_ATTESTED_STATEMENT_BYTES..=MAX_ATTESTED_STATEMENT_BYTES`).
    pub attested_statement_bytes: Vec<u8>,
    /// Non-zero scheme-valid signature bytes (`MIN_UPSTREAM_SIGNATURE_BYTES..=MAX_UPSTREAM_SIGNATURE_BYTES`).
    pub signature_bytes: Vec<u8>,
}

/// Closed hash-card upstream source-attestation sum view (`XA-01`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum HashCardUpstreamAttestationView {
    /// Explicit recorded absence of an upstream source statement.
    RecordedAbsence,
    /// Signed upstream source-attestation statement.
    SignedSourceStatement(SignedUpstreamAttestationView),
}

/// Closed hash-card advisory metadata-backlink sum view (`XA-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HashCardAdvisoryBacklinkView {
    /// Unanchored advisory backlink projecting `[0_u8; 64]` on the wire.
    Unanchored,
    /// Non-zero `64`-byte anchored advisory metadata root.
    Anchored {
        /// Non-zero `64`-byte advisory root digest.
        advisory_root: [u8; BYTES64_IDENTIFIER_BYTES],
    },
}

/// Per-live-parameter-set sidecar Merkle-root and swarm-locator binding carried inside [`DeploymentHashCardView`] (`CR-06`, `XA-01`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct HashCardSidecarBindingView {
    /// Non-zero [`ParameterSetDigest`] uniquely identifying this live parameter set within the hash card.
    pub parameter_set_digest: ParameterSetDigest,
    /// Non-zero [`MerkleRoot`] under `deployment_commitment_scheme` committing the header sidecar object.
    pub sidecar_root: MerkleRoot,
    /// Non-empty duplicate-free `DeploymentSidecar`-bound swarm locators (`1..=MAX_LOCATORS_PER_SWARM_OBJECT`).
    pub sidecar_locators: Vec<SwarmLocatorProduct>,
}

/// Common `15`-field cryptographic compatibility-statement context shared across all [`CompatibilityStatementView`] variants (`IC-05`, `CR-06`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CompatibilityStatementCommonContext {
    /// Non-zero [`CompatibilitySuiteId`] uniquely identifying this composed suite.
    pub suite_id: CompatibilitySuiteId,
    /// Closed credential-KEM construction family identifier.
    pub kem_construction: SuiteKemConstructionIdentifier,
    /// Admitted [`CredentialForm`] aligned with `kem_construction`.
    pub credential_form: CredentialForm,
    /// Admitted [`IdentityScope`] matching `credential_form.identity_scope()`.
    pub identity_scope: IdentityScope,
    /// Admitted [`AlgebraicCapabilityChoice`] matching `credential_form.capability_choice()`.
    pub capability_choice: AlgebraicCapabilityChoice,
    /// Closed recipient credential-envelope construction identifier.
    pub envelope_construction: SuiteEnvelopeConstructionIdentifier,
    /// Recipient delivery [`EnvelopeAlgebraIdentifier`] compatible with `envelope_construction` and `credential_form`.
    pub envelope_algebra: EnvelopeAlgebraIdentifier,
    /// Closed verifiable-delivery proof construction identifier.
    pub proof_construction: SuiteProofConstructionIdentifier,
    /// [`DeliveryStatementVersion`] matching `verifier_form.statement_version()`.
    pub statement_version: DeliveryStatementVersion,
    /// [`VerifierForm`] compatible with `proof_construction` and `credential_form`.
    pub verifier_form: VerifierForm,
    /// Closed deployment payload stream-cipher identifier (`Aes256Ctr`).
    pub payload_cipher: SuitePayloadCipherIdentifier,
    /// Closed suite key-derivation function identifier satisfying Option H1.
    pub kdf: SuiteKdfIdentifier,
    /// Verified-streaming [`CommitmentSchemeId`] (`CtMerkle512_4kV1` mandatory on lattice/hybrid suites).
    pub commitment_scheme: CommitmentSchemeId,
    /// Canonical framing codec identifier.
    pub canonical_codec: SuiteCanonicalCodecIdentifier,
    /// Chain-forms addressing profile (`Evm` vs `ChainPq`).
    pub chain_forms: SuiteChainFormsIdentifier,
}

/// Subset-only pairing collaborator value-identifier bindings carried solely by pairing-backed compatibility statements (`IC-05@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PairingCollaboratorBindingView {
    /// Hash-to-scalar collaborator identifier (`Keccak256` on classical pairing launch; `CShake256Wide` on `Alternative D` hybrid dual-combiner suites).
    pub hash_to_scalar: SuiteHashToScalarIdentifier,
    /// `Fp12` target-group element encoding matching the suite's pairing curve (`BLS12-381` vs `BN254`).
    pub target_group_encoding: SuiteTargetGroupEncodingIdentifier,
}

/// Pure post-quantum lattice compatibility-statement typed view (`16` wire fields, zero pairing collaborator fields).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PurePostQuantumCompatibilityStatementView {
    /// Validated `15`-field common statement context.
    pub common: CompatibilityStatementCommonContext,
}

/// Hybrid dual-combiner or classical pairing launch compatibility-statement typed view (`18` wire fields).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PairingCompatibilityStatementView {
    /// Validated `15`-field common statement context.
    pub common: CompatibilityStatementCommonContext,
    /// Pairing hash-to-scalar and `Fp12` target-group collaborator bindings.
    pub pairing_collaborators: PairingCollaboratorBindingView,
}

/// Closed decoded typed view for [`CompatibilityStatementProduct`] (`IC-05`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum CompatibilityStatementView {
    /// Pure post-quantum `Module-LWE` statement ([`CompatibilityStatementFormDescriptor::PurePostQuantumLattice`]).
    PurePostQuantumLattice(PurePostQuantumCompatibilityStatementView),
    /// `Alternative D` dual combiner statement ([`CompatibilityStatementFormDescriptor::HybridDualCombiner`]).
    HybridDualCombiner(PairingCompatibilityStatementView),
    /// Classical pairing launch statement ([`CompatibilityStatementFormDescriptor::ClassicalPairingLaunch`]).
    ClassicalPairingLaunch(PairingCompatibilityStatementView),
}

/// Form-encoder input parameters for [`CompatibilityStatementProduct::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CompatibilityStatementConstructorParams {
    /// Target closed [`CompatibilityStatementFormDescriptor`].
    pub form_descriptor: CompatibilityStatementFormDescriptor,
    /// Typed compatibility-statement view matching `form_descriptor`.
    pub view: CompatibilityStatementView,
}

/// Receipt-decoder conformance parameters for [`CompatibilityStatementProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CompatibilityStatementReceiptParams {
    /// Accepted [`CompatibilityStatementFormDescriptor`] checked ahead of wire decoding.
    pub accepted_form: CompatibilityStatementFormDescriptor,
}

/// Two-arm form-encoder return type for [`CompatibilityStatementProduct::try_new`].
pub type CompatibilityStatementTryNewReturn =
    Result<CompatibilityStatementProduct, CompatibilitySuiteError>;

/// Two-arm receipt-decoder return type for [`CompatibilityStatementProduct::decode_receipt`].
pub type CompatibilityStatementDecodeReceiptReturn =
    Result<CompatibilityStatementView, CompatibilitySuiteError>;

/// Owned immutable cryptographic compatibility-statement boundary product (`IC-05@v2`) pairing [`CompatibilityStatementFormDescriptor`] with a private `1`-byte-version-prefixed canonical `EvmAbiCodec` encoding.
///
/// # Examples
///
/// ```
/// // Covers: IC-05@v2, XA-01@v2, BRANCH-STATEMENT-ENCODE-VALID@v2, BRANCH-STATEMENT-DECODE-VALID@v2, BRANCH-PRODUCT-INSPECT-FORM-DESCRIPTOR@v2, BRANCH-FORM-DESCRIPTOR-SPELLING-AND-PROJECTIONS@v2
/// // Contract: CompatibilityStatementProduct::try_new canonically ABI-encodes a pure post-quantum lattice suite with zero pairing collaborator slots, exposes form_descriptor, and round-trips via decode_receipt.
/// // Arrange: PurePostQuantumLattice CompatibilityStatementCommonContext over C12MpCat5Asset, ModuleLweCat5, Lnp22VeCat5RegimeB, Kmac256, CtMerkle512_4kV1, and ChainPq.
/// // Act: encode CompatibilityStatementProduct via try_new, inspect form_descriptor, and decode via decode_receipt.
/// // Assert: form_descriptor is PurePostQuantumLattice, pairing_collaborators() is None, and decoded CompatibilityStatementView equals the arranged view.
/// use protocol_products::compatibility_suite::{
///     CompatibilityStatementCommonContext, CompatibilityStatementConstructorParams,
///     CompatibilityStatementFormDescriptor, CompatibilityStatementProduct,
///     CompatibilityStatementReceiptParams, CompatibilityStatementView, CompatibilitySuiteError,
///     PurePostQuantumCompatibilityStatementView, SuiteCanonicalCodecIdentifier,
///     SuiteChainFormsIdentifier, SuiteEnvelopeConstructionIdentifier, SuiteKdfIdentifier,
///     SuiteKemConstructionIdentifier, SuitePayloadCipherIdentifier,
///     SuiteProofConstructionIdentifier,
/// };
/// use protocol_products::credential_forms::{
///     AlgebraicCapabilityChoice, CredentialForm, IdentityScope,
/// };
/// use protocol_products::delivery_statements::{DeliveryStatementVersion, VerifierForm};
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParams,
///     CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdView,
/// };
/// use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;
/// use protocol_products::merkle_commitment::CommitmentSchemeId;
///
/// // Arrange
/// let suite_id = CompatibilitySuiteId::try_new(CompatibilitySuiteIdConstructorParams {
///     form_descriptor: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
///     view: CompatibilitySuiteIdView { bytes: [0x21_u8; BYTES64_IDENTIFIER_BYTES] },
/// })
/// .map_err(CompatibilitySuiteError::DeploymentIdentity)?;
/// let expected_view = CompatibilityStatementView::PurePostQuantumLattice(
///     PurePostQuantumCompatibilityStatementView {
///         common: CompatibilityStatementCommonContext {
///             suite_id,
///             kem_construction: SuiteKemConstructionIdentifier::C12Mp,
///             credential_form: CredentialForm::C12MpCat5Asset,
///             identity_scope: IdentityScope::Asset,
///             capability_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
///             envelope_construction: SuiteEnvelopeConstructionIdentifier::MlweEnvelope,
///             envelope_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
///             proof_construction: SuiteProofConstructionIdentifier::Lnp22Ve,
///             statement_version: DeliveryStatementVersion::UnchainedLnp22,
///             verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
///             payload_cipher: SuitePayloadCipherIdentifier::Aes256Ctr,
///             kdf: SuiteKdfIdentifier::Kmac256,
///             commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
///             canonical_codec: SuiteCanonicalCodecIdentifier::EvmAbi,
///             chain_forms: SuiteChainFormsIdentifier::ChainPq,
///         },
///     },
/// );
///
/// // Act
/// let statement = CompatibilityStatementProduct::try_new(
///     CompatibilityStatementConstructorParams {
///         form_descriptor: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
///         view: expected_view.clone(),
///     },
/// )?;
/// let decoded = statement.decode_receipt(CompatibilityStatementReceiptParams {
///     accepted_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
/// })?;
///
/// // Assert
/// assert_eq!(
///     statement.form_descriptor(),
///     CompatibilityStatementFormDescriptor::PurePostQuantumLattice
/// );
/// assert_eq!(decoded.pairing_collaborators(), None);
/// assert_eq!(decoded, expected_view);
/// # Ok::<(), CompatibilitySuiteError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CompatibilityStatementProduct {
    pub(super) form_descriptor: CompatibilityStatementFormDescriptor,
    pub(super) encoding: Vec<u8>,
}

/// Decoded typed view for [`ReleaseCompatibilitySetProduct`] (`IC-09@v2`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ReleaseCompatibilitySetView {
    /// Closed release-set form descriptor (`DualStage` vs `PostQuantumOnly`).
    pub release_form: ReleaseCompatibilitySetFormDescriptor,
    /// Non-zero `64`-byte digest identifying this immutable release compatibility set.
    pub release_set_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-empty duplicate-free compatibility statements ordered strictly ascending by `suite_id` bytes (`1..=MAX_RELEASE_ADMITTED_SUITES`).
    pub admitted_statements: Vec<CompatibilityStatementProduct>,
}

/// Form-encoder input parameters for [`ReleaseCompatibilitySetProduct::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ReleaseCompatibilitySetConstructorParams {
    /// Target closed [`ReleaseCompatibilitySetFormDescriptor`].
    pub form_descriptor: ReleaseCompatibilitySetFormDescriptor,
    /// Typed release compatibility-set view matching `form_descriptor`.
    pub view: ReleaseCompatibilitySetView,
}

/// Receipt-decoder conformance parameters for [`ReleaseCompatibilitySetProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ReleaseCompatibilitySetReceiptParams {
    /// Accepted [`ReleaseCompatibilitySetFormDescriptor`] checked ahead of wire decoding.
    pub accepted_form: ReleaseCompatibilitySetFormDescriptor,
}

/// Borrowed candidate statement admission parameters for [`ReleaseCompatibilitySetProduct::admit_statement`] (`IC-09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AdmitCompatibilityStatementParams<'a> {
    /// Candidate [`CompatibilityStatementProduct`] checked against the release's admitted statements.
    pub statement: &'a CompatibilityStatementProduct,
}

/// Borrowed candidate deployment hash-card admission parameters for [`ReleaseCompatibilitySetProduct::admit_hash_card`] (`IC-09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AdmitDeploymentHashCardParams<'a> {
    /// Expected closed [`DeploymentHashCardFormDescriptor`] accepted by the caller.
    pub accepted_hash_card_form: DeploymentHashCardFormDescriptor,
    /// Candidate [`DeploymentHashCardProduct`] validated and checked against the release's admitted statements.
    pub hash_card: &'a DeploymentHashCardProduct,
}

/// Two-arm form-encoder return type for [`ReleaseCompatibilitySetProduct::try_new`].
pub type ReleaseCompatibilitySetTryNewReturn =
    Result<ReleaseCompatibilitySetProduct, CompatibilitySuiteError>;

/// Two-arm receipt-decoder return type for [`ReleaseCompatibilitySetProduct::decode_receipt`].
pub type ReleaseCompatibilitySetDecodeReceiptReturn =
    Result<ReleaseCompatibilitySetView, CompatibilitySuiteError>;

/// Two-arm `IC-09` statement admission return type for [`ReleaseCompatibilitySetProduct::admit_statement`].
pub type AdmitCompatibilityStatementReturn =
    Result<CompatibilityStatementView, CompatibilitySuiteError>;

/// Two-arm `IC-09` hash-card admission return type for [`ReleaseCompatibilitySetProduct::admit_hash_card`].
pub type AdmitDeploymentHashCardReturn = Result<DeploymentHashCardView, CompatibilitySuiteError>;

/// Owned per-release admitted compatibility-statement set boundary product (`IC-09@v2`) pairing [`ReleaseCompatibilitySetFormDescriptor`] with a private `1`-byte-version-prefixed canonical `EvmAbiCodec` encoding.
///
/// # Examples
///
/// ```
/// // Covers: IC-09@v2, XA-01@v2, BRANCH-RELEASE-SET-ENCODE-VALID@v2, BRANCH-RELEASE-SET-DECODE-VALID@v2, BRANCH-RELEASE-ADMIT-STATEMENT-OR-HASH-CARD-ADMITTED@v2, BRANCH-RELEASE-ADMIT-STATEMENT-OR-HASH-CARD-REFUSED@v2
/// // Contract: ReleaseCompatibilitySetProduct encodes sorted non-empty admitted statements, round-trips decode_receipt, admits exact member statements, and fails closed naming unadmitted suite_ids.
/// // Arrange: PostQuantumOnly containing one pure post-quantum statement (suite_id 0x11..11) and an unadmitted pure post-quantum statement (suite_id 0x99..99).
/// // Act: encode ReleaseCompatibilitySetProduct, decode_receipt, call admit_statement on the admitted statement, and call admit_statement on the unadmitted statement.
/// // Assert: decoded view matches, admitted statement returns Ok(CompatibilityStatementView), and unadmitted statement returns Err(StatementNotAdmittedByRelease).
/// use protocol_products::compatibility_suite::{
///     AdmitCompatibilityStatementParams, CompatibilityStatementCommonContext,
///     CompatibilityStatementConstructorParams, CompatibilityStatementFormDescriptor,
///     CompatibilityStatementProduct, CompatibilityStatementView, CompatibilitySuiteError,
///     PurePostQuantumCompatibilityStatementView, ReleaseCompatibilitySetConstructorParams,
///     ReleaseCompatibilitySetFormDescriptor, ReleaseCompatibilitySetProduct,
///     ReleaseCompatibilitySetReceiptParams, ReleaseCompatibilitySetView,
///     SuiteCanonicalCodecIdentifier, SuiteChainFormsIdentifier,
///     SuiteEnvelopeConstructionIdentifier, SuiteKdfIdentifier, SuiteKemConstructionIdentifier,
///     SuitePayloadCipherIdentifier, SuiteProofConstructionIdentifier,
/// };
/// use protocol_products::credential_forms::{
///     AlgebraicCapabilityChoice, CredentialForm, IdentityScope,
/// };
/// use protocol_products::delivery_statements::{DeliveryStatementVersion, VerifierForm};
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParams,
///     CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdView,
/// };
/// use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;
/// use protocol_products::merkle_commitment::CommitmentSchemeId;
///
/// // Arrange
/// let make_pq_stmt = |fill: u8| -> Result<CompatibilityStatementProduct, CompatibilitySuiteError> {
///     let suite_id = CompatibilitySuiteId::try_new(CompatibilitySuiteIdConstructorParams {
///         form_descriptor: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
///         view: CompatibilitySuiteIdView { bytes: [fill; BYTES64_IDENTIFIER_BYTES] },
///     })
///     .map_err(CompatibilitySuiteError::DeploymentIdentity)?;
///     CompatibilityStatementProduct::try_new(CompatibilityStatementConstructorParams {
///         form_descriptor: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
///         view: CompatibilityStatementView::PurePostQuantumLattice(
///             PurePostQuantumCompatibilityStatementView {
///                 common: CompatibilityStatementCommonContext {
///                     suite_id,
///                     kem_construction: SuiteKemConstructionIdentifier::C12Mp,
///                     credential_form: CredentialForm::C12MpCat5Asset,
///                     identity_scope: IdentityScope::Asset,
///                     capability_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
///                     envelope_construction: SuiteEnvelopeConstructionIdentifier::MlweEnvelope,
///                     envelope_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
///                     proof_construction: SuiteProofConstructionIdentifier::Lnp22Ve,
///                     statement_version: DeliveryStatementVersion::UnchainedLnp22,
///                     verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
///                     payload_cipher: SuitePayloadCipherIdentifier::Aes256Ctr,
///                     kdf: SuiteKdfIdentifier::Kmac256,
///                     commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
///                     canonical_codec: SuiteCanonicalCodecIdentifier::EvmAbi,
///                     chain_forms: SuiteChainFormsIdentifier::ChainPq,
///                 },
///             },
///         ),
///     })
/// };
/// let admitted_stmt = make_pq_stmt(0x11)?;
/// let unadmitted_stmt = make_pq_stmt(0x99)?;
/// let expected_unadmitted_id = CompatibilitySuiteId::try_new(CompatibilitySuiteIdConstructorParams {
///     form_descriptor: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
///     view: CompatibilitySuiteIdView { bytes: [0x99_u8; BYTES64_IDENTIFIER_BYTES] },
/// })
/// .map_err(CompatibilitySuiteError::DeploymentIdentity)?;
/// let release_view = ReleaseCompatibilitySetView {
///     release_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
///     release_set_digest: [0xAB_u8; BYTES64_IDENTIFIER_BYTES],
///     admitted_statements: vec![admitted_stmt.clone()],
/// };
///
/// // Act
/// let release_set = ReleaseCompatibilitySetProduct::try_new(
///     ReleaseCompatibilitySetConstructorParams {
///         form_descriptor: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
///         view: release_view.clone(),
///     },
/// )?;
/// let decoded = release_set.decode_receipt(ReleaseCompatibilitySetReceiptParams {
///     accepted_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
/// })?;
/// let admitted_outcome = release_set.admit_statement(AdmitCompatibilityStatementParams {
///     statement: &admitted_stmt,
/// })?;
/// let refused_outcome = release_set.admit_statement(AdmitCompatibilityStatementParams {
///     statement: &unadmitted_stmt,
/// });
///
/// // Assert
/// assert_eq!(decoded, release_view);
/// assert_eq!(admitted_outcome.form_descriptor(), CompatibilityStatementFormDescriptor::PurePostQuantumLattice);
/// assert_eq!(
///     refused_outcome,
///     Err(CompatibilitySuiteError::StatementNotAdmittedByRelease {
///         rejected_suite_id: expected_unadmitted_id,
///         statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
///     })
/// );
/// # Ok::<(), CompatibilitySuiteError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ReleaseCompatibilitySetProduct {
    pub(super) form_descriptor: ReleaseCompatibilitySetFormDescriptor,
    pub(super) encoding: Vec<u8>,
}
