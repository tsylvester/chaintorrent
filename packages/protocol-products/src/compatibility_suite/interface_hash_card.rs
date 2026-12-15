//! Typed deployment hash-card view, `Hash` implementation, constructor and receipt parameter structs, return aliases, and owned [`DeploymentHashCardProduct`] boundary product wrapper for [`super`].

use crate::deployment_identity::{
    ContentTermsProduct, DeploymentId, PrincipalId, SettlementTierIdentifier,
};
use crate::key_commitment::PqKeyCommitment;
use crate::merkle_commitment::{CommitmentSchemeId, MerkleRoot, PlaintextRootCommitment};
use crate::piece_geometry::{
    CounterLayout, DecodePieceGeometryReceiptParams, PieceGeometryProduct,
};
use crate::swarm_locators::SwarmLocatorProduct;

use super::interface::{DeploymentAuthorityPosture, DeploymentHashCardFormDescriptor};
use super::interface_error::CompatibilitySuiteError;
use super::interface_products::{
    CompatibilityStatementProduct, HashCardAdvisoryBacklinkView, HashCardSidecarBindingView,
    HashCardUpstreamAttestationView, PayloadCipherIv, ReleaseCompatibilitySetProduct,
};

/// Decoded typed view for [`DeploymentHashCardProduct`] (`CR-06`, `LI-01`, `XA-01`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeploymentHashCardView {
    /// Closed deployment hash-card form descriptor.
    pub hash_card_form: DeploymentHashCardFormDescriptor,
    /// Deployment authority posture (`FirstFinderEscrow` vs `ExplicitPublisher`).
    pub authority_posture: DeploymentAuthorityPosture,
    /// Non-zero `64`-byte deployment identifier.
    pub deployment_id: DeploymentId,
    /// Immutable cryptographic compatibility statement governing the deployment.
    pub compatibility_statement: CompatibilityStatementProduct,
    /// Declared `AES-256-CTR` counter layout (`64/64` or `96/32`).
    pub counter_layout: CounterLayout,
    /// Non-zero initialization vector matching `counter_layout`.
    pub initialization_vector: PayloadCipherIv,
    /// Validated manifest piece and piece-group geometry product matching `counter_layout`.
    pub piece_geometry: PieceGeometryProduct,
    /// Active deployment verified-streaming commitment scheme matching `compatibility_statement`.
    pub deployment_commitment_scheme: CommitmentSchemeId,
    /// Non-zero ciphertext payload Merkle root under `deployment_commitment_scheme`.
    pub ciphertext_root: MerkleRoot,
    /// Decoupled Option C1 plaintext-root commitment (`CtMerkle512_4kV1` on `Public`, `deployment_commitment_scheme` on `Keyed`, zero sentinel on `Absent`).
    pub plaintext_commitment: PlaintextRootCommitment,
    /// Soft-finality attempt-freshness window `τ_soft` in seconds (`1..=MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS`).
    pub tau_soft_seconds: u32,
    /// Wallet-authorization attempt-freshness window `τ_wallet` in seconds (`1..=MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS`).
    pub tau_wallet_seconds: u32,
    /// Whether the deployment requires non-zero payment (`false` mandatory on `FirstFinderEscrowPublic`).
    pub is_priced: bool,
    /// Minimum settlement finality tier (`Soft` or higher when `is_priced == true`).
    pub min_settlement_tier: SettlementTierIdentifier,
    /// Deployment registry contract [`PrincipalId`] matching `compatibility_statement`'s chain-forms width.
    pub registry_contract: PrincipalId,
    /// Deployment entitlement contract [`PrincipalId`] matching `compatibility_statement`'s chain-forms width.
    pub entitlement_contract: PrincipalId,
    /// Deployment authority [`PrincipalId`] matching `compatibility_statement`'s chain-forms width.
    pub authority_principal: PrincipalId,
    /// Compact initial `ML-DSA-87` post-quantum authority key commitment (`InitialMlDsa87Anchor`).
    pub authority_pq_key_commitment: PqKeyCommitment,
    /// Authenticated `LI-01@v2` content-terms boundary product (`RightsHolder` vs `ProjectPackage`).
    pub content_terms: ContentTermsProduct,
    /// Upstream source-attestation presence or signed source statement.
    pub upstream_attestation: HashCardUpstreamAttestationView,
    /// Advisory metadata-backlink presence or non-zero `64`-byte anchored root.
    pub advisory_backlink: HashCardAdvisoryBacklinkView,
    /// Non-empty duplicate-free `DeploymentCiphertext`-bound swarm locators (`1..=MAX_LOCATORS_PER_SWARM_OBJECT`).
    pub ciphertext_locators: Vec<SwarmLocatorProduct>,
    /// Non-empty duplicate-free per-live-parameter-set sidecar root and locator bindings (`1..=MAX_HASH_CARD_LIVE_PARAMETER_SETS`).
    pub live_sidecars: Vec<HashCardSidecarBindingView>,
}

impl std::hash::Hash for DeploymentHashCardView {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.hash_card_form.hash(state);
        self.authority_posture.hash(state);
        self.deployment_id.hash(state);
        self.compatibility_statement.hash(state);
        self.counter_layout.hash(state);
        self.initialization_vector.hash(state);
        let geom_form = self.piece_geometry.form();
        geom_form.hash(state);
        match self
            .piece_geometry
            .decode_receipt(DecodePieceGeometryReceiptParams {
                accepted_form: geom_form,
            }) {
            Ok(geom_view) => {
                1_u8.hash(state);
                geom_view.hash(state);
            }
            Err(_) => {
                0_u8.hash(state);
            }
        }
        self.deployment_commitment_scheme.hash(state);
        self.ciphertext_root.hash(state);
        self.plaintext_commitment.hash(state);
        self.tau_soft_seconds.hash(state);
        self.tau_wallet_seconds.hash(state);
        self.is_priced.hash(state);
        self.min_settlement_tier.hash(state);
        self.registry_contract.hash(state);
        self.entitlement_contract.hash(state);
        self.authority_principal.hash(state);
        self.authority_pq_key_commitment.hash(state);
        self.content_terms.hash(state);
        self.upstream_attestation.hash(state);
        self.advisory_backlink.hash(state);
        self.ciphertext_locators.hash(state);
        self.live_sidecars.hash(state);
    }
}

/// Form-encoder input parameters for [`DeploymentHashCardProduct::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DeploymentHashCardConstructorParams {
    /// Target closed [`DeploymentHashCardFormDescriptor`].
    pub form_descriptor: DeploymentHashCardFormDescriptor,
    /// Typed deployment hash-card view matching `form_descriptor`.
    pub view: DeploymentHashCardView,
}

/// Receipt-decoder conformance parameters for [`DeploymentHashCardProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DeploymentHashCardReceiptParams<'a> {
    /// Expected [`DeploymentHashCardFormDescriptor`] checked ahead of wire decoding.
    pub accepted_form: DeploymentHashCardFormDescriptor,
    /// Optional [`ReleaseCompatibilitySetProduct`] enforcing `IC-09` release-admission conformance on the hash card's compatibility statement.
    pub admitted_release_set: Option<&'a ReleaseCompatibilitySetProduct>,
}

/// Two-arm form-encoder return type for [`DeploymentHashCardProduct::try_new`].
pub type DeploymentHashCardTryNewReturn =
    Result<DeploymentHashCardProduct, CompatibilitySuiteError>;

/// Two-arm receipt-decoder return type for [`DeploymentHashCardProduct::decode_receipt`].
pub type DeploymentHashCardDecodeReceiptReturn =
    Result<DeploymentHashCardView, CompatibilitySuiteError>;

/// Owned authenticated deployment hash-card boundary product (`CR-06@v2`, `LI-01@v2`, `XA-01@v2`) pairing [`DeploymentHashCardFormDescriptor`] with a private `1`-byte-version-prefixed canonical `EvmAbiCodec` encoding.
///
/// # Examples
///
/// ```
/// // Covers: CR-06@v2, IC-05@v2, IC-09@v2, LI-01@v2, XA-01@v2, BRANCH-HASH-CARD-ENCODE-VALID@v2, BRANCH-HASH-CARD-DECODE-VALID@v2
/// // Contract: DeploymentHashCardProduct::try_new encodes a zero-price FirstFinderEscrowPublic hash card and decode_receipt validates standalone and IC-09@v2 release-admitted conformance.
/// // Arrange: pure post-quantum FirstFinderEscrowPublic DeploymentHashCardView and an admitting PostQuantumOnly ReleaseCompatibilitySetProduct constructed via public try_new/encode constructors.
/// // Act: encode DeploymentHashCardProduct via try_new and decode via decode_receipt with admitted_release_set Some(&release_set).
/// // Assert: hash_card.form_descriptor() is FirstFinderEscrowPublic and decoded DeploymentHashCardView equals the input view.
/// use protocol_products::compatibility_suite::{
///     AES_CTR_64_IV_BYTES, CompatibilityStatementCommonContext,
///     CompatibilityStatementConstructorParams, CompatibilityStatementFormDescriptor,
///     CompatibilityStatementProduct, CompatibilityStatementView, CompatibilitySuiteError,
///     DeploymentAuthorityPosture, DeploymentHashCardConstructorParams,
///     DeploymentHashCardFormDescriptor, DeploymentHashCardProduct,
///     DeploymentHashCardReceiptParams, DeploymentHashCardView, HashCardAdvisoryBacklinkView,
///     HashCardSidecarBindingView, HashCardUpstreamAttestationView, PayloadCipherIv,
///     PayloadCipherIvConstructorParams, PurePostQuantumCompatibilityStatementView,
///     ReleaseCompatibilitySetConstructorParams, ReleaseCompatibilitySetFormDescriptor,
///     ReleaseCompatibilitySetProduct, ReleaseCompatibilitySetView,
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
///     CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdView, ContentTermsFormDescriptor,
///     ContentTermsPolicyIdentifier, ContentTermsProduct, ContentTermsProductConstructorParams,
///     ContentTermsView, DeploymentId, DeploymentIdConstructorParams, DeploymentIdFormDescriptor,
///     DeploymentIdView, ParameterSetDigest, ParameterSetDigestConstructorParams,
///     ParameterSetDigestFormDescriptor, ParameterSetDigestView, PrincipalId,
///     PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdView,
///     ProtocolBytes64PrincipalView, SettlementTierIdentifier,
/// };
/// use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;
/// use protocol_products::key_commitment::{
///     InitialPqKeyCommitmentView, PqKeyCommitment, PqKeyCommitmentConstructorParams,
///     PqKeyCommitmentFormDescriptor, PqKeyCommitmentView, SignatureSchemeId,
/// };
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot, MerkleRootConstructorParams,
///     PlaintextRootCommitment, PlaintextRootCommitmentConstructorParams,
///     PlaintextRootDisclosureMode,
/// };
/// use protocol_products::piece_geometry::{
///     AddressableExtent, AddressableExtentConstructorParams, CounterLayout,
///     EncodePieceGeometryParams, ExtentWireWidth, MIN_PIECE_SIZE_BYTES,
///     PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES, PieceGeometry, PieceGeometryConstructorParams,
///     PieceGeometryForm, PieceGeometryProduct, PieceGeometryView, PieceGroupSize,
///     PieceGroupSizeConstructorParams, PieceSize, PieceSizeConstructorParams,
/// };
/// use protocol_products::swarm_locators::{
///     MerkleStreamLocatorView, SwarmCodecKind, SwarmLocatorForm, SwarmLocatorPayloadView,
///     SwarmLocatorProduct, SwarmLocatorProductConstructorParams, SwarmLocatorTargetView,
///     SwarmLocatorView,
/// };
///
/// // Arrange
/// let suite_id = CompatibilitySuiteId::try_new(CompatibilitySuiteIdConstructorParams {
///     form_descriptor: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
///     view: CompatibilitySuiteIdView { bytes: [0x12_u8; BYTES64_IDENTIFIER_BYTES] },
/// }).map_err(CompatibilitySuiteError::DeploymentIdentity)?;
/// let statement = CompatibilityStatementProduct::try_new(
///     CompatibilityStatementConstructorParams {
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
///     },
/// )?;
/// let release_set = ReleaseCompatibilitySetProduct::try_new(
///     ReleaseCompatibilitySetConstructorParams {
///         form_descriptor: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
///         view: ReleaseCompatibilitySetView {
///             release_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
///             release_set_digest: [0xA1_u8; BYTES64_IDENTIFIER_BYTES],
///             admitted_statements: vec![statement.clone()],
///         },
///     },
/// )?;
/// let deployment_id = DeploymentId::try_new(DeploymentIdConstructorParams {
///     form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
///     view: DeploymentIdView { bytes: [0x34_u8; BYTES64_IDENTIFIER_BYTES] },
/// }).map_err(CompatibilitySuiteError::DeploymentIdentity)?;
/// let iv = PayloadCipherIv::try_new(PayloadCipherIvConstructorParams {
///     counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///     bytes: &[0x77_u8; AES_CTR_64_IV_BYTES],
/// })?;
/// let geometry = PieceGeometry::try_new(PieceGeometryConstructorParams {
///     piece_size: PieceSize::try_new(PieceSizeConstructorParams { bytes: MIN_PIECE_SIZE_BYTES })
///         .map_err(CompatibilitySuiteError::PieceGeometry)?,
///     piece_group_size: PieceGroupSize::try_new(PieceGroupSizeConstructorParams {
///         bytes: PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
///     }).map_err(CompatibilitySuiteError::PieceGeometry)?,
///     addressable_extent: AddressableExtent::try_new(AddressableExtentConstructorParams {
///         counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///         total_bytes: 4_194_304,
///     }).map_err(CompatibilitySuiteError::PieceGeometry)?,
/// }).map_err(CompatibilitySuiteError::PieceGeometry)?;
/// let piece_geometry = PieceGeometryProduct::encode(EncodePieceGeometryParams {
///     form: PieceGeometryForm::EvmAbi {
///         counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///         extent_width: ExtentWireWidth::SixtyFour,
///     },
///     view: PieceGeometryView { geometry },
/// }).map_err(CompatibilitySuiteError::PieceGeometry)?;
/// let ciphertext_root = MerkleRoot::try_new(MerkleRootConstructorParams {
///     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     bytes: [0x55_u8; MERKLE_ROOT_BYTE_LENGTH],
/// }).map_err(CompatibilitySuiteError::MerkleCommitment)?;
/// let plaintext_commitment = PlaintextRootCommitment::try_new(
///     PlaintextRootCommitmentConstructorParams {
///         disclosure_mode: PlaintextRootDisclosureMode::Public,
///         deployment_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///         root_bytes: [0x66_u8; MERKLE_ROOT_BYTE_LENGTH],
///     },
/// ).map_err(CompatibilitySuiteError::MerkleCommitment)?;
/// let make_principal = |fill: u8| {
///     PrincipalId::try_new(PrincipalIdConstructorParams {
///         form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
///         view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
///             bytes: [fill; BYTES64_IDENTIFIER_BYTES],
///         }),
///     }).map_err(CompatibilitySuiteError::DeploymentIdentity)
/// };
/// let pq_anchor = PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
///     form_descriptor: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
///     view: PqKeyCommitmentView::InitialAnchor(InitialPqKeyCommitmentView {
///         scheme_id: SignatureSchemeId::MlDsa87,
///         commitment: [0x88_u8; BYTES64_IDENTIFIER_BYTES],
///     }),
/// }).map_err(CompatibilitySuiteError::KeyCommitment)?;
/// let content_terms = ContentTermsProduct::try_new(ContentTermsProductConstructorParams {
///     form_descriptor: ContentTermsFormDescriptor::RightsHolder,
///     view: ContentTermsView {
///         policy: ContentTermsPolicyIdentifier::RightsHolder,
///         spdx_or_license_id: "CC-BY-4.0".to_owned(),
///         terms_digest: [0x99_u8; BYTES64_IDENTIFIER_BYTES],
///         terms_text: "Public rights-holder escrow terms.".to_owned(),
///         obligates_entitlement_for_use: false,
///         obligates_license_per_distributed_copy: true,
///     },
/// }).map_err(CompatibilitySuiteError::DeploymentIdentity)?;
/// let ct_locator = SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
///     form: SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
///         scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///         codec_kind: SwarmCodecKind::EvmAbi,
///     },
///     view: SwarmLocatorView {
///         target: SwarmLocatorTargetView::DeploymentCiphertext {
///             deployment_id: deployment_id.clone(),
///             object_root: ciphertext_root,
///         },
///         addressing: SwarmLocatorPayloadView::MerkleStreamNative(MerkleStreamLocatorView {
///             relay_hint_uri: None,
///         }),
///     },
/// }).map_err(CompatibilitySuiteError::SwarmLocators)?;
/// let param_digest = ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
///     form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
///     view: ParameterSetDigestView { bytes: [0xAA_u8; BYTES64_IDENTIFIER_BYTES] },
/// }).map_err(CompatibilitySuiteError::DeploymentIdentity)?;
/// let sidecar_root = MerkleRoot::try_new(MerkleRootConstructorParams {
///     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     bytes: [0xBB_u8; MERKLE_ROOT_BYTE_LENGTH],
/// }).map_err(CompatibilitySuiteError::MerkleCommitment)?;
/// let sidecar_locator = SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
///     form: SwarmLocatorForm::MerkleStreamDeploymentSidecar {
///         scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///         codec_kind: SwarmCodecKind::EvmAbi,
///     },
///     view: SwarmLocatorView {
///         target: SwarmLocatorTargetView::DeploymentSidecar {
///             deployment_id: deployment_id.clone(),
///             parameter_set_digest: param_digest.clone(),
///             object_root: sidecar_root,
///         },
///         addressing: SwarmLocatorPayloadView::MerkleStreamNative(MerkleStreamLocatorView {
///             relay_hint_uri: None,
///         }),
///     },
/// }).map_err(CompatibilitySuiteError::SwarmLocators)?;
/// let expected_view = DeploymentHashCardView {
///     hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
///     authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
///     deployment_id,
///     compatibility_statement: statement,
///     counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///     initialization_vector: iv,
///     piece_geometry,
///     deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
///     ciphertext_root,
///     plaintext_commitment,
///     tau_soft_seconds: 300,
///     tau_wallet_seconds: 900,
///     is_priced: false,
///     min_settlement_tier: SettlementTierIdentifier::Included,
///     registry_contract: make_principal(0xC1)?,
///     entitlement_contract: make_principal(0xC2)?,
///     authority_principal: make_principal(0xC3)?,
///     authority_pq_key_commitment: pq_anchor,
///     content_terms,
///     upstream_attestation: HashCardUpstreamAttestationView::RecordedAbsence,
///     advisory_backlink: HashCardAdvisoryBacklinkView::Unanchored,
///     ciphertext_locators: vec![ct_locator],
///     live_sidecars: vec![HashCardSidecarBindingView {
///         parameter_set_digest: param_digest,
///         sidecar_root,
///         sidecar_locators: vec![sidecar_locator],
///     }],
/// };
///
/// // Act
/// let hash_card = DeploymentHashCardProduct::try_new(DeploymentHashCardConstructorParams {
///     form_descriptor: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
///     view: expected_view.clone(),
/// })?;
/// let decoded = hash_card.decode_receipt(DeploymentHashCardReceiptParams {
///     accepted_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
///     admitted_release_set: Some(&release_set),
/// })?;
///
/// // Assert
/// assert_eq!(
///     hash_card.form_descriptor(),
///     DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic
/// );
/// assert_eq!(decoded, expected_view);
/// # Ok::<(), CompatibilitySuiteError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DeploymentHashCardProduct {
    pub(super) form_descriptor: DeploymentHashCardFormDescriptor,
    pub(super) encoding: Vec<u8>,
}
