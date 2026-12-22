//! Closed bounded form descriptors and output-field inheritance declarations for [`super`].

use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor, PieceGroupKeyFormDescriptor,
    SidecarEntryFormDescriptor, WrappedPieceGroupKeyFormDescriptor,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
    ReleaseCompatibilitySetFormDescriptor, SuiteChainFormsIdentifier,
};
use protocol_products::credential_forms::{
    CredentialForm, CredentialProductFormDescriptor, ParameterSetFormDescriptor,
};
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, IntervalIndexFormDescriptor, PrincipalIdFormDescriptor,
    SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, EnvelopeSecretKeyFormDescriptor,
};
use protocol_products::key_commitment::HandshakeKeyCommitmentFormDescriptor;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleOutboardForm, MerkleRootForm,
    MerkleVerificationSecretForm, MerkleVerifiedSliceForm, PlaintextRootDisclosureMode,
};
use protocol_products::piece_geometry::{GroupIndexForm, PieceGeometryForm};
use protocol_products::swarm_locators::SwarmLocatorForm;

use super::interface::{AcquisitionSourceKind, ConsumptionInputSlot};
use super::interface_carriers_and_error::ConsumptionDeclarationError;

/// Constructor input parameters for [`PreDecapsulationReceiptFormDescriptor::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PreDecapsulationReceiptFormParams {
    /// Deployment hash-card product form descriptor.
    pub hash_card_form: DeploymentHashCardFormDescriptor,
    /// Compatibility-statement product form descriptor.
    pub statement_form: CompatibilityStatementFormDescriptor,
    /// Release compatibility-set product form descriptor.
    pub release_set_form: ReleaseCompatibilitySetFormDescriptor,
    /// Piece-geometry product form descriptor.
    pub piece_geometry_form: PieceGeometryForm,
    /// Group-index product form descriptor.
    pub group_index_form: GroupIndexForm,
    /// Header-sidecar entry product form descriptor.
    pub sidecar_entry_form: SidecarEntryFormDescriptor,
    /// Sidecar Merkle root product form descriptor (must be [`MerkleRootForm::Sidecar`]).
    pub sidecar_root_form: MerkleRootForm,
    /// Settlement chain-forms profile identifier.
    pub chain_forms: SuiteChainFormsIdentifier,
}

/// Two-arm construction return type for [`PreDecapsulationReceiptFormDescriptor::try_new`].
pub type PreDecapsulationReceiptFormReturn =
    Result<PreDecapsulationReceiptFormDescriptor, ConsumptionDeclarationError>;

/// Closed bounded pre-decapsulation receipt form descriptor validating release-set, statement, chain-form, sidecar, and geometry alignment (`EC-01`, `CR-01`, `CR-08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PreDecapsulationReceiptFormDescriptor {
    pub(super) hash_card_form: DeploymentHashCardFormDescriptor,
    pub(super) statement_form: CompatibilityStatementFormDescriptor,
    pub(super) release_set_form: ReleaseCompatibilitySetFormDescriptor,
    pub(super) piece_geometry_form: PieceGeometryForm,
    pub(super) group_index_form: GroupIndexForm,
    pub(super) sidecar_entry_form: SidecarEntryFormDescriptor,
    pub(super) sidecar_root_form: MerkleRootForm,
    pub(super) chain_forms: SuiteChainFormsIdentifier,
}

/// Constructor input parameters for [`PieceAcquisitionReceiptFormDescriptor::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PieceAcquisitionReceiptFormParams {
    /// Active deployment commitment scheme for ciphertext, sidecar, and keyed plaintext commitments.
    pub commitment_scheme: CommitmentSchemeId,
    /// Option C1 plaintext-root disclosure mode (`Public`, `Keyed`, or `Absent`).
    pub plaintext_disclosure_mode: PlaintextRootDisclosureMode,
    /// Ciphertext Merkle verified-slice form descriptor.
    pub ciphertext_slice_form: MerkleVerifiedSliceForm,
    /// Sidecar Merkle verified-slice form descriptor.
    pub sidecar_slice_form: MerkleVerifiedSliceForm,
    /// Option C1 plaintext Merkle root form descriptor.
    pub plaintext_root_form: MerkleRootForm,
    /// Optional Option C1 plaintext Bao outboard form descriptor (`Some` on `Public`/`Keyed`; `None` on `Absent`).
    pub plaintext_outboard_form: Option<MerkleOutboardForm>,
    /// Optional keyed-disclosure verification-secret form descriptor (`Some` on `Keyed`; `None` on `Public`/`Absent`).
    pub verification_secret_form: Option<MerkleVerificationSecretForm>,
    /// Deployment ciphertext swarm-locator form descriptor.
    pub ciphertext_locator_form: SwarmLocatorForm,
    /// Deployment sidecar swarm-locator form descriptor.
    pub sidecar_locator_form: SwarmLocatorForm,
    /// Retrieval source classification across local, remote, or multi-homed locators.
    pub source_kind: AcquisitionSourceKind,
}

/// Two-arm construction return type for [`PieceAcquisitionReceiptFormDescriptor::try_new`].
pub type PieceAcquisitionReceiptFormReturn =
    Result<PieceAcquisitionReceiptFormDescriptor, ConsumptionDeclarationError>;

/// Closed bounded piece acquisition and Option C1 Merkle receipt form descriptor (`EC-02`, `EC-07`).
///
/// # Examples
///
/// ```
/// // Covers: EC-01, EC-02, EC-06, EC-07, EC-08, CR-01, CR-04, CR-07, CR-08, BRANCH-PRE-DECAP-FORM-VALID, BRANCH-ACQUISITION-FORM-VALID, BRANCH-PLAINTEXT-OUTPUT-FORM-PUBLIC, BRANCH-DECRYPT-FORM-VALID
/// // Contract: pre-decapsulation, acquisition, and decrypt receipt form descriptors validate coherent PQ suite combinations and project a CAS-committable VerifiedPublic plaintext output form.
/// // Arrange: aligned C12MpCat5Asset ChainPq pre-decapsulation, Public Option C1 acquisition, and MemoryOnly HARD-zeroization decrypt form params.
/// // Act: construct all three descriptors and call emitted_plaintext_output_form().
/// // Assert: every try_new succeeds and emitted_plaintext_output_form() yields VerifiedPublic with is_merkle_verified() and is_cas_committable() both true.
/// use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
/// use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
/// use consumption_stage_port::declaration::{
///     AcquisitionSourceKind, ConsumptionDeclarationError, DecryptAndZeroizationFormDescriptor,
///     DecryptAndZeroizationFormParams, DecryptedPlaintextOutputForm,
///     PieceAcquisitionReceiptFormDescriptor, PieceAcquisitionReceiptFormParams,
///     PreDecapsulationReceiptFormDescriptor, PreDecapsulationReceiptFormParams,
/// };
/// use protocol_products::capsule_and_key_forms::{
///     CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor, PIECE_GROUP_KEY_ENCODED_BYTES,
///     PieceGroupKeyFormDescriptor, SidecarEntryFormDescriptor,
///     WrappedPieceGroupKeyFormDescriptor,
/// };
/// use protocol_products::compatibility_suite::{
///     CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
///     ReleaseCompatibilitySetFormDescriptor, SuiteChainFormsIdentifier,
/// };
/// use protocol_products::credential_forms::{
///     CredentialForm, CredentialProductFormDescriptor, ParameterSetFormDescriptor,
/// };
/// use protocol_products::deployment_identity::SettlementTierIdentifier;
/// use protocol_products::envelope_and_pop_forms::{
///     EnvelopeProductFormDescriptor, EnvelopeSecretKeyFormDescriptor,
/// };
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MerkleCodecKind, MerkleOutboardForm, MerkleRootForm,
///     MerkleVerifiedSliceForm, PlaintextRootDisclosureMode,
/// };
/// use protocol_products::piece_geometry::{
///     CounterLayout, ExtentWireWidth, GroupIndexForm, PieceGeometryForm,
/// };
/// use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm};
///
/// // Arrange
/// let pre_decap_params = PreDecapsulationReceiptFormParams {
///     hash_card_form: DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder,
///     statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
///     release_set_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
///     piece_geometry_form: PieceGeometryForm::EvmAbi {
///         counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///         extent_width: ExtentWireWidth::SixtyFour,
///     },
///     group_index_form: GroupIndexForm::EvmAbi,
///     sidecar_entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
///     sidecar_root_form: MerkleRootForm::Sidecar {
///         scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///         codec_kind: MerkleCodecKind::EvmAbi,
///     },
///     chain_forms: SuiteChainFormsIdentifier::ChainPq,
/// };
/// let acquisition_params = PieceAcquisitionReceiptFormParams {
///     commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
///     plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
///     ciphertext_slice_form: MerkleVerifiedSliceForm::Ciphertext {
///         scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///         codec_kind: MerkleCodecKind::EvmAbi,
///     },
///     sidecar_slice_form: MerkleVerifiedSliceForm::Sidecar {
///         scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///         codec_kind: MerkleCodecKind::EvmAbi,
///     },
///     plaintext_root_form: MerkleRootForm::PlaintextPublic {
///         codec_kind: MerkleCodecKind::EvmAbi,
///     },
///     plaintext_outboard_form: Some(MerkleOutboardForm::PlaintextPublic {
///         codec_kind: MerkleCodecKind::EvmAbi,
///     }),
///     verification_secret_form: None,
///     ciphertext_locator_form: SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
///         scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///         codec_kind: SwarmCodecKind::EvmAbi,
///     },
///     sidecar_locator_form: SwarmLocatorForm::MerkleStreamDeploymentSidecar {
///         scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///         codec_kind: SwarmCodecKind::EvmAbi,
///     },
///     source_kind: AcquisitionSourceKind::MultiHomedCombined,
/// };
/// let decrypt_params = DecryptAndZeroizationFormParams {
///     credential_form: CredentialForm::C12MpCat5Asset,
///     envelope_form: EnvelopeProductFormDescriptor::from_credential_form(
///         CredentialForm::C12MpCat5Asset,
///     ),
///     envelope_secret_key_form: EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient,
///     parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
///     credential_product_form: CredentialProductFormDescriptor::C12MpCat5Asset,
///     capsule_form: CapsuleFormDescriptor::C12MpCat5Asset,
///     encapsulated_key_form: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
///     piece_group_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
///     wrapped_key_form: WrappedPieceGroupKeyFormDescriptor::Kmac256SixtyFourIvSixtyFour,
///     single_use_decrypt_input_form: SingleUseFormDescriptor::Unscoped {
///         secret_form: SecretFormDescriptor::PieceGroupKey {
///             declared_byte_length: PIECE_GROUP_KEY_ENCODED_BYTES,
///         },
///     },
///     stop_attempts_tier: SettlementTierIdentifier::Soft,
///     zeroization_tier: SettlementTierIdentifier::Hard,
/// };
///
/// // Act
/// let pre_decap = PreDecapsulationReceiptFormDescriptor::try_new(pre_decap_params)?;
/// let acquisition = PieceAcquisitionReceiptFormDescriptor::try_new(acquisition_params)?;
/// let decrypt = DecryptAndZeroizationFormDescriptor::try_new(decrypt_params)?;
/// let output_form = acquisition.emitted_plaintext_output_form();
///
/// // Assert
/// assert_eq!(pre_decap.chain_forms(), SuiteChainFormsIdentifier::ChainPq);
/// assert_eq!(decrypt.zeroization_tier(), SettlementTierIdentifier::Hard);
/// assert_eq!(
///     output_form,
///     DecryptedPlaintextOutputForm::VerifiedPublic {
///         codec_kind: MerkleCodecKind::EvmAbi,
///     }
/// );
/// assert!(output_form.is_merkle_verified());
/// assert!(output_form.is_cas_committable());
/// # Ok::<(), ConsumptionDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PieceAcquisitionReceiptFormDescriptor {
    pub(super) commitment_scheme: CommitmentSchemeId,
    pub(super) plaintext_disclosure_mode: PlaintextRootDisclosureMode,
    pub(super) ciphertext_slice_form: MerkleVerifiedSliceForm,
    pub(super) sidecar_slice_form: MerkleVerifiedSliceForm,
    pub(super) plaintext_root_form: MerkleRootForm,
    pub(super) plaintext_outboard_form: Option<MerkleOutboardForm>,
    pub(super) verification_secret_form: Option<MerkleVerificationSecretForm>,
    pub(super) ciphertext_locator_form: SwarmLocatorForm,
    pub(super) sidecar_locator_form: SwarmLocatorForm,
    pub(super) source_kind: AcquisitionSourceKind,
}

/// Closed Option C1 decrypted-plaintext output form descriptor projected strictly from declarations and plan parameters (`EC-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DecryptedPlaintextOutputForm {
    /// Public `CtMerkle512_4kV1`-verified plaintext output eligible for atomic CAS commit.
    VerifiedPublic {
        /// Canonical wire framing codec carried on the public plaintext root and verified slice.
        codec_kind: MerkleCodecKind,
    },
    /// Keyed-disclosure Merkle-verified plaintext output excluded from unkeyed public CAS commit.
    VerifiedKeyed {
        /// Deployment commitment scheme governing the keyed plaintext root and verified slice.
        scheme_id: CommitmentSchemeId,
        /// Canonical wire framing codec carried on the keyed plaintext root and verified slice.
        codec_kind: MerkleCodecKind,
    },
    /// Unverified `Absent`-mode decrypted plaintext output bounded by [`protocol_products::merkle_commitment::MAX_VERIFIED_SLICE_BYTES`], carrying zero Merkle root or proof and excluded from CAS commit.
    UnverifiedAbsent,
}

/// Constructor input parameters for [`AttemptAuthorizationFormDescriptor::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AttemptAuthorizationFormParams {
    /// Settlement chain-forms profile identifier.
    pub chain_forms: SuiteChainFormsIdentifier,
    /// Principal identifier form descriptor (must match `chain_forms.principal_form()`).
    pub principal_form: PrincipalIdFormDescriptor,
    /// Entitlement identifier form descriptor (must match `chain_forms.entitlement_form()`).
    pub entitlement_form: EntitlementIdFormDescriptor,
    /// Interval index form descriptor.
    pub interval_form: IntervalIndexFormDescriptor,
    /// Bound handshake-key commitment form descriptor.
    pub handshake_key_form: HandshakeKeyCommitmentFormDescriptor,
    /// Device-key commitment form descriptor.
    pub device_key_form: HandshakeKeyCommitmentFormDescriptor,
    /// Minimum declared settlement tier (validated against `is_priced`).
    pub min_settlement_tier: SettlementTierIdentifier,
    /// Whether the deployment carries a non-zero price (`true` requires `min_settlement_tier >= Soft`).
    pub is_priced: bool,
    /// Whether `Chain_PQ` `ct_getProof` state proofs and `receipts_root_64B` event proofs are required (`true` iff `chain_forms == ChainPq`).
    pub require_chain_pq_state_and_receipt_proofs: bool,
}

/// Two-arm construction return type for [`AttemptAuthorizationFormDescriptor::try_new`].
pub type AttemptAuthorizationFormReturn =
    Result<AttemptAuthorizationFormDescriptor, ConsumptionDeclarationError>;

/// Closed bounded per-attempt authorization form descriptor binding chain widths, handshake/device keys, pricing tier, and `Chain_PQ` proof requirements (`EC-03`, `EC-04`, `EC-05`, `XA-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AttemptAuthorizationFormDescriptor {
    pub(super) chain_forms: SuiteChainFormsIdentifier,
    pub(super) principal_form: PrincipalIdFormDescriptor,
    pub(super) entitlement_form: EntitlementIdFormDescriptor,
    pub(super) interval_form: IntervalIndexFormDescriptor,
    pub(super) handshake_key_form: HandshakeKeyCommitmentFormDescriptor,
    pub(super) device_key_form: HandshakeKeyCommitmentFormDescriptor,
    pub(super) min_settlement_tier: SettlementTierIdentifier,
    pub(super) is_priced: bool,
    pub(super) require_chain_pq_state_and_receipt_proofs: bool,
}

/// Constructor input parameters for [`DecryptAndZeroizationFormDescriptor::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecryptAndZeroizationFormParams {
    /// Credential-KEM suite form identifier.
    pub credential_form: CredentialForm,
    /// Recipient credential-envelope product form descriptor (refusing `Q17g` pairwise algebras).
    pub envelope_form: EnvelopeProductFormDescriptor,
    /// Recipient envelope secret-key product form descriptor (`CustodyProtected`, refusing `Q17g` pairwise algebras).
    pub envelope_secret_key_form: EnvelopeSecretKeyFormDescriptor,
    /// Credential-KEM parameter-set form descriptor.
    pub parameter_set_form: ParameterSetFormDescriptor,
    /// Decrypted credential product form descriptor.
    pub credential_product_form: CredentialProductFormDescriptor,
    /// Capsule product form descriptor.
    pub capsule_form: CapsuleFormDescriptor,
    /// Encapsulated-key product form descriptor.
    pub encapsulated_key_form: EncapsulatedKeyFormDescriptor,
    /// Piece-group symmetric key product form descriptor.
    pub piece_group_key_form: PieceGroupKeyFormDescriptor,
    /// Wrapped piece-group key product form descriptor.
    pub wrapped_key_form: WrappedPieceGroupKeyFormDescriptor,
    /// Strictly `MemoryOnly` single-use decrypt input form descriptor (`PieceGroupKey` or `DerivedKeyMaterial`).
    pub single_use_decrypt_input_form: SingleUseFormDescriptor,
    /// Settlement tier at which new decrypt attempts stop (`<= Hard`).
    pub stop_attempts_tier: SettlementTierIdentifier,
    /// Settlement tier at which memory-only decrypt material is zeroized (must equal `Hard`).
    pub zeroization_tier: SettlementTierIdentifier,
}

/// Two-arm construction return type for [`DecryptAndZeroizationFormDescriptor::try_new`].
pub type DecryptAndZeroizationFormReturn =
    Result<DecryptAndZeroizationFormDescriptor, ConsumptionDeclarationError>;

/// Closed bounded credential-unwrap, streaming-decrypt, and `HARD`-tier zeroization form descriptor (`EC-06`, `EC-07`, `EC-08`, `CR-01`, `CR-04`, `CR-07`, `CR-08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DecryptAndZeroizationFormDescriptor {
    pub(super) credential_form: CredentialForm,
    pub(super) envelope_form: EnvelopeProductFormDescriptor,
    pub(super) envelope_secret_key_form: EnvelopeSecretKeyFormDescriptor,
    pub(super) parameter_set_form: ParameterSetFormDescriptor,
    pub(super) credential_product_form: CredentialProductFormDescriptor,
    pub(super) capsule_form: CapsuleFormDescriptor,
    pub(super) encapsulated_key_form: EncapsulatedKeyFormDescriptor,
    pub(super) piece_group_key_form: PieceGroupKeyFormDescriptor,
    pub(super) wrapped_key_form: WrappedPieceGroupKeyFormDescriptor,
    pub(super) single_use_decrypt_input_form: SingleUseFormDescriptor,
    pub(super) stop_attempts_tier: SettlementTierIdentifier,
    pub(super) zeroization_tier: SettlementTierIdentifier,
}

/// Static input-slot provenance mapping declaring which input slots supply each inherited consumption output property.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConsumptionOutputInheritance {
    /// Input slot supplying the deployment identifier provenance.
    pub deployment_id_slot: ConsumptionInputSlot,
    /// Input slot supplying the parameter-set provenance.
    pub parameter_set_slot: ConsumptionInputSlot,
    /// Input slot supplying the piece-geometry provenance.
    pub piece_geometry_slot: ConsumptionInputSlot,
    /// Input slot supplying the credential provenance.
    pub credential_slot: ConsumptionInputSlot,
    /// Input slot supplying the attempt-context provenance.
    pub attempt_context_slot: ConsumptionInputSlot,
    /// Input slot supplying the Option C1 plaintext-root provenance.
    pub plaintext_root_slot: ConsumptionInputSlot,
    /// Optional input slot supplying the Option C1 plaintext-outboard provenance (`None` in `Absent` mode).
    pub plaintext_outboard_slot: Option<ConsumptionInputSlot>,
}

/// Closed consumption-stage output form descriptor pairing emitted operation form descriptors with input-slot inheritance.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ConsumptionOutputFormDescriptor {
    /// Output form descriptor for [`super::interface::ConsumptionOperationKind::AuthorizeAttempt`].
    AttemptAuthorization {
        /// Validated per-attempt authorization form descriptor.
        authorization_form: AttemptAuthorizationFormDescriptor,
        /// Input-slot provenance inheritance record.
        inheritance: ConsumptionOutputInheritance,
    },
    /// Output form descriptor for [`super::interface::ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup`].
    DecryptedPieceGroup {
        /// Validated piece acquisition receipt form descriptor.
        acquisition_form: PieceAcquisitionReceiptFormDescriptor,
        /// Validated decrypt and `HARD`-tier zeroization form descriptor.
        decrypt_form: DecryptAndZeroizationFormDescriptor,
        /// Piece-geometry product form descriptor.
        piece_geometry_form: PieceGeometryForm,
        /// Projected Option C1 decrypted-plaintext output form descriptor.
        plaintext_output_form: DecryptedPlaintextOutputForm,
        /// Input-slot provenance inheritance record.
        inheritance: ConsumptionOutputInheritance,
    },
    /// Output form descriptor for [`super::interface::ConsumptionOperationKind::EvaluateIntervalZeroization`].
    IntervalZeroization {
        /// Settlement tier at which new attempts stop (`<= Hard`).
        stop_attempts_tier: SettlementTierIdentifier,
        /// Settlement tier at which memory-only decrypt material is zeroized (`Hard`).
        zeroization_tier: SettlementTierIdentifier,
        /// Input-slot provenance inheritance record.
        inheritance: ConsumptionOutputInheritance,
    },
}
