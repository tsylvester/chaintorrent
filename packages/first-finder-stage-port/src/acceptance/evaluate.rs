//! Static pre-fold First Finder stage composition acceptance evaluation in [`super`].

use super::checks::{
    compute_and_verify_output_forms, verify_chain_policy_and_finality,
    verify_collaborators_origin_and_slots, verify_suite_commitment_and_layout,
};
use super::interface::{FirstFinderStageAcceptanceParams, FirstFinderStageAcceptanceReturn};

/// Evaluates static First Finder stage declarations, plan parameters, input slot forms, collaborator selections, and saga finality wiring without side effects (`IC-05`, `FF-01` to `FF-09`, `CR-05`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, FF-01, FF-02, FF-03, FF-04, FF-05, FF-06, FF-07, FF-08, FF-09, CR-05, BRANCH-ACCEPT-COMPOSITION-ADMITTED, BRANCH-ACCEPTED-OUTPUT-FORMS-PROJECTION
/// // Contract: admit_first_finder_stage_composition admits aligned canonical Bootstrap inputs and returns all three deterministic inherited output slot forms.
/// // Arrange: canonical Bootstrap member declaration, aligned PurePostQuantumLattice/ChainPq plan parameters, four canonical input slot forms, canonical_bootstrap collaborators, and valid finality wiring.
/// // Act: invoke admit_first_finder_stage_composition and inspect admitted accessors and output_forms().
/// // Assert: returns Ok with Bootstrap member, DirectOnMiss origin, PurePostQuantumLattice statement, CtMerkle512_4kV1 scheme, and 3-element output_forms() set.
/// use boundary_wrappers::idempotency_primitives::{
///     ExecutionIdempotencyScopeKind, OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
/// };
/// use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
/// use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
/// use first_finder_stage_port::acceptance::{
///     FirstFinderStageAcceptanceParams, FirstFinderStageCollaboratorSet,
///     FirstFinderStageFinalityWiring, FirstFinderStageInputFormBundle,
///     admit_first_finder_stage_composition,
/// };
/// use first_finder_stage_port::declaration::{
///     ContentByteLimitPolicy, DeploymentBootstrapInputForm,
///     DeploymentBootstrapInputFormConstructorParams, EscrowKemAndDeliveryInputForm,
///     EscrowKemAndDeliveryInputFormConstructorParams, FirstFinderBootstrapOrigin,
///     FirstFinderRandomnessPolicy, FirstFinderStageIdentifier, FirstFinderStageMemberDeclaration,
///     FirstFinderStagePlanParameters, FirstFinderStagePlanParametersConstructorParams,
///     ForegroundIngestInputForm, ForegroundIngestInputFormConstructorParams,
///     MAX_FIRST_FINDER_FRAME_BYTES, MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES,
///     RegistrationAndSeedingInputForm, RegistrationAndSeedingInputFormConstructorParams,
/// };
/// use protocol_products::capsule_and_key_forms::{
///     AES_256_PIECE_GROUP_KEY_BYTES, CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor,
///     PieceGroupKeyFormDescriptor, SidecarEntryFormDescriptor, SidecarWrapSuiteIdentifier,
///     WrappedPieceGroupKeyFormDescriptor,
/// };
/// use protocol_products::compatibility_suite::{
///     CompatibilityStatementFormDescriptor, DeploymentAuthorityPosture,
///     DeploymentHashCardFormDescriptor, SuiteChainFormsIdentifier, UpstreamAttestationPresence,
/// };
/// use protocol_products::credential_forms::{
///     CredentialProductFormDescriptor, IssuanceSecretFormDescriptor,
///     MAX_C12_MP_ISSUANCE_SECRET_ENCODED_BYTES, MIN_C12_MP_TRAPDOOR_T0_BYTES,
///     ParameterSetFormDescriptor, ReissueWitnessFormDescriptor,
/// };
/// use protocol_products::delivery_statements::{
///     DeliveryProofFormDescriptor, DeliveryStatementFormDescriptor,
/// };
/// use protocol_products::deployment_identity::{
///     CompatibilitySuiteIdFormDescriptor, ContentTermsFormDescriptor, DeploymentIdFormDescriptor,
///     EntitlementIdFormDescriptor, IntervalIndexFormDescriptor, ParameterSetDigestFormDescriptor,
///     PrincipalIdFormDescriptor, SettlementTierIdentifier,
/// };
/// use protocol_products::envelope_and_pop_forms::{
///     EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor, WrapCoinsFormDescriptor,
/// };
/// use protocol_products::intent_and_voucher_forms::{
///     Caip2ChainNamespace, SignedIntentFormDescriptor,
/// };
/// use protocol_products::key_commitment::{
///     HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
/// };
/// use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleRootForm};
/// use protocol_products::piece_geometry::{
///     CounterLayout, ExtentWireWidth, GroupIndexForm, PieceGeometryForm,
/// };
/// use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm};
///
/// // Arrange
/// let declaration = FirstFinderStageMemberDeclaration::canonical_bootstrap_declaration();
/// let plan_parameters = FirstFinderStagePlanParameters::try_new(
///     FirstFinderStagePlanParametersConstructorParams {
///         origin: FirstFinderBootstrapOrigin::DirectOnMiss,
///         compatibility_statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
///         commitment_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///         counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///         wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
///         chain_forms: SuiteChainFormsIdentifier::ChainPq,
///         signed_intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
///         min_settlement_tier: SettlementTierIdentifier::Hard,
///         require_self_grant_on_completion: true,
///         require_persistent_seeding_on_completion: true,
///         content_byte_limit_policy: ContentByteLimitPolicy::Unbounded,
///         max_verified_slice_bytes: MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES,
///         max_frame_bytes: MAX_FIRST_FINDER_FRAME_BYTES,
///     },
/// )?;
/// let foreground_ingest = ForegroundIngestInputForm::try_new(
///     ForegroundIngestInputFormConstructorParams {
///         plaintext_root_form: MerkleRootForm::PlaintextPublic {
///             codec_kind: MerkleCodecKind::EvmAbi,
///         },
///         upstream_attestation_presence: UpstreamAttestationPresence::SignedSourceStatement,
///         attestation_scheme: Some(SignatureSchemeId::EcdsaP256),
///         content_byte_limit_policy: ContentByteLimitPolicy::Unbounded,
///         max_verified_slice_bytes: MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES,
///         max_frame_bytes: MAX_FIRST_FINDER_FRAME_BYTES,
///     },
/// )?;
/// let deployment_id_form = DeploymentIdFormDescriptor::CanonicalBytes64;
/// let deployment_bootstrap = DeploymentBootstrapInputForm::try_new(
///     DeploymentBootstrapInputFormConstructorParams {
///         origin: FirstFinderBootstrapOrigin::DirectOnMiss,
///         compatibility_statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
///         deployment_id_form,
///         deployment_id_single_use_form: deployment_id_form.single_use_form_descriptor(),
///         piece_geometry_form: PieceGeometryForm::EvmAbi {
///             counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///             extent_width: ExtentWireWidth::SixtyFour,
///         },
///         group_index_form: GroupIndexForm::EvmAbi,
///         ciphertext_root_form: MerkleRootForm::Ciphertext {
///             scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///             codec_kind: MerkleCodecKind::EvmAbi,
///         },
///         sidecar_root_form: MerkleRootForm::Sidecar {
///             scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///             codec_kind: MerkleCodecKind::EvmAbi,
///         },
///         randomness_policy: FirstFinderRandomnessPolicy::CsprngOnly,
///         piece_group_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
///         entropy_draw_secret_form: SecretFormDescriptor::EntropyDraw {
///             declared_byte_length: 32,
///         },
///         piece_group_key_secret_form: SecretFormDescriptor::PieceGroupKey {
///             declared_byte_length: AES_256_PIECE_GROUP_KEY_BYTES,
///         },
///         cipher_state_secret_form: SecretFormDescriptor::CipherState {
///             declared_byte_length: 48,
///         },
///         trapdoor_intermediate_secret_form: Some(
///             SecretFormDescriptor::TrapdoorSetupIntermediate {
///                 declared_byte_length: MIN_C12_MP_TRAPDOOR_T0_BYTES,
///             },
///         ),
///     },
/// )?;
/// let escrow_kem_and_delivery = EscrowKemAndDeliveryInputForm::try_new(
///     EscrowKemAndDeliveryInputFormConstructorParams {
///         parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
///         issuance_secret_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
///         issuance_secret_custody_form: SingleUseFormDescriptor::AssetScoped {
///             secret_form: SecretFormDescriptor::IssuanceSecret {
///                 declared_byte_length: MAX_C12_MP_ISSUANCE_SECRET_ENCODED_BYTES,
///             },
///         },
///         credential_product_form: CredentialProductFormDescriptor::C12MpCat5Asset,
///         reissue_witness_form: ReissueWitnessFormDescriptor::C12MpCat5AssetMint,
///         capsule_form: CapsuleFormDescriptor::C12MpCat5Asset,
///         encapsulated_key_form: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
///         wrapped_piece_group_key_form:
///             WrappedPieceGroupKeyFormDescriptor::Kmac256SixtyFourIvSixtyFour,
///         sidecar_entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
///         finder_envelope_public_key_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
///         self_grant_envelope_form: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
///         self_grant_wrap_coins_form: WrapCoinsFormDescriptor::C12MpCat5AssetMlwe,
///         self_grant_statement_form:
///             DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
///         self_grant_proof_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
///         self_grant_interval_form: IntervalIndexFormDescriptor::GenesisZero,
///     },
/// )?;
/// let registration_and_seeding = RegistrationAndSeedingInputForm::try_new(
///     RegistrationAndSeedingInputFormConstructorParams {
///         authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
///         hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
///         suite_id_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
///         parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
///         principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
///         entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
///         min_settlement_tier: SettlementTierIdentifier::Hard,
///         content_terms_form: ContentTermsFormDescriptor::RightsHolder,
///         handshake_key_commitment_form:
///             HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///         authority_pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
///         signed_intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
///         caip2_namespace: Caip2ChainNamespace::ChainPq,
///         ciphertext_locator_form: SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
///             scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///             codec_kind: SwarmCodecKind::EvmAbi,
///         },
///         sidecar_locator_form: SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
///             scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///             codec_kind: SwarmCodecKind::EvmAbi,
///         },
///         idempotency_scope: ExecutionIdempotencyScopeKind::StageExecution,
///         outcome_record_version: SettlementOutcomeRecordVersion::V1,
///         output_slot_custody_mode: OutputSlotCustodyMode::PublicMultiUse,
///     },
/// )?;
/// let params = FirstFinderStageAcceptanceParams {
///     declaration: &declaration,
///     plan_parameters,
///     input_forms: FirstFinderStageInputFormBundle {
///         foreground_ingest,
///         deployment_bootstrap,
///         escrow_kem_and_delivery,
///         registration_and_seeding,
///     },
///     collaborators: FirstFinderStageCollaboratorSet::canonical_bootstrap(),
///     finality_wiring: FirstFinderStageFinalityWiring {
///         compensable_finalizer_wired: true,
///         compensable_compensation_wired: true,
///         lease_fenced_reconciliation_wired: true,
///         upstream_non_compensable_irreversible_stage_present: false,
///         downstream_refusal_capable_stage_after_terminal: false,
///     },
/// };
///
/// // Act
/// let accepted = admit_first_finder_stage_composition(params)?;
///
/// // Assert
/// assert_eq!(accepted.member(), FirstFinderStageIdentifier::Bootstrap);
/// assert_eq!(accepted.origin(), FirstFinderBootstrapOrigin::DirectOnMiss);
/// assert_eq!(
///     accepted.compatibility_statement_form(),
///     CompatibilityStatementFormDescriptor::PurePostQuantumLattice
/// );
/// assert_eq!(accepted.commitment_scheme_id(), CommitmentSchemeId::CtMerkle512_4kV1);
/// assert_eq!(accepted.output_forms().len(), 3);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn admit_first_finder_stage_composition(
    params: FirstFinderStageAcceptanceParams<'_>,
) -> FirstFinderStageAcceptanceReturn {
    verify_collaborators_origin_and_slots(&params)?;
    verify_suite_commitment_and_layout(&params)?;
    verify_chain_policy_and_finality(&params)?;
    compute_and_verify_output_forms(&params)
}
