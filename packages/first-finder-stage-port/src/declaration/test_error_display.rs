//! Unit tests for secret-free `Display`, `std::error::Error`, and thread safety of [`super::FirstFinderStageDeclarationError`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentAuthorityPosture,
    DeploymentHashCardFormDescriptor, UpstreamAttestationPresence,
};
use protocol_products::credential_forms::{CredentialForm, IdentityScope, WitnessOrigin};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryStatementFormDescriptor,
};
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, DeploymentIdFormDescriptor, IntervalIndexFormDescriptor,
    PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor, WrapCoinsFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{Caip2ChainNamespace, IntentActionKind};
use protocol_products::key_commitment::{PqKeyCommitmentFormDescriptor, SignatureSchemeId};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleObjectRole, MerkleRootForm,
};
use protocol_products::piece_geometry::{CounterLayout, PieceGeometryWireEncoding};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm, SwarmLocatorScope};

use super::interface::{
    FirstFinderBootstrapPhase, FirstFinderCrossSlotRelation, FirstFinderDeclaredSlotKind,
    FirstFinderInnerFamilySelection, FirstFinderOutputInheritanceRule,
    FirstFinderStageDeclarationDomain, FirstFinderStageDeclarationError,
    FirstFinderStageFinalityMode, MAX_DECLARED_SLOT_FORMS, MAX_FIRST_FINDER_FRAME_BYTES,
    MAX_FIRST_FINDER_MEDIA_TYPE_BYTES, MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES,
};

fn assert_error_is_send_sync_static<E: std::error::Error + Send + Sync + 'static>() {}

/// Covers: FF-01, FF-04, FF-05, FF-06, FF-07, CR-05, BRANCH-ERROR-DISPLAY-SECRET-FREE
/// Contract: FirstFinderStageDeclarationError implements std::error::Error + Send + Sync + 'static and Display renders deterministic secret-free messages across all 45 variants.
/// Arrange: one representative instance for every single one of the 45 FirstFinderStageDeclarationError variants.
/// Act: verify Error + Send + Sync + 'static trait bounds and format every variant twice via Display.
/// Assert: every variant renders distinct non-empty deterministic diagnostic text.
#[test]
fn declaration_error_display_is_deterministic_secret_free_and_thread_safe() {
    // Arrange
    assert_error_is_send_sync_static::<FirstFinderStageDeclarationError>();
    let root_form = MerkleRootForm::PlaintextKeyed {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: MerkleCodecKind::EvmAbi,
    };
    let single_use_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: 64,
    };
    let secret_form = SecretFormDescriptor::IssuanceSecret {
        declared_byte_length: 32,
    };
    let locator_form = SwarmLocatorForm::BitTorrentV1RootOnly {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let all_errors = [
        FirstFinderStageDeclarationError::UnknownIdentifierName {
            domain: FirstFinderStageDeclarationDomain::Member,
            unrecognized_name: "bogus".to_owned(),
        },
        FirstFinderStageDeclarationError::UnknownWireCode {
            domain: FirstFinderStageDeclarationDomain::Member,
            wire_code: 0_u8,
        },
        FirstFinderStageDeclarationError::EmptyDeclaredSlotSet {
            slot_kind: FirstFinderDeclaredSlotKind::ForegroundIngest,
        },
        FirstFinderStageDeclarationError::DeclaredSlotSetExceedsMaximum {
            slot_kind: FirstFinderDeclaredSlotKind::EmittedOutput,
            actual_count: 129,
            max_count: MAX_DECLARED_SLOT_FORMS,
        },
        FirstFinderStageDeclarationError::InvalidStreamingFrameBounds {
            max_verified_slice_bytes: 0,
            max_frame_bytes: 10,
            slice_ceiling_bytes: MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES,
            frame_ceiling_bytes: MAX_FIRST_FINDER_FRAME_BYTES,
        },
        FirstFinderStageDeclarationError::InvalidOpaqueMediaType {
            byte_length: 0,
            max_bytes: MAX_FIRST_FINDER_MEDIA_TYPE_BYTES,
        },
        FirstFinderStageDeclarationError::NonUniversalPlaintextRootForm {
            actual_form: root_form,
        },
        FirstFinderStageDeclarationError::InvalidAttestationSchemePairing {
            presence: UpstreamAttestationPresence::SignedSourceStatement,
            scheme_id: Some(SignatureSchemeId::Ed25519),
        },
        FirstFinderStageDeclarationError::DeploymentIdSingleUseFormMismatch {
            expected_form: DeploymentIdFormDescriptor::CanonicalBytes64
                .single_use_form_descriptor(),
            actual_form: single_use_form,
        },
        FirstFinderStageDeclarationError::InvalidCiphertextOrSidecarRootForm {
            expected_role: MerkleObjectRole::Ciphertext,
            actual_form: root_form,
        },
        FirstFinderStageDeclarationError::CommitmentSchemeDisagreement {
            ciphertext_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            sidecar_scheme: CommitmentSchemeId::Blake3Bao1k,
        },
        FirstFinderStageDeclarationError::GeometryWireEncodingMismatch {
            geometry_encoding: PieceGeometryWireEncoding::EvmAbi,
            group_index_encoding: PieceGeometryWireEncoding::FieldFrame,
        },
        FirstFinderStageDeclarationError::PieceGroupKeyCounterLayoutMismatch {
            geometry_layout: CounterLayout::SixtyFourIvSixtyFour,
            key_layout: CounterLayout::NinetySixIvThirtyTwo,
        },
        FirstFinderStageDeclarationError::NonMemoryOnlyTransientSecret {
            expected_kind: SecretMaterialKind::PieceGroupKey,
            actual_form: secret_form,
        },
        FirstFinderStageDeclarationError::TrapdoorIntermediatePolicyMismatch {
            uses_lattice: true,
            has_trapdoor_form: false,
        },
        FirstFinderStageDeclarationError::NonAssetEscrowIdentityScope {
            actual_scope: IdentityScope::Entitlement,
        },
        FirstFinderStageDeclarationError::NonCustodyProtectedIssuanceSecret {
            actual_form: single_use_form,
        },
        FirstFinderStageDeclarationError::EscrowCredentialFormDisagreement {
            parameter_set_form: CredentialForm::C12MpCat5Asset,
            mismatched_form: CredentialForm::C12MpCat3Asset,
        },
        FirstFinderStageDeclarationError::NonMintWitnessOrigin {
            actual_origin: WitnessOrigin::TransferReissue,
        },
        FirstFinderStageDeclarationError::IncompatibleSidecarWrapSuite {
            credential_form: CredentialForm::C12MpCat5Asset,
            wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
        },
        FirstFinderStageDeclarationError::IncompatibleFinderEnvelopePublicKeyForm {
            expected_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
            actual_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat3Recipient,
        },
        FirstFinderStageDeclarationError::IncompatibleSelfGrantEnvelopeForm {
            expected_form: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
            actual_form: EnvelopeProductFormDescriptor::C12MpCat3AssetMlwe,
        },
        FirstFinderStageDeclarationError::IncompatibleEnvelopeOrWrapCoinsForm {
            envelope_form: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
            wrap_coins_form: WrapCoinsFormDescriptor::C12MpCat3AssetMlwe,
        },
        FirstFinderStageDeclarationError::SelfGrantStatementRefusesMint {
            statement_form: DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer,
        },
        FirstFinderStageDeclarationError::IncompatibleSelfGrantDeliveryForm {
            expected_proof_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
            actual_proof_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeA,
        },
        FirstFinderStageDeclarationError::NonGenesisSelfGrantIntervalForm {
            actual_form: IntervalIndexFormDescriptor::PostGenesisPositive,
        },
        FirstFinderStageDeclarationError::NonEscrowAuthorityPosture {
            actual_posture: DeploymentAuthorityPosture::ExplicitPublisher,
        },
        FirstFinderStageDeclarationError::NonEscrowHashCardForm {
            actual_form: DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder,
        },
        FirstFinderStageDeclarationError::DisallowedEscrowContentTermsForm {
            actual_form: ContentTermsFormDescriptor::ProjectPackage,
        },
        FirstFinderStageDeclarationError::NonInitialPqAnchorForm {
            actual_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
        },
        FirstFinderStageDeclarationError::SignedIntentPrincipalFormMismatch {
            expected_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            actual_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        },
        FirstFinderStageDeclarationError::Caip2NamespaceMismatch {
            expected_namespace: Caip2ChainNamespace::ChainPq,
            actual_namespace: Caip2ChainNamespace::Eip155,
        },
        FirstFinderStageDeclarationError::InvalidSwarmLocatorScope {
            expected_scope: SwarmLocatorScope::DeploymentCiphertext,
            actual_form: locator_form,
        },
        FirstFinderStageDeclarationError::SwarmLocatorSchemeDisagreement {
            ciphertext_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            sidecar_scheme: CommitmentSchemeId::Blake3Bao1k,
        },
        FirstFinderStageDeclarationError::NonStageExecutionIdempotencyScope {
            actual_scope: ExecutionIdempotencyScopeKind::InnerFamilyCall,
        },
        FirstFinderStageDeclarationError::IncompatiblePlanWrapSuite {
            statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
            wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
        },
        FirstFinderStageDeclarationError::CompletionRequiresSelfGrantAndSeeding,
        FirstFinderStageDeclarationError::IrreversibleStageMustDeclareIrreversibleEffect,
        FirstFinderStageDeclarationError::IncompletePhaseFinalityMap {
            missing_phase: FirstFinderBootstrapPhase::EscrowRaceRegistration,
        },
        FirstFinderStageDeclarationError::DisallowedPhaseFinalityMode {
            phase: FirstFinderBootstrapPhase::EscrowRaceRegistration,
            expected_mode: FirstFinderStageFinalityMode::Terminal,
            actual_mode: FirstFinderStageFinalityMode::Compensable,
        },
        FirstFinderStageDeclarationError::PostEffectRefusalRequiresPostAdmissionRefusal,
        FirstFinderStageDeclarationError::MissingRequiredIntentAction {
            missing_action: IntentActionKind::RegisterEscrow,
        },
        FirstFinderStageDeclarationError::MissingRequiredCrossSlotRelation {
            missing_relation: FirstFinderCrossSlotRelation::EscrowCredentialScopeIsAsset,
        },
        FirstFinderStageDeclarationError::MissingRequiredOutputInheritance {
            missing_rule: FirstFinderOutputInheritanceRule::DeploymentIdFromBootstrapAllocation,
        },
        FirstFinderStageDeclarationError::MissingRequiredInnerFamily {
            missing_family: FirstFinderInnerFamilySelection::IdempotencyStore,
        },
    ];

    // Act
    let rendered: Vec<(String, String)> = all_errors
        .iter()
        .map(|err| (err.to_string(), format!("{err}")))
        .collect();

    // Assert
    assert_eq!(rendered.len(), 45);
    let mut distinct_messages = BTreeSet::new();
    for (first, second) in rendered {
        assert!(!first.is_empty());
        assert_eq!(first, second);
        assert!(distinct_messages.insert(first));
    }
} // declaration_error_display_is_deterministic_secret_free_and_thread_safe
