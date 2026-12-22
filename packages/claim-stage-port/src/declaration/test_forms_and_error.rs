//! Unit tests for `ClaimStageInputFormDescriptor` and `ClaimStageOutputFormDescriptor` projections, deterministic `Ord`, and secret-free `ClaimStageDeclarationError` formatting in [`super`].

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseScope,
};
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, PieceGroupKeyFormDescriptor, SidecarEntryFormDescriptor,
    SidecarWrapSuiteIdentifier,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentAuthorityPosture,
    DeploymentHashCardFormDescriptor, SuiteChainFormsIdentifier,
};
use protocol_products::credential_forms::{
    CredentialProductFormDescriptor, IssuanceSecretFormDescriptor, ParameterSetFormDescriptor,
    ReissueWitnessFormDescriptor,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryPurpose, DeliveryStatementFormDescriptor, VerifierForm,
};
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, ContentTermsFormDescriptor, DeploymentIdFormDescriptor,
    EntitlementIdFormDescriptor, IntervalIndexFormDescriptor, ParameterSetDigestFormDescriptor,
    PrincipalIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    WrapCoinsFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimProofClassIdentifier, ClaimVoucherFormDescriptor, IntentActionKind,
    SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
    ReplayKeyingModeIdentifier, SignatureSchemeId,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleRootForm, PlaintextRootDisclosureMode,
};
use protocol_products::piece_geometry::{CounterLayout, ExtentWireWidth, PieceGeometryForm};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm};

use super::interface::{
    ClaimStageCrashRepetitionPolicy, ClaimStageCrossSlotRelation, ClaimStageDeclarationDomain,
    ClaimStageDeclarationError, ClaimStageFinalityMode, ClaimStageInheritedProperty,
    ClaimStageInputFormDescriptor, ClaimStageInputSlot, ClaimStageOperation,
    ClaimStageOutputFormDescriptor, ClaimStageOutputInheritance, ClaimStageOutputSlot,
    IssuanceHandoverPolicy, ParameterSetLifecycleAction, SidecarMutationPolicy,
    VerifierKeyStatusPolicy,
};
use super::mock::{ClaimStageOutputInheritanceOverrides, build_claim_stage_output_inheritance};

/// Covers: PC-03, PC-05, PC-06, PC-07, CD-06, LC-09, X33, BRANCH-CLOSED-SET-ORDER, BRANCH-INPUT-FORM-SLOT-AND-CUSTODY, BRANCH-OUTPUT-FORM-SLOT-AND-INHERITANCE
/// Contract: every ClaimStageInputFormDescriptor and ClaimStageOutputFormDescriptor variant projects its exact slot, single-use flag, or inherited input-slot slice and maintains deterministic Ord ordering across distinct variants and single-field pairs alongside ClaimStageOutputInheritance.
/// Arrange: representative instances of all 11 ClaimStageInputFormDescriptor variants, all 6 ClaimStageOutputFormDescriptor variants, same-variant single-field pairs for both descriptors, and single-field-stepped ClaimStageOutputInheritance values.
/// Act: evaluate input_slot/is_single_use, output_slot/inherits_from_input_slots, and Ord/BTreeSet ordering across all variants and single-field pairs.
/// Assert: every variant projects its exact independent slot/custody/inheritance slice and orders strictly ascending by declared variant and single-field order.
#[test]
fn input_and_output_form_descriptors_project_slots_custody_inheritances_and_ord() {
    // Arrange
    let geometry_form = PieceGeometryForm::EvmAbi {
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        extent_width: ExtentWireWidth::TwoFiftySix,
    };
    let sidecar_locator = SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let ciphertext_locator = SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let input_same_variant_low = ClaimStageInputFormDescriptor::ClaimantParameterSet {
        parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
        digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        lifecycle_action: ParameterSetLifecycleAction::RegisterAndMarkLive,
    };
    let input_same_variant_high = ClaimStageInputFormDescriptor::ClaimantParameterSet {
        parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
        digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        lifecycle_action: ParameterSetLifecycleAction::PreserveLive,
    };
    let output_same_variant_low = ClaimStageOutputFormDescriptor::AddedSidecar {
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        sidecar_entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
        sidecar_root_form: MerkleRootForm::Sidecar {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::EvmAbi,
        },
        sidecar_locator_form: sidecar_locator,
        mutation_policy: SidecarMutationPolicy::AppendForNewlyLiveSet,
    };
    let output_same_variant_high = ClaimStageOutputFormDescriptor::AddedSidecar {
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        sidecar_entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
        sidecar_root_form: MerkleRootForm::Sidecar {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::EvmAbi,
        },
        sidecar_locator_form: sidecar_locator,
        mutation_policy: SidecarMutationPolicy::FullLiveSetCoverage,
    };
    let input_forms = [
        ClaimStageInputFormDescriptor::Voucher {
            voucher_form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
            proof_class: ClaimProofClassIdentifier::Provenance,
            replay_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
            claim_set_root_form: MerkleRootForm::ClaimSet {
                codec_kind: MerkleCodecKind::EvmAbi,
            },
            single_use_material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
        },
        ClaimStageInputFormDescriptor::Intent {
            intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
            caip2_namespace: Caip2ChainNamespace::ChainPq,
            action_kind: IntentActionKind::ClaimEscrow,
            replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
            single_use_material_kind: PublicSingleUseMaterialKind::SignedIntent,
        },
        ClaimStageInputFormDescriptor::ClaimantParameterSet {
            parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
            digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
            lifecycle_action: ParameterSetLifecycleAction::RegisterAndMarkLive,
        },
        ClaimStageInputFormDescriptor::ClaimantPqAnchor {
            pq_commitment_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            signer_scheme: SignatureSchemeId::MlDsa87,
        },
        ClaimStageInputFormDescriptor::VerifierKey {
            handshake_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            verifier_scheme: SignatureSchemeId::MlDsa87,
            key_status_policy: VerifierKeyStatusPolicy::ActiveWithinWindow,
        },
        ClaimStageInputFormDescriptor::EscrowHashCard {
            hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
            statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
            chain_forms: SuiteChainFormsIdentifier::ChainPq,
            authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
            geometry_form,
            plaintext_disclosure: PlaintextRootDisclosureMode::Public,
        },
        ClaimStageInputFormDescriptor::HandoverSecret {
            issuance_secret_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
            secret_material_kind: SecretMaterialKind::IssuanceSecret,
            secret_custody_class: SecretCustodyClass::CustodyProtected,
            single_use_scope: SingleUseScope::AssetScope,
            handover_envelope_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
        },
        ClaimStageInputFormDescriptor::HandoverProof {
            statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
            proof_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
            verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
        },
        ClaimStageInputFormDescriptor::SidecarBundle {
            sidecar_entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
            capsule_form: CapsuleFormDescriptor::C12MpCat5Asset,
            wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
            sidecar_root_form: MerkleRootForm::Sidecar {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::EvmAbi,
            },
            sidecar_locator_form: sidecar_locator,
            mutation_policy: SidecarMutationPolicy::AppendForNewlyLiveSet,
        },
        ClaimStageInputFormDescriptor::SuccessorDeployment {
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            deployment_id_single_use: DeploymentIdFormDescriptor::CanonicalBytes64
                .single_use_form_descriptor(),
            piece_geometry_form: geometry_form,
            piece_group_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
            content_terms_form: ContentTermsFormDescriptor::RightsHolder,
            ciphertext_locator_form: ciphertext_locator,
            settlement_tier: SettlementTierIdentifier::Hard,
        },
        ClaimStageInputFormDescriptor::ReplacementDelivery {
            statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
            proof_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
            envelope_form: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
            wrap_coins_form: WrapCoinsFormDescriptor::C12MpCat5AssetMlwe,
            witness_form: ReissueWitnessFormDescriptor::C12MpCat5AssetMint,
            credential_form: CredentialProductFormDescriptor::C12MpCat5Asset,
            entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
            interval_form: IntervalIndexFormDescriptor::PostGenesisPositive,
            purpose: DeliveryPurpose::Replacement,
        },
    ];
    let output_forms = [
        ClaimStageOutputFormDescriptor::AuthorityReceipt {
            voucher_form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
            principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            claimant_parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
            parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
            suite_id_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
            execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
            custody_mode: OutputSlotCustodyMode::PublicMultiUse,
            outcome_record_version: SettlementOutcomeRecordVersion::V1,
        },
        ClaimStageOutputFormDescriptor::HandoverAcceptance {
            issuance_secret_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
            handover_policy: IssuanceHandoverPolicy::EncryptedWithCompatibilityProof,
            envelope_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
            custody_mode: OutputSlotCustodyMode::EncryptedSingleUseClaimOnce,
        },
        ClaimStageOutputFormDescriptor::AddedSidecar {
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
            sidecar_entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
            sidecar_root_form: MerkleRootForm::Sidecar {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::EvmAbi,
            },
            sidecar_locator_form: sidecar_locator,
            mutation_policy: SidecarMutationPolicy::AppendForNewlyLiveSet,
        },
        ClaimStageOutputFormDescriptor::SuccessorHashCard {
            hash_card_form: DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            piece_geometry_form: geometry_form,
            plaintext_root_form: MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::EvmAbi,
            },
            ciphertext_root_form: MerkleRootForm::Ciphertext {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::EvmAbi,
            },
            sidecar_entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
            ciphertext_locator_form: ciphertext_locator,
            sidecar_locator_form: sidecar_locator,
        },
        ClaimStageOutputFormDescriptor::MigratedCredential {
            statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
            proof_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
            envelope_form: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
            entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
            interval_form: IntervalIndexFormDescriptor::PostGenesisPositive,
            purpose: DeliveryPurpose::Replacement,
        },
        ClaimStageOutputFormDescriptor::RetiredParameterSet {
            parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
            lifecycle_action: ParameterSetLifecycleAction::RetireWhenZeroLiveEntitlements,
            execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
            custody_mode: OutputSlotCustodyMode::PublicMultiUse,
            outcome_record_version: SettlementOutcomeRecordVersion::V1,
        },
    ];
    let first_inheritance = build_claim_stage_output_inheritance(Default::default());
    let inheritance_diff_input_slot =
        build_claim_stage_output_inheritance(ClaimStageOutputInheritanceOverrides {
            source_input_slot: Some(ClaimStageInputSlot::Intent),
            ..Default::default()
        });
    let inheritance_diff_property =
        build_claim_stage_output_inheritance(ClaimStageOutputInheritanceOverrides {
            source_input_slot: Some(ClaimStageInputSlot::Intent),
            preserved_property: Some(ClaimStageInheritedProperty::ClaimantParameterSetDigest),
            ..Default::default()
        });
    let second_inheritance =
        build_claim_stage_output_inheritance(ClaimStageOutputInheritanceOverrides {
            output_slot: Some(ClaimStageOutputSlot::RetiredParameterSet),
            ..Default::default()
        });

    // Act
    let projected_inputs: Vec<(ClaimStageInputSlot, bool)> = input_forms
        .iter()
        .map(|form| (form.input_slot(), form.is_single_use()))
        .collect();
    let ordered_inputs: Vec<ClaimStageInputFormDescriptor> = input_forms
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let projected_outputs: Vec<(ClaimStageOutputSlot, &'static [ClaimStageInputSlot])> =
        output_forms
            .iter()
            .map(|form| (form.output_slot(), form.inherits_from_input_slots()))
            .collect();
    let ordered_outputs: Vec<ClaimStageOutputFormDescriptor> = output_forms
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_inheritances: Vec<ClaimStageOutputInheritance> = BTreeSet::from([
        second_inheritance,
        inheritance_diff_property,
        inheritance_diff_input_slot,
        first_inheritance,
    ])
    .into_iter()
    .collect();
    let input_single_field_ordered = input_same_variant_low < input_same_variant_high;
    let output_single_field_ordered = output_same_variant_low < output_same_variant_high;

    // Assert
    assert_eq!(ordered_inputs.as_slice(), &input_forms);
    assert_eq!(ordered_outputs.as_slice(), &output_forms);
    assert!(input_single_field_ordered);
    assert!(output_single_field_ordered);
    assert_eq!(
        ordered_inheritances,
        vec![
            first_inheritance,
            inheritance_diff_input_slot,
            inheritance_diff_property,
            second_inheritance,
        ]
    );
    assert_eq!(
        projected_inputs,
        vec![
            (ClaimStageInputSlot::Voucher, true),
            (ClaimStageInputSlot::Intent, true),
            (ClaimStageInputSlot::ClaimantParameterSet, false),
            (ClaimStageInputSlot::ClaimantPqAnchor, false),
            (ClaimStageInputSlot::VerifierKey, false),
            (ClaimStageInputSlot::EscrowHashCard, false),
            (ClaimStageInputSlot::HandoverSecret, true),
            (ClaimStageInputSlot::HandoverProof, false),
            (ClaimStageInputSlot::SidecarBundle, false),
            (ClaimStageInputSlot::SuccessorDeployment, true),
            (ClaimStageInputSlot::ReplacementDelivery, true),
        ]
    );
    assert_eq!(
        projected_outputs,
        vec![
            (
                ClaimStageOutputSlot::AuthorityReceipt,
                [
                    ClaimStageInputSlot::Voucher,
                    ClaimStageInputSlot::Intent,
                    ClaimStageInputSlot::ClaimantParameterSet,
                    ClaimStageInputSlot::ClaimantPqAnchor,
                    ClaimStageInputSlot::VerifierKey,
                    ClaimStageInputSlot::EscrowHashCard,
                ]
                .as_slice(),
            ),
            (
                ClaimStageOutputSlot::HandoverAcceptance,
                [
                    ClaimStageInputSlot::HandoverSecret,
                    ClaimStageInputSlot::HandoverProof,
                ]
                .as_slice(),
            ),
            (
                ClaimStageOutputSlot::AddedSidecar,
                [
                    ClaimStageInputSlot::Intent,
                    ClaimStageInputSlot::EscrowHashCard,
                    ClaimStageInputSlot::SidecarBundle,
                ]
                .as_slice(),
            ),
            (
                ClaimStageOutputSlot::SuccessorHashCard,
                [
                    ClaimStageInputSlot::Intent,
                    ClaimStageInputSlot::EscrowHashCard,
                    ClaimStageInputSlot::SidecarBundle,
                    ClaimStageInputSlot::SuccessorDeployment,
                ]
                .as_slice(),
            ),
            (
                ClaimStageOutputSlot::MigratedCredential,
                [
                    ClaimStageInputSlot::Intent,
                    ClaimStageInputSlot::EscrowHashCard,
                    ClaimStageInputSlot::ClaimantParameterSet,
                    ClaimStageInputSlot::ReplacementDelivery,
                ]
                .as_slice(),
            ),
            (
                ClaimStageOutputSlot::RetiredParameterSet,
                [
                    ClaimStageInputSlot::Intent,
                    ClaimStageInputSlot::EscrowHashCard,
                ]
                .as_slice(),
            ),
        ]
    );
} // input_and_output_form_descriptors_project_slots_custody_inheritances_and_ord

fn assert_error_bounds<E: Error + Send + Sync + 'static>() {}

/// Covers: PC-03, PC-04, PC-05, PC-06, PC-07, CD-06, LC-09, X33
/// Contract: ClaimStageDeclarationError is Send + Sync + 'static, implements std::error::Error, and renders non-empty distinct secret-free Display text across all 45 variants.
/// Arrange: all 45 ClaimStageDeclarationError variants constructed with representative closed-set metadata.
/// Act: query Error::source and format every variant with Display.
/// Assert: ClaimStageDeclarationError satisfies Send + Sync + 'static + Error, all 45 rendered Display messages are non-empty and unique, and Error::source returns None for every variant.
#[test]
fn declaration_error_is_thread_safe_and_formats_all_forty_five_variants() {
    // Arrange
    let errors = [
        ClaimStageDeclarationError::UnknownIdentifierName {
            domain: ClaimStageDeclarationDomain::Member,
            unrecognized_name: "bad".to_owned(),
        },
        ClaimStageDeclarationError::UnknownWireCode {
            domain: ClaimStageDeclarationDomain::Member,
            wire_code: 0_u8,
        },
        ClaimStageDeclarationError::ClaimSetRecordCountOutOfBounds {
            actual_count: 0,
            min_count: 1,
            max_count: 1_024,
        },
        ClaimStageDeclarationError::LiveParameterSetCountOutOfBounds {
            operation: ClaimStageOperation::ClaimEscrow,
            actual_count: 1,
            min_count: 2,
            max_count: 32,
        },
        ClaimStageDeclarationError::VoucherValidityWindowOutOfBounds {
            actual_seconds: 0,
            min_seconds: 1,
            max_seconds: 86_400,
        },
        ClaimStageDeclarationError::HandoverNotAdmittedForOperation {
            operation: ClaimStageOperation::AddSidecar,
            handover_policy: IssuanceHandoverPolicy::EncryptedWithCompatibilityProof,
        },
        ClaimStageDeclarationError::SidecarMutationPolicyMismatch {
            operation: ClaimStageOperation::AddSidecar,
            actual_policy: SidecarMutationPolicy::Unchanged,
        },
        ClaimStageDeclarationError::ParameterSetLifecycleActionMismatch {
            operation: ClaimStageOperation::ClaimEscrow,
            actual_action: ParameterSetLifecycleAction::PreserveLive,
        },
        ClaimStageDeclarationError::FinalizerRetryRequiresCompensableFinality {
            finality_mode: ClaimStageFinalityMode::Terminal,
        },
        ClaimStageDeclarationError::ExecutionScopeMismatchForCrashPolicy {
            crash_policy: ClaimStageCrashRepetitionPolicy::KeyFencedCustodyReplay,
            execution_scope: ExecutionIdempotencyScopeKind::SagaFinalizer,
        },
        ClaimStageDeclarationError::NonIrreversibleWriteStageRefused,
        ClaimStageDeclarationError::PostEffectRefusalWithoutRefusalCapability,
        ClaimStageDeclarationError::PostEffectRefusalRequiresCompensableFinality {
            non_compensable_mode: ClaimStageFinalityMode::Resumable,
        },
        ClaimStageDeclarationError::FinalizerRetryWithoutCompensableFinality,
        ClaimStageDeclarationError::EmptyAdmittedFinalityModes,
        ClaimStageDeclarationError::EmptyAdmittedCrashRepetitionPolicies,
        ClaimStageDeclarationError::MissingKeyFencedCustodyReplayPolicy,
        ClaimStageDeclarationError::MissingIdempotencyStoreInnerCapability,
        ClaimStageDeclarationError::EmptyAcceptedInputForms,
        ClaimStageDeclarationError::EmptyInputSlotFormSet {
            slot: ClaimStageInputSlot::Voucher,
        },
        ClaimStageDeclarationError::InputFormSlotMismatch {
            expected_slot: ClaimStageInputSlot::Voucher,
            actual_slot: ClaimStageInputSlot::Intent,
        },
        ClaimStageDeclarationError::MissingRequiredInputSlot {
            operation: ClaimStageOperation::ClaimEscrow,
            slot: ClaimStageInputSlot::Voucher,
        },
        ClaimStageDeclarationError::EmptyEmittedOutputForms,
        ClaimStageDeclarationError::EmptyOutputSlotFormSet {
            slot: ClaimStageOutputSlot::AuthorityReceipt,
        },
        ClaimStageDeclarationError::OutputFormSlotMismatch {
            expected_slot: ClaimStageOutputSlot::AuthorityReceipt,
            actual_slot: ClaimStageOutputSlot::AddedSidecar,
        },
        ClaimStageDeclarationError::MissingRequiredOutputSlot {
            operation: ClaimStageOperation::ClaimEscrow,
            slot: ClaimStageOutputSlot::AuthorityReceipt,
        },
        ClaimStageDeclarationError::HandoverSlotsNotAdmittedForOperation {
            operation: ClaimStageOperation::AddSidecar,
        },
        ClaimStageDeclarationError::IncompleteHandoverSlotPairing,
        ClaimStageDeclarationError::EmptyOutputInheritances,
        ClaimStageDeclarationError::UndeclaredInheritanceSlot {
            output_slot: ClaimStageOutputSlot::AuthorityReceipt,
            source_input_slot: ClaimStageInputSlot::Voucher,
        },
        ClaimStageDeclarationError::MissingMandatoryCrossSlotRelation {
            operation: ClaimStageOperation::ClaimEscrow,
            relation: ClaimStageCrossSlotRelation::ExplicitNonceAntiReplay,
        },
        ClaimStageDeclarationError::NonMlDsa87ClaimantAnchor {
            actual_scheme: SignatureSchemeId::Ed25519,
        },
        ClaimStageDeclarationError::InvalidReplayKeyingMode {
            slot: ClaimStageInputSlot::Voucher,
            actual_mode: ReplayKeyingModeIdentifier::RotationCounter,
        },
        ClaimStageDeclarationError::InvalidSingleUseMaterialKind {
            slot: ClaimStageInputSlot::Voucher,
            actual_kind: PublicSingleUseMaterialKind::SignedIntent,
        },
        ClaimStageDeclarationError::InvalidClaimSetRootForm {
            actual_form: MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::EvmAbi,
            },
        },
        ClaimStageDeclarationError::IntentNamespaceMismatch {
            intent_form: SignedIntentFormDescriptor::EvmEip712,
            caip2_namespace: Caip2ChainNamespace::ChainPq,
        },
        ClaimStageDeclarationError::IntentActionMismatch {
            operation: ClaimStageOperation::ClaimEscrow,
            actual_action: IntentActionKind::AddSidecar,
        },
        ClaimStageDeclarationError::InvalidHandoverSecretMaterialKind {
            actual_kind: SecretMaterialKind::PieceGroupKey,
        },
        ClaimStageDeclarationError::InvalidHandoverSecretCustodyClass {
            actual_class: SecretCustodyClass::MemoryOnly,
        },
        ClaimStageDeclarationError::InvalidHandoverSingleUseScope {
            actual_scope: SingleUseScope::EntitlementScope,
        },
        ClaimStageDeclarationError::DeploymentIdSingleUseFormMismatch {
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            actual_form: SingleUseFormDescriptor::Unscoped {
                secret_form: SecretFormDescriptor::PieceGroupKey {
                    declared_byte_length: 32,
                },
            },
        },
        ClaimStageDeclarationError::InvalidReplacementDeliveryPurpose {
            actual_purpose: DeliveryPurpose::Mint,
        },
        ClaimStageDeclarationError::InvalidReplacementIntervalForm {
            actual_form: IntervalIndexFormDescriptor::GenesisZero,
        },
        ClaimStageDeclarationError::InvalidHandoverAcceptancePolicy {
            actual_policy: IssuanceHandoverPolicy::None,
        },
        ClaimStageDeclarationError::InvalidHandoverAcceptanceCustodyMode {
            actual_mode: OutputSlotCustodyMode::PublicMultiUse,
        },
    ];

    // Act
    let sources_absent: Vec<bool> = errors.iter().map(|err| err.source().is_none()).collect();
    let rendered: BTreeSet<String> = errors.iter().map(ToString::to_string).collect();

    // Assert
    assert_error_bounds::<ClaimStageDeclarationError>();
    assert_eq!(rendered.len(), 45);
    assert!(rendered.iter().all(|msg| !msg.is_empty()));
    assert!(sources_absent.iter().all(|&is_none| is_none));
} // declaration_error_is_thread_safe_and_formats_all_forty_five_variants
