//! Unit tests for [`MigratedCredentialOutput`], [`RetiredParameterSetOutput`], and valid [`ClaimStageOutput`] operation and slot-form projections in [`super`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
};
use protocol_products::capsule_and_key_forms::SidecarEntryFormDescriptor;
use protocol_products::compatibility_suite::DeploymentHashCardFormDescriptor;
use protocol_products::credential_forms::{
    IssuanceSecretFormDescriptor, ParameterSetFormDescriptor,
};
use protocol_products::delivery_statements::{
    DeliveryProofConstructorParamsOverrides, DeliveryProofFormDescriptor, DeliveryPurpose,
    DeliveryStatementConstructorParamsOverrides, DeliveryStatementFormDescriptor,
    build_delivery_proof_product, build_delivery_statement_product,
};
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, DeploymentIdFormDescriptor, EntitlementIdFormDescriptor,
    IntervalIndexConstructorParamsOverrides, IntervalIndexFormDescriptor,
    ParameterSetDigestFormDescriptor, PrincipalIdFormDescriptor, build_interval_index,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductConstructorParamsOverrides,
    EnvelopeProductFormDescriptor, build_envelope_product,
};
use protocol_products::intent_and_voucher_forms::ClaimVoucherFormDescriptor;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleRootForm};
use protocol_products::piece_geometry::{CounterLayout, ExtentWireWidth, PieceGeometryForm};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm};

use crate::declaration::{
    ClaimStageOperation, ClaimStageOutputFormDescriptor, ClaimStageOutputSlot,
    IssuanceHandoverPolicy, MIN_LIVE_PARAMETER_SETS_AT_CLAIM, ParameterSetLifecycleAction,
    SidecarMutationPolicy,
};

use super::interface::{
    ClaimStageOutput, ClaimStagePortValidationError, MigratedCredentialOutput,
    RetiredParameterSetOutput,
};
use super::mock::{
    ClaimEscrowOutputOverrides, MigratedCredentialOutputConstructorParamsOverrides,
    RetiredParameterSetOutputConstructorParamsOverrides, build_added_sidecar_output,
    build_claim_authority_receipt_output, build_claim_escrow_output,
    build_claim_handover_acceptance_output, build_migrated_credential_output,
    build_migrated_credential_output_constructor_params, build_retired_parameter_set_output,
    build_retired_parameter_set_output_constructor_params, build_successor_hash_card_output,
};

/// Covers: CD-06, LC-09, BRANCH-MIGRATED-CREDENTIAL-OUTPUT-INVALID, BRANCH-RETIRED-PARAMETER-SET-OUTPUT-INVALID
/// Contract: MigratedCredentialOutput::try_new and RetiredParameterSetOutput::try_new refuse non-Replacement purpose, disallowed statement/proof purpose, non-PostGenesisPositive interval, statement/proof or envelope mismatch, wrong retirement lifecycle action, non-zero remaining entitlements, and zero timestamps.
/// Arrange: invalid MigratedCredentialOutput and RetiredParameterSetOutput params covering every refusal condition.
/// Act: invoke try_new across all invalid cases.
/// Assert: every call returns its exact ClaimStagePortValidationError variant.
#[test]
fn migrated_credential_and_retired_parameter_set_refuse_invalid_outputs() {
    // Arrange
    let bad_purpose = build_migrated_credential_output_constructor_params(
        MigratedCredentialOutputConstructorParamsOverrides {
            purpose: Some(DeliveryPurpose::Mint),
            ..Default::default()
        },
    );
    let bad_stmt_purpose = build_migrated_credential_output_constructor_params(
        MigratedCredentialOutputConstructorParamsOverrides {
            delivery_statement: Some(build_delivery_statement_product(
                DeliveryStatementConstructorParamsOverrides {
                    form_descriptor: Some(
                        DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer,
                    ),
                    view: None,
                },
            )),
            ..Default::default()
        },
    );
    let bad_proof_purpose = build_migrated_credential_output_constructor_params(
        MigratedCredentialOutputConstructorParamsOverrides {
            delivery_proof: Some(build_delivery_proof_product(
                DeliveryProofConstructorParamsOverrides {
                    form_descriptor: Some(DeliveryProofFormDescriptor::SchnorrG2DirectTransfer),
                    view: None,
                },
            )),
            ..Default::default()
        },
    );
    let bad_interval = build_migrated_credential_output_constructor_params(
        MigratedCredentialOutputConstructorParamsOverrides {
            new_interval: Some(build_interval_index(
                IntervalIndexConstructorParamsOverrides {
                    form_descriptor: Some(IntervalIndexFormDescriptor::GenesisZero),
                    view: None,
                },
            )),
            ..Default::default()
        },
    );
    let bad_proof_match = build_migrated_credential_output_constructor_params(
        MigratedCredentialOutputConstructorParamsOverrides {
            delivery_proof: Some(build_delivery_proof_product(
                DeliveryProofConstructorParamsOverrides {
                    form_descriptor: Some(DeliveryProofFormDescriptor::Lnp22VeCat5RegimeA),
                    view: None,
                },
            )),
            ..Default::default()
        },
    );
    let bad_env = build_migrated_credential_output_constructor_params(
        MigratedCredentialOutputConstructorParamsOverrides {
            wrapped_credential_envelope: Some(build_envelope_product(
                EnvelopeProductConstructorParamsOverrides {
                    form_descriptor: Some(EnvelopeProductFormDescriptor::C12MpCat3AssetMlwe),
                    view: None,
                },
            )),
            ..Default::default()
        },
    );
    let bad_mig_ts = build_migrated_credential_output_constructor_params(
        MigratedCredentialOutputConstructorParamsOverrides {
            settled_at_unix_millis: Some(0),
            ..Default::default()
        },
    );
    let bad_retire_action = build_retired_parameter_set_output_constructor_params(
        RetiredParameterSetOutputConstructorParamsOverrides {
            lifecycle_action: Some(ParameterSetLifecycleAction::PreserveLive),
            ..Default::default()
        },
    );
    let bad_retire_count = build_retired_parameter_set_output_constructor_params(
        RetiredParameterSetOutputConstructorParamsOverrides {
            remaining_live_entitlement_count: Some(1),
            ..Default::default()
        },
    );
    let bad_retire_ts = build_retired_parameter_set_output_constructor_params(
        RetiredParameterSetOutputConstructorParamsOverrides {
            settled_at_unix_millis: Some(0),
            ..Default::default()
        },
    );

    // Act
    let mig_purpose_res = MigratedCredentialOutput::try_new(bad_purpose);
    let mig_stmt_res = MigratedCredentialOutput::try_new(bad_stmt_purpose);
    let mig_proof_purpose_res = MigratedCredentialOutput::try_new(bad_proof_purpose);
    let mig_interval_res = MigratedCredentialOutput::try_new(bad_interval);
    let mig_proof_match_res = MigratedCredentialOutput::try_new(bad_proof_match);
    let mig_env_res = MigratedCredentialOutput::try_new(bad_env);
    let mig_ts_res = MigratedCredentialOutput::try_new(bad_mig_ts);
    let ret_action_res = RetiredParameterSetOutput::try_new(bad_retire_action);
    let ret_count_res = RetiredParameterSetOutput::try_new(bad_retire_count);
    let ret_ts_res = RetiredParameterSetOutput::try_new(bad_retire_ts);

    // Assert
    assert_eq!(
        mig_purpose_res,
        Err(
            ClaimStagePortValidationError::InvalidReplacementDeliveryPurpose {
                actual_purpose: DeliveryPurpose::Mint,
            }
        )
    );
    assert_eq!(
        mig_stmt_res,
        Err(
            ClaimStagePortValidationError::InvalidReplacementDeliveryPurpose {
                actual_purpose: DeliveryPurpose::Replacement,
            }
        )
    );
    assert_eq!(
        mig_proof_purpose_res,
        Err(
            ClaimStagePortValidationError::InvalidReplacementDeliveryPurpose {
                actual_purpose: DeliveryPurpose::Replacement,
            }
        )
    );
    assert_eq!(
        mig_interval_res,
        Err(
            ClaimStagePortValidationError::InvalidReplacementIntervalForm {
                actual_form: IntervalIndexFormDescriptor::GenesisZero,
            }
        )
    );
    assert_eq!(
        mig_proof_match_res,
        Err(ClaimStagePortValidationError::StatementProofMismatch)
    );
    assert_eq!(
        mig_env_res,
        Err(ClaimStagePortValidationError::EnvelopeMismatch)
    );
    assert_eq!(
        mig_ts_res,
        Err(ClaimStagePortValidationError::ZeroSettlementTimestamp)
    );
    assert_eq!(
        ret_action_res,
        Err(
            ClaimStagePortValidationError::InvalidRetirementLifecycleAction {
                actual_action: ParameterSetLifecycleAction::PreserveLive,
            }
        )
    );
    assert_eq!(
        ret_count_res,
        Err(
            ClaimStagePortValidationError::NonZeroRemainingLiveEntitlements {
                remaining_live_entitlement_count: 1,
            }
        )
    );
    assert_eq!(
        ret_ts_res,
        Err(ClaimStagePortValidationError::ZeroSettlementTimestamp)
    );
} // migrated_credential_and_retired_parameter_set_refuse_invalid_outputs

/// Covers: PC-03, PC-05, PC-06, PC-07, CD-06, LC-09, X33, BRANCH-STAGE-OUTPUT-VALID-AND-PROJECTIONS
/// Contract: all six validated output constructors admit valid parameters, expose receipt live-count and timestamp readers plus exact output_form_descriptor projections, and ClaimStageOutput projects exact ClaimStageOperation and output_slot_forms including optional HandoverAcceptance.
/// Arrange: valid built instances of all six output types plus ClaimEscrowOutput with and without HandoverAcceptance, paired with independent expected ClaimStageOutputFormDescriptor literals.
/// Act: wrap each into ClaimStageOutput and query operation(), output_slot_forms(), and authority-receipt live_parameter_set_count/settled_at_unix_millis readers.
/// Assert: every ClaimStageOutput arm returns its exact ClaimStageOperation and exact BTreeMap<ClaimStageOutputSlot, ClaimStageOutputFormDescriptor> matching independent form-descriptor literals, and authority receipt reports MIN_LIVE_PARAMETER_SETS_AT_CLAIM and a positive settlement timestamp.
#[test]
fn valid_stage_outputs_project_operations_and_output_slot_forms() {
    // Arrange
    let receipt = build_claim_authority_receipt_output(Default::default());
    let handover = build_claim_handover_acceptance_output(Default::default());
    let expected_receipt_form = ClaimStageOutputFormDescriptor::AuthorityReceipt {
        voucher_form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        claimant_parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
        parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        suite_id_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
        custody_mode: OutputSlotCustodyMode::PublicMultiUse,
        outcome_record_version: SettlementOutcomeRecordVersion::V1,
    };
    let expected_handover_form = ClaimStageOutputFormDescriptor::HandoverAcceptance {
        issuance_secret_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
        handover_policy: IssuanceHandoverPolicy::EncryptedWithCompatibilityProof,
        envelope_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
        custody_mode: OutputSlotCustodyMode::EncryptedSingleUseClaimOnce,
    };
    let expected_added_form = ClaimStageOutputFormDescriptor::AddedSidecar {
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        sidecar_entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
        sidecar_root_form: MerkleRootForm::Sidecar {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::EvmAbi,
        },
        sidecar_locator_form: SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::EvmAbi,
        },
        mutation_policy: SidecarMutationPolicy::AppendForNewlyLiveSet,
    };
    let expected_successor_form = ClaimStageOutputFormDescriptor::SuccessorHashCard {
        hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        piece_geometry_form: PieceGeometryForm::EvmAbi {
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            extent_width: ExtentWireWidth::TwoFiftySix,
        },
        plaintext_root_form: MerkleRootForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::EvmAbi,
        },
        ciphertext_root_form: MerkleRootForm::Ciphertext {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::EvmAbi,
        },
        sidecar_entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
        ciphertext_locator_form: SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::EvmAbi,
        },
        sidecar_locator_form: SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::EvmAbi,
        },
    };
    let expected_migrated_form = ClaimStageOutputFormDescriptor::MigratedCredential {
        statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
        proof_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
        envelope_form: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
        entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
        interval_form: IntervalIndexFormDescriptor::PostGenesisPositive,
        purpose: DeliveryPurpose::Replacement,
    };
    let expected_retired_form = ClaimStageOutputFormDescriptor::RetiredParameterSet {
        parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        lifecycle_action: ParameterSetLifecycleAction::RetireWhenZeroLiveEntitlements,
        execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
        custody_mode: OutputSlotCustodyMode::PublicMultiUse,
        outcome_record_version: SettlementOutcomeRecordVersion::V1,
    };
    let escrow_no_handover =
        ClaimStageOutput::ClaimEscrow(Box::new(build_claim_escrow_output(Default::default())));
    let escrow_with_handover = ClaimStageOutput::ClaimEscrow(Box::new(build_claim_escrow_output(
        ClaimEscrowOutputOverrides {
            authority_receipt: Some(receipt.clone()),
            handover_acceptance: Some(Some(handover)),
        },
    )));
    let added =
        ClaimStageOutput::AddSidecar(Box::new(build_added_sidecar_output(Default::default())));
    let successor = ClaimStageOutput::PublishSuccessor(Box::new(build_successor_hash_card_output(
        Default::default(),
    )));
    let migrated = ClaimStageOutput::ReplaceCredential(Box::new(build_migrated_credential_output(
        Default::default(),
    )));
    let retired = ClaimStageOutput::RetireParameterSet(Box::new(
        build_retired_parameter_set_output(Default::default()),
    ));

    // Act
    let escrow_no_forms = escrow_no_handover.output_slot_forms();
    let escrow_with_forms = escrow_with_handover.output_slot_forms();
    let added_forms = added.output_slot_forms();
    let successor_forms = successor.output_slot_forms();
    let migrated_forms = migrated.output_slot_forms();
    let retired_forms = retired.output_slot_forms();

    // Assert
    assert_eq!(
        escrow_no_handover.operation(),
        ClaimStageOperation::ClaimEscrow
    );
    assert_eq!(
        escrow_no_forms,
        BTreeMap::from([(
            ClaimStageOutputSlot::AuthorityReceipt,
            expected_receipt_form
        )])
    );
    assert_eq!(
        escrow_with_handover.operation(),
        ClaimStageOperation::ClaimEscrow
    );
    assert_eq!(
        escrow_with_forms,
        BTreeMap::from([
            (
                ClaimStageOutputSlot::AuthorityReceipt,
                expected_receipt_form
            ),
            (
                ClaimStageOutputSlot::HandoverAcceptance,
                expected_handover_form,
            ),
        ])
    );
    assert_eq!(added.operation(), ClaimStageOperation::AddSidecar);
    assert_eq!(
        added_forms,
        BTreeMap::from([(ClaimStageOutputSlot::AddedSidecar, expected_added_form)])
    );
    assert_eq!(successor.operation(), ClaimStageOperation::PublishSuccessor);
    assert_eq!(
        successor_forms,
        BTreeMap::from([(
            ClaimStageOutputSlot::SuccessorHashCard,
            expected_successor_form,
        )])
    );
    assert_eq!(migrated.operation(), ClaimStageOperation::ReplaceCredential);
    assert_eq!(
        migrated_forms,
        BTreeMap::from([(
            ClaimStageOutputSlot::MigratedCredential,
            expected_migrated_form,
        )])
    );
    assert_eq!(retired.operation(), ClaimStageOperation::RetireParameterSet);
    assert_eq!(
        retired_forms,
        BTreeMap::from([(
            ClaimStageOutputSlot::RetiredParameterSet,
            expected_retired_form,
        )])
    );
    assert_eq!(
        receipt.live_parameter_set_count(),
        MIN_LIVE_PARAMETER_SETS_AT_CLAIM
    );
    assert!(receipt.settled_at_unix_millis() > 0);
} // valid_stage_outputs_project_operations_and_output_slot_forms
