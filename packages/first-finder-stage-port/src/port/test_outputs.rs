//! Unit tests covering [`ForegroundCasServedOutput`], [`BootstrapCompletedOutput`], [`BootstrapCheckpointRecordedOutput`], and [`FirstFinderStageOutput`] in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, FencingTokenConstructorParamsOverrides, OutputSlotCustodyMode,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, SettlementOutcomeRecordVersion,
    build_fencing_token, build_settlement_outcome_envelope,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitReceiptOverrides, build_single_use_commit_receipt,
};
use protocol_products::compatibility_suite::{
    DeploymentHashCardConstructorParamsOverrides, DeploymentHashCardFormDescriptor,
    UpstreamAttestationPresence, build_deployment_hash_card_product,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, IntervalIndexConstructorParamsOverrides,
    IntervalIndexFormDescriptor, build_interval_index,
};
use protocol_products::envelope_and_pop_forms::EnvelopeProductFormDescriptor;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleRootForm,
    MerkleRootProductConstructorParamsOverrides, build_merkle_root_product,
};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm};

use crate::declaration::{
    FirstFinderCheckpointKind, FirstFinderEscrowHandoverState, FirstFinderEscrowRaceDisposition,
    FirstFinderStageOutputForm, OpaqueContentMediaTypeOverrides, build_opaque_content_media_type,
};

use super::{
    BootstrapCheckpointRecordedOutput, BootstrapCheckpointRecordedOutputConstructorParamsOverrides,
    BootstrapCompletedOutput, BootstrapCompletedOutputConstructorParamsOverrides,
    FirstFinderStageOutput, FirstFinderStageOutputKind, FirstFinderStagePortValidationError,
    FirstFinderValidatedCheckpointRecordedOutputParamsOverrides, ForegroundCasServedOutput,
    ForegroundCasServedOutputConstructorParamsOverrides,
    build_bootstrap_checkpoint_recorded_output_constructor_params,
    build_bootstrap_completed_output_constructor_params,
    build_first_finder_validated_checkpoint_recorded_output_params,
    build_foreground_cas_served_output_constructor_params,
};

/// Covers: FF-01, FF-02, BRANCH-OUTPUT-FOREGROUND-CAS-INVALID, BRANCH-OUTPUT-FOREGROUND-CAS-VALID
/// Contract: ForegroundCasServedOutput::try_new refuses blank package keys, non-universal roots, and served_before_background_bootstrap == false, while admitting 0-byte and multi-GiB u64 Content Objects plus optional opaque RFC 6838 media_type descriptors and projecting ForegroundCasServed output form.
/// Arrange: explicit named invalid foreground output cases and valid default and 0-byte foreground output cases.
/// Act: invoke ForegroundCasServedOutput::try_new across all cases and wrap the valid output in FirstFinderStageOutput.
/// Assert: each invalid case fails with its exact typed error and the valid outputs preserve committed_content_object_bytes, media_type, served_before_background_bootstrap() == true, and matching kind() and output_form().
#[test]
fn foreground_cas_served_output_validation_and_projection() {
    // Arrange
    let bad_root_form = MerkleRootForm::Sidecar {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: MerkleCodecKind::EvmAbi,
    };
    let invalid_cases = [
        (
            "serve_after_background_bootstrap",
            "BRANCH-OUTPUT-FOREGROUND-CAS-INVALID",
            build_foreground_cas_served_output_constructor_params(
                ForegroundCasServedOutputConstructorParamsOverrides {
                    served_before_background_bootstrap: Some(false),
                    ..Default::default()
                },
            ),
            FirstFinderStagePortValidationError::ForegroundServeMustPrecedeBackgroundBootstrap,
        ),
        (
            "empty_upstream_package_key",
            "BRANCH-OUTPUT-FOREGROUND-CAS-INVALID",
            build_foreground_cas_served_output_constructor_params(
                ForegroundCasServedOutputConstructorParamsOverrides {
                    upstream_package_key: Some(String::new()),
                    ..Default::default()
                },
            ),
            FirstFinderStagePortValidationError::InvalidUpstreamPackageKey {
                byte_length: 0,
                max_bytes: super::MAX_UPSTREAM_PACKAGE_KEY_BYTES,
            },
        ),
        (
            "non_universal_plaintext_root",
            "BRANCH-OUTPUT-FOREGROUND-CAS-INVALID",
            build_foreground_cas_served_output_constructor_params(
                ForegroundCasServedOutputConstructorParamsOverrides {
                    plaintext_root: Some(build_merkle_root_product(
                        MerkleRootProductConstructorParamsOverrides {
                            form: Some(bad_root_form),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            ),
            FirstFinderStagePortValidationError::NonUniversalPlaintextRoot {
                actual_form: bad_root_form,
            },
        ),
    ];
    let media_type = build_opaque_content_media_type(OpaqueContentMediaTypeOverrides::default());
    let valid_zero_byte = build_foreground_cas_served_output_constructor_params(
        ForegroundCasServedOutputConstructorParamsOverrides {
            committed_content_object_bytes: Some(0_u64),
            media_type: Some(Some(media_type.clone())),
            ..Default::default()
        },
    );
    let valid = build_foreground_cas_served_output_constructor_params(Default::default());

    // Act
    let built = ForegroundCasServedOutput::try_new(valid)
        .expect("valid foreground CAS served output succeeds");
    let built_zero = ForegroundCasServedOutput::try_new(valid_zero_byte)
        .expect("0-byte foreground CAS served output with opaque media_type succeeds");
    let wrapped = FirstFinderStageOutput::ForegroundCasServed(Box::new(built.clone()));

    // Assert
    assert!(built.served_before_background_bootstrap());
    assert_eq!(built.committed_content_object_bytes(), 65_536);
    assert_eq!(built.media_type(), None);
    assert_eq!(built_zero.committed_content_object_bytes(), 0_u64);
    assert_eq!(built_zero.media_type(), Some(&media_type));
    assert_eq!(
        wrapped.kind(),
        FirstFinderStageOutputKind::ForegroundCasServed
    );
    assert_eq!(
        wrapped.output_form(),
        FirstFinderStageOutputForm::ForegroundCasServed {
            plaintext_root_form: MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::EvmAbi,
            },
            upstream_attestation_presence: UpstreamAttestationPresence::SignedSourceStatement,
        }
    );
    for (case_name, branch_tag, params, expected_err) in invalid_cases {
        assert_eq!(
            ForegroundCasServedOutput::try_new(params),
            Err(expected_err),
            "case {case_name} ({branch_tag})"
        );
    }
} // foreground_cas_served_output_validation_and_projection

/// Covers: FF-04, FF-05, FF-06, FF-07, FF-08, CR-05, BRANCH-OUTPUT-BOOTSTRAP-COMPLETED-INVALID-COMMIT-OR-LOCATORS, BRANCH-OUTPUT-BOOTSTRAP-COMPLETED-INVALID-RACE-OR-HANDOVER, BRANCH-OUTPUT-BOOTSTRAP-COMPLETED-VALID-WINNER, BRANCH-OUTPUT-BOOTSTRAP-COMPLETED-VALID-LOSER
/// Contract: BootstrapCompletedOutput::try_new enforces deployment_id commit receipt, escrow hash card, matching roots/locators, genesis interval, race-loser zeroization and non-retention, and winner seeding/self-grant completion, admitting valid winner and loser outputs.
/// Arrange: explicit named invalid cases (invalid commit mode, non-escrow hash card, non-genesis interval, loser retaining secret, loser unzeroized, winner missing seeding) plus valid CanonicalWinner and RaceLoserZeroizedAndResolved outputs.
/// Act: invoke BootstrapCompletedOutput::try_new across all cases and project output_form and kind via FirstFinderStageOutput.
/// Assert: every invalid case returns its exact typed error, winner and loser outputs preserve their race_disposition, handover_state, seeding, self-grant, and zeroization flags, and both wrapped outputs project BootstrapCompleted kind() and output_form().
#[test]
fn bootstrap_completed_output_validation_winner_and_loser() {
    // Arrange
    let expected_su_form =
        DeploymentIdFormDescriptor::CanonicalBytes64.single_use_form_descriptor();
    let invalid_cases = [
        (
            "holder_assisted_deployment_id_commit_receipt",
            "BRANCH-OUTPUT-BOOTSTRAP-COMPLETED-INVALID-COMMIT-OR-LOCATORS",
            build_bootstrap_completed_output_constructor_params(
                BootstrapCompletedOutputConstructorParamsOverrides {
                    deployment_id_commit_receipt: Some(build_single_use_commit_receipt(
                        SingleUseCommitReceiptOverrides {
                            form_descriptor: Some(expected_su_form),
                            commit_mode: Some(SingleUseCommitMode::HolderAssistedGrantEmission),
                        },
                    )),
                    ..Default::default()
                },
            ),
            FirstFinderStagePortValidationError::InvalidDeploymentIdCommitReceipt {
                expected_form: expected_su_form,
                actual_form: expected_su_form,
                commit_mode: SingleUseCommitMode::HolderAssistedGrantEmission,
            },
        ),
        (
            "non_escrow_hash_card",
            "BRANCH-OUTPUT-BOOTSTRAP-COMPLETED-INVALID-COMMIT-OR-LOCATORS",
            build_bootstrap_completed_output_constructor_params(
                BootstrapCompletedOutputConstructorParamsOverrides {
                    hash_card: Some(build_deployment_hash_card_product(
                        DeploymentHashCardConstructorParamsOverrides {
                            form_descriptor: Some(
                                DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential,
                            ),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            ),
            FirstFinderStagePortValidationError::NonEscrowHashCard {
                actual_form: DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential,
            },
        ),
        (
            "non_genesis_self_grant_interval",
            "BRANCH-OUTPUT-BOOTSTRAP-COMPLETED-INVALID-COMMIT-OR-LOCATORS",
            build_bootstrap_completed_output_constructor_params(
                BootstrapCompletedOutputConstructorParamsOverrides {
                    self_grant_interval: Some(build_interval_index(
                        IntervalIndexConstructorParamsOverrides {
                            form_descriptor: Some(IntervalIndexFormDescriptor::PostGenesisPositive),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            ),
            FirstFinderStagePortValidationError::NonGenesisSelfGrantInterval {
                actual_form: IntervalIndexFormDescriptor::PostGenesisPositive,
            },
        ),
        (
            "race_loser_retaining_issuance_secret",
            "BRANCH-OUTPUT-BOOTSTRAP-COMPLETED-INVALID-RACE-OR-HANDOVER",
            build_bootstrap_completed_output_constructor_params(
                BootstrapCompletedOutputConstructorParamsOverrides {
                    race_disposition: Some(
                        FirstFinderEscrowRaceDisposition::RaceLoserZeroizedAndResolved,
                    ),
                    handover_state: Some(FirstFinderEscrowHandoverState::RetainedAwaitingClaim),
                    loser_material_zeroized: Some(true),
                    ..Default::default()
                },
            ),
            FirstFinderStagePortValidationError::RaceLoserCannotRetainIssuanceSecret,
        ),
        (
            "race_loser_without_material_zeroization",
            "BRANCH-OUTPUT-BOOTSTRAP-COMPLETED-INVALID-RACE-OR-HANDOVER",
            build_bootstrap_completed_output_constructor_params(
                BootstrapCompletedOutputConstructorParamsOverrides {
                    race_disposition: Some(
                        FirstFinderEscrowRaceDisposition::RaceLoserZeroizedAndResolved,
                    ),
                    handover_state: Some(
                        FirstFinderEscrowHandoverState::HandoverAcknowledgedErased,
                    ),
                    loser_material_zeroized: Some(false),
                    ..Default::default()
                },
            ),
            FirstFinderStagePortValidationError::RaceLoserRequiresMaterialZeroization,
        ),
        (
            "canonical_winner_without_persistent_seeding",
            "BRANCH-OUTPUT-BOOTSTRAP-COMPLETED-INVALID-RACE-OR-HANDOVER",
            build_bootstrap_completed_output_constructor_params(
                BootstrapCompletedOutputConstructorParamsOverrides {
                    race_disposition: Some(FirstFinderEscrowRaceDisposition::CanonicalWinner),
                    persistent_seeding_active: Some(false),
                    ..Default::default()
                },
            ),
            FirstFinderStagePortValidationError::CanonicalWinnerRequiresSeedingAndSelfGrant,
        ),
    ];
    let valid_winner = build_bootstrap_completed_output_constructor_params(Default::default());
    let valid_loser = build_bootstrap_completed_output_constructor_params(
        BootstrapCompletedOutputConstructorParamsOverrides {
            race_disposition: Some(FirstFinderEscrowRaceDisposition::RaceLoserZeroizedAndResolved),
            handover_state: Some(FirstFinderEscrowHandoverState::HandoverAcknowledgedErased),
            persistent_seeding_active: Some(false),
            self_grant_settled: Some(false),
            loser_material_zeroized: Some(true),
            ..Default::default()
        },
    );

    // Act
    let winner = BootstrapCompletedOutput::try_new(valid_winner)
        .expect("valid canonical winner bootstrap completed output succeeds");
    let loser = BootstrapCompletedOutput::try_new(valid_loser)
        .expect("valid zeroized race loser bootstrap completed output succeeds");
    let wrapped_winner = FirstFinderStageOutput::BootstrapCompleted(Box::new(winner.clone()));
    let wrapped_loser = FirstFinderStageOutput::BootstrapCompleted(Box::new(loser.clone()));

    // Assert
    let expected_output_form = FirstFinderStageOutputForm::BootstrapCompleted {
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
        ciphertext_root_form: MerkleRootForm::Ciphertext {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::EvmAbi,
        },
        sidecar_root_form: MerkleRootForm::Sidecar {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::EvmAbi,
        },
        ciphertext_locator_form: SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::EvmAbi,
        },
        sidecar_locator_form: SwarmLocatorForm::MerkleStreamDeploymentSidecar {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::EvmAbi,
        },
        self_grant_envelope_form: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
        self_grant_interval_form: IntervalIndexFormDescriptor::GenesisZero,
    };
    assert_eq!(
        winner.race_disposition(),
        FirstFinderEscrowRaceDisposition::CanonicalWinner
    );
    assert!(winner.persistent_seeding_active());
    assert!(winner.self_grant_settled());
    assert!(!winner.loser_material_zeroized());
    assert_eq!(
        loser.race_disposition(),
        FirstFinderEscrowRaceDisposition::RaceLoserZeroizedAndResolved
    );
    assert_eq!(
        loser.handover_state(),
        FirstFinderEscrowHandoverState::HandoverAcknowledgedErased
    );
    assert!(loser.loser_material_zeroized());
    assert_eq!(
        wrapped_winner.kind(),
        FirstFinderStageOutputKind::BootstrapCompleted
    );
    assert_eq!(
        wrapped_loser.kind(),
        FirstFinderStageOutputKind::BootstrapCompleted
    );
    assert_eq!(wrapped_winner.output_form(), expected_output_form);
    assert_eq!(wrapped_loser.output_form(), expected_output_form);
    for (case_name, branch_tag, params, expected_err) in invalid_cases {
        assert_eq!(
            BootstrapCompletedOutput::try_new(params),
            Err(expected_err),
            "case {case_name} ({branch_tag})"
        );
    }
} // bootstrap_completed_output_validation_winner_and_loser

/// Covers: FF-03, FF-07, BRANCH-OUTPUT-CHECKPOINT-FENCING-MISMATCH, BRANCH-OUTPUT-CHECKPOINT-VALID
/// Contract: BootstrapCheckpointRecordedOutput::try_new refuses fencing-token disagreement with settlement_envelope, while from_validated and valid try_new project BootstrapCheckpointRecorded kind and output_form.
/// Arrange: a settlement envelope under token 3 paired with mismatched expected token 4, plus matching from_validated and try_new calls.
/// Act: invoke try_new with mismatched token, from_validated, and try_new with matching token, then project FirstFinderStageOutput::kind and output_form.
/// Assert: mismatched token fails with CheckpointFencingTokenDisagreement, and valid outputs expose matching fencing_token, kind(), and output_form().
#[test]
fn checkpoint_recorded_output_fencing_and_projection() {
    // Arrange
    let envelope_token =
        build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(3) });
    let expected_token =
        build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(4) });
    let envelope =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            fencing_token: Some(envelope_token),
            ..Default::default()
        });
    let mismatched = build_bootstrap_checkpoint_recorded_output_constructor_params(
        BootstrapCheckpointRecordedOutputConstructorParamsOverrides {
            fencing_token: Some(expected_token),
            settlement_envelope: Some(envelope.clone()),
            ..Default::default()
        },
    );
    let matching = build_bootstrap_checkpoint_recorded_output_constructor_params(
        BootstrapCheckpointRecordedOutputConstructorParamsOverrides {
            fencing_token: Some(envelope_token),
            settlement_envelope: Some(envelope.clone()),
            ..Default::default()
        },
    );

    let validated_params = build_first_finder_validated_checkpoint_recorded_output_params(
        FirstFinderValidatedCheckpointRecordedOutputParamsOverrides {
            checkpoint_kind: Some(FirstFinderCheckpointKind::CanonicalDeploymentRegistered),
            settlement_envelope: Some(envelope),
            output_slot_custody_mode: Some(OutputSlotCustodyMode::EncryptedSingleUseClaimOnce),
            ..Default::default()
        },
    );

    // Act
    let mismatched_result = BootstrapCheckpointRecordedOutput::try_new(mismatched);
    let from_validated = BootstrapCheckpointRecordedOutput::from_validated(validated_params);
    let via_try_new = BootstrapCheckpointRecordedOutput::try_new(matching)
        .expect("matching fencing token constructs checkpoint output");
    let from_validated_token = from_validated.fencing_token();
    let via_try_new_token = via_try_new.fencing_token();
    let wrapped_from_validated =
        FirstFinderStageOutput::BootstrapCheckpointRecorded(Box::new(from_validated));
    let wrapped_via_try_new =
        FirstFinderStageOutput::BootstrapCheckpointRecorded(Box::new(via_try_new));

    // Assert
    let expected_envelope_token =
        build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(3) });
    assert_eq!(
        mismatched_result,
        Err(
            FirstFinderStagePortValidationError::CheckpointFencingTokenDisagreement {
                expected_token: build_fencing_token(FencingTokenConstructorParamsOverrides {
                    sequence: Some(4),
                }),
                envelope_token: expected_envelope_token,
            }
        )
    );
    assert_eq!(from_validated_token, expected_envelope_token);
    assert_eq!(via_try_new_token, expected_envelope_token);
    assert_eq!(
        wrapped_from_validated.kind(),
        FirstFinderStageOutputKind::BootstrapCheckpointRecorded
    );
    assert_eq!(
        wrapped_via_try_new.kind(),
        FirstFinderStageOutputKind::BootstrapCheckpointRecorded
    );
    assert_eq!(
        wrapped_from_validated.output_form(),
        FirstFinderStageOutputForm::BootstrapCheckpointRecorded {
            outcome_record_version: SettlementOutcomeRecordVersion::V1,
            idempotency_scope: ExecutionIdempotencyScopeKind::StageExecution,
            output_slot_custody_mode: OutputSlotCustodyMode::EncryptedSingleUseClaimOnce,
        }
    );
    assert_eq!(
        wrapped_via_try_new.output_form(),
        FirstFinderStageOutputForm::BootstrapCheckpointRecorded {
            outcome_record_version: SettlementOutcomeRecordVersion::V1,
            idempotency_scope: ExecutionIdempotencyScopeKind::StageExecution,
            output_slot_custody_mode: OutputSlotCustodyMode::PublicMultiUse,
        }
    );
} // checkpoint_recorded_output_fencing_and_projection
