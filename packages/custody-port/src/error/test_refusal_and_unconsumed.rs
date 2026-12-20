//! Unit tests for [`CustodyRefusalDetail`] projections/narrowing and [`CustodyUnconsumedInputs`] secret-free diagnostics and test equality.

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, InputFingerprintConstructorParamsOverrides,
    ObservedSettlementOutcomeConstructorParamsOverrides,
    StageIdempotencyKeyConstructorParamsOverrides, build_fencing_token, build_input_fingerprint,
    build_observed_settlement_outcome, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    KeyedDigestOverrides, SecretFormDescriptor, SecretWrapperConstructorParamsOverrides,
    build_keyed_digest, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use protocol_products::credential_forms::{
    CredentialForm, CredentialProductFormDescriptor, IssuanceSecretFormDescriptor,
    IssuanceSecretProductConstructorParamsOverrides, build_issuance_secret_product,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EntitlementIdConstructorParamsOverrides,
    IntervalIndexConstructorParamsOverrides, ParameterSetDigestConstructorParamsOverrides,
    PrincipalIdConstructorParamsOverrides, build_entitlement_id, build_interval_index,
    build_parameter_set_digest, build_principal_id,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor,
    EnvelopePublicKeyProductConstructorParamsOverrides,
    EnvelopeSecretKeyProductConstructorParamsOverrides, build_envelope_public_key_product,
    build_envelope_secret_key_product,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentConstructorParamsOverrides,
    PqKeyCommitmentFormDescriptor, SignatureSchemeId, build_handshake_key_commitment,
    build_pq_key_commitment,
};

use crate::declaration::{
    CustodyBlobVersion, CustodyDeclarationError, CustodyDerivationBranch, CustodyIdentifier,
    CustodyInputSlot, CustodyOperationKind, CustodyOutputSlot, CustodyRecordKind,
    CustodyRecoveryMode, DeviceRole, RecipientEnvelopeAlgebra,
};

use super::interface::{
    CustodyCause, CustodyFailedCapability, CustodyRecoveryAction, CustodyRefusalDetail,
    CustodyRefusalDetailKind, CustodyRefusalDetailNarrowing, CustodyRefusedSlot,
    EvaluatedRefusalDetailOutcome, UpgradeIdentityComparison,
};
use super::mock::{CustodyUnconsumedInputsOverrides, build_custody_unconsumed_inputs};

/// Covers: IW-02, IW-04, IW-05, CR-07, XA-04, BRANCH-REFUSAL-DETAIL-KIND-PROJECTION, BRANCH-REFUSAL-DETAIL-CAPABILITY-AND-RECOVERY-MAPPING, BRANCH-REFUSAL-DETAIL-NARROWING-PRE-CUSTODY, BRANCH-REFUSAL-DETAIL-NARROWING-REPLAY-OR-CLAIM
/// Contract: all 17 CustodyRefusalDetail variants project 1-to-1 CustodyRefusalDetailKind discriminants, deterministic (CustodyFailedCapability, CustodyRecoveryAction) pairs (also through CustodyCause), and bijective PreCustody vs ReplayOrClaim narrowing/widening.
/// Arrange: all 17 CustodyRefusalDetail variants matching CustodyRefusalDetailKind::ALL order, plus all 4 UpgradeIdentityComparison variants and output-slot ReceiptFormRefusal for Display coverage.
/// Act: project kind(), failed_capability(), recovery_action(), CustodyCause projections, Display output, and into_narrowing() -> into_refusal_detail() round-trips.
/// Assert: kinds match CustodyRefusalDetailKind::ALL, every capability/recovery pair matches the contract, narrowing partitions 15 PreCustody and 2 ReplayOrClaim variants losslessly, and Display text is non-empty across all variants.
#[test]
fn refusal_detail_projections_and_narrowing_cover_all_seventeen_variants() {
    // Arrange
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let fencing = build_fencing_token(FencingTokenConstructorParamsOverrides::default());
    let fp_a = build_input_fingerprint(InputFingerprintConstructorParamsOverrides::default());
    let fp_b = build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
        digest: Some(build_keyed_digest(KeyedDigestOverrides {
            bytes: Some([0x77_u8; BYTES64_IDENTIFIER_BYTES]),
        })),
    });
    let principal_a = build_principal_id(PrincipalIdConstructorParamsOverrides::default());
    let principal_b = build_principal_id(PrincipalIdConstructorParamsOverrides::default());
    let digest_a =
        build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default());
    let digest_b =
        build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default());
    let entitlement = build_entitlement_id(EntitlementIdConstructorParamsOverrides::default());
    let interval = build_interval_index(IntervalIndexConstructorParamsOverrides::default());
    let details = [
        CustodyRefusalDetail::ReceiptFormRefusal {
            refused_slot: CustodyRefusedSlot::Input(CustodyInputSlot::HolderSeedMaterial),
            operation_kind: CustodyOperationKind::ProvisionRootAuthority,
        },
        CustodyRefusalDetail::UnselectedIdentifier {
            identifier: CustodyIdentifier::Keyring,
        },
        CustodyRefusalDetail::ReplayedFailure { key, outcome },
        CustodyRefusalDetail::LiveLeaseConflict {
            key,
            active_fencing_token: fencing,
        },
        CustodyRefusalDetail::KeyPayloadMismatch {
            key: Box::new(key),
            recorded_fingerprint: fp_a,
            presented_fingerprint: fp_b,
        },
        CustodyRefusalDetail::AlreadyClaimedSingleUseOutput {
            key,
            output_slot: CustodyOutputSlot::CustodiedMaterialView,
            single_use_form: SingleUseFormDescriptor::AssetScoped {
                secret_form: SecretFormDescriptor::IssuanceSecret {
                    declared_byte_length: 32,
                },
            },
        },
        CustodyRefusalDetail::InvalidExecutionIdempotencyKey { key },
        CustodyRefusalDetail::MissingInFlightResumeRecord { key },
        CustodyRefusalDetail::Declaration(CustodyDeclarationError::EmptyBlobHeaderBytes),
        CustodyRefusalDetail::MemoryOnlySecretPersistenceForbidden {
            input_slot: CustodyInputSlot::HolderSeedMaterial,
            secret_form: SecretFormDescriptor::DecryptedCredential {
                declared_byte_length: 32,
            },
        },
        CustodyRefusalDetail::RoleConfinementViolation {
            actual_role: DeviceRole::Reader,
            operation_kind: CustodyOperationKind::ProvisionRootAuthority,
            record_kind: Some(CustodyRecordKind::HolderSeed),
            derivation_branch: Some(CustodyDerivationBranch::ControlAuthority),
        },
        CustodyRefusalDetail::PairwisePairingMaterialForbidden {
            algebra: EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
        },
        CustodyRefusalDetail::IssuanceParameterSetDigestMismatch {
            credential_form: CredentialForm::C12MpCat5Asset,
            issuance_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
            expected_digest: digest_a,
            actual_digest: digest_b,
        },
        CustodyRefusalDetail::UpgradeIdentityBindingMismatch {
            source_blob_version: CustodyBlobVersion::V1,
            target_blob_version: CustodyBlobVersion::V1,
            mismatch: UpgradeIdentityComparison::Principal {
                expected_principal: principal_a.clone(),
                derived_principal: principal_b.clone(),
            },
        },
        CustodyRefusalDetail::HeldEnvelopeUpgradeVerificationFailed {
            source_blob_version: CustodyBlobVersion::V1,
            target_blob_version: CustodyBlobVersion::V1,
            entitlement_id: entitlement.clone(),
            interval_index: interval.clone(),
            credential_form: CredentialForm::C12MpCat5Asset,
            envelope_form: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
            transient_credential_form: CredentialProductFormDescriptor::C12MpCat5Asset,
        },
        CustodyRefusalDetail::RootRecoveryBindingMismatch {
            recovery_mode: CustodyRecoveryMode::PreserveBindings,
            expected_principal: principal_a,
            recovered_principal: principal_b,
            signing_scheme: SignatureSchemeId::MlDsa87,
            pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        },
        CustodyRefusalDetail::MissingCustodiedEntitlementEnvelope {
            device_role: DeviceRole::Reader,
            entitlement_id: entitlement,
            expected_interval: Some(interval),
        },
    ];
    let expected_pairs = [
        (
            CustodyFailedCapability::SlotFormAcceptance,
            CustodyRecoveryAction::CorrectInputFormOrSelection,
            false,
        ),
        (
            CustodyFailedCapability::MemberSelection,
            CustodyRecoveryAction::CorrectInputFormOrSelection,
            false,
        ),
        (
            CustodyFailedCapability::IdempotencyLeaseAndOutcome,
            CustodyRecoveryAction::InspectSettledOutcomeOrIssueFreshKey,
            true,
        ),
        (
            CustodyFailedCapability::IdempotencyLeaseAndOutcome,
            CustodyRecoveryAction::AwaitActiveLeaseOrReconcileByKey,
            false,
        ),
        (
            CustodyFailedCapability::IdempotencyLeaseAndOutcome,
            CustodyRecoveryAction::InspectSettledOutcomeOrIssueFreshKey,
            false,
        ),
        (
            CustodyFailedCapability::IdempotencyLeaseAndOutcome,
            CustodyRecoveryAction::InspectSettledOutcomeOrIssueFreshKey,
            true,
        ),
        (
            CustodyFailedCapability::IdempotencyLeaseAndOutcome,
            CustodyRecoveryAction::CorrectInputFormOrSelection,
            false,
        ),
        (
            CustodyFailedCapability::IdempotencyLeaseAndOutcome,
            CustodyRecoveryAction::InspectSettledOutcomeOrIssueFreshKey,
            false,
        ),
        (
            CustodyFailedCapability::SlotFormAcceptance,
            CustodyRecoveryAction::CorrectInputFormOrSelection,
            false,
        ),
        (
            CustodyFailedCapability::RoleAndSecretConfinement,
            CustodyRecoveryAction::CorrectInputFormOrSelection,
            false,
        ),
        (
            CustodyFailedCapability::RoleAndSecretConfinement,
            CustodyRecoveryAction::CorrectInputFormOrSelection,
            false,
        ),
        (
            CustodyFailedCapability::RoleAndSecretConfinement,
            CustodyRecoveryAction::CorrectInputFormOrSelection,
            false,
        ),
        (
            CustodyFailedCapability::SingleUseIssuanceStorage,
            CustodyRecoveryAction::CorrectInputFormOrSelection,
            false,
        ),
        (
            CustodyFailedCapability::InPlaceUpgradeVerification,
            CustodyRecoveryAction::RetainPreviousBlobAndRollbackUpgrade,
            false,
        ),
        (
            CustodyFailedCapability::InPlaceUpgradeVerification,
            CustodyRecoveryAction::RetainPreviousBlobAndRollbackUpgrade,
            false,
        ),
        (
            CustodyFailedCapability::RootSeedAndEnvelopeRecovery,
            CustodyRecoveryAction::RecoverFromHolderSeedOrChainHistory,
            false,
        ),
        (
            CustodyFailedCapability::RecipientEnvelopeStorage,
            CustodyRecoveryAction::RecoverFromHolderSeedOrChainHistory,
            false,
        ),
    ];
    let extra_display_details = [
        CustodyRefusalDetail::ReceiptFormRefusal {
            refused_slot: CustodyRefusedSlot::Output(CustodyOutputSlot::BlobHeader),
            operation_kind: CustodyOperationKind::ProvisionRootAuthority,
        },
        CustodyRefusalDetail::UpgradeIdentityBindingMismatch {
            source_blob_version: CustodyBlobVersion::V1,
            target_blob_version: CustodyBlobVersion::V1,
            mismatch: UpgradeIdentityComparison::HandshakeCommitment {
                expected_commitment: build_handshake_key_commitment(
                    HandshakeKeyCommitmentConstructorParamsOverrides::default(),
                ),
                derived_commitment: build_handshake_key_commitment(
                    HandshakeKeyCommitmentConstructorParamsOverrides::default(),
                ),
            },
        },
        CustodyRefusalDetail::UpgradeIdentityBindingMismatch {
            source_blob_version: CustodyBlobVersion::V1,
            target_blob_version: CustodyBlobVersion::V1,
            mismatch: UpgradeIdentityComparison::PqAnchorCommitment {
                expected_commitment: build_pq_key_commitment(
                    PqKeyCommitmentConstructorParamsOverrides::default(),
                ),
                derived_commitment: build_pq_key_commitment(
                    PqKeyCommitmentConstructorParamsOverrides::default(),
                ),
            },
        },
        CustodyRefusalDetail::UpgradeIdentityBindingMismatch {
            source_blob_version: CustodyBlobVersion::V1,
            target_blob_version: CustodyBlobVersion::V1,
            mismatch: UpgradeIdentityComparison::RecipientEnvelopePublicKey {
                recipient_algebra: RecipientEnvelopeAlgebra::ModuleLweCat5,
                expected_public_key: build_envelope_public_key_product(
                    EnvelopePublicKeyProductConstructorParamsOverrides::default(),
                ),
                derived_public_key: build_envelope_public_key_product(
                    EnvelopePublicKeyProductConstructorParamsOverrides::default(),
                ),
            },
        },
    ];

    // Act
    let mut pre_count = 0_usize;
    let mut replay_count = 0_usize;
    let evaluated: Vec<EvaluatedRefusalDetailOutcome> = details
        .into_iter()
        .map(|detail| {
            let kind = detail.kind();
            let capability = detail.failed_capability();
            let recovery_action = detail.recovery_action();
            let rendered = detail.to_string();
            let cause = CustodyCause::RefusalDetail(detail.clone());
            let cause_capability = cause.failed_capability();
            let cause_recovery_action = cause.recovery_action();
            let (is_replay, widened) = match detail.clone().into_narrowing() {
                CustodyRefusalDetailNarrowing::PreCustody(pre) => {
                    pre_count += 1;
                    (false, pre.into_refusal_detail())
                }
                CustodyRefusalDetailNarrowing::ReplayOrClaim(replay) => {
                    replay_count += 1;
                    (true, replay.into_refusal_detail())
                }
            };
            EvaluatedRefusalDetailOutcome {
                detail,
                kind,
                capability,
                recovery_action,
                cause_capability,
                cause_recovery_action,
                rendered,
                is_replay,
                widened,
            }
        })
        .collect();
    let extra_rendered: Vec<(CustodyRefusalDetailKind, String)> = extra_display_details
        .iter()
        .map(|detail| (detail.kind(), detail.to_string()))
        .collect();

    // Assert
    assert_eq!(evaluated.len(), CustodyRefusalDetailKind::ALL.len());
    for ((outcome, expected_kind), (exp_cap, exp_rec, exp_replay)) in evaluated
        .into_iter()
        .zip(CustodyRefusalDetailKind::ALL)
        .zip(expected_pairs)
    {
        assert_eq!(outcome.kind, expected_kind);
        assert_eq!(outcome.capability, exp_cap);
        assert_eq!(outcome.recovery_action, exp_rec);
        assert_eq!(outcome.cause_capability, exp_cap);
        assert_eq!(outcome.cause_recovery_action, exp_rec);
        assert_eq!(outcome.is_replay, exp_replay);
        assert_eq!(outcome.widened, outcome.detail);
        assert!(outcome.rendered.contains(expected_kind.name()));
    }
    assert_eq!(pre_count, 15);
    assert_eq!(replay_count, 2);
    for (expected_kind, rendered) in extra_rendered {
        assert!(rendered.contains(expected_kind.name()));
    }
} // refusal_detail_projections_and_narrowing_cover_all_seventeen_variants

/// Covers: IW-04, IW-05, XA-04, BRANCH-REFUSAL-DETAIL-ROLE-CONFINEMENT-CAPABILITY-SPLIT
/// Contract: RoleConfinementViolation maps PublisherDerivationSeed to PublisherSeedDerivation, ErasedRzIssuanceSecret to SingleUseIssuanceStorage, and every other CustodyRecordKind or None to RoleAndSecretConfinement, always paired with CorrectInputFormOrSelection.
/// Arrange: explicit literal table of all 8 CustodyRecordKind variants plus None paired with their expected CustodyFailedCapability.
/// Act: evaluate failed_capability() and recovery_action() on CustodyRefusalDetail::RoleConfinementViolation for each case.
/// Assert: all 9 cases are covered and each produces its exact expected capability split and CorrectInputFormOrSelection.
#[test]
fn role_confinement_violation_splits_failed_capability_by_record_kind() {
    // Arrange
    let cases = [
        (
            Some(CustodyRecordKind::HolderSeed),
            CustodyFailedCapability::RoleAndSecretConfinement,
        ),
        (
            Some(CustodyRecordKind::RootIdentitySigningKey),
            CustodyFailedCapability::RoleAndSecretConfinement,
        ),
        (
            Some(CustodyRecordKind::RootPqAnchorKey),
            CustodyFailedCapability::RoleAndSecretConfinement,
        ),
        (
            Some(CustodyRecordKind::PublisherDerivationSeed),
            CustodyFailedCapability::PublisherSeedDerivation,
        ),
        (
            Some(CustodyRecordKind::ErasedRzIssuanceSecret),
            CustodyFailedCapability::SingleUseIssuanceStorage,
        ),
        (
            Some(CustodyRecordKind::DeviceMlDsa87SignerKey),
            CustodyFailedCapability::RoleAndSecretConfinement,
        ),
        (
            Some(CustodyRecordKind::RecipientEnvelopeSecret),
            CustodyFailedCapability::RoleAndSecretConfinement,
        ),
        (
            Some(CustodyRecordKind::EntitlementEnvelopeRecord),
            CustodyFailedCapability::RoleAndSecretConfinement,
        ),
        (None, CustodyFailedCapability::RoleAndSecretConfinement),
    ];

    // Act
    let actual: Vec<(CustodyFailedCapability, CustodyRecoveryAction)> = cases
        .iter()
        .map(|&(record_kind, _)| {
            let detail = CustodyRefusalDetail::RoleConfinementViolation {
                actual_role: DeviceRole::Reader,
                operation_kind: CustodyOperationKind::ProvisionRootAuthority,
                record_kind,
                derivation_branch: None,
            };
            (detail.failed_capability(), detail.recovery_action())
        })
        .collect();

    // Assert
    assert_eq!(cases.len(), CustodyRecordKind::ALL.len() + 1);
    for ((actual_capability, actual_recovery), &(_, expected_capability)) in
        actual.into_iter().zip(cases.iter())
    {
        assert_eq!(actual_capability, expected_capability);
        assert_eq!(
            actual_recovery,
            CustodyRecoveryAction::CorrectInputFormOrSelection
        );
    }
} // role_confinement_violation_splits_failed_capability_by_record_kind

/// Covers: CR-07, XA-04, BRANCH-UNCONSUMED-INPUTS-DIAGNOSTICS-DESCRIPTOR-ONLY
/// Contract: CustodyUnconsumedInputs Debug and Display emit only closed form descriptors with zero raw secret bytes, and test PartialEq compares wrapper content in constant time.
/// Arrange: two identical CustodyUnconsumedInputs carrying ASCII marker "RAW_SECRET_MATERIAL_DO_NOT_LEAK!" across secret, envelope, issuance, and single-use fields, plus one differing in secret content.
/// Act: format Debug and Display and compare equality across identical and differing instances.
/// Assert: Debug and Display omit the raw marker string while naming form descriptors, identical instances compare equal, and differing secret bytes compare unequal.
#[test]
fn unconsumed_inputs_diagnostics_emit_only_descriptors_and_equality_checks_content() {
    // Arrange
    let marker = b"RAW_SECRET_MATERIAL_DO_NOT_LEAK!".to_vec();
    let other = b"DIFFERENT_SECRET_BYTES_32_BYTES!".to_vec();
    let holder_seed_form = SecretFormDescriptor::HolderSeed {
        declared_byte_length: 32,
    };
    let first = build_custody_unconsumed_inputs(CustodyUnconsumedInputsOverrides {
        secrets: Some(vec![build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(holder_seed_form),
                secret_bytes: Some(marker.clone()),
            },
        )]),
        recipient_envelope_secrets: Some(vec![build_envelope_secret_key_product(
            EnvelopeSecretKeyProductConstructorParamsOverrides::default(),
        )]),
        erased_rz_issuance_secret: Some(Some(build_issuance_secret_product(
            IssuanceSecretProductConstructorParamsOverrides::default(),
        ))),
        single_use_wrappers: Some(vec![build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides::default(),
        )]),
    });
    let second = build_custody_unconsumed_inputs(CustodyUnconsumedInputsOverrides {
        secrets: Some(vec![build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(holder_seed_form),
                secret_bytes: Some(marker),
            },
        )]),
        recipient_envelope_secrets: Some(vec![build_envelope_secret_key_product(
            EnvelopeSecretKeyProductConstructorParamsOverrides::default(),
        )]),
        erased_rz_issuance_secret: Some(Some(build_issuance_secret_product(
            IssuanceSecretProductConstructorParamsOverrides::default(),
        ))),
        single_use_wrappers: Some(vec![build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides::default(),
        )]),
    });
    let differing = build_custody_unconsumed_inputs(CustodyUnconsumedInputsOverrides {
        secrets: Some(vec![build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(holder_seed_form),
                secret_bytes: Some(other),
            },
        )]),
        recipient_envelope_secrets: Some(vec![build_envelope_secret_key_product(
            EnvelopeSecretKeyProductConstructorParamsOverrides::default(),
        )]),
        erased_rz_issuance_secret: Some(Some(build_issuance_secret_product(
            IssuanceSecretProductConstructorParamsOverrides::default(),
        ))),
        single_use_wrappers: Some(vec![build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides::default(),
        )]),
    });

    // Act
    let rendered_debug = format!("{first:?}");
    let rendered_display = format!("{first}");
    let equal_same = first == second;
    let equal_different = first == differing;

    // Assert
    assert!(!rendered_debug.contains("RAW_SECRET_MATERIAL_DO_NOT_LEAK"));
    assert!(!rendered_display.contains("RAW_SECRET_MATERIAL_DO_NOT_LEAK"));
    assert!(rendered_debug.contains("HolderSeed"));
    assert!(rendered_display.contains("holder_seed:custody_protected:32B"));
    assert!(equal_same);
    assert!(!equal_different);
} // unconsumed_inputs_diagnostics_emit_only_descriptors_and_equality_checks_content
