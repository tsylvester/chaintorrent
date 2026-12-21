//! Thread-safety (`Send + Sync + 'static`), 20-variant [`PairingStageRefusalDetail::kind`] / [`PairingRefusalKind`] `XA-04` mapping, outer `PartialEq`/`Eq`, and `#[cfg(any(test, feature = "test-support"))]` `subtle::ConstantTimeEq` unit tests for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, InputFingerprintConstructorParamsOverrides,
    build_execution_stage_idempotency_key, build_fencing_token, build_input_fingerprint,
    build_observed_settlement_outcome,
};
use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigestOverrides, SecretCustodyClass, SecretFormDescriptor,
    SecretMaterialKind, SecretWrapperConstructorParamsOverrides, build_keyed_digest,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseFormDescriptor,
};
use protocol_products::compatibility_suite::{SuiteChainFormsIdentifier, SuiteKdfIdentifier};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope,
};
use protocol_products::deployment_identity::{PrincipalIdFormDescriptor, SettlementTierIdentifier};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    EnvelopeSecretKeyFormDescriptor, MlKem1024PairwiseWrapCoinsViewOverrides,
    PopStatementFormDescriptor, WrapCoinsFormDescriptor,
    WrapCoinsProductConstructorParamsOverrides, WrapCoinsView,
    build_ml_kem_1024_pairwise_wrap_coins_view, build_wrap_coins_product,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
    ReplayKeyingModeIdentifier, SignatureSchemeId,
};
use subtle::ConstantTimeEq;

use crate::declaration::{
    HedgedCoinsRecoveryOverrides, PAIRING_COMMITMENT_BYTES, PAIRING_PRESENCE_NONCE_BYTES,
    PAIRING_RANDOMNESS_TOKEN_BYTES, PairingCommitRevealFormDescriptor, PairingInputSlot,
    PairingKemSuite, PairingOutputSlot, PairingRecoverableSingleUseInputs,
    PairingSasConfirmationFormDescriptor, PairingSessionFormDescriptor, PairingStageIdentifier,
    QrRootWrapRecoveryOverrides, RecipientDeliverySecretForm, VerifiedAdmissionSettlementTier,
    build_hedged_coins_recovery, build_qr_root_wrap_recovery,
};

use super::{
    PairingFailedCapability, PairingPreEffectDisposition,
    PairingPreEffectMemberErrorParamsOverrides, PairingPreEffectRefusalDetail,
    PairingPreEffectRefusalParamsOverrides, PairingRecoveryAction, PairingRefusalKind,
    PairingStageError, PairingStageRefusalDetail, PairingUnknownIdentifierError,
    SyntheticPairingMemberError, SyntheticPairingMemberErrorOverrides, build_pairing_stage_error,
    build_pre_effect_member_pairing_stage_error, build_synthetic_pairing_member_error,
};

const ALT_SECRET_COIN_MARKER: &str = "ALT_HEDGED_COIN_MARKER_32BYTES__";

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: IW-05, XA-02, XA-04, X33, BRANCH-REFUSAL-DETAIL-KIND-AND-XA04-PROJECTIONS
/// Contract: PairingStageError, PairingUnknownIdentifierError, and SyntheticPairingMemberError satisfy Send + Sync + 'static thread-safety bounds, and PairingStageRefusalDetail::kind enumerates all 20 closed refusal kinds in exact PairingRefusalKind::ALL order.
/// Arrange: all 20 PairingStageRefusalDetail variants constructed directly from upstream builders in declared order.
/// Act: instantiate the Send + Sync + 'static bound check for PairingStageError, PairingUnknownIdentifierError, and SyntheticPairingMemberError, and project PairingStageRefusalDetail::kind across all 20 variants.
/// Assert: all three error types satisfy Send + Sync + 'static and the projected kinds equal PairingRefusalKind::ALL.
#[test]
fn error_types_satisfy_send_sync_static_and_fixture_covers_all_twenty_kinds() {
    // Arrange
    let execution_key = build_execution_stage_idempotency_key(Default::default());
    let expected_fingerprint =
        build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
            digest: Some(build_keyed_digest(KeyedDigestOverrides {
                bytes: Some([0x11_u8; KEYED_DIGEST_BYTE_LENGTH]),
            })),
        });
    let observed_fingerprint =
        build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
            digest: Some(build_keyed_digest(KeyedDigestOverrides {
                bytes: Some([0x22_u8; KEYED_DIGEST_BYTE_LENGTH]),
            })),
        });
    let details = [
        PairingStageRefusalDetail::ReceiptFormRefusal {
            slot: PairingInputSlot::ReaderEphemeralPublicKey,
        },
        PairingStageRefusalDetail::UnselectedIdentifier {
            identifier: PairingStageIdentifier::Q17g,
        },
        PairingStageRefusalDetail::ReplayedFailure {
            outcome: build_observed_settlement_outcome(Default::default()),
        },
        PairingStageRefusalDetail::LiveLeaseConflict {
            execution_key,
            active_fencing_token: build_fencing_token(FencingTokenConstructorParamsOverrides {
                sequence: Some(3),
            }),
        },
        PairingStageRefusalDetail::KeyPayloadMismatch {
            execution_key,
            expected_fingerprint,
            observed_fingerprint,
        },
        PairingStageRefusalDetail::AlreadyClaimedSingleUseOutput {
            execution_key: build_execution_stage_idempotency_key(Default::default()),
            output_slot: PairingOutputSlot::SyncedReaderSecrets,
        },
        PairingStageRefusalDetail::CommitRevealBindingMismatch {
            commit_reveal_form: PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal,
            session_form: PairingSessionFormDescriptor::RootConfirmAndWrapSecrets,
            ephemeral_public_key_form: EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral,
        },
        PairingStageRefusalDetail::SasTranscriptMismatch {
            sas_form: PairingSasConfirmationFormDescriptor::TranscriptSasInteractiveApproval,
            commit_reveal_form: PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal,
            kem_suite: PairingKemSuite::PureMlKem1024,
        },
        PairingStageRefusalDetail::InteractivePresenceConfirmationMissing {
            sas_form: PairingSasConfirmationFormDescriptor::TranscriptSasInteractiveApproval,
            expected_nonce_form: SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: PAIRING_PRESENCE_NONCE_BYTES,
            },
            required_material: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        },
        PairingStageRefusalDetail::RootCustodyConfinementViolation {
            slot: PairingInputSlot::RootStaticHedgeSalt,
            forbidden_material: SecretMaterialKind::HolderSeed,
            actual_custody_class: SecretCustodyClass::CustodyProtected,
            expected_form: SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: PAIRING_COMMITMENT_BYTES,
            },
        },
        PairingStageRefusalDetail::ForbiddenSyncedSecretKeyForm {
            actual_form: EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral,
        },
        PairingStageRefusalDetail::SingleUseCommitModeViolation {
            slot: PairingInputSlot::EphemeralDecapsulationKey,
            attempted_mode: SingleUseCommitMode::DurableStoreCustody,
            wrapper_form: SingleUseFormDescriptor::Unscoped {
                secret_form: SecretFormDescriptor::EphemeralPairingSecret {
                    declared_byte_length: PAIRING_RANDOMNESS_TOKEN_BYTES,
                },
            },
        },
        PairingStageRefusalDetail::UnconfirmedDeviceAdmissionTier {
            observed_tier: SettlementTierIdentifier::Included,
            minimum_required_tier: VerifiedAdmissionSettlementTier::Soft,
        },
        PairingStageRefusalDetail::PrincipalBindingDisagreement {
            expected_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            actual_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        },
        PairingStageRefusalDetail::DeviceIdentityBindingInvalid {
            commitment_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            actual_scheme: SignatureSchemeId::Ed25519,
        },
        PairingStageRefusalDetail::SessionNonceReplayOrFloor {
            keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
            presented_session_nonce: 4,
            minimum_unspent_nonce: 5,
        },
        PairingStageRefusalDetail::CredentialScopeSecretIncompatible {
            secret_form: RecipientDeliverySecretForm::ModuleLweCat5,
            capability_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
            credential_form: CredentialForm::BonehBoyenBls12_381Asset,
            identity_scope: IdentityScope::Entitlement,
        },
        PairingStageRefusalDetail::PairwiseKeyOrCipherAuthenticationFailed {
            kem_suite: PairingKemSuite::HybridMlKem1024P384,
            algebra: EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise,
            public_key_form: EnvelopePublicKeyFormDescriptor::MlKem1024P384PairwiseEphemeral,
            pop_form: PopStatementFormDescriptor::MlKem1024P384PairwiseDeviceBinding,
            envelope_form: EnvelopeProductFormDescriptor::MlKem1024P384PairwiseSecretSync,
        },
        PairingStageRefusalDetail::UnhedgedOrMismatchedWrapCoins {
            kem_suite: PairingKemSuite::PureMlKem1024,
            expected_coins_form: WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync,
            actual_coins_form: WrapCoinsFormDescriptor::MlKem1024P384PairwiseSecretSync,
        },
        PairingStageRefusalDetail::ChainOrSessionKdfIncompatible {
            expected_chain_forms: SuiteChainFormsIdentifier::ChainPq,
            actual_chain_forms: SuiteChainFormsIdentifier::Evm,
            attempted_kdf: SuiteKdfIdentifier::Blake3Keyed,
        },
    ];

    // Act
    assert_send_sync_static::<PairingStageError>();
    assert_send_sync_static::<PairingUnknownIdentifierError>();
    assert_send_sync_static::<SyntheticPairingMemberError>();
    let observed_kinds: Vec<PairingRefusalKind> = details
        .iter()
        .map(PairingStageRefusalDetail::kind)
        .collect();

    // Assert
    assert_eq!(observed_kinds, PairingRefusalKind::ALL);
} // error_types_satisfy_send_sync_static_and_fixture_covers_all_twenty_kinds

/// Covers: IW-05, XA-02, XA-04, X33, BRANCH-REFUSAL-KIND-CAPABILITY-AND-RECOVERY-MAPPING
/// Contract: PairingRefusalKind::failed_capability and recovery_action deterministically map all 20 refusal kinds onto their documented XA-04 capabilities and safe recovery actions, covering all 12 capabilities and all 8 actions.
/// Arrange: the complete 20-entry expected (PairingRefusalKind, PairingFailedCapability, PairingRecoveryAction) table.
/// Act: collect table kinds, evaluate failed_capability() and recovery_action() for every entry, and collect reached capabilities and actions into BTreeSets.
/// Assert: every kind matches its exact capability and recovery action, the table enumerates PairingRefusalKind::ALL in order, and the reached sets equal all 12 PairingFailedCapability variants and all 8 PairingRecoveryAction variants.
#[test]
fn refusal_kind_maps_all_twenty_variants_to_xa04_capabilities_and_safe_actions() {
    // Arrange
    let branch = "BRANCH-REFUSAL-KIND-CAPABILITY-AND-RECOVERY-MAPPING";
    let table = [
        (
            PairingRefusalKind::ReceiptFormRefusal,
            PairingFailedCapability::ReceiptSlotFormValidation,
            PairingRecoveryAction::ReplanWithCompatiblePairingForms,
        ),
        (
            PairingRefusalKind::UnselectedIdentifier,
            PairingFailedCapability::StageMemberSelection,
            PairingRecoveryAction::RegisterPairingMemberAtCompositionRoot,
        ),
        (
            PairingRefusalKind::ReplayedFailure,
            PairingFailedCapability::IdempotencyCustodyGuard,
            PairingRecoveryAction::InspectIdempotencyOutcomeOrAwaitLeaseExpiry,
        ),
        (
            PairingRefusalKind::LiveLeaseConflict,
            PairingFailedCapability::IdempotencyCustodyGuard,
            PairingRecoveryAction::InspectIdempotencyOutcomeOrAwaitLeaseExpiry,
        ),
        (
            PairingRefusalKind::KeyPayloadMismatch,
            PairingFailedCapability::IdempotencyCustodyGuard,
            PairingRecoveryAction::InspectIdempotencyOutcomeOrAwaitLeaseExpiry,
        ),
        (
            PairingRefusalKind::AlreadyClaimedSingleUseOutput,
            PairingFailedCapability::IdempotencyCustodyGuard,
            PairingRecoveryAction::InspectIdempotencyOutcomeOrAwaitLeaseExpiry,
        ),
        (
            PairingRefusalKind::CommitRevealBindingMismatch,
            PairingFailedCapability::CommitThenRevealBinding,
            PairingRecoveryAction::AbortAndStartFreshPairingSession,
        ),
        (
            PairingRefusalKind::SasTranscriptMismatch,
            PairingFailedCapability::SasTranscriptVerification,
            PairingRecoveryAction::AbortAndStartFreshPairingSession,
        ),
        (
            PairingRefusalKind::InteractivePresenceConfirmationMissing,
            PairingFailedCapability::DaemonLocalPresenceConfirmation,
            PairingRecoveryAction::ConfirmInteractivePresenceOnDaemonSurface,
        ),
        (
            PairingRefusalKind::RootCustodyConfinementViolation,
            PairingFailedCapability::RootHolderSeedCustodyConfinement,
            PairingRecoveryAction::ConfineSyncBundleToRecipientEnvelopeSecrets,
        ),
        (
            PairingRefusalKind::ForbiddenSyncedSecretKeyForm,
            PairingFailedCapability::RootHolderSeedCustodyConfinement,
            PairingRecoveryAction::ConfineSyncBundleToRecipientEnvelopeSecrets,
        ),
        (
            PairingRefusalKind::SingleUseCommitModeViolation,
            PairingFailedCapability::RootHolderSeedCustodyConfinement,
            PairingRecoveryAction::ConfineSyncBundleToRecipientEnvelopeSecrets,
        ),
        (
            PairingRefusalKind::UnconfirmedDeviceAdmissionTier,
            PairingFailedCapability::DeviceAdmissionFinalityCheck,
            PairingRecoveryAction::AwaitConfirmedDeviceAdmissionFinality,
        ),
        (
            PairingRefusalKind::PrincipalBindingDisagreement,
            PairingFailedCapability::PrincipalAndDeviceAnchorBinding,
            PairingRecoveryAction::AbortAndStartFreshPairingSession,
        ),
        (
            PairingRefusalKind::DeviceIdentityBindingInvalid,
            PairingFailedCapability::PrincipalAndDeviceAnchorBinding,
            PairingRecoveryAction::AbortAndStartFreshPairingSession,
        ),
        (
            PairingRefusalKind::SessionNonceReplayOrFloor,
            PairingFailedCapability::ExplicitSessionNonceReplayGuard,
            PairingRecoveryAction::AdvanceExplicitSessionNonceWithHedgedRandomness,
        ),
        (
            PairingRefusalKind::CredentialScopeSecretIncompatible,
            PairingFailedCapability::SuiteAndRecipientBundleCompatibility,
            PairingRecoveryAction::ReplanWithCompatiblePairingForms,
        ),
        (
            PairingRefusalKind::PairwiseKeyOrCipherAuthenticationFailed,
            PairingFailedCapability::HedgedPairwiseKemAndSecretWrap,
            PairingRecoveryAction::AbortAndStartFreshPairingSession,
        ),
        (
            PairingRefusalKind::UnhedgedOrMismatchedWrapCoins,
            PairingFailedCapability::HedgedPairwiseKemAndSecretWrap,
            PairingRecoveryAction::AdvanceExplicitSessionNonceWithHedgedRandomness,
        ),
        (
            PairingRefusalKind::ChainOrSessionKdfIncompatible,
            PairingFailedCapability::SuiteAndRecipientBundleCompatibility,
            PairingRecoveryAction::ReplanWithCompatiblePairingForms,
        ),
    ];

    // Act
    let observed_kinds: Vec<_> = table.iter().map(|row| row.0).collect();
    let reached_capabilities: BTreeSet<_> =
        table.iter().map(|row| row.0.failed_capability()).collect();
    let reached_actions: BTreeSet<_> = table.iter().map(|row| row.0.recovery_action()).collect();
    let row_outcomes: Vec<_> = table
        .into_iter()
        .map(|(kind, expected_cap, expected_action)| {
            (
                kind.name(),
                branch,
                kind.failed_capability(),
                expected_cap,
                kind.recovery_action(),
                expected_action,
            )
        })
        .collect();

    // Assert
    for (case_name, branch_tag, cap, expected_cap, action, expected_action) in row_outcomes {
        assert_eq!(
            cap, expected_cap,
            "{case_name} ({branch_tag}) failed_capability"
        );
        assert_eq!(
            action, expected_action,
            "{case_name} ({branch_tag}) recovery_action"
        );
    }
    assert_eq!(observed_kinds.as_slice(), &PairingRefusalKind::ALL);
    assert_eq!(
        reached_capabilities,
        BTreeSet::from(PairingFailedCapability::ALL)
    );
    assert_eq!(reached_actions, BTreeSet::from(PairingRecoveryAction::ALL));
} // refusal_kind_maps_all_twenty_variants_to_xa04_capabilities_and_safe_actions

/// Covers: IW-05, XA-04, BRANCH-OUTER-EQUALITY-REFUSAL-DETAIL, BRANCH-OUTER-EQUALITY-OMITS-OPAQUE-MEMBER-SOURCE, BRANCH-OUTER-EQUALITY-MISMATCH
/// Contract: Outer PartialEq compares disposition, failed_capability, recovery_action, RefusalDetail payloads, cause arm, and recoverable_inputs_kind() while treating any two MemberSource arms as equal at the outer boundary.
/// Arrange: matching RefusalDetail errors, matching MemberSource errors wrapping distinct SyntheticPairingMemberError sequences, and six mismatched pairs differing individually in disposition, failed_capability, recovery_action, recoverable_inputs_kind, cause arm, and RefusalDetail payload.
/// Act: evaluate == and != across matching and mismatched pairs.
/// Assert: matching RefusalDetail and MemberSource pairs compare equal (including when recoverable_inputs have matching kind but distinct secret coin bytes), while every differing outer field or cause arm compares unequal.
#[test]
fn outer_equality_compares_non_opaque_fields_and_omits_opaque_member_sources() {
    // Arrange
    let refusal_left = build_pairing_stage_error(PairingPreEffectRefusalParamsOverrides {
        recoverable_inputs: Some(PairingRecoverableSingleUseInputs::QrRootWrap(
            build_qr_root_wrap_recovery(Default::default()),
        )),
        ..Default::default()
    });
    let alt_secret_outer = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: PAIRING_RANDOMNESS_TOKEN_BYTES,
        }),
        secret_bytes: Some(ALT_SECRET_COIN_MARKER.as_bytes().to_vec()),
    });
    let alt_coins_outer = build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
        form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
        view: Some(WrapCoinsView::MlKem1024PairwiseSecretSync(
            build_ml_kem_1024_pairwise_wrap_coins_view(MlKem1024PairwiseWrapCoinsViewOverrides {
                hedged_mlkem_coin_m: Some(alt_secret_outer),
                ..Default::default()
            }),
        )),
    });
    let refusal_right_same_kind =
        build_pairing_stage_error(PairingPreEffectRefusalParamsOverrides {
            recoverable_inputs: Some(PairingRecoverableSingleUseInputs::QrRootWrap(
                build_qr_root_wrap_recovery(QrRootWrapRecoveryOverrides {
                    hedged_wrap_coins: Some(alt_coins_outer),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        });
    let member_left =
        build_pre_effect_member_pairing_stage_error(PairingPreEffectMemberErrorParamsOverrides {
            member_source: Some(Box::new(build_synthetic_pairing_member_error(
                SyntheticPairingMemberErrorOverrides { sequence: Some(1) },
            ))),
            ..Default::default()
        });
    let member_right_distinct_source =
        build_pre_effect_member_pairing_stage_error(PairingPreEffectMemberErrorParamsOverrides {
            member_source: Some(Box::new(build_synthetic_pairing_member_error(
                SyntheticPairingMemberErrorOverrides {
                    sequence: Some(999),
                },
            ))),
            ..Default::default()
        });
    let diff_disposition =
        build_pre_effect_member_pairing_stage_error(PairingPreEffectMemberErrorParamsOverrides {
            disposition: Some(PairingPreEffectDisposition::ValueRefusal),
            ..Default::default()
        });
    let diff_capability =
        build_pre_effect_member_pairing_stage_error(PairingPreEffectMemberErrorParamsOverrides {
            failed_capability: Some(PairingFailedCapability::SasTranscriptVerification),
            ..Default::default()
        });
    let diff_action =
        build_pre_effect_member_pairing_stage_error(PairingPreEffectMemberErrorParamsOverrides {
            recovery_action: Some(
                PairingRecoveryAction::AdvanceExplicitSessionNonceWithHedgedRandomness,
            ),
            ..Default::default()
        });
    let diff_recoverable_kind =
        build_pre_effect_member_pairing_stage_error(PairingPreEffectMemberErrorParamsOverrides {
            recoverable_inputs: Some(PairingRecoverableSingleUseInputs::HedgedCoins(
                build_hedged_coins_recovery(HedgedCoinsRecoveryOverrides::default()),
            )),
            ..Default::default()
        });
    let diff_cause_arm_refusal =
        build_pairing_stage_error(PairingPreEffectRefusalParamsOverrides {
            disposition: Some(PairingPreEffectDisposition::PreEffectFailure),
            ..Default::default()
        });
    let same_meta_member_for_cause_arm_check =
        build_pre_effect_member_pairing_stage_error(PairingPreEffectMemberErrorParamsOverrides {
            failed_capability: Some(PairingFailedCapability::ReceiptSlotFormValidation),
            recovery_action: Some(PairingRecoveryAction::ReplanWithCompatiblePairingForms),
            ..Default::default()
        });
    let diff_refusal_payload = build_pairing_stage_error(PairingPreEffectRefusalParamsOverrides {
        detail: Some(PairingPreEffectRefusalDetail::ReceiptFormRefusal {
            slot: PairingInputSlot::DeviceBindingPop,
        }),
        recoverable_inputs: Some(PairingRecoverableSingleUseInputs::QrRootWrap(
            build_qr_root_wrap_recovery(Default::default()),
        )),
        ..Default::default()
    });
    let mismatch_cases = [
        ("diff_disposition", &member_left, &diff_disposition),
        ("diff_capability", &member_left, &diff_capability),
        ("diff_action", &member_left, &diff_action),
        (
            "diff_recoverable_kind",
            &member_left,
            &diff_recoverable_kind,
        ),
        (
            "diff_cause_arm",
            &diff_cause_arm_refusal,
            &same_meta_member_for_cause_arm_check,
        ),
        ("diff_refusal_payload", &refusal_left, &diff_refusal_payload),
    ];

    // Act
    let refusal_same_kind_eq = refusal_left == refusal_right_same_kind;
    let member_distinct_source_eq = member_left == member_right_distinct_source;
    let mismatch_outcomes =
        mismatch_cases.map(|(case_name, left, right)| (case_name, left != right));

    // Assert
    assert!(
        refusal_same_kind_eq,
        "refusal_same_kind (BRANCH-OUTER-EQUALITY-REFUSAL-DETAIL)"
    );
    assert!(
        member_distinct_source_eq,
        "member_distinct_source (BRANCH-OUTER-EQUALITY-OMITS-OPAQUE-MEMBER-SOURCE)"
    );
    for (case_name, is_unequal) in mismatch_outcomes {
        assert!(is_unequal, "{case_name} (BRANCH-OUTER-EQUALITY-MISMATCH)");
    }
} // outer_equality_compares_non_opaque_fields_and_omits_opaque_member_sources

/// Covers: IW-05, XA-02, X33, BRANCH-TEST-CONSTANT-TIME-EQUALITY
/// Contract: Under test/test-support configuration, subtle::ConstantTimeEq::ct_eq combines outer equality with PairingRecoverableSingleUseInputs::ct_eq, returning Choice(1) only when both outer metadata and carried single-use wrapper bytes match.
/// Arrange: two PairingStageError instances with identical outer fields and identical secret coin bytes, a third with identical outer fields and differing secret coin bytes, and a fourth with identical secret coin bytes and differing disposition.
/// Act: evaluate ct_eq and outer PartialEq across all three pairs.
/// Assert: identical outer+secret returns Choice(1), same outer with differing secret bytes compares outer-equal while ct_eq returns Choice(0), and differing outer with identical secret bytes compares outer-unequal and ct_eq returns Choice(0).
#[test]
fn constant_time_equality_checks_both_outer_fields_and_single_use_wrapper_bytes() {
    // Arrange
    let base = build_pairing_stage_error(PairingPreEffectRefusalParamsOverrides {
        recoverable_inputs: Some(PairingRecoverableSingleUseInputs::QrRootWrap(
            build_qr_root_wrap_recovery(Default::default()),
        )),
        ..Default::default()
    });
    let identical = build_pairing_stage_error(PairingPreEffectRefusalParamsOverrides {
        recoverable_inputs: Some(PairingRecoverableSingleUseInputs::QrRootWrap(
            build_qr_root_wrap_recovery(Default::default()),
        )),
        ..Default::default()
    });
    let alt_secret_ct = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: PAIRING_RANDOMNESS_TOKEN_BYTES,
        }),
        secret_bytes: Some(ALT_SECRET_COIN_MARKER.as_bytes().to_vec()),
    });
    let alt_coins_ct = build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
        form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
        view: Some(WrapCoinsView::MlKem1024PairwiseSecretSync(
            build_ml_kem_1024_pairwise_wrap_coins_view(MlKem1024PairwiseWrapCoinsViewOverrides {
                hedged_mlkem_coin_m: Some(alt_secret_ct),
                ..Default::default()
            }),
        )),
    });
    let diff_secret_bytes = build_pairing_stage_error(PairingPreEffectRefusalParamsOverrides {
        recoverable_inputs: Some(PairingRecoverableSingleUseInputs::QrRootWrap(
            build_qr_root_wrap_recovery(QrRootWrapRecoveryOverrides {
                hedged_wrap_coins: Some(alt_coins_ct),
                ..Default::default()
            }),
        )),
        ..Default::default()
    });
    let diff_outer_disposition =
        build_pairing_stage_error(PairingPreEffectRefusalParamsOverrides {
            disposition: Some(PairingPreEffectDisposition::PreEffectFailure),
            recoverable_inputs: Some(PairingRecoverableSingleUseInputs::QrRootWrap(
                build_qr_root_wrap_recovery(Default::default()),
            )),
            ..Default::default()
        });

    // Act
    let same_choice = bool::from(base.ct_eq(&identical));
    let diff_secret_outer_eq = base == diff_secret_bytes;
    let diff_secret_choice = bool::from(base.ct_eq(&diff_secret_bytes));
    let diff_outer_ne = base != diff_outer_disposition;
    let diff_outer_choice = bool::from(base.ct_eq(&diff_outer_disposition));

    // Assert
    let branch = "BRANCH-TEST-CONSTANT-TIME-EQUALITY";
    assert!(same_choice, "identical ({branch}) ct_eq");
    assert!(
        diff_secret_outer_eq,
        "diff_secret_bytes ({branch}) outer =="
    );
    assert!(!diff_secret_choice, "diff_secret_bytes ({branch}) ct_eq");
    assert!(diff_outer_ne, "diff_outer_disposition ({branch}) outer !=");
    assert!(
        !diff_outer_choice,
        "diff_outer_disposition ({branch}) ct_eq"
    );
} // constant_time_equality_checks_both_outer_fields_and_single_use_wrapper_bytes
