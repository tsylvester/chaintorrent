//! Unit tests proving secret-free `XA-04` `Debug`/`Display` diagnostics on [`super::PairingStageError`].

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
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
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

use crate::declaration::{
    PAIRING_COMMITMENT_BYTES, PAIRING_PRESENCE_NONCE_BYTES, PAIRING_RANDOMNESS_TOKEN_BYTES,
    PairingCommitRevealFormDescriptor, PairingInputSlot, PairingKemSuite, PairingOutputSlot,
    PairingRecoverableSingleUseInputs, PairingSasConfirmationFormDescriptor,
    PairingSessionFormDescriptor, PairingStageIdentifier, QrRootWrapRecoveryOverrides,
    RecipientDeliverySecretForm, VerifiedAdmissionSettlementTier, build_qr_root_wrap_recovery,
};

use super::{
    PairingFailedCapability, PairingNonRecoverableRefusalDetail, PairingPostCustodyDisposition,
    PairingPostCustodyMemberErrorParamsOverrides, PairingPreEffectDisposition,
    PairingPreEffectMemberErrorParamsOverrides, PairingPreEffectRefusalDetail,
    PairingPreEffectRefusalParamsOverrides, PairingRecoveryAction,
    PairingReplayOrClaimRefusalParamsOverrides, PairingStageError,
    SyntheticPairingMemberErrorOverrides, build_pairing_stage_error,
    build_post_custody_member_pairing_stage_error, build_pre_effect_member_pairing_stage_error,
    build_replay_or_claim_pairing_stage_error, build_synthetic_pairing_member_error,
};

const SECRET_COIN_MARKER: &str = "SECRET_HEDGED_COIN_MARKER_32BYTE";
const PRESENCE_NONCE_MARKER: &str = "XA02_PRESENCE_NONCE_MARKER_32BYT";

fn assert_xa04_rendered_diagnostics(
    case_name: &str,
    branch_tag: &str,
    error: &PairingStageError,
    debug_text: &str,
    display_text: &str,
) {
    for rendered in [debug_text, display_text] {
        assert!(
            rendered.contains(error.disposition().name()),
            "{case_name} ({branch_tag}) disposition"
        );
        assert!(
            rendered.contains(error.failed_capability().name()),
            "{case_name} ({branch_tag}) failed_capability"
        );
        assert!(
            rendered.contains(error.recoverable_inputs_kind().name()),
            "{case_name} ({branch_tag}) recoverable_inputs_kind"
        );
        assert!(
            rendered.contains(error.recovery_action().name()),
            "{case_name} ({branch_tag}) recovery_action"
        );
        assert!(
            !rendered.contains(SECRET_COIN_MARKER),
            "{case_name} ({branch_tag}) secret coin leak"
        );
        assert!(
            !rendered.contains(PRESENCE_NONCE_MARKER),
            "{case_name} ({branch_tag}) presence nonce leak"
        );
    }
    assert!(
        display_text.contains("PairingRecoverableSingleUseInputs("),
        "{case_name} ({branch_tag}) form-descriptor-only recoverable inputs"
    );
}

/// Covers: IW-05, XA-02, XA-04, X33, BRANCH-ERROR-DEBUG-AND-DISPLAY-REFUSAL-SECRET-FREE
/// Contract: Debug and Display on RefusalDetail PairingStageError render disposition.name(), failed_capability.name(), secret-free refusal details, recoverable_inputs_kind().name(), form-descriptor-only recoverable_inputs output, and recovery_action.name() across all 20 variants without leaking secret coin or XA-02 presence nonce bytes.
/// Arrange: all 18 pre-effect refusal errors carrying marked secret coin and XA-02 presence nonce bytes plus both non-recoverable custody refusal errors.
/// Act: inspect the refusal detail kind spelling and format every error via both Debug and Display.
/// Assert: both Debug and Display contain disposition.name(), failed_capability.name(), recoverable_inputs_kind().name(), and recovery_action.name(), Display contains the refusal kind name and form-descriptor-only PairingRecoverableSingleUseInputs output, and neither contains raw secret coin or presence nonce marker strings.
#[test]
fn refusal_detail_debug_and_display_render_xa04_diagnostics_without_secret_leaks() {
    // Arrange
    let branch = "BRANCH-ERROR-DEBUG-AND-DISPLAY-REFUSAL-SECRET-FREE";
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
    let active_fencing_token =
        build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(3) });
    let commit_reveal_form = PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal;
    let session_form = PairingSessionFormDescriptor::RootConfirmAndWrapSecrets;
    let ephemeral_public_key_form = EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral;
    let sas_form = PairingSasConfirmationFormDescriptor::TranscriptSasInteractiveApproval;
    let required_material = PublicSingleUseMaterialKind::PresenceConfirmationNonce;
    let expected_nonce_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: required_material,
        declared_byte_length: PAIRING_PRESENCE_NONCE_BYTES,
    };
    let expected_form = SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: PAIRING_COMMITMENT_BYTES,
    };
    let wrapper_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: PAIRING_RANDOMNESS_TOKEN_BYTES,
        },
    };
    let commitment_form = HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake;
    let anchor_form = PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor;
    let public_key_form = EnvelopePublicKeyFormDescriptor::MlKem1024P384PairwiseEphemeral;
    let pop_form = PopStatementFormDescriptor::MlKem1024P384PairwiseDeviceBinding;
    let envelope_form = EnvelopeProductFormDescriptor::MlKem1024P384PairwiseSecretSync;
    let expected_coins_form = WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync;
    let actual_coins_form = WrapCoinsFormDescriptor::MlKem1024P384PairwiseSecretSync;
    let pre_details = [
        PairingPreEffectRefusalDetail::ReceiptFormRefusal {
            slot: PairingInputSlot::ReaderEphemeralPublicKey,
        },
        PairingPreEffectRefusalDetail::UnselectedIdentifier {
            identifier: PairingStageIdentifier::Q17g,
        },
        PairingPreEffectRefusalDetail::LiveLeaseConflict {
            execution_key,
            active_fencing_token,
        },
        PairingPreEffectRefusalDetail::KeyPayloadMismatch {
            execution_key,
            expected_fingerprint,
            observed_fingerprint,
        },
        PairingPreEffectRefusalDetail::CommitRevealBindingMismatch {
            commit_reveal_form,
            session_form,
            ephemeral_public_key_form,
        },
        PairingPreEffectRefusalDetail::SasTranscriptMismatch {
            sas_form,
            commit_reveal_form,
            kem_suite: PairingKemSuite::PureMlKem1024,
        },
        PairingPreEffectRefusalDetail::InteractivePresenceConfirmationMissing {
            sas_form,
            expected_nonce_form,
            required_material,
        },
        PairingPreEffectRefusalDetail::RootCustodyConfinementViolation {
            slot: PairingInputSlot::RootStaticHedgeSalt,
            forbidden_material: SecretMaterialKind::HolderSeed,
            actual_custody_class: SecretCustodyClass::CustodyProtected,
            expected_form,
        },
        PairingPreEffectRefusalDetail::ForbiddenSyncedSecretKeyForm {
            actual_form: EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral,
        },
        PairingPreEffectRefusalDetail::SingleUseCommitModeViolation {
            slot: PairingInputSlot::EphemeralDecapsulationKey,
            attempted_mode: SingleUseCommitMode::DurableStoreCustody,
            wrapper_form,
        },
        PairingPreEffectRefusalDetail::UnconfirmedDeviceAdmissionTier {
            observed_tier: SettlementTierIdentifier::Included,
            minimum_required_tier: VerifiedAdmissionSettlementTier::Soft,
        },
        PairingPreEffectRefusalDetail::PrincipalBindingDisagreement {
            expected_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            actual_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        },
        PairingPreEffectRefusalDetail::DeviceIdentityBindingInvalid {
            commitment_form,
            anchor_form,
            actual_scheme: SignatureSchemeId::Ed25519,
        },
        PairingPreEffectRefusalDetail::SessionNonceReplayOrFloor {
            keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
            presented_session_nonce: 4,
            minimum_unspent_nonce: 5,
        },
        PairingPreEffectRefusalDetail::CredentialScopeSecretIncompatible {
            secret_form: RecipientDeliverySecretForm::ModuleLweCat5,
            capability_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
            credential_form: CredentialForm::BonehBoyenBls12_381Asset,
            identity_scope: IdentityScope::Entitlement,
        },
        PairingPreEffectRefusalDetail::PairwiseKeyOrCipherAuthenticationFailed {
            kem_suite: PairingKemSuite::HybridMlKem1024P384,
            algebra: EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise,
            public_key_form,
            pop_form,
            envelope_form,
        },
        PairingPreEffectRefusalDetail::UnhedgedOrMismatchedWrapCoins {
            kem_suite: PairingKemSuite::PureMlKem1024,
            expected_coins_form,
            actual_coins_form,
        },
        PairingPreEffectRefusalDetail::ChainOrSessionKdfIncompatible {
            expected_chain_forms: SuiteChainFormsIdentifier::ChainPq,
            actual_chain_forms: SuiteChainFormsIdentifier::Evm,
            attempted_kdf: SuiteKdfIdentifier::Blake3Keyed,
        },
    ];
    let pre_errors: Vec<(&str, &str, PairingStageError)> = pre_details
        .into_iter()
        .map(|detail| {
            let case_name = detail.kind().name();
            let secret_coin = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::EphemeralPairingSecret {
                    declared_byte_length: PAIRING_RANDOMNESS_TOKEN_BYTES,
                }),
                secret_bytes: Some(SECRET_COIN_MARKER.as_bytes().to_vec()),
            });
            let coins_view = build_ml_kem_1024_pairwise_wrap_coins_view(
                MlKem1024PairwiseWrapCoinsViewOverrides {
                    hedged_mlkem_coin_m: Some(secret_coin),
                    ..Default::default()
                },
            );
            let wrap_coins = build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
                form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
                view: Some(WrapCoinsView::MlKem1024PairwiseSecretSync(coins_view)),
            });
            let presence_nonce =
                build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                        declared_byte_length: PAIRING_PRESENCE_NONCE_BYTES,
                    }),
                    material: Some(SingleUseMaterial::Public(
                        PRESENCE_NONCE_MARKER.as_bytes().to_vec(),
                    )),
                });
            let qr_inputs = PairingRecoverableSingleUseInputs::QrRootWrap(
                build_qr_root_wrap_recovery(QrRootWrapRecoveryOverrides {
                    hedged_wrap_coins: Some(wrap_coins),
                    local_presence_nonce: Some(presence_nonce),
                }),
            );
            let error = build_pairing_stage_error(PairingPreEffectRefusalParamsOverrides {
                disposition: Some(PairingPreEffectDisposition::ValueRefusal),
                detail: Some(detail),
                recoverable_inputs: Some(qr_inputs),
            });
            (case_name, branch, error)
        })
        .collect();
    let non_rec_errors = [
        (
            "replayed_failure",
            branch,
            build_replay_or_claim_pairing_stage_error(PairingReplayOrClaimRefusalParamsOverrides {
                disposition: Some(PairingPreEffectDisposition::ValueRefusal),
                detail: Some(PairingNonRecoverableRefusalDetail::ReplayedFailure {
                    outcome: build_observed_settlement_outcome(Default::default()),
                }),
            }),
        ),
        (
            "already_claimed_single_use_output",
            branch,
            build_replay_or_claim_pairing_stage_error(PairingReplayOrClaimRefusalParamsOverrides {
                disposition: Some(PairingPreEffectDisposition::ValueRefusal),
                detail: Some(
                    PairingNonRecoverableRefusalDetail::AlreadyClaimedSingleUseOutput {
                        execution_key: build_execution_stage_idempotency_key(Default::default()),
                        output_slot: PairingOutputSlot::SyncedReaderSecrets,
                    },
                ),
            }),
        ),
    ];

    for (case_name, branch_tag, error) in pre_errors.into_iter().chain(non_rec_errors) {
        // Act
        let detail_kind_name = error
            .refusal_detail()
            .expect("refusal error must carry refusal detail")
            .kind()
            .name();
        let debug_text = format!("{error:?}");
        let display_text = format!("{error}");

        // Assert
        assert_xa04_rendered_diagnostics(case_name, branch_tag, &error, &debug_text, &display_text);
        assert!(
            display_text.contains(detail_kind_name),
            "{case_name} ({branch_tag}) detail kind name"
        );
    }
} // refusal_detail_debug_and_display_render_xa04_diagnostics_without_secret_leaks

/// Covers: IW-05, XA-02, XA-04, X33, BRANCH-ERROR-DEBUG-AND-DISPLAY-MEMBER-SOURCE-SECRET-FREE
/// Contract: Debug and Display on MemberSource PairingStageError render disposition.name(), failed_capability.name(), "opaque_member_source" cause classification, recoverable_inputs_kind().name() with form-descriptor-only recoverable_inputs output, and recovery_action.name() without leaking secret bytes.
/// Arrange: a PreEffectFailure member error carrying marked secret coin and XA-02 presence nonce inputs, and a SettledPostEffectFailure member error carrying NoneSupplied.
/// Act: format both errors via Debug and Display.
/// Assert: both Debug and Display include disposition.name(), failed_capability.name(), "opaque_member_source", recoverable_inputs_kind().name(), and recovery_action.name(), Debug includes the secret-free member source debug view, Display includes form-descriptor-only PairingRecoverableSingleUseInputs output, and neither leaks secret coin or presence nonce bytes.
#[test]
fn member_source_debug_and_display_render_opaque_classification_without_secret_leaks() {
    // Arrange
    let branch = "BRANCH-ERROR-DEBUG-AND-DISPLAY-MEMBER-SOURCE-SECRET-FREE";
    let secret_coin = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: PAIRING_RANDOMNESS_TOKEN_BYTES,
        }),
        secret_bytes: Some(SECRET_COIN_MARKER.as_bytes().to_vec()),
    });
    let coins_view =
        build_ml_kem_1024_pairwise_wrap_coins_view(MlKem1024PairwiseWrapCoinsViewOverrides {
            hedged_mlkem_coin_m: Some(secret_coin),
            ..Default::default()
        });
    let wrap_coins = build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
        form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
        view: Some(WrapCoinsView::MlKem1024PairwiseSecretSync(coins_view)),
    });
    let presence_nonce =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: PAIRING_PRESENCE_NONCE_BYTES,
            }),
            material: Some(SingleUseMaterial::Public(
                PRESENCE_NONCE_MARKER.as_bytes().to_vec(),
            )),
        });
    let qr_inputs = PairingRecoverableSingleUseInputs::QrRootWrap(build_qr_root_wrap_recovery(
        QrRootWrapRecoveryOverrides {
            hedged_wrap_coins: Some(wrap_coins),
            local_presence_nonce: Some(presence_nonce),
        },
    ));
    let pre_member_error =
        build_pre_effect_member_pairing_stage_error(PairingPreEffectMemberErrorParamsOverrides {
            disposition: Some(PairingPreEffectDisposition::PreEffectFailure),
            failed_capability: Some(PairingFailedCapability::HedgedPairwiseKemAndSecretWrap),
            recovery_action: Some(PairingRecoveryAction::AbortAndStartFreshPairingSession),
            member_source: Some(Box::new(build_synthetic_pairing_member_error(
                SyntheticPairingMemberErrorOverrides { sequence: Some(42) },
            ))),
            recoverable_inputs: Some(qr_inputs),
        });
    let post_member_error = build_post_custody_member_pairing_stage_error(
        PairingPostCustodyMemberErrorParamsOverrides {
            disposition: Some(PairingPostCustodyDisposition::SettledPostEffect),
            failed_capability: Some(PairingFailedCapability::IdempotencyCustodyGuard),
            recovery_action: Some(
                PairingRecoveryAction::InspectIdempotencyOutcomeOrAwaitLeaseExpiry,
            ),
            member_source: Some(Box::new(build_synthetic_pairing_member_error(
                SyntheticPairingMemberErrorOverrides { sequence: Some(84) },
            ))),
        },
    );
    let cases = [
        ("pre_effect_member_source", branch, pre_member_error, "42"),
        (
            "post_custody_member_source",
            branch,
            post_member_error,
            "84",
        ),
    ];

    for (case_name, branch_tag, error, expected_seq) in cases {
        // Act
        let debug_text = format!("{error:?}");
        let display_text = format!("{error}");

        // Assert
        assert_xa04_rendered_diagnostics(case_name, branch_tag, &error, &debug_text, &display_text);
        for rendered in [&debug_text, &display_text] {
            assert!(
                rendered.contains("opaque_member_source"),
                "{case_name} ({branch_tag}) opaque_member_source"
            );
        }
        assert!(
            debug_text.contains(expected_seq),
            "{case_name} ({branch_tag}) debug member sequence"
        );
    }
} // member_source_debug_and_display_render_opaque_classification_without_secret_leaks
