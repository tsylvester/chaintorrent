//! Unit tests proving [`WrappedSecretsOutput`] and [`SyncedReaderSecretsOutput`] validation and accessors in [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::credential_forms::{AlgebraicCapabilityChoice, CredentialForm};
use protocol_products::deployment_identity::{
    ParameterSetDigestFormDescriptor, ParameterSetDigestReceiptParams,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor,
    arb_malformed_parameter_set_digest, build_principal_id,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductConstructorParamsOverrides, EnvelopeProductFormDescriptor,
    EnvelopeSecretKeyFormDescriptor, EnvelopeSecretKeyProductConstructorParamsOverrides,
    build_envelope_product, build_envelope_secret_key_product,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentFormDescriptor,
    HandshakeKeyCommitmentViewOverrides, SignatureSchemeId, build_handshake_key_commitment,
    build_handshake_key_commitment_view,
};

use crate::declaration::{
    MAX_SYNCED_RECIPIENT_SECRET_FORMS, PAIRING_COMMITMENT_BYTES, PairingCommitRevealFormDescriptor,
    PairingKemSuite, PairingSasConfirmationFormDescriptor, PairingStageDeclarationError,
    RecipientDeliverySecretForm, SyncedEnvelopeSecretSlotKeyConstructorParamsOverrides,
    build_synced_envelope_secret_slot_key,
};

use super::{
    PairingPortValidationError, SyncedReaderSecretsOutput,
    SyncedReaderSecretsOutputConstructorParamsOverrides, SyncedRecipientSecretEntryOverrides,
    WrappedSecretsOutput, WrappedSecretsOutputConstructorParamsOverrides,
    build_synced_reader_secrets_output_constructor_params, build_synced_recipient_secret_entry,
    build_wrapped_secrets_output_constructor_params,
};

/// Covers: XA-02, BRANCH-WRAPPED-SECRETS-INCOMPATIBLE-SAS-AND-COMMIT-REVEAL
/// Contract: WrappedSecretsOutput::try_new refuses QrOutOfBandPresence paired with PreEncapsulationCommitThenReveal.
/// Arrange: WrappedSecretsOutputConstructorParams setting QrOutOfBandPresence and PreEncapsulationCommitThenReveal.
/// Act: call WrappedSecretsOutput::try_new.
/// Assert: returns Err(IncompatibleOutputSasAndCommitRevealForms { sas_confirmation_form: QrOutOfBandPresence, commit_reveal_form: PreEncapsulationCommitThenReveal }).
#[test]
fn wrapped_secrets_output_refuses_incompatible_sas_and_commit_reveal_forms() {
    // Arrange
    let params = build_wrapped_secrets_output_constructor_params(
        WrappedSecretsOutputConstructorParamsOverrides {
            commit_reveal_form: Some(
                PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal,
            ),
            sas_confirmation_form: Some(PairingSasConfirmationFormDescriptor::QrOutOfBandPresence),
            ..Default::default()
        },
    );

    // Act
    let result = WrappedSecretsOutput::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(
            PairingPortValidationError::IncompatibleOutputSasAndCommitRevealForms {
                sas_confirmation_form: PairingSasConfirmationFormDescriptor::QrOutOfBandPresence,
                commit_reveal_form:
                    PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal,
            }
        )
    );
} // wrapped_secrets_output_refuses_incompatible_sas_and_commit_reveal_forms

/// Covers: IW-05, BRANCH-WRAPPED-SECRETS-NON-PQ-ROOT-COMMITMENT
/// Contract: WrappedSecretsOutput::try_new refuses root_device_commitment whose form is not PostQuantumOrHybridHandshake.
/// Arrange: valid SAS/commit-reveal forms paired with a LaunchStageHandshake root commitment.
/// Act: call WrappedSecretsOutput::try_new.
/// Assert: returns Err(NonPqOrHybridRootDeviceCommitment { actual_form: LaunchStageHandshake }).
#[test]
fn wrapped_secrets_output_refuses_non_pq_root_commitment() {
    // Arrange
    let classical_root =
        build_handshake_key_commitment(HandshakeKeyCommitmentConstructorParamsOverrides {
            form_descriptor: Some(HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake),
            view: Some(build_handshake_key_commitment_view(
                HandshakeKeyCommitmentViewOverrides {
                    scheme_id: Some(SignatureSchemeId::Ed25519),
                    commitment: None,
                },
            )),
        });
    let params = build_wrapped_secrets_output_constructor_params(
        WrappedSecretsOutputConstructorParamsOverrides {
            root_device_commitment: Some(classical_root),
            ..Default::default()
        },
    );

    // Act
    let result = WrappedSecretsOutput::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(
            PairingPortValidationError::NonPqOrHybridRootDeviceCommitment {
                actual_form: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
            }
        )
    );
} // wrapped_secrets_output_refuses_non_pq_root_commitment

/// Covers: IW-05, XA-02, BRANCH-WRAPPED-SECRETS-ZERO-SAS-DIGEST
/// Contract: WrappedSecretsOutput::try_new rejects all-zero 64-byte sas_transcript_digest.
/// Arrange: valid forms and root commitment paired with [0_u8; PAIRING_COMMITMENT_BYTES].
/// Act: call WrappedSecretsOutput::try_new.
/// Assert: returns Err(PairingPortValidationError::ZeroSasTranscriptDigest).
#[test]
fn wrapped_secrets_output_refuses_zero_sas_transcript_digest() {
    // Arrange
    let params = build_wrapped_secrets_output_constructor_params(
        WrappedSecretsOutputConstructorParamsOverrides {
            sas_transcript_digest: Some([0_u8; PAIRING_COMMITMENT_BYTES]),
            ..Default::default()
        },
    );

    // Act
    let result = WrappedSecretsOutput::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(PairingPortValidationError::ZeroSasTranscriptDigest)
    );
} // wrapped_secrets_output_refuses_zero_sas_transcript_digest

/// Covers: IW-05, BRANCH-WRAPPED-SECRETS-ENVELOPE-SUITE-MISMATCH
/// Contract: WrappedSecretsOutput::try_new refuses pairwise_sync_envelope whose form disagrees with kem_suite.pairwise_sync_envelope_form().
/// Arrange: PureMlKem1024 suite paired with a Hybrid MlKem1024P384PairwiseSecretSync envelope.
/// Act: call WrappedSecretsOutput::try_new.
/// Assert: returns Err(PairwiseSyncEnvelopeSuiteMismatch { kem_suite: PureMlKem1024, expected_form: MlKem1024PairwiseSecretSync, actual_form: MlKem1024P384PairwiseSecretSync }).
#[test]
fn wrapped_secrets_output_refuses_mismatched_pairwise_envelope_suite() {
    // Arrange
    let wrong_env = build_envelope_product(EnvelopeProductConstructorParamsOverrides {
        form_descriptor: Some(EnvelopeProductFormDescriptor::MlKem1024P384PairwiseSecretSync),
        view: None,
    });
    let params = build_wrapped_secrets_output_constructor_params(
        WrappedSecretsOutputConstructorParamsOverrides {
            kem_suite: Some(PairingKemSuite::PureMlKem1024),
            pairwise_sync_envelope: Some(wrong_env),
            ..Default::default()
        },
    );

    // Act
    let result = WrappedSecretsOutput::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(
            PairingPortValidationError::PairwiseSyncEnvelopeSuiteMismatch {
                kem_suite: PairingKemSuite::PureMlKem1024,
                expected_form: EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync,
                actual_form: EnvelopeProductFormDescriptor::MlKem1024P384PairwiseSecretSync,
            }
        )
    );
} // wrapped_secrets_output_refuses_mismatched_pairwise_envelope_suite

/// Covers: IW-05, BRANCH-WRAPPED-SECRETS-SLOT-COUNT-BOUNDS
/// Contract: WrappedSecretsOutput::try_new refuses empty synced_slot_keys (0) and over-ceiling synced_slot_keys (> 5).
/// Arrange: one params set with empty BTreeSet and one with 6 distinct SyncedEnvelopeSecretSlotKey entries.
/// Act: call WrappedSecretsOutput::try_new on both parameter sets.
/// Assert: empty returns EmptySyncedSecretSlots and 6 returns SyncedSecretSlotCountExceedsMaximum { actual_count: 6, max_count: 5 }.
#[test]
fn wrapped_secrets_output_refuses_empty_and_over_ceiling_slot_keys() {
    // Arrange
    let empty_params = build_wrapped_secrets_output_constructor_params(
        WrappedSecretsOutputConstructorParamsOverrides {
            synced_slot_keys: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let six_keys: BTreeSet<_> = (1_u8..=6_u8)
        .map(|byte| {
            build_synced_envelope_secret_slot_key(
                SyncedEnvelopeSecretSlotKeyConstructorParamsOverrides {
                    secret_form: Some(RecipientDeliverySecretForm::ModuleLweCat5),
                    parameter_set_digest_bytes: Some([byte; PAIRING_COMMITMENT_BYTES]),
                },
            )
        })
        .collect();
    let over_params = build_wrapped_secrets_output_constructor_params(
        WrappedSecretsOutputConstructorParamsOverrides {
            synced_slot_keys: Some(six_keys),
            ..Default::default()
        },
    );

    // Act
    let empty_res = WrappedSecretsOutput::try_new(empty_params);
    let over_res = WrappedSecretsOutput::try_new(over_params);

    // Assert
    assert_eq!(
        empty_res,
        Err(PairingPortValidationError::EmptySyncedSecretSlots)
    );
    assert_eq!(
        over_res,
        Err(
            PairingPortValidationError::SyncedSecretSlotCountExceedsMaximum {
                actual_count: 6,
                max_count: MAX_SYNCED_RECIPIENT_SECRET_FORMS,
            }
        )
    );
} // wrapped_secrets_output_refuses_empty_and_over_ceiling_slot_keys

/// Covers: IW-05, XA-02, BRANCH-WRAPPED-SECRETS-VALID
/// Contract: WrappedSecretsOutput::try_new admits valid QR-512 and commit-reveal outputs and exposes all seven typed accessors.
/// Arrange: valid QrOutOfBandPresence + ScannedQr512Commitment + HybridMlKem1024P384 params.
/// Act: construct via WrappedSecretsOutput::try_new and inspect all seven accessors.
/// Assert: every accessor returns the exact validated input value.
#[test]
fn wrapped_secrets_output_validates_and_exposes_accessors() {
    // Arrange
    let params = build_wrapped_secrets_output_constructor_params(
        WrappedSecretsOutputConstructorParamsOverrides {
            kem_suite: Some(PairingKemSuite::HybridMlKem1024P384),
            commit_reveal_form: Some(PairingCommitRevealFormDescriptor::ScannedQr512Commitment),
            sas_confirmation_form: Some(PairingSasConfirmationFormDescriptor::QrOutOfBandPresence),
            ..Default::default()
        },
    );
    let expected = params.clone();

    // Act
    let output = WrappedSecretsOutput::try_new(params).expect("valid wrapped output constructs");

    // Assert
    assert_eq!(output.kem_suite(), expected.kem_suite);
    assert_eq!(output.commit_reveal_form(), expected.commit_reveal_form);
    assert_eq!(
        output.sas_confirmation_form(),
        expected.sas_confirmation_form
    );
    assert_eq!(
        output.root_device_commitment(),
        &expected.root_device_commitment
    );
    assert_eq!(
        output.sas_transcript_digest(),
        &expected.sas_transcript_digest
    );
    assert_eq!(
        output.pairwise_sync_envelope(),
        &expected.pairwise_sync_envelope
    );
    assert_eq!(output.synced_slot_keys(), &expected.synced_slot_keys);
} // wrapped_secrets_output_validates_and_exposes_accessors

/// Covers: IW-05, BRANCH-SYNCED-SECRETS-PRINCIPAL-CHAIN-MISMATCH
/// Contract: SyncedReaderSecretsOutput::try_new refuses principal_id whose form disagrees with chain_forms.principal_form().
/// Arrange: ChainPq paired with an EvmBytes20 PrincipalId.
/// Act: call SyncedReaderSecretsOutput::try_new.
/// Assert: returns Err(PrincipalChainFormMismatch { chain_forms: ChainPq, expected_form: ProtocolBytes64, actual_form: EvmBytes20 }).
#[test]
fn synced_secrets_output_refuses_principal_chain_form_mismatch() {
    // Arrange
    let evm_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: None,
    });
    let params = build_synced_reader_secrets_output_constructor_params(
        SyncedReaderSecretsOutputConstructorParamsOverrides {
            chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
            principal_id: Some(evm_principal),
            ..Default::default()
        },
    );

    // Act
    let result = SyncedReaderSecretsOutput::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(PairingPortValidationError::PrincipalChainFormMismatch {
            chain_forms: SuiteChainFormsIdentifier::ChainPq,
            expected_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            actual_form: PrincipalIdFormDescriptor::EvmBytes20,
        })
    );
} // synced_secrets_output_refuses_principal_chain_form_mismatch

/// Covers: IW-05, XA-02, BRANCH-SYNCED-SECRETS-ZERO-SAS-DIGEST
/// Contract: SyncedReaderSecretsOutput::try_new rejects all-zero verified_sas_transcript_digest.
/// Arrange: aligned ChainPq principal paired with [0_u8; PAIRING_COMMITMENT_BYTES].
/// Act: call SyncedReaderSecretsOutput::try_new.
/// Assert: returns Err(PairingPortValidationError::ZeroSasTranscriptDigest).
#[test]
fn synced_secrets_output_refuses_zero_verified_sas_digest() {
    // Arrange
    let params = build_synced_reader_secrets_output_constructor_params(
        SyncedReaderSecretsOutputConstructorParamsOverrides {
            verified_sas_transcript_digest: Some([0_u8; PAIRING_COMMITMENT_BYTES]),
            ..Default::default()
        },
    );

    // Act
    let result = SyncedReaderSecretsOutput::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(PairingPortValidationError::ZeroSasTranscriptDigest)
    );
} // synced_secrets_output_refuses_zero_verified_sas_digest

/// Covers: IW-05, BRANCH-SYNCED-SECRETS-SLOT-COUNT-BOUNDS
/// Contract: SyncedReaderSecretsOutput::try_new refuses empty (0) and over-ceiling (> 5) synced_recipient_secrets maps.
/// Arrange: one params set with empty BTreeMap and one with 6 distinct slot entries.
/// Act: call SyncedReaderSecretsOutput::try_new on both sets.
/// Assert: empty returns EmptySyncedSecretSlots and 6 returns SyncedSecretSlotCountExceedsMaximum { actual_count: 6, max_count: 5 }.
#[test]
fn synced_secrets_output_refuses_empty_and_over_ceiling_bundles() {
    // Arrange
    let empty_params = build_synced_reader_secrets_output_constructor_params(
        SyncedReaderSecretsOutputConstructorParamsOverrides {
            synced_recipient_secrets: Some(BTreeMap::new()),
            ..Default::default()
        },
    );
    let mut six_entries = BTreeMap::new();
    for byte in 1_u8..=6_u8 {
        let key = build_synced_envelope_secret_slot_key(
            SyncedEnvelopeSecretSlotKeyConstructorParamsOverrides {
                secret_form: Some(RecipientDeliverySecretForm::ModuleLweCat5),
                parameter_set_digest_bytes: Some([byte; PAIRING_COMMITMENT_BYTES]),
            },
        );
        six_entries.insert(key, build_synced_recipient_secret_entry(Default::default()));
    }
    let over_params = build_synced_reader_secrets_output_constructor_params(
        SyncedReaderSecretsOutputConstructorParamsOverrides {
            synced_recipient_secrets: Some(six_entries),
            ..Default::default()
        },
    );

    // Act
    let empty_res = SyncedReaderSecretsOutput::try_new(empty_params);
    let over_res = SyncedReaderSecretsOutput::try_new(over_params);

    // Assert
    assert_eq!(
        empty_res,
        Err(PairingPortValidationError::EmptySyncedSecretSlots)
    );
    assert_eq!(
        over_res,
        Err(
            PairingPortValidationError::SyncedSecretSlotCountExceedsMaximum {
                actual_count: 6,
                max_count: MAX_SYNCED_RECIPIENT_SECRET_FORMS,
            }
        )
    );
} // synced_secrets_output_refuses_empty_and_over_ceiling_bundles

/// Covers: IW-05, BRANCH-SYNCED-SECRETS-FORBIDDEN-KEY-FORM-OR-DIGEST-REFUSAL
/// Contract: SyncedReaderSecretsOutput::try_new refuses MemoryOnly pairwise dk_pair forms via Declaration error and malformed ParameterSetDigest encodings via DeploymentIdentity error intact.
/// Arrange: one bundle carrying MlKem1024PairwiseEphemeral secret_key and one bundle carrying a malformed ParameterSetDigest drawn deterministically from arb_malformed_parameter_set_digest.
/// Act: call SyncedReaderSecretsOutput::try_new on both bundles.
/// Assert: pairwise dk_pair returns Err(Declaration(PairwiseEphemeralKeyForbiddenInSyncBundle { actual_form: MlKem1024PairwiseEphemeral })) and malformed digest returns Err(DeploymentIdentity(expected_deploy_err)) intact.
#[test]
fn synced_secrets_output_refuses_pairwise_ephemeral_key_and_malformed_digest() {
    // Arrange
    let slot_key = build_synced_envelope_secret_slot_key(Default::default());
    let pairwise_dk =
        build_envelope_secret_key_product(EnvelopeSecretKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral),
            view: None,
        });
    let dk_entry = build_synced_recipient_secret_entry(SyncedRecipientSecretEntryOverrides {
        secret_key: Some(pairwise_dk),
        ..Default::default()
    });
    let dk_params = build_synced_reader_secrets_output_constructor_params(
        SyncedReaderSecretsOutputConstructorParamsOverrides {
            synced_recipient_secrets: Some(BTreeMap::from([(slot_key, dk_entry)])),
            ..Default::default()
        },
    );

    let mut runner = TestRunner::deterministic();
    let malformed_digest =
        arb_malformed_parameter_set_digest(ParameterSetDigestFormDescriptor::CanonicalBytes64)
            .new_tree(&mut runner)
            .expect("deterministic malformed digest tree")
            .current();
    let expected_deploy_err = malformed_digest
        .decode_receipt(ParameterSetDigestReceiptParams {
            accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        })
        .expect_err("malformed ParameterSetDigest must fail decode_receipt");
    let bad_digest_entry =
        build_synced_recipient_secret_entry(SyncedRecipientSecretEntryOverrides {
            parameter_set_digest: Some(malformed_digest),
            ..Default::default()
        });
    let bad_digest_params = build_synced_reader_secrets_output_constructor_params(
        SyncedReaderSecretsOutputConstructorParamsOverrides {
            synced_recipient_secrets: Some(BTreeMap::from([(slot_key, bad_digest_entry)])),
            ..Default::default()
        },
    );

    // Act
    let dk_res = SyncedReaderSecretsOutput::try_new(dk_params);
    let digest_res = SyncedReaderSecretsOutput::try_new(bad_digest_params);

    // Assert
    assert_eq!(
        dk_res,
        Err(PairingPortValidationError::Declaration(
            PairingStageDeclarationError::PairwiseEphemeralKeyForbiddenInSyncBundle {
                actual_form: EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral,
            }
        ))
    );
    assert_eq!(
        digest_res,
        Err(PairingPortValidationError::DeploymentIdentity(
            expected_deploy_err
        ))
    );
} // synced_secrets_output_refuses_pairwise_ephemeral_key_and_malformed_digest

/// Covers: IW-05, BRANCH-SYNCED-SECRETS-CREDENTIAL-CHAIN-OR-KEY-MISMATCH
/// Contract: SyncedReaderSecretsOutput::try_new refuses cross-algebra CredentialForm, classical secrets on ChainPq, and mismatched map_key vs entry_key.
/// Arrange: three bundles violating credential-form compatibility (ModuleLweCat5 + C12MpCat3Asset), chain compatibility (ElGamalBn254 on ChainPq), and map-key alignment (distinct digest bytes in map key).
/// Act: call SyncedReaderSecretsOutput::try_new on each bundle.
/// Assert: returns exact IncompatibleSyncedSecretCredentialForm, SyncedSecretDisallowedOnChain, and SyncedSecretSlotKeyMismatch errors.
#[test]
fn synced_secrets_output_refuses_credential_chain_and_slot_key_mismatches() {
    // Arrange
    let matching_key = build_synced_envelope_secret_slot_key(
        SyncedEnvelopeSecretSlotKeyConstructorParamsOverrides {
            secret_form: Some(RecipientDeliverySecretForm::ModuleLweCat5),
            parameter_set_digest_bytes: Some([0x6F_u8; PAIRING_COMMITMENT_BYTES]),
        },
    );
    let wrong_cred_entry =
        build_synced_recipient_secret_entry(SyncedRecipientSecretEntryOverrides {
            credential_form: Some(CredentialForm::C12MpCat3Asset),
            ..Default::default()
        });
    let wrong_cred_params = build_synced_reader_secrets_output_constructor_params(
        SyncedReaderSecretsOutputConstructorParamsOverrides {
            synced_recipient_secrets: Some(BTreeMap::from([(matching_key, wrong_cred_entry)])),
            ..Default::default()
        },
    );

    let bn254_key = build_synced_envelope_secret_slot_key(
        SyncedEnvelopeSecretSlotKeyConstructorParamsOverrides {
            secret_form: Some(RecipientDeliverySecretForm::ElGamalBn254),
            parameter_set_digest_bytes: Some([0x6F_u8; PAIRING_COMMITMENT_BYTES]),
        },
    );
    let bn254_secret =
        build_envelope_secret_key_product(EnvelopeSecretKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EnvelopeSecretKeyFormDescriptor::ElGamalBn254Recipient),
            view: None,
        });
    let bn254_entry = build_synced_recipient_secret_entry(SyncedRecipientSecretEntryOverrides {
        credential_form: Some(CredentialForm::BonehBoyenBn254Asset),
        secret_key: Some(bn254_secret),
        ..Default::default()
    });
    let disallowed_chain_params = build_synced_reader_secrets_output_constructor_params(
        SyncedReaderSecretsOutputConstructorParamsOverrides {
            chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
            synced_recipient_secrets: Some(BTreeMap::from([(bn254_key, bn254_entry)])),
            ..Default::default()
        },
    );

    let mismatched_map_key = build_synced_envelope_secret_slot_key(
        SyncedEnvelopeSecretSlotKeyConstructorParamsOverrides {
            secret_form: Some(RecipientDeliverySecretForm::ModuleLweCat5),
            parameter_set_digest_bytes: Some([0x99_u8; PAIRING_COMMITMENT_BYTES]),
        },
    );
    let valid_entry = build_synced_recipient_secret_entry(Default::default());
    let mismatched_key_params = build_synced_reader_secrets_output_constructor_params(
        SyncedReaderSecretsOutputConstructorParamsOverrides {
            synced_recipient_secrets: Some(BTreeMap::from([(mismatched_map_key, valid_entry)])),
            ..Default::default()
        },
    );

    // Act
    let cred_res = SyncedReaderSecretsOutput::try_new(wrong_cred_params);
    let chain_res = SyncedReaderSecretsOutput::try_new(disallowed_chain_params);
    let key_res = SyncedReaderSecretsOutput::try_new(mismatched_key_params);

    // Assert
    assert_eq!(
        cred_res,
        Err(
            PairingPortValidationError::IncompatibleSyncedSecretCredentialForm {
                secret_form: RecipientDeliverySecretForm::ModuleLweCat5,
                credential_form: CredentialForm::C12MpCat3Asset,
            }
        )
    );
    assert_eq!(
        chain_res,
        Err(PairingPortValidationError::SyncedSecretDisallowedOnChain {
            chain_forms: SuiteChainFormsIdentifier::ChainPq,
            secret_form: RecipientDeliverySecretForm::ElGamalBn254,
            capability_choice: AlgebraicCapabilityChoice::Bn254,
        })
    );
    assert_eq!(
        key_res,
        Err(PairingPortValidationError::SyncedSecretSlotKeyMismatch {
            map_key: Box::new(mismatched_map_key),
            entry_key: Box::new(matching_key),
        })
    );
} // synced_secrets_output_refuses_credential_chain_and_slot_key_mismatches

/// Covers: IW-05, XA-02, BRANCH-SYNCED-SECRETS-VALID
/// Contract: SyncedReaderSecretsOutput::try_new admits valid CustodyProtected recipient secret bundles aligned to chain_forms, principal_id, CredentialForm, and map keys, exposing typed accessors.
/// Arrange: valid ChainPq SyncedReaderSecretsOutputConstructorParams.
/// Act: construct via SyncedReaderSecretsOutput::try_new and inspect all four accessors.
/// Assert: chain_forms, principal_id, verified_sas_transcript_digest, and synced_recipient_secrets match inputs identically.
#[test]
fn synced_secrets_output_validates_and_exposes_accessors() {
    // Arrange
    let params = build_synced_reader_secrets_output_constructor_params(Default::default());
    let expected = params.clone();

    // Act
    let output = SyncedReaderSecretsOutput::try_new(params)
        .expect("valid synced reader secrets output constructs");

    // Assert
    assert_eq!(output.chain_forms(), expected.chain_forms);
    assert_eq!(output.principal_id(), &expected.principal_id);
    assert_eq!(
        output.verified_sas_transcript_digest(),
        &expected.verified_sas_transcript_digest
    );
    assert_eq!(
        output.synced_recipient_secrets(),
        &expected.synced_recipient_secrets
    );
} // synced_secrets_output_validates_and_exposes_accessors
