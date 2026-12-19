//! Unit tests for `AtRestAssociatedDataContext` and `AtRestContextView`.

use boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdentityError, EVM_PRINCIPAL_ID_BYTES,
    PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentFormDescriptor,
    HandshakeKeyCommitmentViewOverrides, PqKeyCommitmentConstructorParamsOverrides,
    PqKeyCommitmentFormDescriptor, PqKeyCommitmentView, SignatureSchemeId,
    build_handshake_key_commitment, build_handshake_key_commitment_view, build_pq_key_commitment,
    build_rotation_guarded_pq_key_commitment_view,
};

use super::mock::{DEFAULT_ROOT_COMMITMENT_BYTES, build_principal_for_form};
use super::{
    AT_REST_AAD_DOMAIN_TAG, AtRestAssociatedDataContext, AtRestCipherDeclarationError,
    AtRestCipherEncodingVersion, AtRestContextConstructorParams,
    AtRestContextConstructorParamsOverrides, AtRestContextFormDescriptor,
    AtRestContextReceiptParams, AtRestContextView, AtRestCorruptedContextOverrides,
    DeviceCustodyRole, HolderKeyringContextViewOverrides, MAX_AT_REST_CONTEXT_ENCODED_BYTES,
    MAX_SETTLED_OUTPUT_SLOTS, MIN_AT_REST_CONTEXT_ENCODED_BYTES,
    PairwiseReaderSyncContextViewOverrides, SettledOutcomeSlotContextViewOverrides,
    build_at_rest_associated_data_context, build_corrupted_at_rest_associated_data_context,
    build_holder_keyring_context_view, build_pairwise_reader_sync_context_view,
    build_settled_outcome_slot_context_view,
};

/// Covers: CR-07@v3, IW-05@v3, BRANCH-CONTEXT-TRY-NEW-FORM-OR-UPSTREAM-REFUSAL
/// Contract: AtRestAssociatedDataContext::try_new refuses cross-purpose descriptor/view mismatches and surfaces PrincipalId::decode_receipt form mismatches intact.
/// Arrange: InFlightLease view supplied under HolderKeyringRootEvm, and HolderKeyring view carrying a ProtocolBytes64 PrincipalId supplied under HolderKeyringRootEvm.
/// Act: invoke AtRestAssociatedDataContext::try_new on both mismatched parameter sets.
/// Assert: cross-purpose mismatch returns Err(ContextFormMismatch) and principal form mismatch returns Err(DeploymentIdentity(PrincipalIdFormMismatch)).
#[test]
fn context_try_new_refuses_purpose_mismatch_and_upstream_principal_mismatch() {
    // Arrange
    let wrong_purpose_view = AtRestContextView::InFlightLease(
        super::build_in_flight_lease_context_view(Default::default()),
    );
    let wrong_principal_view = AtRestContextView::HolderKeyring(build_holder_keyring_context_view(
        HolderKeyringContextViewOverrides {
            holder_principal: Some(build_principal_for_form(
                PrincipalIdFormDescriptor::ProtocolBytes64,
            )),
            ..Default::default()
        },
    ));

    // Act
    let purpose_err = AtRestAssociatedDataContext::try_new(AtRestContextConstructorParams {
        form_descriptor: AtRestContextFormDescriptor::HolderKeyringRootEvm,
        view: wrong_purpose_view,
    });
    let principal_err = AtRestAssociatedDataContext::try_new(AtRestContextConstructorParams {
        form_descriptor: AtRestContextFormDescriptor::HolderKeyringRootEvm,
        view: wrong_principal_view,
    });

    // Assert
    assert_eq!(
        purpose_err,
        Err(AtRestCipherDeclarationError::ContextFormMismatch {
            expected_form: AtRestContextFormDescriptor::HolderKeyringRootEvm,
            actual_form: AtRestContextFormDescriptor::InFlightLeaseEvm,
        })
    );
    assert_eq!(
        principal_err,
        Err(AtRestCipherDeclarationError::DeploymentIdentity(
            DeploymentIdentityError::PrincipalIdFormMismatch {
                expected_form: PrincipalIdFormDescriptor::EvmBytes20,
                actual_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            }
        ))
    );
} // context_try_new_refuses_purpose_mismatch_and_upstream_principal_mismatch

/// Covers: CR-07@v3, IW-05@v3, BRANCH-CONTEXT-TRY-NEW-DOMAIN-INVARIANT-REFUSAL
/// Contract: AtRestAssociatedDataContext::try_new enforces holder-keyring role/MlDsa87/non-zero slot/blob-version, settled-outcome encrypted mode/slot bounds, and Q17g pairwise algebra/role/MlDsa87/anti-self-pairing/non-zero digest invariants.
/// Arrange: corrupted HolderKeyring, SettledOutcomeSlot, and PairwiseReaderSync context views violating each domain invariant.
/// Act: evaluate AtRestAssociatedDataContext::try_new across all ten domain invariant violations.
/// Assert: each violation returns its exact AtRestCipherDeclarationError variant.
#[test]
fn context_try_new_enforces_keyring_settled_and_pairwise_domain_invariants() {
    // Arrange
    let ed25519_signer =
        build_handshake_key_commitment(HandshakeKeyCommitmentConstructorParamsOverrides {
            form_descriptor: Some(HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake),
            view: Some(build_handshake_key_commitment_view(
                HandshakeKeyCommitmentViewOverrides {
                    scheme_id: Some(SignatureSchemeId::Ed25519),
                    commitment: Some([0x55_u8; BYTES64_IDENTIFIER_BYTES]),
                },
            )),
        });
    let same_root_signer =
        build_handshake_key_commitment(HandshakeKeyCommitmentConstructorParamsOverrides {
            form_descriptor: Some(
                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            ),
            view: Some(build_handshake_key_commitment_view(
                HandshakeKeyCommitmentViewOverrides {
                    scheme_id: Some(SignatureSchemeId::MlDsa87),
                    commitment: Some(DEFAULT_ROOT_COMMITMENT_BYTES),
                },
            )),
        });

    // Act
    let role_err = AtRestAssociatedDataContext::try_new(AtRestContextConstructorParams {
        form_descriptor: AtRestContextFormDescriptor::HolderKeyringRootEvm,
        view: AtRestContextView::HolderKeyring(build_holder_keyring_context_view(
            HolderKeyringContextViewOverrides {
                device_role: Some(DeviceCustodyRole::Reader),
                ..Default::default()
            },
        )),
    });
    let reader_scheme_err = AtRestAssociatedDataContext::try_new(AtRestContextConstructorParams {
        form_descriptor: AtRestContextFormDescriptor::HolderKeyringReaderEvm,
        view: AtRestContextView::HolderKeyring(build_holder_keyring_context_view(
            HolderKeyringContextViewOverrides {
                device_role: Some(DeviceCustodyRole::Reader),
                device_signer_commitment: Some(ed25519_signer.clone()),
                ..Default::default()
            },
        )),
    });
    let zero_slot_err = AtRestAssociatedDataContext::try_new(AtRestContextConstructorParams {
        form_descriptor: AtRestContextFormDescriptor::HolderKeyringRootEvm,
        view: AtRestContextView::HolderKeyring(build_holder_keyring_context_view(
            HolderKeyringContextViewOverrides {
                wrapping_key_slot_id: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
                ..Default::default()
            },
        )),
    });
    let zero_ver_err = AtRestAssociatedDataContext::try_new(AtRestContextConstructorParams {
        form_descriptor: AtRestContextFormDescriptor::HolderKeyringRootEvm,
        view: AtRestContextView::HolderKeyring(build_holder_keyring_context_view(
            HolderKeyringContextViewOverrides {
                keyring_blob_version: Some(0),
                ..Default::default()
            },
        )),
    });
    let non_enc_err = AtRestAssociatedDataContext::try_new(AtRestContextConstructorParams {
        form_descriptor: AtRestContextFormDescriptor::SettledOutcomeMultiUseEvm,
        view: AtRestContextView::SettledOutcomeSlot(build_settled_outcome_slot_context_view(
            SettledOutcomeSlotContextViewOverrides {
                custody_mode: Some(OutputSlotCustodyMode::PublicMultiUse),
                ..Default::default()
            },
        )),
    });
    let slot_oob_err = AtRestAssociatedDataContext::try_new(AtRestContextConstructorParams {
        form_descriptor: AtRestContextFormDescriptor::SettledOutcomeMultiUseEvm,
        view: AtRestContextView::SettledOutcomeSlot(build_settled_outcome_slot_context_view(
            SettledOutcomeSlotContextViewOverrides {
                slot_index: Some(16),
                ..Default::default()
            },
        )),
    });
    let non_pairwise_err = AtRestAssociatedDataContext::try_new(AtRestContextConstructorParams {
        form_descriptor: AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm,
        view: AtRestContextView::PairwiseReaderSync(build_pairwise_reader_sync_context_view(
            PairwiseReaderSyncContextViewOverrides {
                pairwise_algebra: Some(EnvelopeAlgebraIdentifier::ModuleLweCat5),
                ..Default::default()
            },
        )),
    });
    let self_pair_err = AtRestAssociatedDataContext::try_new(AtRestContextConstructorParams {
        form_descriptor: AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm,
        view: AtRestContextView::PairwiseReaderSync(build_pairwise_reader_sync_context_view(
            PairwiseReaderSyncContextViewOverrides {
                reader_device_commitment: Some(same_root_signer),
                ..Default::default()
            },
        )),
    });
    let zero_tr_err = AtRestAssociatedDataContext::try_new(AtRestContextConstructorParams {
        form_descriptor: AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm,
        view: AtRestContextView::PairwiseReaderSync(build_pairwise_reader_sync_context_view(
            PairwiseReaderSyncContextViewOverrides {
                pairing_transcript_digest: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
                ..Default::default()
            },
        )),
    });
    let zero_adm_err = AtRestAssociatedDataContext::try_new(AtRestContextConstructorParams {
        form_descriptor: AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm,
        view: AtRestContextView::PairwiseReaderSync(build_pairwise_reader_sync_context_view(
            PairwiseReaderSyncContextViewOverrides {
                admission_transaction_digest: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
                ..Default::default()
            },
        )),
    });

    // Assert
    assert_eq!(
        role_err,
        Err(AtRestCipherDeclarationError::DeviceRoleMismatch {
            expected_role: Some(DeviceCustodyRole::Root),
            actual_role: Some(DeviceCustodyRole::Reader),
        })
    );
    assert_eq!(
        reader_scheme_err,
        Err(AtRestCipherDeclarationError::NonMlDsa87ReaderDeviceSigner {
            actual_scheme: SignatureSchemeId::Ed25519,
        })
    );
    assert_eq!(
        zero_slot_err,
        Err(AtRestCipherDeclarationError::ZeroWrappingKeySlotId)
    );
    assert_eq!(
        zero_ver_err,
        Err(AtRestCipherDeclarationError::ZeroKeyringBlobVersion)
    );
    assert_eq!(
        non_enc_err,
        Err(
            AtRestCipherDeclarationError::NonEncryptedOutcomeCustodyMode {
                custody_mode: OutputSlotCustodyMode::PublicMultiUse,
            }
        )
    );
    assert_eq!(
        slot_oob_err,
        Err(AtRestCipherDeclarationError::OutcomeSlotIndexOutOfBounds {
            slot_index: 16,
            max_slots: MAX_SETTLED_OUTPUT_SLOTS,
        })
    );
    assert_eq!(
        non_pairwise_err,
        Err(AtRestCipherDeclarationError::NonPairwiseEnvelopeAlgebra {
            algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
        })
    );
    assert_eq!(
        self_pair_err,
        Err(AtRestCipherDeclarationError::SelfPairingReaderDeviceCommitment)
    );
    assert_eq!(
        zero_tr_err,
        Err(AtRestCipherDeclarationError::ZeroPairingTranscriptDigest)
    );
    assert_eq!(
        zero_adm_err,
        Err(AtRestCipherDeclarationError::ZeroAdmissionTransactionDigest)
    );
} // context_try_new_enforces_keyring_settled_and_pairwise_domain_invariants

/// Covers: CR-07@v3, IW-05@v3, BRANCH-CONTEXT-TRY-NEW-VALID, BRANCH-CONTEXT-DECODE-AND-AAD-VALID
/// Contract: valid context views across all 14 forms encode canonically (139B min on SettledOutcome*Evm, 7_620B max on Pairwise*ReaderPq with RotationGuardedMlDsa87), round-trip via decode_receipt, and prepend AT_REST_AAD_DOMAIN_TAG in encode_aad_transcript.
/// Arrange: all 14 AtRestContextFormDescriptor variants plus a PairwiseMlKem1024P384ReaderPq view carrying a RotationGuardedMlDsa87 PqKeyCommitment.
/// Act: encode via try_new, inspect form_descriptor, decode via decode_receipt, and evaluate encode_aad_transcript.
/// Assert: every decoded view equals its input view, SettledOutcomeMultiUseEvm AAD transcript length equals 17 + 139, and rotated PairwiseMlKem1024P384ReaderPq AAD transcript length equals 17 + 7_620.
#[test]
fn context_try_new_round_trips_all_forms_and_frames_exact_min_max_aad_transcripts() {
    // Arrange
    let rotated_root = build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
        form_descriptor: Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87),
        view: Some(PqKeyCommitmentView::RotationGuarded(
            build_rotation_guarded_pq_key_commitment_view(Default::default()),
        )),
    });
    let max_pairwise_view = AtRestContextView::PairwiseReaderSync(
        build_pairwise_reader_sync_context_view(PairwiseReaderSyncContextViewOverrides {
            pairwise_algebra: Some(EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise),
            holder_principal: Some(build_principal_for_form(
                PrincipalIdFormDescriptor::ProtocolBytes64,
            )),
            root_pq_commitment: Some(rotated_root),
            ..Default::default()
        }),
    );

    // Act
    let min_ctx = build_at_rest_associated_data_context(AtRestContextConstructorParamsOverrides {
        form_descriptor: Some(AtRestContextFormDescriptor::SettledOutcomeMultiUseEvm),
        view: None,
    });
    let min_aad = min_ctx
        .encode_aad_transcript()
        .expect("min SettledOutcomeMultiUseEvm encodes AAD transcript");
    let max_ctx = AtRestAssociatedDataContext::try_new(AtRestContextConstructorParams {
        form_descriptor: AtRestContextFormDescriptor::PairwiseMlKem1024P384ReaderPq,
        view: max_pairwise_view.clone(),
    })
    .expect("rotated PairwiseMlKem1024P384ReaderPq context encodes");
    let max_decoded = max_ctx
        .decode_receipt(AtRestContextReceiptParams {
            accepted_form: AtRestContextFormDescriptor::PairwiseMlKem1024P384ReaderPq,
        })
        .expect("rotated PairwiseMlKem1024P384ReaderPq context decodes");
    let max_aad = max_ctx
        .encode_aad_transcript()
        .expect("rotated PairwiseMlKem1024P384ReaderPq encodes AAD transcript");

    // Assert
    for form in AtRestContextFormDescriptor::ALL {
        let ctx = build_at_rest_associated_data_context(AtRestContextConstructorParamsOverrides {
            form_descriptor: Some(form),
            view: None,
        });
        assert_eq!(ctx.form_descriptor(), form);
        let view = ctx
            .decode_receipt(AtRestContextReceiptParams {
                accepted_form: form,
            })
            .expect("built context decodes");
        assert_eq!(view.form_descriptor(), form);
    }
    assert!(min_aad.starts_with(AT_REST_AAD_DOMAIN_TAG));
    assert_eq!(
        min_aad.len(),
        AT_REST_AAD_DOMAIN_TAG.len() + MIN_AT_REST_CONTEXT_ENCODED_BYTES
    );
    assert_eq!(max_decoded, max_pairwise_view);
    assert!(max_aad.starts_with(AT_REST_AAD_DOMAIN_TAG));
    assert_eq!(
        max_aad.len(),
        AT_REST_AAD_DOMAIN_TAG.len() + MAX_AT_REST_CONTEXT_ENCODED_BYTES
    );
} // context_try_new_round_trips_all_forms_and_frames_exact_min_max_aad_transcripts

/// Covers: CR-07@v3, IW-05@v3, BRANCH-CONTEXT-DECODE-REFUSAL
/// Contract: AtRestAssociatedDataContext::decode_receipt refuses mismatched accepted_form ahead of parsing and fails closed on empty, unsupported-version, truncated, trailing, or domain-corrupt frames.
/// Arrange: valid SettledOutcomeMultiUseEvm context plus empty, version-9, truncated, trailing-byte, and out-of-bounds slot-index corrupt clones.
/// Act: invoke decode_receipt across mismatched accepted_form and each corrupt encoding.
/// Assert: returns exact ContextFormMismatch, EmptyProductEncoding, UnsupportedEncodingVersion, TruncatedEncoding, TrailingEncodingBytes, and OutcomeSlotIndexOutOfBounds errors.
#[test]
fn context_decode_receipt_refuses_form_mismatch_and_malformed_wire_frames() {
    // Arrange
    let form = AtRestContextFormDescriptor::SettledOutcomeMultiUseEvm;
    let valid = build_at_rest_associated_data_context(AtRestContextConstructorParamsOverrides {
        form_descriptor: Some(form),
        view: None,
    });
    let empty = build_corrupted_at_rest_associated_data_context(AtRestCorruptedContextOverrides {
        form_descriptor: Some(form),
        corrupted_encoding: Some(Vec::new()),
    });
    let mut bad_ver_bytes = valid.raw_encoding_bytes().to_vec();
    bad_ver_bytes[0] = 9_u8;
    let bad_ver =
        build_corrupted_at_rest_associated_data_context(AtRestCorruptedContextOverrides {
            form_descriptor: Some(form),
            corrupted_encoding: Some(bad_ver_bytes),
        });
    let trunc = build_corrupted_at_rest_associated_data_context(AtRestCorruptedContextOverrides {
        form_descriptor: Some(form),
        corrupted_encoding: Some(valid.raw_encoding_bytes()[..10].to_vec()),
    });
    let mut trailing_bytes = valid.raw_encoding_bytes().to_vec();
    trailing_bytes.push(0xAA_u8);
    let trailing =
        build_corrupted_at_rest_associated_data_context(AtRestCorruptedContextOverrides {
            form_descriptor: Some(form),
            corrupted_encoding: Some(trailing_bytes),
        });
    let mut domain_corrupt_bytes = valid.raw_encoding_bytes().to_vec();
    let slot_start = MIN_AT_REST_CONTEXT_ENCODED_BYTES - 2;
    domain_corrupt_bytes[slot_start..].copy_from_slice(&16_u16.to_be_bytes());
    let domain_corrupt =
        build_corrupted_at_rest_associated_data_context(AtRestCorruptedContextOverrides {
            form_descriptor: Some(form),
            corrupted_encoding: Some(domain_corrupt_bytes),
        });

    // Act
    let mismatch_err = valid.decode_receipt(AtRestContextReceiptParams {
        accepted_form: AtRestContextFormDescriptor::InFlightLeaseEvm,
    });
    let empty_err = empty.decode_receipt(AtRestContextReceiptParams {
        accepted_form: form,
    });
    let ver_err = bad_ver.decode_receipt(AtRestContextReceiptParams {
        accepted_form: form,
    });
    let trunc_err = trunc.decode_receipt(AtRestContextReceiptParams {
        accepted_form: form,
    });
    let trailing_err = trailing.decode_receipt(AtRestContextReceiptParams {
        accepted_form: form,
    });
    let domain_err = domain_corrupt.decode_receipt(AtRestContextReceiptParams {
        accepted_form: form,
    });

    // Assert
    assert_eq!(
        mismatch_err,
        Err(AtRestCipherDeclarationError::ContextFormMismatch {
            expected_form: AtRestContextFormDescriptor::InFlightLeaseEvm,
            actual_form: form,
        })
    );
    assert_eq!(
        empty_err,
        Err(AtRestCipherDeclarationError::EmptyProductEncoding)
    );
    assert_eq!(
        ver_err,
        Err(AtRestCipherDeclarationError::UnsupportedEncodingVersion { wire_code: 9_u8 })
    );
    assert_eq!(
        trunc_err,
        Err(AtRestCipherDeclarationError::TruncatedEncoding {
            expected_min_bytes: 2 + EVM_PRINCIPAL_ID_BYTES,
            actual_bytes: 10,
        })
    );
    assert_eq!(
        trailing_err,
        Err(AtRestCipherDeclarationError::TrailingEncodingBytes {
            expected_bytes: MIN_AT_REST_CONTEXT_ENCODED_BYTES,
            actual_bytes: MIN_AT_REST_CONTEXT_ENCODED_BYTES + 1,
        })
    );
    assert_eq!(
        domain_err,
        Err(AtRestCipherDeclarationError::OutcomeSlotIndexOutOfBounds {
            slot_index: 16,
            max_slots: MAX_SETTLED_OUTPUT_SLOTS,
        })
    );
} // context_decode_receipt_refuses_form_mismatch_and_malformed_wire_frames

/// Covers: CR-07@v3, IW-05@v3, BRANCH-CONTEXT-TEST-SUPPORT-RAW-FRAME
/// Contract: under test-support, AtRestAssociatedDataContext::raw_encoding_bytes borrows the stored context frame slice directly and build_corrupted_at_rest_associated_data_context wraps default or caller-supplied form descriptors and corrupted byte frames without invoking try_new.
/// Arrange: valid SettledOutcomeMultiUseEvm context and its AAD transcript, default AtRestCorruptedContextOverrides, and custom AtRestCorruptedContextOverrides mutating the trailing u16 slot_index to out-of-bounds 16.
/// Act: inspect raw_encoding_bytes on the valid context, build default and custom corrupted contexts via build_corrupted_at_rest_associated_data_context, and evaluate decode_receipt on both corrupted wrappers.
/// Assert: valid raw_encoding_bytes has length MIN_AT_REST_CONTEXT_ENCODED_BYTES, starts with V1 and SettledOutcomeMultiUseEvm wire codes, and equals the AAD transcript suffix after AT_REST_AAD_DOMAIN_TAG; default corrupted context wraps HolderKeyringRootEvm and [0_u8] and refuses decode_receipt with UnsupportedEncodingVersion { wire_code: 0_u8 }; custom corrupted context wraps SettledOutcomeMultiUseEvm and the mutated neighbor bytes and refuses decode_receipt with OutcomeSlotIndexOutOfBounds { slot_index: 16, max_slots: MAX_SETTLED_OUTPUT_SLOTS }.
#[test]
fn context_test_support_raw_encoding_bytes_and_corrupted_builder_wrap_arbitrary_frames() {
    // Arrange
    let settled_form = AtRestContextFormDescriptor::SettledOutcomeMultiUseEvm;
    let valid_ctx =
        build_at_rest_associated_data_context(AtRestContextConstructorParamsOverrides {
            form_descriptor: Some(settled_form),
            view: None,
        });
    let aad_transcript = valid_ctx
        .encode_aad_transcript()
        .expect("valid SettledOutcomeMultiUseEvm context encodes AAD transcript");
    let mut neighbor_bytes = valid_ctx.raw_encoding_bytes().to_vec();
    let slot_start = MIN_AT_REST_CONTEXT_ENCODED_BYTES - 2;
    neighbor_bytes[slot_start..].copy_from_slice(&16_u16.to_be_bytes());

    // Act
    let valid_raw = valid_ctx.raw_encoding_bytes();
    let default_corrupted =
        build_corrupted_at_rest_associated_data_context(AtRestCorruptedContextOverrides::default());
    let custom_corrupted =
        build_corrupted_at_rest_associated_data_context(AtRestCorruptedContextOverrides {
            form_descriptor: Some(settled_form),
            corrupted_encoding: Some(neighbor_bytes.clone()),
        });
    let default_decode_err = default_corrupted.decode_receipt(AtRestContextReceiptParams {
        accepted_form: AtRestContextFormDescriptor::HolderKeyringRootEvm,
    });
    let custom_decode_err = custom_corrupted.decode_receipt(AtRestContextReceiptParams {
        accepted_form: settled_form,
    });

    // Assert
    assert_eq!(valid_raw.len(), MIN_AT_REST_CONTEXT_ENCODED_BYTES);
    assert_eq!(
        &valid_raw[..2],
        &[
            AtRestCipherEncodingVersion::V1.wire_code(),
            settled_form.wire_code(),
        ]
    );
    assert_eq!(valid_raw, &aad_transcript[AT_REST_AAD_DOMAIN_TAG.len()..],);
    assert_eq!(
        default_corrupted.form_descriptor(),
        AtRestContextFormDescriptor::HolderKeyringRootEvm
    );
    assert_eq!(default_corrupted.raw_encoding_bytes(), &[0_u8]);
    assert_eq!(
        default_decode_err,
        Err(AtRestCipherDeclarationError::UnsupportedEncodingVersion { wire_code: 0_u8 })
    );
    assert_eq!(custom_corrupted.form_descriptor(), settled_form);
    assert_eq!(
        custom_corrupted.raw_encoding_bytes(),
        neighbor_bytes.as_slice()
    );
    assert_eq!(
        custom_decode_err,
        Err(AtRestCipherDeclarationError::OutcomeSlotIndexOutOfBounds {
            slot_index: 16,
            max_slots: MAX_SETTLED_OUTPUT_SLOTS,
        })
    );
} // context_test_support_raw_encoding_bytes_and_corrupted_builder_wrap_arbitrary_frames
