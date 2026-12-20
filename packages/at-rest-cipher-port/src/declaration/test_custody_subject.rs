//! Unit tests for move-only `AtRestCustodySubject` descriptor projection, non-consuming staging, post-seal single-use commit/recovery, and post-open `try_new` reconstruction.

use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParams, SingleUseFormDescriptor, SingleUseScope,
    SingleUseWrapperError,
};
use protocol_products::capsule_and_key_forms::{
    EncapsulatedKeyFormDescriptor, PieceGroupKeyFormDescriptor,
};
use protocol_products::credential_forms::{
    CredentialProductFormDescriptor, IssuanceSecretFormDescriptor, ReissueWitnessFormDescriptor,
};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::envelope_and_pop_forms::{
    EnvelopeSecretKeyFormDescriptor, WrapCoinsFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};

use super::{
    AT_REST_AES_256_KEY_BYTES, AtRestCipherDeclarationError, AtRestContextFormDescriptor,
    AtRestCustodySubject, AtRestCustodySubjectCommitErrorOverrides, AtRestCustodySubjectOverrides,
    AtRestPlaintextFormDescriptor, AtRestPlaintextTargetKind, AtRestRecoverableInputOverrides,
    AtRestRecoverableInputPartsOverrides, BYTES64_IDENTIFIER_BYTES, DeviceCustodyRole,
    ReconstructCustodySubjectParams, StageCustodyPlaintextParams, build_at_rest_custody_subject,
    build_at_rest_custody_subject_commit_error, build_at_rest_recoverable_input,
    build_at_rest_recoverable_input_parts,
};

/// Covers: CR-07@v4, IW-05@v4, BRANCH-CUSTODY-SUBJECT-FORM-DESCRIPTOR
/// Contract: AtRestCustodySubject::form_descriptor projects every one of its fifteen variants onto AtRestPlaintextFormDescriptor without touching or consuming wrapped bytes.
/// Arrange: all fifteen AtRestCustodySubject variants constructed via build_at_rest_custody_subject.
/// Act: evaluate form_descriptor(&self) across every variant.
/// Assert: each variant returns its exact expected AtRestPlaintextFormDescriptor.
#[test]
fn custody_subject_projects_all_fifteen_variant_form_descriptors() {
    // Arrange
    let forms = [
        AtRestPlaintextFormDescriptor::SecretBuffer {
            secret_form: SecretFormDescriptor::WrappingKey {
                declared_byte_length: 32,
            },
        },
        AtRestPlaintextFormDescriptor::SingleUseBuffer {
            single_use_form: SingleUseFormDescriptor::Unscoped {
                secret_form: SecretFormDescriptor::WrappingKey {
                    declared_byte_length: 32,
                },
            },
        },
        AtRestPlaintextFormDescriptor::EnvelopeSecretKey {
            key_form: EnvelopeSecretKeyFormDescriptor::ElGamalBn254Recipient,
        },
        AtRestPlaintextFormDescriptor::IssuanceSecret {
            issuance_form: IssuanceSecretFormDescriptor::BonehBoyenBn254Asset,
        },
        AtRestPlaintextFormDescriptor::AllocatedDeploymentId {
            deployment_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        },
        AtRestPlaintextFormDescriptor::SignedIntent {
            intent_form: SignedIntentFormDescriptor::EvmEip712,
        },
        AtRestPlaintextFormDescriptor::ClaimVoucher {
            voucher_form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
        },
        AtRestPlaintextFormDescriptor::DecryptedCredential {
            credential_form: CredentialProductFormDescriptor::BonehBoyenBn254Asset,
            single_use: false,
        },
        AtRestPlaintextFormDescriptor::DecryptedCredential {
            credential_form: CredentialProductFormDescriptor::BonehBoyenBn254Asset,
            single_use: true,
        },
        AtRestPlaintextFormDescriptor::ReissueWitness {
            witness_form: ReissueWitnessFormDescriptor::BonehBoyenBn254AssetTransfer,
        },
        AtRestPlaintextFormDescriptor::EncapsulatedKey {
            encapsulated_key_form: EncapsulatedKeyFormDescriptor::BonehBoyenBn254Asset,
            single_use: false,
        },
        AtRestPlaintextFormDescriptor::EncapsulatedKey {
            encapsulated_key_form: EncapsulatedKeyFormDescriptor::BonehBoyenBn254Asset,
            single_use: true,
        },
        AtRestPlaintextFormDescriptor::PieceGroupKey {
            piece_group_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
            single_use: false,
        },
        AtRestPlaintextFormDescriptor::PieceGroupKey {
            piece_group_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
            single_use: true,
        },
        AtRestPlaintextFormDescriptor::WrapCoins {
            wrap_coins_form: WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync,
        },
    ];

    // Act
    let subjects: Vec<AtRestCustodySubject> = forms
        .iter()
        .map(|f| {
            build_at_rest_custody_subject(AtRestCustodySubjectOverrides {
                subject: None,
                plaintext_form: Some(*f),
            })
        })
        .collect();

    // Assert
    assert_eq!(subjects.len(), 15);
    for (subject, expected_form) in subjects.iter().zip(forms.iter()) {
        assert_eq!(subject.form_descriptor(), *expected_form);
    }
} // custody_subject_projects_all_fifteen_variant_form_descriptors

/// Covers: CR-07@v4, IW-05@v4, BRANCH-STAGE-CUSTODY-PLAINTEXT-REFUSED
/// Contract: stage_custody_plaintext refuses mismatched expected_plaintext_form, MemoryOnly subjects, and Reader/PairwiseReaderSync policy violations without consuming move-only inputs.
/// Arrange: IssuanceSecret subject tested against wrong expected form and against HolderKeyringReaderEvm, plus a MemoryOnly ReissueWitness subject.
/// Act: invoke stage_custody_plaintext by shared reference, then verify the unconsumed IssuanceSecret subject still stages under HolderKeyringRootEvm.
/// Assert: mismatched form returns PlaintextFormMismatch, Reader role returns SecretMaterialForbiddenForDeviceRole, MemoryOnly witness returns MemoryOnlyPlaintextPersistenceRefused, and IssuanceSecret remains unconsumed.
#[test]
fn stage_custody_plaintext_refuses_mismatch_memory_only_and_role_violations_non_consumingly() {
    // Arrange
    let issuance_form = AtRestPlaintextFormDescriptor::IssuanceSecret {
        issuance_form: IssuanceSecretFormDescriptor::BonehBoyenBn254Asset,
    };
    let other_form = AtRestPlaintextFormDescriptor::AllocatedDeploymentId {
        deployment_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let witness_form = AtRestPlaintextFormDescriptor::ReissueWitness {
        witness_form: ReissueWitnessFormDescriptor::BonehBoyenBn254AssetTransfer,
    };
    let issuance_subject = build_at_rest_custody_subject(AtRestCustodySubjectOverrides {
        subject: None,
        plaintext_form: Some(issuance_form),
    });
    let witness_subject = build_at_rest_custody_subject(AtRestCustodySubjectOverrides {
        subject: None,
        plaintext_form: Some(witness_form),
    });

    // Act
    let mismatch_err = issuance_subject.stage_custody_plaintext(StageCustodyPlaintextParams {
        expected_plaintext_form: other_form,
        context_form: AtRestContextFormDescriptor::InFlightLeaseEvm,
    });
    let reader_err = issuance_subject.stage_custody_plaintext(StageCustodyPlaintextParams {
        expected_plaintext_form: issuance_form,
        context_form: AtRestContextFormDescriptor::HolderKeyringReaderEvm,
    });
    let witness_err = witness_subject.stage_custody_plaintext(StageCustodyPlaintextParams {
        expected_plaintext_form: witness_form,
        context_form: AtRestContextFormDescriptor::InFlightLeaseEvm,
    });
    let later_valid = issuance_subject.stage_custody_plaintext(StageCustodyPlaintextParams {
        expected_plaintext_form: issuance_form,
        context_form: AtRestContextFormDescriptor::HolderKeyringRootEvm,
    });

    // Assert
    assert_eq!(
        mismatch_err,
        Err(AtRestCipherDeclarationError::PlaintextFormMismatch {
            expected_form: other_form,
            actual_form: issuance_form,
        })
    );
    assert_eq!(
        reader_err,
        Err(
            AtRestCipherDeclarationError::SecretMaterialForbiddenForDeviceRole {
                device_role: DeviceCustodyRole::Reader,
                material_kind: SecretMaterialKind::IssuanceSecret,
            }
        )
    );
    assert_eq!(
        witness_err,
        Err(
            AtRestCipherDeclarationError::MemoryOnlyPlaintextPersistenceRefused {
                target_kind: AtRestPlaintextTargetKind::ReissueWitness,
                material_kind: Some(SecretMaterialKind::ProtocolWitness),
            }
        )
    );
    assert!(later_valid.is_ok());
} // stage_custody_plaintext_refuses_mismatch_memory_only_and_role_violations_non_consumingly

/// Covers: CR-07@v4, IW-05@v4, BRANCH-STAGE-CUSTODY-PLAINTEXT-SUCCESS, BRANCH-RECONSTRUCT-CUSTODY-SUBJECT-SUCCESS, BRANCH-RECONSTRUCT-CUSTODY-SUBJECT-REFUSED
/// Contract: stage_custody_plaintext stages every admitted custody-capable target into a zeroize-on-drop SecretWrapper within declared bounds, reconstruct_from_decrypted rebuilds the exact AtRestCustodySubject via upstream try_new, and truncated or forbidden frames fail closed.
/// Arrange: all seven custody-capable target kinds (SecretBuffer, SingleUseBuffer, EnvelopeSecretKey, IssuanceSecret, AllocatedDeploymentId, SignedIntent, ClaimVoucher) plus a truncated decrypted wrapper and a MemoryOnly target.
/// Act: stage each subject, reconstruct via reconstruct_from_decrypted, and evaluate truncated and MemoryOnly reconstruction refusals.
/// Assert: every reconstructed subject equals its original subject in constant time, and truncated or MemoryOnly reconstructions return Err.
#[test]
fn custody_subjects_stage_and_reconstruct_across_all_seven_custody_capable_targets() {
    // Arrange
    let cases = [
        (
            AtRestContextFormDescriptor::HolderKeyringRootEvm,
            AtRestPlaintextFormDescriptor::SecretBuffer {
                secret_form: SecretFormDescriptor::WrappingKey {
                    declared_byte_length: 32,
                },
            },
        ),
        (
            AtRestContextFormDescriptor::InFlightLeaseEvm,
            AtRestPlaintextFormDescriptor::SingleUseBuffer {
                single_use_form: SingleUseFormDescriptor::AssetScoped {
                    secret_form: SecretFormDescriptor::IssuanceSecret {
                        declared_byte_length: 24,
                    },
                },
            },
        ),
        (
            AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm,
            AtRestPlaintextFormDescriptor::EnvelopeSecretKey {
                key_form: EnvelopeSecretKeyFormDescriptor::ElGamalBn254Recipient,
            },
        ),
        (
            AtRestContextFormDescriptor::HolderKeyringRootPq,
            AtRestPlaintextFormDescriptor::IssuanceSecret {
                issuance_form: IssuanceSecretFormDescriptor::BonehBoyenBn254Asset,
            },
        ),
        (
            AtRestContextFormDescriptor::InFlightLeasePq,
            AtRestPlaintextFormDescriptor::AllocatedDeploymentId {
                deployment_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            },
        ),
        (
            AtRestContextFormDescriptor::SettledOutcomeSingleUseEvm,
            AtRestPlaintextFormDescriptor::SignedIntent {
                intent_form: SignedIntentFormDescriptor::EvmEip712,
            },
        ),
        (
            AtRestContextFormDescriptor::SettledOutcomeSingleUsePq,
            AtRestPlaintextFormDescriptor::ClaimVoucher {
                voucher_form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
            },
        ),
    ];
    let short_decrypted = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::WrappingKey {
            declared_byte_length: 3,
        }),
        secret_bytes: Some(vec![0x11, 0x22, 0x33]),
    });
    let witness_decrypted = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::WrappingKey {
            declared_byte_length: 32,
        }),
        secret_bytes: Some(vec![0x44_u8; 32]),
    });

    // Act
    let trunc_err =
        AtRestCustodySubject::reconstruct_from_decrypted(ReconstructCustodySubjectParams {
            plaintext_form: AtRestPlaintextFormDescriptor::AllocatedDeploymentId {
                deployment_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            },
            context_form: AtRestContextFormDescriptor::InFlightLeaseEvm,
            decrypted_plaintext: short_decrypted,
        });
    let memory_only_err =
        AtRestCustodySubject::reconstruct_from_decrypted(ReconstructCustodySubjectParams {
            plaintext_form: AtRestPlaintextFormDescriptor::ReissueWitness {
                witness_form: ReissueWitnessFormDescriptor::BonehBoyenBn254AssetTransfer,
            },
            context_form: AtRestContextFormDescriptor::InFlightLeaseEvm,
            decrypted_plaintext: witness_decrypted,
        });

    // Assert
    assert_eq!(
        trunc_err,
        Err(AtRestCipherDeclarationError::TruncatedEncoding {
            expected_min_bytes: BYTES64_IDENTIFIER_BYTES,
            actual_bytes: 3,
        })
    );
    assert_eq!(
        memory_only_err,
        Err(
            AtRestCipherDeclarationError::MemoryOnlyPlaintextPersistenceRefused {
                target_kind: AtRestPlaintextTargetKind::ReissueWitness,
                material_kind: Some(SecretMaterialKind::ProtocolWitness),
            }
        )
    );
    for (context_form, plaintext_form) in cases {
        let bounds = plaintext_form
            .declared_plaintext_byte_bounds()
            .expect("admitted plaintext form has valid bounds");
        let original = build_at_rest_custody_subject(AtRestCustodySubjectOverrides {
            subject: None,
            plaintext_form: Some(plaintext_form),
        });
        let staged = original
            .stage_custody_plaintext(StageCustodyPlaintextParams {
                expected_plaintext_form: plaintext_form,
                context_form,
            })
            .expect("admitted custody subject stages");
        let staged_len = staged.expose_secret_bytes().len();
        assert!(staged_len >= bounds.min_bytes && staged_len <= bounds.max_bytes);
        let rebuilt =
            AtRestCustodySubject::reconstruct_from_decrypted(ReconstructCustodySubjectParams {
                plaintext_form,
                context_form,
                decrypted_plaintext: staged,
            })
            .expect("staged custody subject reconstructs");
        assert_eq!(rebuilt, original);
    }
} // custody_subjects_stage_and_reconstruct_across_all_seven_custody_capable_targets

/// Covers: CR-07@v4, BRANCH-CUSTODY-SUBJECT-COMMIT-MULTI-USE, BRANCH-CUSTODY-SUBJECT-COMMIT-SINGLE-USE-ADMITTED, BRANCH-CUSTODY-SUBJECT-COMMIT-REFUSED-RECOVERABLE
/// Contract: commit_after_seal returns Ok(None) on multi-use subjects, returns Ok(Some(SingleUseCommitReceipt)) on admitted single-use commits, and preserves the unconsumed AtRestCustodySubject inside AtRestCustodySubjectCommitError on refusal.
/// Arrange: multi-use SecretBuffer, unscoped single-use SingleUseBuffer (which refuses HolderAssistedGrantEmission and admits DurableStoreCustody), and MemoryOnly ReissueWitness.
/// Act: commit multi-use SecretBuffer, refuse HolderAssistedGrantEmission on unscoped SingleUseBuffer, inspect reason/source and extract unconsumed subject via into_unconsumed, then commit under DurableStoreCustody, and refuse MemoryOnly witness commit.
/// Assert: multi-use returns Ok(None), refused single-use preserves the equal unconsumed subject and downcasts SingleUseWrapperError source, recovered subject commits to Ok(Some(receipt)), and MemoryOnly witness refuses recoverable commit.
#[test]
fn custody_subject_commit_after_seal_handles_multi_use_single_use_and_recoverable_refusal() {
    // Arrange
    let multi_form = AtRestPlaintextFormDescriptor::SecretBuffer {
        secret_form: SecretFormDescriptor::WrappingKey {
            declared_byte_length: 32,
        },
    };
    let su_form = AtRestPlaintextFormDescriptor::SingleUseBuffer {
        single_use_form: SingleUseFormDescriptor::Unscoped {
            secret_form: SecretFormDescriptor::WrappingKey {
                declared_byte_length: 32,
            },
        },
    };
    let witness_form = AtRestPlaintextFormDescriptor::ReissueWitness {
        witness_form: ReissueWitnessFormDescriptor::BonehBoyenBn254AssetTransfer,
    };
    let multi_subject = build_at_rest_custody_subject(AtRestCustodySubjectOverrides {
        subject: None,
        plaintext_form: Some(multi_form),
    });
    let su_subject = build_at_rest_custody_subject(AtRestCustodySubjectOverrides {
        subject: None,
        plaintext_form: Some(su_form),
    });
    let su_expected = build_at_rest_custody_subject(AtRestCustodySubjectOverrides {
        subject: None,
        plaintext_form: Some(su_form),
    });
    let su_for_err = build_at_rest_custody_subject(AtRestCustodySubjectOverrides {
        subject: None,
        plaintext_form: Some(su_form),
    });
    let witness_subject = build_at_rest_custody_subject(AtRestCustodySubjectOverrides {
        subject: None,
        plaintext_form: Some(witness_form),
    });
    let witness_expected = build_at_rest_custody_subject(AtRestCustodySubjectOverrides {
        subject: None,
        plaintext_form: Some(witness_form),
    });
    let witness_for_err = build_at_rest_custody_subject(AtRestCustodySubjectOverrides {
        subject: None,
        plaintext_form: Some(witness_form),
    });
    let expected_reason = AtRestCipherDeclarationError::SingleUseWrapper(
        SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
            scope: SingleUseScope::Unscoped,
        },
    );
    let expected_refused_err =
        build_at_rest_custody_subject_commit_error(AtRestCustodySubjectCommitErrorOverrides {
            reason: Some(expected_reason.clone()),
            unconsumed: Some(su_for_err),
        });
    let expected_witness_reason =
        AtRestCipherDeclarationError::MemoryOnlyPlaintextPersistenceRefused {
            target_kind: AtRestPlaintextTargetKind::ReissueWitness,
            material_kind: Some(SecretMaterialKind::ProtocolWitness),
        };
    let expected_witness_err =
        build_at_rest_custody_subject_commit_error(AtRestCustodySubjectCommitErrorOverrides {
            reason: Some(expected_witness_reason),
            unconsumed: Some(witness_for_err),
        });

    // Act
    let multi_res = multi_subject.commit_after_seal(SingleUseCommitParams {
        mode: SingleUseCommitMode::DurableStoreCustody,
    });
    let refused_err = su_subject
        .commit_after_seal(SingleUseCommitParams {
            mode: SingleUseCommitMode::HolderAssistedGrantEmission,
        })
        .expect_err("unscoped SingleUseBuffer refuses HolderAssistedGrantEmission");
    let refused_whole_matches = refused_err == expected_refused_err;
    let reason_matches = refused_err.reason() == &expected_reason;
    let downcast_inner = refused_err
        .source()
        .and_then(|s| s.downcast_ref::<AtRestCipherDeclarationError>())
        .and_then(|d| d.source())
        .and_then(|inner| inner.downcast_ref::<SingleUseWrapperError>())
        .copied();
    let recovered = refused_err.into_unconsumed();
    let recovered_matches = recovered == su_expected;
    let admitted_res = recovered.commit_after_seal(SingleUseCommitParams {
        mode: SingleUseCommitMode::DurableStoreCustody,
    });
    let witness_refused = witness_subject
        .commit_after_seal(SingleUseCommitParams {
            mode: SingleUseCommitMode::DurableStoreCustody,
        })
        .expect_err("MemoryOnly witness refuses custody commit");

    // Assert
    assert_eq!(multi_res, Ok(None));
    assert!(refused_whole_matches);
    assert!(reason_matches);
    assert_eq!(
        downcast_inner,
        Some(SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
            scope: SingleUseScope::Unscoped,
        })
    );
    assert!(recovered_matches);
    assert!(admitted_res.is_ok_and(|opt| {
        opt.is_some_and(|r| r.commit_mode == SingleUseCommitMode::DurableStoreCustody)
    }));
    assert_eq!(witness_refused, expected_witness_err);
    assert_eq!(witness_refused.into_unconsumed(), witness_expected);
} // custody_subject_commit_after_seal_handles_multi_use_single_use_and_recoverable_refusal

/// Covers: CR-07@v4, IW-05@v4, BRANCH-RECOVERABLE-INPUT-PROJECTIONS-AND-PARTS
/// Contract: AtRestRecoverableInput borrows Option<&AtRestCustodySubject> and Option<&SecretWrapper>, projects closed form descriptors and single-use multiplicity without reading secret bytes, and destructures by move into AtRestRecoverableInputParts across all three closed arms.
/// Arrange: CustodySubject (multi-use SecretBuffer), PairwiseSessionKey (32-byte DerivedKeyMaterial), and SubjectWithPairwise (single-use AllocatedDeploymentId + 32-byte DerivedKeyMaterial) instances paired with expected AtRestRecoverableInputParts.
/// Act: evaluate subject, pairwise_session_key, subject_form, pairwise_session_key_form, has_single_use_subject, and into_parts across all three closed arms.
/// Assert: each arm projects exact borrows, form descriptors, and single-use booleans (false on multi-use and key-only, true on single-use SubjectWithPairwise), and into_parts matches whole constant-time AtRestRecoverableInputParts equality.
#[test]
fn recoverable_input_projects_borrows_forms_multiplicity_and_destructures_into_parts() {
    // Arrange
    let multi_form = AtRestPlaintextFormDescriptor::SecretBuffer {
        secret_form: SecretFormDescriptor::WrappingKey {
            declared_byte_length: AT_REST_AES_256_KEY_BYTES,
        },
    };
    let single_use_form = AtRestPlaintextFormDescriptor::AllocatedDeploymentId {
        deployment_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let session_key_form = SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
    };
    let key_bytes = vec![0x6B_u8; AT_REST_AES_256_KEY_BYTES];
    let subject_only = build_at_rest_recoverable_input(AtRestRecoverableInputOverrides::default());
    let key_only = build_at_rest_recoverable_input(AtRestRecoverableInputOverrides {
        recoverable_input: None,
        subject: None,
        pairwise_session_key: Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(session_key_form),
                secret_bytes: Some(key_bytes.clone()),
            },
        )),
    });
    let both = build_at_rest_recoverable_input(AtRestRecoverableInputOverrides {
        recoverable_input: None,
        subject: Some(build_at_rest_custody_subject(
            AtRestCustodySubjectOverrides {
                subject: None,
                plaintext_form: Some(single_use_form),
            },
        )),
        pairwise_session_key: Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(session_key_form),
                secret_bytes: Some(key_bytes.clone()),
            },
        )),
    });
    let expected_subject_parts =
        build_at_rest_recoverable_input_parts(AtRestRecoverableInputPartsOverrides::default());
    let expected_key_parts =
        build_at_rest_recoverable_input_parts(AtRestRecoverableInputPartsOverrides {
            subject: Some(None),
            pairwise_session_key: Some(Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(session_key_form),
                    secret_bytes: Some(key_bytes.clone()),
                },
            ))),
        });
    let expected_both_parts =
        build_at_rest_recoverable_input_parts(AtRestRecoverableInputPartsOverrides {
            subject: Some(Some(build_at_rest_custody_subject(
                AtRestCustodySubjectOverrides {
                    subject: None,
                    plaintext_form: Some(single_use_form),
                },
            ))),
            pairwise_session_key: Some(Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(session_key_form),
                    secret_bytes: Some(key_bytes),
                },
            ))),
        });

    // Act
    let subject_only_meta = (
        subject_only.subject().is_some(),
        subject_only.pairwise_session_key().is_some(),
        subject_only.subject_form(),
        subject_only.pairwise_session_key_form(),
        subject_only.has_single_use_subject(),
    );
    let key_only_meta = (
        key_only.subject().is_some(),
        key_only.pairwise_session_key().is_some(),
        key_only.subject_form(),
        key_only.pairwise_session_key_form(),
        key_only.has_single_use_subject(),
    );
    let both_meta = (
        both.subject().is_some(),
        both.pairwise_session_key().is_some(),
        both.subject_form(),
        both.pairwise_session_key_form(),
        both.has_single_use_subject(),
    );
    let subject_parts = subject_only.into_parts();
    let key_parts = key_only.into_parts();
    let both_parts = both.into_parts();

    // Assert
    assert_eq!(
        subject_only_meta,
        (true, false, Some(multi_form), None, false)
    );
    assert_eq!(
        key_only_meta,
        (false, true, None, Some(session_key_form), false)
    );
    assert_eq!(
        both_meta,
        (
            true,
            true,
            Some(single_use_form),
            Some(session_key_form),
            true
        )
    );
    assert_eq!(subject_parts, expected_subject_parts);
    assert_eq!(key_parts, expected_key_parts);
    assert_eq!(both_parts, expected_both_parts);
} // recoverable_input_projects_borrows_forms_multiplicity_and_destructures_into_parts
