//! Unit tests proving `RecipientEnvelopeAlgebra`, `CustodyBlobVersion`, recovery/finality/operation projections, `CustodyBlobHeader` wire codec, and `UpgradeVerificationFormDescriptor` in [`super`].

use std::collections::BTreeSet;

use protocol_products::credential_forms::{CredentialForm, CredentialProductFormDescriptor};
use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, PrincipalIdFormDescriptor};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    EnvelopeSecretKeyFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use super::interface::{
    AdmittedHandshakeSchemePair, CUSTODY_BLOB_HEADER_WIRE_BYTES, CompensableRefusalTiming,
    CustodyBlobHeader, CustodyBlobVersion, CustodyBlobVersionProgression,
    CustodyCrashRepetitionBehavior, CustodyDeclarationDomain, CustodyDeclarationError,
    CustodyDerivationBranch, CustodyFinalityMode, CustodyOperationEffectProfile,
    CustodyOperationKind, CustodyRecordKind, CustodyRecoveryMode, DeviceRole,
    HeldEnvelopeSuiteForms, LaunchStageHandshakeScheme, MAX_CUSTODY_BLOB_HEADER_INTAKE_BYTES,
    MAX_CUSTODY_HELD_ENVELOPE_UPGRADE_SUITES, MIN_CUSTODY_KEY_GENERATION,
    PqOrHybridHandshakeScheme, ReaderCustodyRecordKind, ReaderDerivationBranch,
    RecipientEnvelopeAlgebra, RoleScopedRecordAndBranch, UpgradeVerificationFormDescriptor,
    VerifiedUpgradeRoleBindings, WrappingKeyProtectionKind,
};
use super::mock::{
    CustodyBlobHeaderConstructorParamsOverrides, CustodyBlobHeaderInfallibleParamsOverrides,
    CustodyBlobHeaderOverrides, UpgradeVerificationFormConstructorParamsOverrides,
    UpgradeVerificationFormInfallibleParamsOverrides, build_custody_blob_header,
    build_custody_blob_header_constructor_params, build_custody_blob_header_infallible_params,
    build_upgrade_verification_form_constructor_params,
    build_upgrade_verification_form_infallible_params,
};

/// Covers: IW-02, IW-04, IW-05, CR-07, BRANCH-RECIPIENT-ALGEBRA-PROJECTIONS, BRANCH-RECIPIENT-ALGEBRA-ADMIT-RECIPIENT-DELIVERY, BRANCH-RECIPIENT-ALGEBRA-REFUSE-PAIRWISE-PAIRING, BRANCH-ENTITLEMENT-ENVELOPE-ADMIT-RECIPIENT-DELIVERY, BRANCH-ENTITLEMENT-ENVELOPE-REFUSE-PAIRWISE-SYNC, BRANCH-BLOB-VERSION-UPGRADE-PROGRESSION
/// Contract: RecipientEnvelopeAlgebra narrows recipient delivery algebras while refusing Q17g pairwise algebras and sync envelopes, AdmittedHandshakeSchemePair projects unconditionally admitted pairs, and CustodyBlobVersionProgression projects non-downgrading V1 -> V1.
/// Arrange: all EnvelopeAlgebraIdentifier, EnvelopeSecretKeyFormDescriptor, EnvelopeProductFormDescriptor, CredentialForm, AdmittedHandshakeSchemePair, and CustodyBlobVersion variants.
/// Act: evaluate projections, try_from_envelope_algebra, try_from_secret_key_form, admit_entitlement_envelope_form, supports_upgrade_to, and version progression projections.
/// Assert: all five delivery algebras and seven credential suites succeed while pairwise ML-KEM algebras and sync envelopes return typed refusal errors.
#[test]
fn recipient_algebra_handshake_pair_and_version_progression_contracts_hold() {
    // Arrange
    assert_eq!(
        MAX_CUSTODY_HELD_ENVELOPE_UPGRADE_SUITES,
        CredentialForm::ALL.len()
    );

    // Act & Assert
    for algebra in RecipientEnvelopeAlgebra::ALL {
        let wide = algebra.into_envelope_algebra();
        assert_eq!(
            algebra.public_key_form(),
            EnvelopePublicKeyFormDescriptor::from_algebra(wide)
        );
        assert_eq!(
            algebra.secret_key_form(),
            EnvelopeSecretKeyFormDescriptor::from_algebra(wide)
        );
        assert_eq!(
            RecipientEnvelopeAlgebra::try_from_envelope_algebra(wide),
            Ok(algebra)
        );
        assert_eq!(
            RecipientEnvelopeAlgebra::try_from_secret_key_form(algebra.secret_key_form()),
            Ok(algebra)
        );
    }
    for pairwise in [
        EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
        EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise,
    ] {
        assert_eq!(
            RecipientEnvelopeAlgebra::try_from_envelope_algebra(pairwise),
            Err(
                CustodyDeclarationError::PairwisePairingAlgebraPersistenceForbidden {
                    algebra: pairwise,
                }
            )
        );
        assert_eq!(
            RecipientEnvelopeAlgebra::try_from_secret_key_form(
                EnvelopeSecretKeyFormDescriptor::from_algebra(pairwise)
            ),
            Err(
                CustodyDeclarationError::PairwisePairingAlgebraPersistenceForbidden {
                    algebra: pairwise,
                }
            )
        );
    }
    for suite in CredentialForm::ALL {
        let algebra = RecipientEnvelopeAlgebra::for_credential_form(suite);
        let env_form = EnvelopeProductFormDescriptor::from_credential_form(suite);
        assert_eq!(env_form.envelope_algebra(), algebra.into_envelope_algebra());
        assert_eq!(
            RecipientEnvelopeAlgebra::admit_entitlement_envelope_form(env_form),
            Ok(suite)
        );
    }
    for pairwise_sync in [
        EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync,
        EnvelopeProductFormDescriptor::MlKem1024P384PairwiseSecretSync,
    ] {
        assert_eq!(
            RecipientEnvelopeAlgebra::admit_entitlement_envelope_form(pairwise_sync),
            Err(
                CustodyDeclarationError::PairwiseSyncEnvelopeForbiddenInEntitlementRecord {
                    envelope_form: pairwise_sync,
                }
            )
        );
    }
    for pq in PqOrHybridHandshakeScheme::ALL {
        let pair = AdmittedHandshakeSchemePair::PostQuantumOrHybrid(pq);
        assert_eq!(
            pair.commitment_form(),
            HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake
        );
        assert_eq!(pair.signing_scheme(), pq.into_signature_scheme());
        assert!(pair.commitment_form().admits_scheme(pair.signing_scheme()));
    }
    for launch in LaunchStageHandshakeScheme::ALL {
        let pair = AdmittedHandshakeSchemePair::LaunchStage(launch);
        assert_eq!(
            pair.commitment_form(),
            HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake
        );
        assert_eq!(pair.signing_scheme(), launch.into_signature_scheme());
        assert!(pair.commitment_form().admits_scheme(pair.signing_scheme()));
    }
    for any_scheme in SignatureSchemeId::ALL {
        let pair = AdmittedHandshakeSchemePair::AnySigner(any_scheme);
        assert_eq!(
            pair.commitment_form(),
            HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner
        );
        assert_eq!(pair.signing_scheme(), any_scheme);
        assert!(pair.commitment_form().admits_scheme(pair.signing_scheme()));
    }
    assert!(CustodyBlobVersion::V1.supports_upgrade_to(CustodyBlobVersion::V1));
    assert_eq!(
        CustodyBlobVersionProgression::V1ToV1.source_blob_version(),
        CustodyBlobVersion::V1
    );
    assert_eq!(
        CustodyBlobVersionProgression::V1ToV1.target_blob_version(),
        CustodyBlobVersion::V1
    );
} // recipient_algebra_handshake_pair_and_version_progression_contracts_hold

/// Covers: IW-02, IW-04, IW-05, BRANCH-RECOVERY-FINALITY-AND-REPETITION-PREDICATES, BRANCH-OPERATION-KIND-CANONICAL-PROFILE-AND-INHERITANCE
/// Contract: recovery, finality, repetition predicates, and CustodyOperationKind canonical profiles, slots, relations, and output inheritance rules match declared invariants across all variants.
/// Arrange: all CustodyRecoveryMode, CustodyFinalityMode, CustodyCrashRepetitionBehavior, and CustodyOperationKind variants.
/// Act: evaluate each predicate and operation projection method.
/// Assert: exact booleans, effect profiles, finality modes, non-empty slot slices, and valid input->output inheritance rules hold for every operation.
#[test]
fn recovery_finality_repetition_and_operation_profiles_are_canonical() {
    // Arrange & Act & Assert
    assert!(!CustodyRecoveryMode::PreserveBindings.requires_rotation_guarded_pq_anchor());
    assert!(CustodyRecoveryMode::ExplicitRotation.requires_rotation_guarded_pq_anchor());
    assert!(CustodyFinalityMode::Compensable.requires_finalizer_and_compensation());
    assert!(!CustodyFinalityMode::Resumable.requires_finalizer_and_compensation());
    assert!(
        !CustodyCrashRepetitionBehavior::DeduplicatedByKeyAndBlobIdentity
            .requires_explicit_plan_repetition_admission()
    );
    assert!(
        CustodyCrashRepetitionBehavior::MayRepeatRequiresPlanAdmission
            .requires_explicit_plan_repetition_admission()
    );

    let expected_profiles = [
        CustodyOperationEffectProfile::IrreversibleCompensable {
            refusal_timing: CompensableRefusalTiming::PreEffectOnly,
        },
        CustodyOperationEffectProfile::IrreversibleCompensable {
            refusal_timing: CompensableRefusalTiming::PreEffectOnly,
        },
        CustodyOperationEffectProfile::IrreversibleCompensable {
            refusal_timing: CompensableRefusalTiming::PreEffectOnly,
        },
        CustodyOperationEffectProfile::IrreversibleCompensable {
            refusal_timing: CompensableRefusalTiming::PreEffectOnly,
        },
        CustodyOperationEffectProfile::IrreversibleCompensable {
            refusal_timing: CompensableRefusalTiming::MayFollowProvisionalEffect,
        },
        CustodyOperationEffectProfile::IrreversibleResumable,
        CustodyOperationEffectProfile::IrreversibleCompensable {
            refusal_timing: CompensableRefusalTiming::MayFollowProvisionalEffect,
        },
        CustodyOperationEffectProfile::IrreversibleResumable,
        CustodyOperationEffectProfile::ReadOnlyNoIrreversibleEffect,
    ];
    let expected_root_only = [true, false, true, false, false, false, true, false, false];
    for (idx, op) in CustodyOperationKind::ALL.into_iter().enumerate() {
        let expected_profile = expected_profiles[idx];
        assert_eq!(op.effect_profile(), expected_profile);
        assert_eq!(op.requires_root_role(), expected_root_only[idx]);
        let expected_finality = match expected_profile {
            CustodyOperationEffectProfile::ReadOnlyNoIrreversibleEffect => None,
            CustodyOperationEffectProfile::IrreversibleCompensable { .. } => {
                Some(CustodyFinalityMode::Compensable)
            }
            CustodyOperationEffectProfile::IrreversibleResumable => {
                Some(CustodyFinalityMode::Resumable)
            }
        };
        assert_eq!(op.finality_mode(), expected_finality);
        assert!(op.can_raise_post_admission_refusal());
        assert_eq!(
            op.refusal_can_follow_own_effect(),
            matches!(
                expected_profile,
                CustodyOperationEffectProfile::IrreversibleCompensable {
                    refusal_timing: CompensableRefusalTiming::MayFollowProvisionalEffect,
                }
            )
        );
        let inputs = op.accepted_input_slots();
        let outputs = op.emitted_output_slots();
        let relations = op.cross_slot_relations();
        let rules = op.output_inheritance_rules();
        assert!(!inputs.is_empty());
        assert!(!outputs.is_empty());
        assert!(!relations.is_empty());
        assert!(!rules.is_empty());
        for rule in rules {
            assert!(inputs.contains(&rule.source_input_slot));
            assert!(outputs.contains(&rule.output_slot));
        }
    }
} // recovery_finality_repetition_and_operation_profiles_are_canonical

/// Covers: IW-02, IW-04, IW-05, BRANCH-BLOB-HEADER-NEW-INFALLIBLE, BRANCH-BLOB-HEADER-TRY-NEW-REFUSE-ROOT-RECORD-ON-READER, BRANCH-BLOB-HEADER-TRY-NEW-REFUSE-ROOT-BRANCH-ON-READER, BRANCH-BLOB-HEADER-TRY-NEW-REFUSE-ZERO-GENERATION, BRANCH-BLOB-HEADER-TRY-NEW-REFUSE-ZERO-REFERENCE-OR-SALT, BRANCH-BLOB-HEADER-TRY-NEW-VALID, BRANCH-BLOB-HEADER-ENCODE-WIRE
/// Contract: CustodyBlobHeader::new builds infallibly from typed state, try_new refuses Reader root-only records/branches, zero generations, and zero digests, and encode_wire emits exact 152-byte canonical frames.
/// Arrange: valid infallible and boundary params plus invalid Reader record/branch, zero generation, and zero digest params.
/// Act: invoke CustodyBlobHeader::new, CustodyBlobHeader::try_new, and encode_wire.
/// Assert: infallible and valid headers expose exact getters and 152-byte wire layout while each invalid input returns its exact CustodyDeclarationError.
#[test]
fn custody_blob_header_construction_validation_and_encoding_enforce_invariants() {
    // Arrange
    let infallible = CustodyBlobHeader::new(build_custody_blob_header_infallible_params(
        CustodyBlobHeaderInfallibleParamsOverrides::default(),
    ));
    let reader_infallible = CustodyBlobHeader::new(build_custody_blob_header_infallible_params(
        CustodyBlobHeaderInfallibleParamsOverrides {
            role_scoped: Some(RoleScopedRecordAndBranch::Reader {
                record_kind: ReaderCustodyRecordKind::RecipientEnvelopeSecret,
                derivation_branch: ReaderDerivationBranch::EnvelopeSecrets,
            }),
            ..Default::default()
        },
    ));
    let valid_params = build_custody_blob_header_constructor_params(
        CustodyBlobHeaderConstructorParamsOverrides::default(),
    );

    // Act
    let constructed = CustodyBlobHeader::try_new(valid_params);
    let encoded = infallible.encode_wire();
    let reader_root_record = CustodyBlobHeader::try_new(
        build_custody_blob_header_constructor_params(CustodyBlobHeaderConstructorParamsOverrides {
            device_role: Some(DeviceRole::Reader),
            record_kind: Some(CustodyRecordKind::HolderSeed),
            ..Default::default()
        }),
    );
    let reader_root_branch = CustodyBlobHeader::try_new(
        build_custody_blob_header_constructor_params(CustodyBlobHeaderConstructorParamsOverrides {
            device_role: Some(DeviceRole::Reader),
            derivation_branch: Some(CustodyDerivationBranch::ControlAuthority),
            ..Default::default()
        }),
    );
    let zero_wrap_gen = CustodyBlobHeader::try_new(build_custody_blob_header_constructor_params(
        CustodyBlobHeaderConstructorParamsOverrides {
            wrapping_key_generation: Some(0_u64),
            ..Default::default()
        },
    ));
    let zero_deriv_gen = CustodyBlobHeader::try_new(build_custody_blob_header_constructor_params(
        CustodyBlobHeaderConstructorParamsOverrides {
            derivation_generation: Some(0_u64),
            ..Default::default()
        },
    ));
    let zero_ref = CustodyBlobHeader::try_new(build_custody_blob_header_constructor_params(
        CustodyBlobHeaderConstructorParamsOverrides {
            wrapping_key_reference_digest: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
            ..Default::default()
        },
    ));
    let zero_salt = CustodyBlobHeader::try_new(build_custody_blob_header_constructor_params(
        CustodyBlobHeaderConstructorParamsOverrides {
            derivation_salt_digest: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
            ..Default::default()
        },
    ));

    // Assert
    assert_eq!(constructed, Ok(infallible));
    assert_eq!(infallible.blob_version(), CustodyBlobVersion::V1);
    assert_eq!(
        infallible.adapter_identifier(),
        super::interface::CustodyIdentifier::Keyring
    );
    assert_eq!(infallible.device_role(), DeviceRole::Root);
    assert_eq!(infallible.record_kind(), CustodyRecordKind::HolderSeed);
    assert_eq!(
        infallible.wrapping_key_protection(),
        WrappingKeyProtectionKind::OsNativeKeystore
    );
    assert_eq!(
        infallible.kdf_profile(),
        super::interface::CustodyKdfProfile::Kmac256Sp800_185
    );
    assert_eq!(
        infallible.derivation_branch(),
        CustodyDerivationBranch::ControlAuthority
    );
    assert_eq!(
        infallible.principal_id_form(),
        PrincipalIdFormDescriptor::EvmBytes20
    );
    assert_eq!(
        infallible.wrapping_key_generation(),
        MIN_CUSTODY_KEY_GENERATION
    );
    assert_eq!(
        infallible.derivation_generation(),
        MIN_CUSTODY_KEY_GENERATION
    );
    assert_eq!(
        infallible.wrapping_key_reference_digest(),
        &[0x31_u8; BYTES64_IDENTIFIER_BYTES]
    );
    assert_eq!(
        infallible.derivation_salt_digest(),
        &[0x52_u8; BYTES64_IDENTIFIER_BYTES]
    );
    assert_eq!(reader_infallible.device_role(), DeviceRole::Reader);
    assert_eq!(
        reader_infallible.record_kind(),
        CustodyRecordKind::RecipientEnvelopeSecret
    );
    assert_eq!(
        reader_infallible.derivation_branch(),
        CustodyDerivationBranch::EnvelopeSecrets
    );
    assert_eq!(encoded.len(), CUSTODY_BLOB_HEADER_WIRE_BYTES);
    assert_eq!(encoded[0], CustodyBlobVersion::V1.wire_code());
    assert_eq!(
        encoded[7],
        PrincipalIdFormDescriptor::EvmBytes20.wire_code()
    );
    assert_eq!(
        reader_root_record,
        Err(CustodyDeclarationError::RootOnlyRecordRefusedOnReader {
            record_kind: CustodyRecordKind::HolderSeed,
        })
    );
    assert_eq!(
        reader_root_branch,
        Err(
            CustodyDeclarationError::RootOnlyDerivationBranchRefusedOnReader {
                branch: CustodyDerivationBranch::ControlAuthority,
            }
        )
    );
    assert_eq!(
        zero_wrap_gen,
        Err(CustodyDeclarationError::ZeroWrappingKeyGeneration)
    );
    assert_eq!(
        zero_deriv_gen,
        Err(CustodyDeclarationError::ZeroDerivationGeneration)
    );
    assert_eq!(
        zero_ref,
        Err(CustodyDeclarationError::ZeroWrappingKeyReferenceDigest)
    );
    assert_eq!(
        zero_salt,
        Err(CustodyDeclarationError::ZeroDerivationSaltDigest)
    );
} // custody_blob_header_construction_validation_and_encoding_enforce_invariants

/// Covers: IW-02, IW-04, IW-05, BRANCH-BLOB-HEADER-DECODE-EMPTY, BRANCH-BLOB-HEADER-DECODE-EXCEEDS-MAX-BYTES, BRANCH-BLOB-HEADER-DECODE-UNSUPPORTED-VERSION, BRANCH-BLOB-HEADER-DECODE-INVALID-LENGTH, BRANCH-BLOB-HEADER-DECODE-INVALID-FIELD-OR-INVARIANT, BRANCH-BLOB-HEADER-DECODE-VALID
/// Contract: CustodyBlobHeader::decode_wire refuses empty, oversized, unsupported-version, truncated, unknown-tag, and invariant-violating frames while round-tripping canonical 152-byte headers.
/// Arrange: valid encoded Root header plus empty, 153-byte oversized, version-0/version-99, truncated 12-byte, bad PrincipalIdForm tag, and zero-generation byte slices.
/// Act: invoke CustodyBlobHeader::decode_wire on each slice.
/// Assert: valid slice round-trips identically to the original header while each malformed slice returns its exact CustodyDeclarationError.
#[test]
fn custody_blob_header_decode_wire_enforces_bounds_version_tags_and_invariants() {
    // Arrange
    let header = build_custody_blob_header(CustodyBlobHeaderOverrides::default());
    let valid_bytes = header.encode_wire();
    let oversized =
        vec![CustodyBlobVersion::V1.wire_code(); MAX_CUSTODY_BLOB_HEADER_INTAKE_BYTES + 1];
    let mut bad_version = valid_bytes;
    bad_version[0] = 2_u8;
    let mut bad_principal_tag = valid_bytes;
    bad_principal_tag[7] = 99_u8;
    let mut zero_gen_bytes = valid_bytes;
    zero_gen_bytes[8..16].fill(0_u8);

    // Act
    let valid_decoded = CustodyBlobHeader::decode_wire(&valid_bytes);
    let empty_err = CustodyBlobHeader::decode_wire(&[]);
    let oversized_err = CustodyBlobHeader::decode_wire(&oversized);
    let version_err = CustodyBlobHeader::decode_wire(&bad_version);
    let truncated_err = CustodyBlobHeader::decode_wire(&valid_bytes[..12]);
    let principal_err = CustodyBlobHeader::decode_wire(&bad_principal_tag);
    let zero_gen_err = CustodyBlobHeader::decode_wire(&zero_gen_bytes);

    // Assert
    assert_eq!(valid_decoded, Ok(header));
    assert_eq!(
        empty_err,
        Err(CustodyDeclarationError::EmptyBlobHeaderBytes)
    );
    assert_eq!(
        oversized_err,
        Err(CustodyDeclarationError::BlobHeaderExceedsMaxBytes {
            actual_bytes: MAX_CUSTODY_BLOB_HEADER_INTAKE_BYTES + 1,
            max_bytes: MAX_CUSTODY_BLOB_HEADER_INTAKE_BYTES,
        })
    );
    assert_eq!(
        version_err,
        Err(CustodyDeclarationError::UnsupportedBlobVersion { wire_code: 2_u8 })
    );
    assert_eq!(
        truncated_err,
        Err(CustodyDeclarationError::InvalidBlobHeaderByteLength {
            expected_bytes: CUSTODY_BLOB_HEADER_WIRE_BYTES,
            actual_bytes: 12,
        })
    );
    assert_eq!(
        principal_err,
        Err(CustodyDeclarationError::UnknownWireCode {
            domain: CustodyDeclarationDomain::PrincipalIdForm,
            wire_code: 99_u8,
        })
    );
    assert_eq!(
        zero_gen_err,
        Err(CustodyDeclarationError::ZeroWrappingKeyGeneration)
    );
} // custody_blob_header_decode_wire_enforces_bounds_version_tags_and_invariants

/// Covers: IW-02, IW-04, IW-05, CR-07, BRANCH-UPGRADE-FORM-NEW-INFALLIBLE, BRANCH-UPGRADE-FORM-TRY-NEW-HANDSHAKE-SCHEME-REFUSED, BRANCH-UPGRADE-FORM-TRY-NEW-PQ-ANCHOR-ROLE-MISMATCH, BRANCH-UPGRADE-FORM-TRY-NEW-EMPTY-OR-PAIRWISE-ALGEBRAS, BRANCH-UPGRADE-FORM-TRY-NEW-UNCOVERED-HELD-SUITE, BRANCH-UPGRADE-FORM-TRY-NEW-VALID, BRANCH-UPGRADE-FORM-HELD-SUITE-PROJECTIONS
/// Contract: UpgradeVerificationFormDescriptor::new builds infallibly and inserts required held-suite algebras, try_new enforces handshake scheme, Reader ML-DSA-87, role PQ anchor, non-empty recipient algebras, and held-suite coverage, and held_suite_verification_forms projects exact transient memory-only forms.
/// Arrange: infallible Root and Reader upgrade params plus invalid boundary constructor params for each refusal class.
/// Act: construct via new and try_new and call held_suite_verification_forms.
/// Assert: valid forms return exact projected HeldEnvelopeSuiteForms while every invalid boundary case returns its exact CustodyDeclarationError.
#[test]
fn upgrade_verification_form_descriptor_validates_and_projects_held_suites() {
    // Arrange
    let infallible =
        UpgradeVerificationFormDescriptor::new(build_upgrade_verification_form_infallible_params(
            UpgradeVerificationFormInfallibleParamsOverrides {
                held_envelope_suites: Some(BTreeSet::from([
                    CredentialForm::C12MpCat5Asset,
                    CredentialForm::BonehBoyenBls12_381Entitlement,
                ])),
                ..Default::default()
            },
        ));
    let reader_infallible =
        UpgradeVerificationFormDescriptor::new(build_upgrade_verification_form_infallible_params(
            UpgradeVerificationFormInfallibleParamsOverrides {
                role_bindings: Some(VerifiedUpgradeRoleBindings::Reader {
                    handshake_commitment_form:
                        HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                }),
                ..Default::default()
            },
        ));

    // Act
    let projected = infallible.held_suite_verification_forms();
    let valid_boundary = UpgradeVerificationFormDescriptor::try_new(
        build_upgrade_verification_form_constructor_params(
            UpgradeVerificationFormConstructorParamsOverrides::default(),
        ),
    );
    let bad_handshake_scheme = UpgradeVerificationFormDescriptor::try_new(
        build_upgrade_verification_form_constructor_params(
            UpgradeVerificationFormConstructorParamsOverrides {
                handshake_commitment_form: Some(
                    HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                ),
                signing_scheme: Some(SignatureSchemeId::Ed25519),
                ..Default::default()
            },
        ),
    );
    let bad_reader_scheme = UpgradeVerificationFormDescriptor::try_new(
        build_upgrade_verification_form_constructor_params(
            UpgradeVerificationFormConstructorParamsOverrides {
                device_role: Some(DeviceRole::Reader),
                signing_scheme: Some(SignatureSchemeId::MlDsa65),
                ..Default::default()
            },
        ),
    );
    let missing_root_anchor = UpgradeVerificationFormDescriptor::try_new(
        build_upgrade_verification_form_constructor_params(
            UpgradeVerificationFormConstructorParamsOverrides {
                device_role: Some(DeviceRole::Root),
                pq_anchor_commitment_form: Some(None),
                ..Default::default()
            },
        ),
    );
    let unexpected_reader_anchor = UpgradeVerificationFormDescriptor::try_new(
        build_upgrade_verification_form_constructor_params(
            UpgradeVerificationFormConstructorParamsOverrides {
                device_role: Some(DeviceRole::Reader),
                pq_anchor_commitment_form: Some(Some(
                    PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                )),
                ..Default::default()
            },
        ),
    );
    let empty_algebras = UpgradeVerificationFormDescriptor::try_new(
        build_upgrade_verification_form_constructor_params(
            UpgradeVerificationFormConstructorParamsOverrides {
                envelope_algebras: Some(BTreeSet::new()),
                ..Default::default()
            },
        ),
    );
    let pairwise_algebra = UpgradeVerificationFormDescriptor::try_new(
        build_upgrade_verification_form_constructor_params(
            UpgradeVerificationFormConstructorParamsOverrides {
                envelope_algebras: Some(BTreeSet::from([
                    EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
                ])),
                ..Default::default()
            },
        ),
    );
    let uncovered_suite = UpgradeVerificationFormDescriptor::try_new(
        build_upgrade_verification_form_constructor_params(
            UpgradeVerificationFormConstructorParamsOverrides {
                envelope_algebras: Some(BTreeSet::from([EnvelopeAlgebraIdentifier::ModuleLweCat5])),
                held_envelope_suites: Some(BTreeSet::from([CredentialForm::BonehBoyenBn254Asset])),
                ..Default::default()
            },
        ),
    );

    // Assert
    assert!(valid_boundary.is_ok());
    assert_eq!(reader_infallible.device_role(), DeviceRole::Reader);
    assert_eq!(
        reader_infallible.signing_scheme(),
        SignatureSchemeId::MlDsa87
    );
    assert_eq!(reader_infallible.pq_anchor_commitment_form(), None);
    assert!(
        infallible
            .registered_or_synced_envelope_algebras()
            .contains(&RecipientEnvelopeAlgebra::ElGamalBls12_381)
    );
    assert!(projected.contains(&HeldEnvelopeSuiteForms {
        credential_form: CredentialForm::C12MpCat5Asset,
        recipient_algebra: RecipientEnvelopeAlgebra::ModuleLweCat5,
        public_key_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
        secret_key_form: EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient,
        envelope_form: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
        transient_memory_only_credential_form: CredentialProductFormDescriptor::C12MpCat5Asset,
    }));
    assert_eq!(
        bad_handshake_scheme,
        Err(
            CustodyDeclarationError::SignatureSchemeDisallowedForHandshakeForm {
                handshake_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                scheme_id: SignatureSchemeId::Ed25519,
            }
        )
    );
    assert_eq!(
        bad_reader_scheme,
        Err(CustodyDeclarationError::NonMlDsa87ReaderDeviceScheme {
            actual_scheme: SignatureSchemeId::MlDsa65,
        })
    );
    assert_eq!(
        missing_root_anchor,
        Err(CustodyDeclarationError::MissingRootPqAnchorCommitmentForm)
    );
    assert_eq!(
        unexpected_reader_anchor,
        Err(CustodyDeclarationError::UnexpectedReaderPqAnchorCommitmentForm)
    );
    assert_eq!(
        empty_algebras,
        Err(CustodyDeclarationError::EmptyEnvelopeAlgebraSet)
    );
    assert_eq!(
        pairwise_algebra,
        Err(
            CustodyDeclarationError::PairwisePairingAlgebraPersistenceForbidden {
                algebra: EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
            }
        )
    );
    assert_eq!(
        uncovered_suite,
        Err(
            CustodyDeclarationError::HeldEnvelopeSuiteNotCoveredByEnvelopeAlgebras {
                credential_form: CredentialForm::BonehBoyenBn254Asset,
                required_algebra: RecipientEnvelopeAlgebra::ElGamalBn254,
            }
        )
    );
} // upgrade_verification_form_descriptor_validates_and_projects_held_suites
