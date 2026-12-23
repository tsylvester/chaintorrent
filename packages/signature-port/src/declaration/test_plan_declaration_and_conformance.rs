//! Unit tests proving `SignatureStagePlanParams`, `SignatureMemberDeclaration`, `run_signature_declaration_form_conformance`, `SignatureDeclarationFuzzRegressionCase` replay, and `SignatureDeclarationError` diagnostics (`CR-03`, `LC08`, `S40`, `X33`).

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::{SingleUseScope, SingleUseWrapperError};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::intent_and_voucher_forms::IntentAndVoucherFormsError;
use protocol_products::key_commitment::{
    KeyCommitmentError, ReplayKeyingModeIdentifier, SignatureSchemeId,
};

use super::{
    DigitalSignatureFormDescriptor, MAX_DECLARED_COMPONENT_EXCLUSIONS,
    MAX_SIGNATURE_DOMAIN_CONTEXT_BYTES, MIN_NON_EMPTY_DOMAIN_CONTEXT_BYTES,
    SignatureByteWidthBoundsConstructorParamsOverrides, SignatureCollaboratorSet,
    SignatureContextPolicy, SignatureDeclarationConformanceCheck,
    SignatureDeclarationConformanceDepsOverrides, SignatureDeclarationConformanceError,
    SignatureDeclarationConformanceParamsOverrides,
    SignatureDeclarationConformancePayloadOverrides, SignatureDeclarationDomain,
    SignatureDeclarationError, SignatureDeclarationFuzzRegressionCaseOverrides,
    SignatureDeclarationProductSample, SignatureDeclarationRegressionCaseOverrides,
    SignatureEffectProfile, SignatureEncodingVersion, SignatureIdentifier, SignatureInputSlot,
    SignatureKeyUsageIsolation, SignatureLayerRole, SignatureMemberDeclaration,
    SignatureMemberDeclarationParamsOverrides, SignatureMessageFormDescriptor,
    SignatureOperationKind, SignatureReplayBindingKind, SignatureSlotRelation,
    SignatureStagePlanParams, SignatureStagePlanParamsInputOverrides,
    SignatureVerificationFormDescriptor, SigningKeyFormDescriptor,
    VerifyingKeyConstructorParamsOverrides, VerifyingKeyFormDescriptor, VerifyingKeyProduct,
    build_signature_byte_width_bounds, build_signature_declaration_conformance_deps,
    build_signature_declaration_conformance_params,
    build_signature_declaration_conformance_payload,
    build_signature_declaration_fuzz_regression_case, build_signature_declaration_regression_case,
    build_signature_member_declaration_params, build_signature_stage_plan_params_input,
    build_verifying_key_product, mock_run_signature_declaration_form_conformance,
    run_signature_declaration_form_conformance,
};

/// Covers: CR-03@v4, S40, X33@v2, BRANCH-STAGE-PLAN-PARAMS-REFUSAL, BRANCH-STAGE-PLAN-PARAMS-VALID-AND-ACCESSORS
/// Contract: SignatureStagePlanParams::try_new refuses out-of-policy context bounds, replay-mode mismatches, > 64 component exclusions, and zero exclusions, and admits valid plan parameters with exact getters and exclusion lookup.
/// Arrange: five invalid SignatureStagePlanParamsInput fixtures and one valid fixture carrying an excluded S40 component commitment.
/// Act: evaluate SignatureStagePlanParams::try_new on all six inputs and inspect accessors and contains_disallowed_component_commitment on the valid instance.
/// Assert: each invalid input fails with its exact SignatureDeclarationError and the valid instance projects all fields and discriminates excluded vs non-excluded commitments.
#[test]
fn stage_plan_params_enforce_context_replay_and_s40_exclusion_bounds() {
    // Arrange
    let zero_min_under_non_empty =
        build_signature_stage_plan_params_input(SignatureStagePlanParamsInputOverrides {
            context_policy: Some(SignatureContextPolicy::RequiredNonEmpty),
            declared_context_bounds: Some(build_signature_byte_width_bounds(
                SignatureByteWidthBoundsConstructorParamsOverrides {
                    min_bytes: Some(0),
                    max_bytes: Some(64),
                },
            )),
            ..SignatureStagePlanParamsInputOverrides::default()
        });
    let oversize_max =
        build_signature_stage_plan_params_input(SignatureStagePlanParamsInputOverrides {
            context_policy: Some(SignatureContextPolicy::RequiredNonEmpty),
            declared_context_bounds: Some(build_signature_byte_width_bounds(
                SignatureByteWidthBoundsConstructorParamsOverrides {
                    min_bytes: Some(1),
                    max_bytes: Some(256),
                },
            )),
            ..SignatureStagePlanParamsInputOverrides::default()
        });
    let wrong_replay_mode =
        build_signature_stage_plan_params_input(SignatureStagePlanParamsInputOverrides {
            layer_role: Some(SignatureLayerRole::PqAnchorRotationAndMigration),
            required_replay_mode: Some(None),
            ..SignatureStagePlanParamsInputOverrides::default()
        });
    let mut too_many_set = BTreeSet::new();
    for idx in 1_u8..=65_u8 {
        too_many_set.insert([idx; BYTES64_IDENTIFIER_BYTES]);
    }
    let too_many_exclusions =
        build_signature_stage_plan_params_input(SignatureStagePlanParamsInputOverrides {
            disallowed_component_commitments: Some(too_many_set),
            ..SignatureStagePlanParamsInputOverrides::default()
        });
    let zero_exclusion =
        build_signature_stage_plan_params_input(SignatureStagePlanParamsInputOverrides {
            disallowed_component_commitments: Some(BTreeSet::from([
                [0_u8; BYTES64_IDENTIFIER_BYTES]
            ])),
            ..SignatureStagePlanParamsInputOverrides::default()
        });

    let excluded_commitment = [0xAA_u8; BYTES64_IDENTIFIER_BYTES];
    let allowed_commitment = [0xBB_u8; BYTES64_IDENTIFIER_BYTES];
    let valid_bounds =
        build_signature_byte_width_bounds(SignatureByteWidthBoundsConstructorParamsOverrides {
            min_bytes: Some(8),
            max_bytes: Some(64),
        });
    let valid_input =
        build_signature_stage_plan_params_input(SignatureStagePlanParamsInputOverrides {
            operation: Some(SignatureOperationKind::Verify),
            layer_role: Some(SignatureLayerRole::ClaimVoucherAttestation),
            context_policy: Some(SignatureContextPolicy::RequiredNonEmpty),
            declared_context_bounds: Some(valid_bounds),
            required_replay_mode: Some(Some(ReplayKeyingModeIdentifier::VoucherIdentifier)),
            disallowed_component_commitments: Some(BTreeSet::from([excluded_commitment])),
        });

    // Act
    let zero_min_res = SignatureStagePlanParams::try_new(zero_min_under_non_empty);
    let oversize_max_res = SignatureStagePlanParams::try_new(oversize_max);
    let wrong_replay_res = SignatureStagePlanParams::try_new(wrong_replay_mode);
    let too_many_res = SignatureStagePlanParams::try_new(too_many_exclusions);
    let zero_excl_res = SignatureStagePlanParams::try_new(zero_exclusion);
    let valid_plan =
        SignatureStagePlanParams::try_new(valid_input).expect("valid stage plan params succeed");

    // Assert
    assert_eq!(
        zero_min_res,
        Err(SignatureDeclarationError::DomainContextLengthOutOfBounds {
            context_policy: SignatureContextPolicy::RequiredNonEmpty,
            min_bytes: MIN_NON_EMPTY_DOMAIN_CONTEXT_BYTES,
            max_bytes: MAX_SIGNATURE_DOMAIN_CONTEXT_BYTES,
            actual_bytes: 0,
        })
    );
    assert_eq!(
        oversize_max_res,
        Err(SignatureDeclarationError::DomainContextLengthOutOfBounds {
            context_policy: SignatureContextPolicy::RequiredNonEmpty,
            min_bytes: MIN_NON_EMPTY_DOMAIN_CONTEXT_BYTES,
            max_bytes: MAX_SIGNATURE_DOMAIN_CONTEXT_BYTES,
            actual_bytes: 256,
        })
    );
    assert_eq!(
        wrong_replay_res,
        Err(SignatureDeclarationError::ReplayBindingDisallowedForLayer {
            layer_role: SignatureLayerRole::PqAnchorRotationAndMigration,
            expected_mode: Some(ReplayKeyingModeIdentifier::RotationCounter),
            actual_kind: SignatureReplayBindingKind::LayerScopedNoCounter,
        })
    );
    assert_eq!(
        too_many_res,
        Err(
            SignatureDeclarationError::TooManyDeclaredComponentExclusions {
                actual_count: 65,
                max_count: MAX_DECLARED_COMPONENT_EXCLUSIONS,
            }
        )
    );
    assert_eq!(
        zero_excl_res,
        Err(SignatureDeclarationError::ZeroDeclaredComponentExclusion)
    );

    assert_eq!(valid_plan.operation(), SignatureOperationKind::Verify);
    assert_eq!(
        valid_plan.layer_role(),
        SignatureLayerRole::ClaimVoucherAttestation
    );
    assert_eq!(
        valid_plan.context_policy(),
        SignatureContextPolicy::RequiredNonEmpty
    );
    assert_eq!(valid_plan.declared_context_bounds(), valid_bounds);
    assert_eq!(
        valid_plan.required_replay_mode(),
        Some(ReplayKeyingModeIdentifier::VoucherIdentifier)
    );
    assert_eq!(
        valid_plan.disallowed_component_commitments(),
        &BTreeSet::from([excluded_commitment])
    );
    assert!(valid_plan.contains_disallowed_component_commitment(&excluded_commitment));
    assert!(!valid_plan.contains_disallowed_component_commitment(&allowed_commitment));
} // stage_plan_params_enforce_context_replay_and_s40_exclusion_bounds

/// Covers: CR-03@v4, LC08, S40, X33@v2, BRANCH-MEMBER-DECLARATION-TRY-NEW-REFUSAL, BRANCH-MEMBER-DECLARATION-TRY-NEW-VALID-AND-ACCESSORS
/// Contract: SignatureMemberDeclaration::try_new validates strictly against params.scheme_id without matching on params.member_identifier, refuses collaborator, isolation, rotation-authority, address-derivation, recovery, empty-slot, foreign-scheme, disallowed-layer, and emitted-form violations, and projects all fifteen getters on valid declarations.
/// Arrange: twelve invalid SignatureMemberDeclarationParams fixtures and one valid fixture pairing SignatureIdentifier::P384 with SignatureSchemeId::MlDsa87 to prove zero matching on member_identifier.
/// Act: evaluate SignatureMemberDeclaration::try_new across all thirteen fixtures and read every accessor on the admitted declaration.
/// Assert: every invalid fixture returns its exact SignatureDeclarationError and the decoupled valid declaration admits and projects all stored fields and SignatureSlotRelation::ALL.
#[test]
fn member_declaration_validates_strictly_by_scheme_id_without_matching_member_identifier() {
    // Arrange
    let bad_collab =
        build_signature_member_declaration_params(SignatureMemberDeclarationParamsOverrides {
            scheme_id: Some(SignatureSchemeId::MlDsa87),
            collaborator_set: Some(SignatureCollaboratorSet::None),
            ..SignatureMemberDeclarationParamsOverrides::default()
        });
    let bad_isolation =
        build_signature_member_declaration_params(SignatureMemberDeclarationParamsOverrides {
            scheme_id: Some(SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512),
            key_usage_isolation: Some(SignatureKeyUsageIsolation::SingleSchemeIsolated),
            ..SignatureMemberDeclarationParamsOverrides::default()
        });
    let bad_secp_authority =
        build_signature_member_declaration_params(SignatureMemberDeclarationParamsOverrides {
            scheme_id: Some(SignatureSchemeId::Secp256k1),
            has_pq_rotation_and_migration_authority: Some(true),
            ..SignatureMemberDeclarationParamsOverrides::default()
        });
    let addr_derivation_true =
        build_signature_member_declaration_params(SignatureMemberDeclarationParamsOverrides {
            exposes_address_derivation: Some(true),
            ..SignatureMemberDeclarationParamsOverrides::default()
        });
    let recovery_true =
        build_signature_member_declaration_params(SignatureMemberDeclarationParamsOverrides {
            exposes_public_key_recovery: Some(true),
            ..SignatureMemberDeclarationParamsOverrides::default()
        });
    let empty_signing_slot =
        build_signature_member_declaration_params(SignatureMemberDeclarationParamsOverrides {
            accepted_signing_key_forms: Some(BTreeSet::new()),
            ..SignatureMemberDeclarationParamsOverrides::default()
        });
    let foreign_sk_slot =
        build_signature_member_declaration_params(SignatureMemberDeclarationParamsOverrides {
            scheme_id: Some(SignatureSchemeId::MlDsa87),
            accepted_signing_key_forms: Some(BTreeSet::from([
                SigningKeyFormDescriptor::Ed25519IdentitySeed,
            ])),
            ..SignatureMemberDeclarationParamsOverrides::default()
        });
    let foreign_vk_slot =
        build_signature_member_declaration_params(SignatureMemberDeclarationParamsOverrides {
            scheme_id: Some(SignatureSchemeId::MlDsa87),
            accepted_verifying_key_forms: Some(BTreeSet::from([
                VerifyingKeyFormDescriptor::Ed25519,
            ])),
            ..SignatureMemberDeclarationParamsOverrides::default()
        });
    let secp_on_rotation_msg =
        build_signature_member_declaration_params(SignatureMemberDeclarationParamsOverrides {
            scheme_id: Some(SignatureSchemeId::Secp256k1),
            accepted_message_forms: Some(BTreeSet::from([
                SignatureMessageFormDescriptor::PqAnchorRotationNonEmptyContext,
            ])),
            ..SignatureMemberDeclarationParamsOverrides::default()
        });
    let p256_on_handshake_msg =
        build_signature_member_declaration_params(SignatureMemberDeclarationParamsOverrides {
            scheme_id: Some(SignatureSchemeId::EcdsaP256),
            accepted_message_forms: Some(BTreeSet::from([
                SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext,
            ])),
            ..SignatureMemberDeclarationParamsOverrides::default()
        });
    let bad_emitted_sig =
        build_signature_member_declaration_params(SignatureMemberDeclarationParamsOverrides {
            scheme_id: Some(SignatureSchemeId::MlDsa87),
            emitted_signature_form: Some(DigitalSignatureFormDescriptor::Ed25519),
            ..SignatureMemberDeclarationParamsOverrides::default()
        });
    let bad_emitted_ver =
        build_signature_member_declaration_params(SignatureMemberDeclarationParamsOverrides {
            scheme_id: Some(SignatureSchemeId::MlDsa87),
            emitted_verification_form: Some(SignatureVerificationFormDescriptor::Ed25519),
            ..SignatureMemberDeclarationParamsOverrides::default()
        });

    let decoupled_valid =
        build_signature_member_declaration_params(SignatureMemberDeclarationParamsOverrides {
            member_identifier: Some(SignatureIdentifier::P384),
            scheme_id: Some(SignatureSchemeId::MlDsa87),
            ..SignatureMemberDeclarationParamsOverrides::default()
        });

    // Act
    let r_collab = SignatureMemberDeclaration::try_new(bad_collab);
    let r_iso = SignatureMemberDeclaration::try_new(bad_isolation);
    let r_auth = SignatureMemberDeclaration::try_new(bad_secp_authority);
    let r_addr = SignatureMemberDeclaration::try_new(addr_derivation_true);
    let r_rec = SignatureMemberDeclaration::try_new(recovery_true);
    let r_empty = SignatureMemberDeclaration::try_new(empty_signing_slot);
    let r_foreign_sk = SignatureMemberDeclaration::try_new(foreign_sk_slot);
    let r_foreign = SignatureMemberDeclaration::try_new(foreign_vk_slot);
    let r_secp_rot = SignatureMemberDeclaration::try_new(secp_on_rotation_msg);
    let r_p256_hs = SignatureMemberDeclaration::try_new(p256_on_handshake_msg);
    let r_emit_sig = SignatureMemberDeclaration::try_new(bad_emitted_sig);
    let r_emit_ver = SignatureMemberDeclaration::try_new(bad_emitted_ver);
    let valid_decl = SignatureMemberDeclaration::try_new(decoupled_valid.clone())
        .expect("member_identifier is decoupled from scheme_id validation");

    // Assert
    assert_eq!(
        r_collab,
        Err(SignatureDeclarationError::CollaboratorSetMismatch {
            declared_scheme: SignatureSchemeId::MlDsa87,
            expected_set: SignatureCollaboratorSet::RandomSource,
            actual_set: SignatureCollaboratorSet::None,
        })
    );
    assert_eq!(
        r_iso,
        Err(SignatureDeclarationError::KeyUsageIsolationMismatch {
            expected_isolation: SignatureKeyUsageIsolation::CompositeExclusiveNoComponentReuse,
            actual_isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
        })
    );
    assert_eq!(
        r_auth,
        Err(SignatureDeclarationError::PqRotationAuthorityMismatch {
            declared_scheme: SignatureSchemeId::Secp256k1,
            expected_authority: false,
            actual_authority: true,
        })
    );
    assert_eq!(
        r_addr,
        Err(SignatureDeclarationError::AddressDerivationForbiddenOnSignaturePort)
    );
    assert_eq!(
        r_rec,
        Err(SignatureDeclarationError::SubsetPublicKeyRecoveryForbiddenOnSignaturePort)
    );
    assert_eq!(
        r_empty,
        Err(SignatureDeclarationError::EmptyAcceptedSlotForms {
            slot: SignatureInputSlot::SigningKey,
        })
    );
    assert_eq!(
        r_foreign_sk,
        Err(
            SignatureDeclarationError::ForeignSchemeFormInMemberDeclaration {
                declared_scheme: SignatureSchemeId::MlDsa87,
                slot: SignatureInputSlot::SigningKey,
            }
        )
    );
    assert_eq!(
        r_foreign,
        Err(
            SignatureDeclarationError::ForeignSchemeFormInMemberDeclaration {
                declared_scheme: SignatureSchemeId::MlDsa87,
                slot: SignatureInputSlot::VerifyingKey,
            }
        )
    );
    assert_eq!(
        r_secp_rot,
        Err(
            SignatureDeclarationError::DisallowedMessageFormInMemberDeclaration {
                declared_scheme: SignatureSchemeId::Secp256k1,
                message_form: SignatureMessageFormDescriptor::PqAnchorRotationNonEmptyContext,
            }
        )
    );
    assert_eq!(
        r_p256_hs,
        Err(
            SignatureDeclarationError::DisallowedMessageFormInMemberDeclaration {
                declared_scheme: SignatureSchemeId::EcdsaP256,
                message_form: SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext,
            }
        )
    );
    assert_eq!(
        r_emit_sig,
        Err(SignatureDeclarationError::EmittedFormMismatchForScheme {
            declared_scheme: SignatureSchemeId::MlDsa87,
        })
    );
    assert_eq!(
        r_emit_ver,
        Err(SignatureDeclarationError::EmittedFormMismatchForScheme {
            declared_scheme: SignatureSchemeId::MlDsa87,
        })
    );

    assert_eq!(valid_decl.member_identifier(), SignatureIdentifier::P384);
    assert_eq!(valid_decl.scheme_id(), SignatureSchemeId::MlDsa87);
    assert_eq!(
        valid_decl.collaborator_set(),
        SignatureCollaboratorSet::RandomSource
    );
    assert_eq!(
        valid_decl.key_usage_isolation(),
        SignatureKeyUsageIsolation::SingleSchemeIsolated
    );
    assert!(valid_decl.has_pq_rotation_and_migration_authority());
    assert!(!valid_decl.exposes_address_derivation());
    assert!(!valid_decl.exposes_public_key_recovery());
    assert_eq!(
        valid_decl.effect_profile(),
        SignatureEffectProfile::PureInProcessTransform
    );
    assert_eq!(
        valid_decl.slot_relations(),
        &BTreeSet::from(SignatureSlotRelation::ALL)
    );
    assert_eq!(
        valid_decl.accepted_signing_key_forms(),
        &decoupled_valid.accepted_signing_key_forms
    );
    assert_eq!(
        valid_decl.accepted_verifying_key_forms(),
        &decoupled_valid.accepted_verifying_key_forms
    );
    assert_eq!(
        valid_decl.accepted_message_forms(),
        &decoupled_valid.accepted_message_forms
    );
    assert_eq!(
        valid_decl.accepted_signature_forms(),
        &decoupled_valid.accepted_signature_forms
    );
    assert_eq!(
        valid_decl.emitted_signature_form(),
        DigitalSignatureFormDescriptor::MlDsa87
    );
    assert_eq!(
        valid_decl.emitted_verification_form(),
        SignatureVerificationFormDescriptor::MlDsa87
    );
} // member_declaration_validates_strictly_by_scheme_id_without_matching_member_identifier

/// Covers: CR-03@v4, LC08, S40, X33@v2, BRANCH-CONFORMANCE-VALID-SAMPLE-OR-REENCODE-FAILURE, BRANCH-CONFORMANCE-MALFORMED-SAMPLE-ACCEPTED, BRANCH-CONFORMANCE-ALL-CHECKS-PASS@v3
/// Contract: run_signature_declaration_form_conformance halts with ValidSampleDecodeFailed when a ValidRoundTrip fixture fails decode_receipt, halts with MalformedSampleAccepted when a MalformedRejected fixture succeeds, passes across all closed forms of all six products, and replays persisted SignatureDeclarationFuzzRegressionCase fixtures alongside secret-free SignatureDeclarationError Display/source checks.
/// Arrange: broken ValidRoundTrip regression fixture, accepted MalformedRejected regression fixture, seeded full conformance payload, persisted fuzz regression fixture, and delegated/originated SignatureDeclarationError samples.
/// Act: run run_signature_declaration_form_conformance on all three payloads, replay the fuzz regression fixture, invoke mock_run_signature_declaration_form_conformance, and inspect Error::source and Display.
/// Assert: broken valid fixture returns ValidSampleDecodeFailed, accepted malformed fixture returns MalformedSampleAccepted, full seeded run verifies all forms cleanly, mock_run_signature_declaration_form_conformance returns built default success, fuzz fixture refuses closed, and Error::source delegates solely on the four wrapper variants with non-empty canonical Display messages.
#[test]
fn conformance_runner_replays_regressions_detects_violations_and_passes_all_forms_and_fuzz_fixtures()
 {
    // Arrange
    let deps =
        build_signature_declaration_conformance_deps(SignatureDeclarationConformanceDepsOverrides);
    let broken_valid_vk = VerifyingKeyProduct {
        form_descriptor: VerifyingKeyFormDescriptor::MlDsa87,
        encoding: Vec::new(),
    };
    let broken_valid_case =
        build_signature_declaration_regression_case(SignatureDeclarationRegressionCaseOverrides {
            check: Some(SignatureDeclarationConformanceCheck::ValidRoundTrip),
            sample: Some(SignatureDeclarationProductSample::VerifyingKey(
                broken_valid_vk,
            )),
        });
    let valid_vk_marked_malformed =
        build_signature_declaration_regression_case(SignatureDeclarationRegressionCaseOverrides {
            check: Some(SignatureDeclarationConformanceCheck::MalformedRejected),
            sample: Some(SignatureDeclarationProductSample::VerifyingKey(
                build_verifying_key_product(VerifyingKeyConstructorParamsOverrides::default()),
            )),
        });
    let zero_proptest_params = build_signature_declaration_conformance_params(
        SignatureDeclarationConformanceParamsOverrides {
            proptest_cases: Some(0),
            seed: None,
        },
    );
    let full_params = build_signature_declaration_conformance_params(
        SignatureDeclarationConformanceParamsOverrides {
            proptest_cases: Some(3),
            seed: Some([0xA7_u8; 32]),
        },
    );
    let full_payload = build_signature_declaration_conformance_payload(
        SignatureDeclarationConformancePayloadOverrides::default(),
    );
    let fuzz_case = build_signature_declaration_fuzz_regression_case(
        SignatureDeclarationFuzzRegressionCaseOverrides::default(),
    );

    let expected_sw_err = SecretWrapperError::EmptyDigestKey;
    let expected_su_err = SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
        scope: SingleUseScope::Unscoped,
    };
    let expected_kc_err = KeyCommitmentError::EmptyProductEncoding;
    let expected_iv_err = IntentAndVoucherFormsError::ZeroVoucherNonce;
    let sw_delegated = SignatureDeclarationError::SecretWrapper(expected_sw_err);
    let su_delegated = SignatureDeclarationError::SingleUseWrapper(expected_su_err);
    let kc_delegated = SignatureDeclarationError::KeyCommitment(expected_kc_err.clone());
    let iv_delegated = SignatureDeclarationError::IntentAndVoucherForms(expected_iv_err.clone());
    let local_error = SignatureDeclarationError::UnknownU8WireCode {
        domain: SignatureDeclarationDomain::EncodingVersion,
        wire_code: 0_u8,
    };

    // Act
    let broken_valid_res = run_signature_declaration_form_conformance(
        &deps,
        zero_proptest_params,
        build_signature_declaration_conformance_payload(
            SignatureDeclarationConformancePayloadOverrides {
                regression_cases: Some(vec![broken_valid_case.clone()]),
            },
        ),
    );
    let malformed_accepted_res = run_signature_declaration_form_conformance(
        &deps,
        zero_proptest_params,
        build_signature_declaration_conformance_payload(
            SignatureDeclarationConformancePayloadOverrides {
                regression_cases: Some(vec![valid_vk_marked_malformed.clone()]),
            },
        ),
    );
    let full_pass_res =
        run_signature_declaration_form_conformance(&deps, full_params, full_payload.clone());
    let mock_res =
        mock_run_signature_declaration_form_conformance(&deps, zero_proptest_params, full_payload);
    let fuzz_ver_attempt = SignatureEncodingVersion::try_from_wire_code(fuzz_case.raw_input[0]);
    let fuzz_domain_attempt =
        SignatureDeclarationDomain::try_from_wire_code(fuzz_case.raw_input[1]);

    // Assert
    assert_eq!(
        broken_valid_res,
        Err(
            SignatureDeclarationConformanceError::ValidSampleDecodeFailed {
                check: SignatureDeclarationConformanceCheck::ValidRoundTrip,
                minimized_regression: broken_valid_case,
                error: SignatureDeclarationError::EmptyProductEncoding,
            }
        )
    );
    assert_eq!(
        malformed_accepted_res,
        Err(
            SignatureDeclarationConformanceError::MalformedSampleAccepted {
                check: SignatureDeclarationConformanceCheck::MalformedRejected,
                minimized_regression: valid_vk_marked_malformed,
            }
        )
    );
    let passed = full_pass_res.expect("all six signature boundary products pass form conformance");
    let mock_passed =
        mock_res.expect("standalone conformance runner mock returns built default success");
    assert_eq!(passed.cases_verified, 6 + 62 * 6);
    assert_eq!(mock_passed.cases_verified, 1);
    assert_eq!(
        fuzz_ver_attempt,
        Err(SignatureDeclarationError::UnknownU8WireCode {
            domain: SignatureDeclarationDomain::EncodingVersion,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        fuzz_domain_attempt,
        Err(SignatureDeclarationError::UnknownU8WireCode {
            domain: SignatureDeclarationDomain::Domain,
            wire_code: 0xFF,
        })
    );

    assert_eq!(
        sw_delegated
            .source()
            .and_then(|src| src.downcast_ref::<SecretWrapperError>()),
        Some(&expected_sw_err)
    );
    assert_eq!(
        su_delegated
            .source()
            .and_then(|src| src.downcast_ref::<SingleUseWrapperError>()),
        Some(&expected_su_err)
    );
    assert_eq!(
        kc_delegated
            .source()
            .and_then(|src| src.downcast_ref::<KeyCommitmentError>()),
        Some(&expected_kc_err)
    );
    assert_eq!(
        iv_delegated
            .source()
            .and_then(|src| src.downcast_ref::<IntentAndVoucherFormsError>()),
        Some(&expected_iv_err)
    );
    assert!(!sw_delegated.to_string().is_empty());
    assert!(!su_delegated.to_string().is_empty());
    assert!(!kc_delegated.to_string().is_empty());
    assert!(!iv_delegated.to_string().is_empty());
    assert!(local_error.source().is_none());
    assert!(local_error.to_string().contains("encoding_version"));
} // conformance_runner_replays_regressions_detects_violations_and_passes_all_forms_and_fuzz_fixtures
