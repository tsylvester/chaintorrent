//! Unit tests for [`super::derive_context_material`] policy, member-selection, security-tier, acceptance, and call-recovery paths.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;
use std::error::Error;
use std::sync::Arc;

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
    build_single_use_wrapper,
};
use hashing_port::acceptance::HashingCompositionRefusal;
use hashing_port::call::{
    HashingCallDepsOverrides, HashingCallMemberOverrides, build_hashing_call_deps,
    build_hashing_call_member,
};
use hashing_port::declaration::{
    BYTES64_DIGEST_BYTE_LENGTH, HashingBoundedField, HashingIdentifier, HashingInputSlot,
    HashingMemberDeclarationConstructorParamsOverrides, HashingOperationKind, HashingSecurityTier,
    MAX_HASHING_XOF_OUTPUT_BYTES, build_hashing_member_declaration,
};
use hashing_port::error::{
    HashingDisposition, HashingErrorConstructorParamsOverrides, HashingErrorOrigin,
    HashingRecoverableDisposition, HashingSyntheticMemberError,
    HashingSyntheticMemberErrorOverrides, build_hashing_error,
    build_hashing_synthetic_member_error,
};
use protocol_products::compatibility_suite::SuiteKdfIdentifier;
use protocol_products::credential_forms::CredentialForm;
use protocol_products::merkle_commitment::CommitmentSchemeId;

use super::test_derive_harness::{TestHashingMode, TestHashingPort};
use super::{
    DerivationContextError, DerivationContextForm, DerivationContextOverrides,
    DerivationHashingSource, DerivationRole, DerivationScopeTier, DerivationTranscriptRequest,
    DeriveContextMaterialDepsOverrides, DeriveContextMaterialErrorOverrides,
    DeriveContextMaterialFailureReason, DeriveContextMaterialParamsOverrides,
    DeriveContextMaterialPayloadOverrides, build_derivation_context,
    build_derive_context_material_deps, build_derive_context_material_error,
    build_derive_context_material_params, build_derive_context_material_payload,
    derive_context_material,
};

/// Covers: CR-05, FF-04, BRANCH-DERIVE-CONTEXT-FORM-OR-SOURCE-POLICY-REFUSAL
/// Contract: derive_context_material refuses invalid expected_context_form, form mismatches, secret derivation from TranscriptOnly, public derivation from confidential sources, CustodyProtected outputs, and out-of-bounds widths before invoking IHashingPort while recovering unconsumed SingleUseWrappers by move.
/// Arrange: empty DeriveContextMaterialDeps (proving IHashingPort is never touched) and a table of seven policy/width violation payloads carrying SingleUseWrapper inputs where applicable.
/// Act: invoke derive_context_material across all seven refusal cases.
/// Assert: each case equals its whole expected DeriveContextMaterialError and recovers any SingleUseWrapper intact by move.
#[test]
fn derive_context_material_refuses_policy_and_width_violations_preserving_single_use_inputs() {
    // Arrange
    let empty_deps =
        build_derive_context_material_deps(DeriveContextMaterialDepsOverrides::default());
    let invalid_expected_form = DerivationContextForm::AssetSetup {
        role: DerivationRole::SidecarKeyWrap,
        credential_form: CredentialForm::C12MpCat5Asset,
        suite_kdf: SuiteKdfIdentifier::Kmac256,
    };
    let root_form = DerivationContextForm::PublisherHierarchyRoot {
        credential_form: CredentialForm::C12MpCat5Asset,
        suite_kdf: SuiteKdfIdentifier::Kmac256,
    };
    let default_actual_form =
        build_derivation_context(DerivationContextOverrides::default()).form();
    let refusal_cases = [
        (
            "invalid_expected_form",
            build_derive_context_material_params(DeriveContextMaterialParamsOverrides {
                expected_context_form: Some(invalid_expected_form),
                ..Default::default()
            }),
            build_derive_context_material_payload(DeriveContextMaterialPayloadOverrides {
                source: Some(DerivationHashingSource::SingleUseInput(
                    build_single_use_wrapper(Default::default()),
                )),
                ..Default::default()
            }),
            build_derive_context_material_error(DeriveContextMaterialErrorOverrides {
                reason: Some(DeriveContextMaterialFailureReason::ContextValidation(
                    DerivationContextError::InvalidRoleForScopeTier {
                        role: DerivationRole::SidecarKeyWrap,
                        tier: DerivationScopeTier::AssetSetup,
                    },
                )),
                unconsumed_single_use_inputs: Some(vec![build_single_use_wrapper(
                    Default::default(),
                )]),
            }),
            vec![build_single_use_wrapper(Default::default())],
        ),
        (
            "context_form_mismatch",
            build_derive_context_material_params(DeriveContextMaterialParamsOverrides {
                expected_context_form: Some(root_form),
                ..Default::default()
            }),
            build_derive_context_material_payload(DeriveContextMaterialPayloadOverrides {
                source: Some(DerivationHashingSource::SingleUseInput(
                    build_single_use_wrapper(Default::default()),
                )),
                ..Default::default()
            }),
            build_derive_context_material_error(DeriveContextMaterialErrorOverrides {
                reason: Some(DeriveContextMaterialFailureReason::ContextFormMismatch {
                    expected_form: root_form,
                    actual_form: default_actual_form,
                }),
                unconsumed_single_use_inputs: Some(vec![build_single_use_wrapper(
                    Default::default(),
                )]),
            }),
            vec![build_single_use_wrapper(Default::default())],
        ),
        (
            "public_transcript_to_secret",
            build_derive_context_material_params(DeriveContextMaterialParamsOverrides {
                request: Some(DerivationTranscriptRequest::SecretDigest64 {
                    output_secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                        declared_byte_length: 64,
                    },
                }),
                ..Default::default()
            }),
            build_derive_context_material_payload(Default::default()),
            build_derive_context_material_error(DeriveContextMaterialErrorOverrides {
                reason: Some(
                    DeriveContextMaterialFailureReason::PublicTranscriptCannotDeriveSecret,
                ),
                unconsumed_single_use_inputs: Some(Vec::new()),
            }),
            Vec::new(),
        ),
        (
            "confidential_source_to_public",
            build_derive_context_material_params(DeriveContextMaterialParamsOverrides {
                request: Some(DerivationTranscriptRequest::PublicDigest64),
                ..Default::default()
            }),
            build_derive_context_material_payload(DeriveContextMaterialPayloadOverrides {
                source: Some(DerivationHashingSource::SingleUseInput(
                    build_single_use_wrapper(Default::default()),
                )),
                ..Default::default()
            }),
            build_derive_context_material_error(DeriveContextMaterialErrorOverrides {
                reason: Some(
                    DeriveContextMaterialFailureReason::ConfidentialSourceRequiresSecretRequest,
                ),
                unconsumed_single_use_inputs: Some(vec![build_single_use_wrapper(
                    Default::default(),
                )]),
            }),
            vec![build_single_use_wrapper(Default::default())],
        ),
        (
            "custody_protected_output",
            build_derive_context_material_params(DeriveContextMaterialParamsOverrides {
                request: Some(DerivationTranscriptRequest::SecretXofMaterial {
                    output_secret_form: SecretFormDescriptor::WrappingKey {
                        declared_byte_length: 32,
                    },
                }),
                ..Default::default()
            }),
            build_derive_context_material_payload(DeriveContextMaterialPayloadOverrides {
                source: Some(DerivationHashingSource::SingleUseInput(
                    build_single_use_wrapper(Default::default()),
                )),
                ..Default::default()
            }),
            build_derive_context_material_error(DeriveContextMaterialErrorOverrides {
                reason: Some(
                    DeriveContextMaterialFailureReason::CustodyProtectedSecretOutputForbidden {
                        material_kind: SecretMaterialKind::WrappingKey,
                    },
                ),
                unconsumed_single_use_inputs: Some(vec![build_single_use_wrapper(
                    Default::default(),
                )]),
            }),
            vec![build_single_use_wrapper(Default::default())],
        ),
        (
            "secret_digest_width_mismatch",
            build_derive_context_material_params(DeriveContextMaterialParamsOverrides {
                request: Some(DerivationTranscriptRequest::SecretDigest64 {
                    output_secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                        declared_byte_length: 32,
                    },
                }),
                ..Default::default()
            }),
            build_derive_context_material_payload(DeriveContextMaterialPayloadOverrides {
                source: Some(DerivationHashingSource::SingleUseInput(
                    build_single_use_wrapper(Default::default()),
                )),
                ..Default::default()
            }),
            build_derive_context_material_error(DeriveContextMaterialErrorOverrides {
                reason: Some(
                    DeriveContextMaterialFailureReason::SecretDigestWidthMismatch {
                        expected_bytes: BYTES64_DIGEST_BYTE_LENGTH,
                        actual_bytes: 32,
                    },
                ),
                unconsumed_single_use_inputs: Some(vec![build_single_use_wrapper(
                    Default::default(),
                )]),
            }),
            vec![build_single_use_wrapper(Default::default())],
        ),
        (
            "zero_length_public_xof",
            build_derive_context_material_params(DeriveContextMaterialParamsOverrides {
                request: Some(DerivationTranscriptRequest::PublicXofStream {
                    output_byte_length: 0,
                }),
                ..Default::default()
            }),
            build_derive_context_material_payload(Default::default()),
            build_derive_context_material_error(DeriveContextMaterialErrorOverrides {
                reason: Some(
                    DeriveContextMaterialFailureReason::XofOutputLengthOutOfBounds {
                        min_bytes: 1,
                        max_bytes: MAX_HASHING_XOF_OUTPUT_BYTES,
                        actual_bytes: 0,
                    },
                ),
                unconsumed_single_use_inputs: Some(Vec::new()),
            }),
            Vec::new(),
        ),
    ];

    // Act
    let outcomes: Vec<(&str, _, _, _)> = refusal_cases
        .into_iter()
        .map(
            |(label, params, payload, expected_err, expected_recovered)| {
                let actual_err =
                    derive_context_material(&empty_deps, params, payload).expect_err(label);
                (label, actual_err, expected_err, expected_recovered)
            },
        )
        .collect();

    // Assert
    for (label, actual_err, expected_err, expected_recovered) in outcomes {
        assert_eq!(&actual_err, &expected_err, "case {label}");
        assert_eq!(
            actual_err.into_unconsumed_single_use_inputs(),
            expected_recovered,
            "case {label}"
        );
    }
} // derive_context_material_refuses_policy_and_width_violations_preserving_single_use_inputs

/// Covers: CR-05, CR-11, FF-04, BRANCH-DERIVE-MEMBER-SELECTION-TIER-OR-ACCEPTANCE-REFUSAL, BRANCH-DERIVE-INPUT-ENCODE-OR-HASHING-CALL-REFUSAL
/// Contract: derive_context_material enforces member selection, Category 5 Option H1 security-tier floor, pre-encode accept_hashing_forms, and HashingError propagation with opaque-source downcasting and SingleUseWrapper recovery.
/// Arrange: unwired deps, Classical128 Blake3Bao deps against a Category 5 context, constrained 128B max_public_input_bytes deps, PublicUnscoped SingleUseWrapper against SecretDigest64, and MemberFailure TestHashingPort deps.
/// Act: invoke derive_context_material across all five refusal paths.
/// Assert: UnselectedHashingMember, SecurityTierBelowContextRequirement, HashingAcceptance, and HashingCall surface intact as whole outer errors while preserving every unconsumed SingleUseWrapper by move and opaque member-source downcasting.
#[test]
fn derive_context_material_enforces_member_tier_acceptance_encode_and_call_recovery() {
    // Arrange
    let secret_req = DerivationTranscriptRequest::SecretDigest64 {
        output_secret_form: SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: 64,
        },
    };
    let empty_deps =
        build_derive_context_material_deps(DeriveContextMaterialDepsOverrides::default());
    let classical_deps = build_derive_context_material_deps(DeriveContextMaterialDepsOverrides {
        hashing: Some(build_hashing_call_deps(HashingCallDepsOverrides {
            members: Some(BTreeMap::from([(
                HashingIdentifier::Blake3Bao,
                build_hashing_call_member(
                    Arc::new(TestHashingPort {
                        security_tier: HashingSecurityTier::Classical128,
                        mode: TestHashingMode::Normal,
                    }),
                    HashingCallMemberOverrides {
                        declaration: Some(build_hashing_member_declaration(
                            HashingMemberDeclarationConstructorParamsOverrides {
                                commitment_scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
                                ..HashingMemberDeclarationConstructorParamsOverrides::default()
                            },
                        )),
                    },
                ),
            )])),
        })),
    });
    let tiny_public_deps = build_derive_context_material_deps(DeriveContextMaterialDepsOverrides {
        hashing: Some(build_hashing_call_deps(HashingCallDepsOverrides {
            members: Some(BTreeMap::from([(
                HashingIdentifier::CtMerkle,
                build_hashing_call_member(
                    Arc::new(TestHashingPort {
                        security_tier: HashingSecurityTier::PostQuantumCategory5,
                        mode: TestHashingMode::Normal,
                    }),
                    HashingCallMemberOverrides {
                        declaration: Some(build_hashing_member_declaration(
                            HashingMemberDeclarationConstructorParamsOverrides {
                                max_public_input_bytes: Some(128),
                                ..HashingMemberDeclarationConstructorParamsOverrides::default()
                            },
                        )),
                    },
                ),
            )])),
        })),
    });
    let normal_pq_deps = build_derive_context_material_deps(DeriveContextMaterialDepsOverrides {
        hashing: Some(build_hashing_call_deps(HashingCallDepsOverrides {
            members: Some(BTreeMap::from([(
                HashingIdentifier::CtMerkle,
                build_hashing_call_member(
                    Arc::new(TestHashingPort {
                        security_tier: HashingSecurityTier::PostQuantumCategory5,
                        mode: TestHashingMode::Normal,
                    }),
                    HashingCallMemberOverrides::default(),
                ),
            )])),
        })),
    });
    let failing_pq_deps = build_derive_context_material_deps(DeriveContextMaterialDepsOverrides {
        hashing: Some(build_hashing_call_deps(HashingCallDepsOverrides {
            members: Some(BTreeMap::from([(
                HashingIdentifier::CtMerkle,
                build_hashing_call_member(
                    Arc::new(TestHashingPort {
                        security_tier: HashingSecurityTier::PostQuantumCategory5,
                        mode: TestHashingMode::MemberFailure,
                    }),
                    HashingCallMemberOverrides::default(),
                ),
            )])),
        })),
    });

    let public_su =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default());
    let expected_public_su =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default());

    let pre_call_cases = [
        (
            "unselected_member",
            &empty_deps,
            build_derive_context_material_params(DeriveContextMaterialParamsOverrides {
                request: Some(secret_req),
                ..Default::default()
            }),
            build_derive_context_material_payload(DeriveContextMaterialPayloadOverrides {
                source: Some(DerivationHashingSource::SingleUseInput(
                    build_single_use_wrapper(Default::default()),
                )),
                ..Default::default()
            }),
            build_derive_context_material_error(DeriveContextMaterialErrorOverrides {
                reason: Some(
                    DeriveContextMaterialFailureReason::UnselectedHashingMember {
                        identifier: HashingIdentifier::CtMerkle,
                    },
                ),
                unconsumed_single_use_inputs: Some(vec![build_single_use_wrapper(
                    Default::default(),
                )]),
            }),
            vec![build_single_use_wrapper(Default::default())],
        ),
        (
            "low_security_tier",
            &classical_deps,
            build_derive_context_material_params(DeriveContextMaterialParamsOverrides {
                hashing_identifier: Some(HashingIdentifier::Blake3Bao),
                request: Some(secret_req),
                ..Default::default()
            }),
            build_derive_context_material_payload(DeriveContextMaterialPayloadOverrides {
                source: Some(DerivationHashingSource::SingleUseInput(
                    build_single_use_wrapper(Default::default()),
                )),
                ..Default::default()
            }),
            build_derive_context_material_error(DeriveContextMaterialErrorOverrides {
                reason: Some(
                    DeriveContextMaterialFailureReason::SecurityTierBelowContextRequirement {
                        required_tier: HashingSecurityTier::PostQuantumCategory5,
                        member_tier: HashingSecurityTier::Classical128,
                    },
                ),
                unconsumed_single_use_inputs: Some(vec![build_single_use_wrapper(
                    Default::default(),
                )]),
            }),
            vec![build_single_use_wrapper(Default::default())],
        ),
        (
            "acceptance_bound_refusal",
            &tiny_public_deps,
            build_derive_context_material_params(DeriveContextMaterialParamsOverrides {
                request: Some(secret_req),
                ..Default::default()
            }),
            build_derive_context_material_payload(DeriveContextMaterialPayloadOverrides {
                source: Some(DerivationHashingSource::SingleUseInput(
                    build_single_use_wrapper(Default::default()),
                )),
                ..Default::default()
            }),
            build_derive_context_material_error(DeriveContextMaterialErrorOverrides {
                reason: Some(DeriveContextMaterialFailureReason::HashingAcceptance(
                    HashingCompositionRefusal::FormBoundOutOfRange {
                        slot: Some(HashingInputSlot::PublicPrefix),
                        field: HashingBoundedField::ByteInputMaxPayloadBytes,
                        min_bytes: 0,
                        max_bytes: 128,
                        actual_bytes: 512,
                    },
                )),
                unconsumed_single_use_inputs: Some(vec![build_single_use_wrapper(
                    Default::default(),
                )]),
            }),
            vec![build_single_use_wrapper(Default::default())],
        ),
        (
            "acceptance_public_single_use",
            &normal_pq_deps,
            build_derive_context_material_params(DeriveContextMaterialParamsOverrides {
                request: Some(secret_req),
                ..Default::default()
            }),
            build_derive_context_material_payload(DeriveContextMaterialPayloadOverrides {
                source: Some(DerivationHashingSource::SingleUseInput(public_su)),
                ..Default::default()
            }),
            build_derive_context_material_error(DeriveContextMaterialErrorOverrides {
                reason: Some(DeriveContextMaterialFailureReason::HashingAcceptance(
                    HashingCompositionRefusal::PublicSourceCannotEmitSecretOutput {
                        operation: HashingOperationKind::DigestBytes64,
                    },
                )),
                unconsumed_single_use_inputs: Some(vec![build_public_single_use_wrapper(
                    Default::default(),
                )]),
            }),
            vec![expected_public_su],
        ),
    ];

    // Act
    let pre_call_outcomes: Vec<(&str, _, _, _)> = pre_call_cases
        .into_iter()
        .map(
            |(label, case_deps, params, payload, expected_err, expected_recovered)| {
                let actual_err =
                    derive_context_material(case_deps, params, payload).expect_err(label);
                (label, actual_err, expected_err, expected_recovered)
            },
        )
        .collect();
    let r_call_err = derive_context_material(
        &failing_pq_deps,
        build_derive_context_material_params(DeriveContextMaterialParamsOverrides {
            request: Some(secret_req),
            ..Default::default()
        }),
        build_derive_context_material_payload(DeriveContextMaterialPayloadOverrides {
            source: Some(DerivationHashingSource::SingleUseInput(
                build_single_use_wrapper(Default::default()),
            )),
            ..Default::default()
        }),
    )
    .expect_err("member failure surfaces HashingCall");

    // Assert
    for (label, actual_err, expected_err, expected_recovered) in pre_call_outcomes {
        assert_eq!(&actual_err, &expected_err, "case {label}");
        assert_eq!(
            actual_err.into_unconsumed_single_use_inputs(),
            expected_recovered,
            "case {label}"
        );
    }

    let expected_member_err =
        build_hashing_synthetic_member_error(HashingSyntheticMemberErrorOverrides {
            operation: Some(HashingOperationKind::DigestBytes64),
            detail_code: Some(503),
        });
    assert_eq!(
        &r_call_err,
        &build_derive_context_material_error(DeriveContextMaterialErrorOverrides {
            reason: Some(DeriveContextMaterialFailureReason::HashingCall(
                build_hashing_error(HashingErrorConstructorParamsOverrides {
                    origin: Some(HashingErrorOrigin::PreEffectMember {
                        disposition: HashingRecoverableDisposition::ValueRefusal,
                        member_identifier: HashingIdentifier::CtMerkle,
                        source: Box::new(expected_member_err),
                        unconsumed_single_use_inputs: vec![build_single_use_wrapper(
                            Default::default(),
                        )],
                    }),
                }),
            )),
            unconsumed_single_use_inputs: Some(Vec::new()),
        })
    );
    assert_eq!(
        r_call_err.hashing_disposition(),
        Some(HashingDisposition::ValueRefusal)
    );
    let downcast = r_call_err
        .source()
        .and_then(Error::source)
        .and_then(|s| s.downcast_ref::<HashingSyntheticMemberError>())
        .cloned();
    assert_eq!(downcast, Some(expected_member_err));
    assert_eq!(
        r_call_err.into_unconsumed_single_use_inputs(),
        vec![build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides::default()
        )]
    );
} // derive_context_material_enforces_member_tier_acceptance_encode_and_call_recovery
