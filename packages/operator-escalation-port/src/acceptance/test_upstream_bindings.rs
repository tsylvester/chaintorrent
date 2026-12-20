//! Unit tests for upstream diagnostic-scope, durable-job-state, secret-free custody, and Merkle-root composition refusals.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::{
    MAX_SECRET_BYTE_LENGTH, MIN_SECRET_BYTE_LENGTH, SecretFormDescriptor, SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::{
    MAX_SINGLE_USE_BYTE_LENGTH, MIN_SINGLE_USE_BYTE_LENGTH, PublicSingleUseMaterialKind,
    SingleUseFormDescriptor,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleRootForm};

use crate::declaration::{
    EscalatedDurableJobState, EscalationProtocolProfile, OperatorEscalationAlertFormDescriptor,
    OperatorEscalationIncidentKind, OperatorEscalationPlanParamsOverrides,
    build_operator_escalation_plan_params,
};

use super::{
    EscalationUpstreamDescriptorBindingsOverrides, OperatorEscalationAcceptanceDepsOverrides,
    OperatorEscalationAcceptanceParamsOverrides, OperatorEscalationAcceptancePayloadOverrides,
    OperatorEscalationCompositionRefusal, accept_operator_escalation,
    build_escalation_upstream_descriptor_bindings, build_operator_escalation_acceptance_deps,
    build_operator_escalation_acceptance_params, build_operator_escalation_acceptance_payload,
};

/// Covers: XA-04@v2, RO-05, BRANCH-ACCEPT-INCOMPATIBLE-IDEMPOTENCY-SCOPE
/// Contract: accept_operator_escalation refuses SagaCompensation scope on UnresolvableLease and non-compensation stage scopes on CompensationFailure.
/// Arrange: UnresolvableLease paired with SagaCompensation and CompensationFailure paired with StageExecution, InnerFamilyCall, and SagaFinalizer.
/// Act: invoke accept_operator_escalation for each incompatible (incident_kind, scope_kind) pair.
/// Assert: every call returns Err(IncompatibleIdempotencyScope { incident_kind, scope_kind }).
#[test]
fn accept_operator_escalation_refuses_incompatible_upstream_idempotency_scopes() {
    // Arrange
    let deps = build_operator_escalation_acceptance_deps(OperatorEscalationAcceptanceDepsOverrides);
    let lease_params = build_operator_escalation_acceptance_params(
        OperatorEscalationAcceptanceParamsOverrides::default(),
    );
    let comp_params =
        build_operator_escalation_acceptance_params(OperatorEscalationAcceptanceParamsOverrides {
            plan_params: Some(build_operator_escalation_plan_params(
                OperatorEscalationPlanParamsOverrides {
                    expected_incident_kind: Some(
                        OperatorEscalationIncidentKind::CompensationFailure,
                    ),
                    expected_protocol_profile: Some(EscalationProtocolProfile::HostOnly),
                },
            )),
            ..OperatorEscalationAcceptanceParamsOverrides::default()
        });

    // Act & Assert
    let lease_refusal = accept_operator_escalation(
        &deps,
        lease_params,
        build_operator_escalation_acceptance_payload(
            OperatorEscalationAcceptancePayloadOverrides {
                upstream_descriptors: Some(Some(build_escalation_upstream_descriptor_bindings(
                    EscalationUpstreamDescriptorBindingsOverrides {
                        key_scope_kind: Some(Some(IdempotencyScopeKind::SagaCompensation)),
                        ..EscalationUpstreamDescriptorBindingsOverrides::default()
                    },
                ))),
                ..OperatorEscalationAcceptancePayloadOverrides::default()
            },
        ),
    );
    assert_eq!(
        lease_refusal,
        Err(
            OperatorEscalationCompositionRefusal::IncompatibleIdempotencyScope {
                incident_kind: OperatorEscalationIncidentKind::UnresolvableLease,
                scope_kind: IdempotencyScopeKind::SagaCompensation,
            }
        )
    );
    for forbidden_scope in [
        IdempotencyScopeKind::StageExecution,
        IdempotencyScopeKind::InnerFamilyCall,
        IdempotencyScopeKind::SagaFinalizer,
    ] {
        let comp_refusal = accept_operator_escalation(
            &deps,
            comp_params.clone(),
            build_operator_escalation_acceptance_payload(
                OperatorEscalationAcceptancePayloadOverrides {
                    incident_alert_form: Some(
                        OperatorEscalationAlertFormDescriptor::HostProcessCompensationAlert,
                    ),
                    upstream_descriptors: Some(Some(
                        build_escalation_upstream_descriptor_bindings(
                            EscalationUpstreamDescriptorBindingsOverrides {
                                key_scope_kind: Some(Some(forbidden_scope)),
                                durable_job_state: Some(Some(
                                    EscalatedDurableJobState::CompensationHalted,
                                )),
                                ..EscalationUpstreamDescriptorBindingsOverrides::default()
                            },
                        ),
                    )),
                },
            ),
        );
        assert_eq!(
            comp_refusal,
            Err(
                OperatorEscalationCompositionRefusal::IncompatibleIdempotencyScope {
                    incident_kind: OperatorEscalationIncidentKind::CompensationFailure,
                    scope_kind: forbidden_scope,
                }
            )
        );
    }
} // accept_operator_escalation_refuses_incompatible_upstream_idempotency_scopes

/// Covers: XA-04@v2, RO-05, BRANCH-ACCEPT-INCOMPATIBLE-DURABLE-JOB-STATE
/// Contract: accept_operator_escalation refuses durable_job_state identifiers incompatible with the alert form's incident_kind.
/// Arrange: UnresolvableLease with CompensationHalted and CompensationFailure with LapsedInFlightUnresolvable.
/// Act: invoke accept_operator_escalation on both cross-incident job states.
/// Assert: returns Err(IncompatibleDurableJobState) naming the alert incident_kind and refused durable_job_state.
#[test]
fn accept_operator_escalation_refuses_incompatible_upstream_durable_job_states() {
    // Arrange
    let deps = build_operator_escalation_acceptance_deps(OperatorEscalationAcceptanceDepsOverrides);
    let lease_params = build_operator_escalation_acceptance_params(
        OperatorEscalationAcceptanceParamsOverrides::default(),
    );
    let comp_params =
        build_operator_escalation_acceptance_params(OperatorEscalationAcceptanceParamsOverrides {
            plan_params: Some(build_operator_escalation_plan_params(
                OperatorEscalationPlanParamsOverrides {
                    expected_incident_kind: Some(
                        OperatorEscalationIncidentKind::CompensationFailure,
                    ),
                    expected_protocol_profile: Some(EscalationProtocolProfile::HostOnly),
                },
            )),
            ..OperatorEscalationAcceptanceParamsOverrides::default()
        });

    // Act
    let lease_refusal = accept_operator_escalation(
        &deps,
        lease_params,
        build_operator_escalation_acceptance_payload(
            OperatorEscalationAcceptancePayloadOverrides {
                upstream_descriptors: Some(Some(build_escalation_upstream_descriptor_bindings(
                    EscalationUpstreamDescriptorBindingsOverrides {
                        durable_job_state: Some(Some(EscalatedDurableJobState::CompensationHalted)),
                        ..EscalationUpstreamDescriptorBindingsOverrides::default()
                    },
                ))),
                ..OperatorEscalationAcceptancePayloadOverrides::default()
            },
        ),
    );
    let comp_refusal = accept_operator_escalation(
        &deps,
        comp_params,
        build_operator_escalation_acceptance_payload(
            OperatorEscalationAcceptancePayloadOverrides {
                incident_alert_form: Some(
                    OperatorEscalationAlertFormDescriptor::HostProcessCompensationAlert,
                ),
                upstream_descriptors: Some(Some(build_escalation_upstream_descriptor_bindings(
                    EscalationUpstreamDescriptorBindingsOverrides {
                        key_scope_kind: Some(Some(IdempotencyScopeKind::SagaCompensation)),
                        durable_job_state: Some(Some(
                            EscalatedDurableJobState::LapsedInFlightUnresolvable,
                        )),
                        ..EscalationUpstreamDescriptorBindingsOverrides::default()
                    },
                ))),
            },
        ),
    );

    // Assert
    assert_eq!(
        lease_refusal,
        Err(
            OperatorEscalationCompositionRefusal::IncompatibleDurableJobState {
                incident_kind: OperatorEscalationIncidentKind::UnresolvableLease,
                durable_job_state: EscalatedDurableJobState::CompensationHalted,
            }
        )
    );
    assert_eq!(
        comp_refusal,
        Err(
            OperatorEscalationCompositionRefusal::IncompatibleDurableJobState {
                incident_kind: OperatorEscalationIncidentKind::CompensationFailure,
                durable_job_state: EscalatedDurableJobState::LapsedInFlightUnresolvable,
            }
        )
    );
} // accept_operator_escalation_refuses_incompatible_upstream_durable_job_states

/// Covers: XA-04@v2, RO-05, BRANCH-ACCEPT-MEMORY-ONLY-CUSTODY-SECRET-REFUSED
/// Contract: accept_operator_escalation refuses every SecretCustodyClass::MemoryOnly secret form descriptor in upstream custody bindings.
/// Arrange: DecryptedCredential, PieceGroupKey, and VerificationSecret descriptors paired with valid acceptance params.
/// Act: invoke accept_operator_escalation for each memory-only descriptor.
/// Assert: each call returns Err(MemoryOnlyCustodySecretForbidden { material_kind }).
#[test]
fn accept_operator_escalation_refuses_memory_only_custodied_secret_descriptors() {
    // Arrange
    let deps = build_operator_escalation_acceptance_deps(OperatorEscalationAcceptanceDepsOverrides);
    let params = build_operator_escalation_acceptance_params(
        OperatorEscalationAcceptanceParamsOverrides::default(),
    );
    let cases = [
        (
            SecretFormDescriptor::DecryptedCredential {
                declared_byte_length: 64,
            },
            SecretMaterialKind::DecryptedCredential,
        ),
        (
            SecretFormDescriptor::PieceGroupKey {
                declared_byte_length: 32,
            },
            SecretMaterialKind::PieceGroupKey,
        ),
        (
            SecretFormDescriptor::VerificationSecret {
                declared_byte_length: 32,
            },
            SecretMaterialKind::VerificationSecret,
        ),
    ];

    // Act & Assert
    for (secret_form, material_kind) in cases {
        let payload = build_operator_escalation_acceptance_payload(
            OperatorEscalationAcceptancePayloadOverrides {
                upstream_descriptors: Some(Some(build_escalation_upstream_descriptor_bindings(
                    EscalationUpstreamDescriptorBindingsOverrides {
                        custodied_secret_form: Some(Some(secret_form)),
                        ..EscalationUpstreamDescriptorBindingsOverrides::default()
                    },
                ))),
                ..OperatorEscalationAcceptancePayloadOverrides::default()
            },
        );
        assert_eq!(
            accept_operator_escalation(&deps, params.clone(), payload),
            Err(
                OperatorEscalationCompositionRefusal::MemoryOnlyCustodySecretForbidden {
                    material_kind,
                }
            )
        );
    }
} // accept_operator_escalation_refuses_memory_only_custodied_secret_descriptors

/// Covers: XA-04@v2, RO-05, BRANCH-ACCEPT-CUSTODIED-SECRET-LENGTH-OUT-OF-BOUNDS
/// Contract: accept_operator_escalation refuses CustodyProtected secret descriptors outside MIN_SECRET_BYTE_LENGTH..=MAX_SECRET_BYTE_LENGTH while admitting exact boundary widths.
/// Arrange: WrappingKey descriptors at 0, MAX_SECRET_BYTE_LENGTH + 1, MIN_SECRET_BYTE_LENGTH, and MAX_SECRET_BYTE_LENGTH.
/// Act: invoke accept_operator_escalation across out-of-bounds and exact-boundary widths.
/// Assert: 0 and MAX + 1 return Err(CustodiedSecretLengthOutOfBounds) while MIN and MAX succeed.
#[test]
fn accept_operator_escalation_refuses_out_of_bounds_custodied_secret_byte_lengths() {
    // Arrange
    let deps = build_operator_escalation_acceptance_deps(OperatorEscalationAcceptanceDepsOverrides);
    let params = build_operator_escalation_acceptance_params(
        OperatorEscalationAcceptanceParamsOverrides::default(),
    );

    // Act & Assert
    for invalid_len in [0_usize, MAX_SECRET_BYTE_LENGTH + 1] {
        let payload = build_operator_escalation_acceptance_payload(
            OperatorEscalationAcceptancePayloadOverrides {
                upstream_descriptors: Some(Some(build_escalation_upstream_descriptor_bindings(
                    EscalationUpstreamDescriptorBindingsOverrides {
                        custodied_secret_form: Some(Some(SecretFormDescriptor::WrappingKey {
                            declared_byte_length: invalid_len,
                        })),
                        ..EscalationUpstreamDescriptorBindingsOverrides::default()
                    },
                ))),
                ..OperatorEscalationAcceptancePayloadOverrides::default()
            },
        );
        assert_eq!(
            accept_operator_escalation(&deps, params.clone(), payload),
            Err(
                OperatorEscalationCompositionRefusal::CustodiedSecretLengthOutOfBounds {
                    declared_byte_length: invalid_len,
                    min_bytes: MIN_SECRET_BYTE_LENGTH,
                    max_bytes: MAX_SECRET_BYTE_LENGTH,
                }
            )
        );
    }
    for valid_len in [MIN_SECRET_BYTE_LENGTH, MAX_SECRET_BYTE_LENGTH] {
        let payload = build_operator_escalation_acceptance_payload(
            OperatorEscalationAcceptancePayloadOverrides {
                upstream_descriptors: Some(Some(build_escalation_upstream_descriptor_bindings(
                    EscalationUpstreamDescriptorBindingsOverrides {
                        custodied_secret_form: Some(Some(SecretFormDescriptor::WrappingKey {
                            declared_byte_length: valid_len,
                        })),
                        ..EscalationUpstreamDescriptorBindingsOverrides::default()
                    },
                ))),
                ..OperatorEscalationAcceptancePayloadOverrides::default()
            },
        );
        assert!(accept_operator_escalation(&deps, params.clone(), payload).is_ok());
    }
} // accept_operator_escalation_refuses_out_of_bounds_custodied_secret_byte_lengths

/// Covers: XA-04@v2, RO-05, BRANCH-ACCEPT-MEMORY-ONLY-SINGLE-USE-CUSTODY-REFUSED
/// Contract: accept_operator_escalation refuses single-use descriptors backed by MemoryOnly secrets while admitting CustodyProtected and PublicUnscoped forms.
/// Arrange: AssetScoped DecryptedCredential and Unscoped PieceGroupKey versus EntitlementScoped WrappingKey and PublicUnscoped ClaimVoucher.
/// Act: invoke accept_operator_escalation across all four single-use descriptors.
/// Assert: MemoryOnly-backed forms return Err(MemoryOnlySingleUseCustodyForbidden) while CustodyProtected and PublicUnscoped forms succeed.
#[test]
fn accept_operator_escalation_refuses_memory_only_single_use_descriptors_while_admitting_protected_and_public()
 {
    // Arrange
    let deps = build_operator_escalation_acceptance_deps(OperatorEscalationAcceptanceDepsOverrides);
    let params = build_operator_escalation_acceptance_params(
        OperatorEscalationAcceptanceParamsOverrides::default(),
    );
    let refused_forms = [
        SingleUseFormDescriptor::AssetScoped {
            secret_form: SecretFormDescriptor::DecryptedCredential {
                declared_byte_length: 64,
            },
        },
        SingleUseFormDescriptor::Unscoped {
            secret_form: SecretFormDescriptor::PieceGroupKey {
                declared_byte_length: 32,
            },
        },
    ];
    let admitted_forms = [
        SingleUseFormDescriptor::EntitlementScoped {
            secret_form: SecretFormDescriptor::WrappingKey {
                declared_byte_length: 32,
            },
        },
        SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
            declared_byte_length: 256,
        },
    ];

    // Act & Assert
    for single_use_form in refused_forms {
        let payload = build_operator_escalation_acceptance_payload(
            OperatorEscalationAcceptancePayloadOverrides {
                upstream_descriptors: Some(Some(build_escalation_upstream_descriptor_bindings(
                    EscalationUpstreamDescriptorBindingsOverrides {
                        custodied_single_use_form: Some(Some(single_use_form)),
                        ..EscalationUpstreamDescriptorBindingsOverrides::default()
                    },
                ))),
                ..OperatorEscalationAcceptancePayloadOverrides::default()
            },
        );
        assert_eq!(
            accept_operator_escalation(&deps, params.clone(), payload),
            Err(
                OperatorEscalationCompositionRefusal::MemoryOnlySingleUseCustodyForbidden {
                    single_use_form,
                }
            )
        );
    }
    for single_use_form in admitted_forms {
        let payload = build_operator_escalation_acceptance_payload(
            OperatorEscalationAcceptancePayloadOverrides {
                upstream_descriptors: Some(Some(build_escalation_upstream_descriptor_bindings(
                    EscalationUpstreamDescriptorBindingsOverrides {
                        custodied_single_use_form: Some(Some(single_use_form)),
                        ..EscalationUpstreamDescriptorBindingsOverrides::default()
                    },
                ))),
                ..OperatorEscalationAcceptancePayloadOverrides::default()
            },
        );
        assert!(accept_operator_escalation(&deps, params.clone(), payload).is_ok());
    }
} // accept_operator_escalation_refuses_memory_only_single_use_descriptors_while_admitting_protected_and_public

/// Covers: XA-04@v2, RO-05, BRANCH-ACCEPT-CUSTODIED-SINGLE-USE-LENGTH-OUT-OF-BOUNDS
/// Contract: accept_operator_escalation refuses CustodyProtected and PublicUnscoped single-use descriptors outside MIN_SINGLE_USE_BYTE_LENGTH..=MAX_SINGLE_USE_BYTE_LENGTH.
/// Arrange: zero-width PublicUnscoped and oversized Unscoped WrappingKey single-use descriptors versus exact MIN and MAX boundary descriptors.
/// Act: invoke accept_operator_escalation on out-of-bounds and boundary descriptors.
/// Assert: out-of-bounds descriptors return Err(CustodiedSingleUseLengthOutOfBounds) while MIN and MAX succeed.
#[test]
fn accept_operator_escalation_refuses_out_of_bounds_custodied_single_use_byte_lengths() {
    // Arrange
    let deps = build_operator_escalation_acceptance_deps(OperatorEscalationAcceptanceDepsOverrides);
    let params = build_operator_escalation_acceptance_params(
        OperatorEscalationAcceptanceParamsOverrides::default(),
    );
    let invalid_cases = [
        (
            SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                declared_byte_length: 0,
            },
            0_usize,
        ),
        (
            SingleUseFormDescriptor::Unscoped {
                secret_form: SecretFormDescriptor::WrappingKey {
                    declared_byte_length: MAX_SINGLE_USE_BYTE_LENGTH + 1,
                },
            },
            MAX_SINGLE_USE_BYTE_LENGTH + 1,
        ),
    ];

    // Act & Assert
    for (single_use_form, declared_byte_length) in invalid_cases {
        let payload = build_operator_escalation_acceptance_payload(
            OperatorEscalationAcceptancePayloadOverrides {
                upstream_descriptors: Some(Some(build_escalation_upstream_descriptor_bindings(
                    EscalationUpstreamDescriptorBindingsOverrides {
                        custodied_single_use_form: Some(Some(single_use_form)),
                        ..EscalationUpstreamDescriptorBindingsOverrides::default()
                    },
                ))),
                ..OperatorEscalationAcceptancePayloadOverrides::default()
            },
        );
        assert_eq!(
            accept_operator_escalation(&deps, params.clone(), payload),
            Err(
                OperatorEscalationCompositionRefusal::CustodiedSingleUseLengthOutOfBounds {
                    declared_byte_length,
                    min_bytes: MIN_SINGLE_USE_BYTE_LENGTH,
                    max_bytes: MAX_SINGLE_USE_BYTE_LENGTH,
                }
            )
        );
    }
    for valid_len in [MIN_SINGLE_USE_BYTE_LENGTH, MAX_SINGLE_USE_BYTE_LENGTH] {
        let payload = build_operator_escalation_acceptance_payload(
            OperatorEscalationAcceptancePayloadOverrides {
                upstream_descriptors: Some(Some(build_escalation_upstream_descriptor_bindings(
                    EscalationUpstreamDescriptorBindingsOverrides {
                        custodied_single_use_form: Some(Some(
                            SingleUseFormDescriptor::PublicUnscoped {
                                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                                declared_byte_length: valid_len,
                            },
                        )),
                        ..EscalationUpstreamDescriptorBindingsOverrides::default()
                    },
                ))),
                ..OperatorEscalationAcceptancePayloadOverrides::default()
            },
        );
        assert!(accept_operator_escalation(&deps, params.clone(), payload).is_ok());
    }
} // accept_operator_escalation_refuses_out_of_bounds_custodied_single_use_byte_lengths

/// Covers: XA-04@v2, RO-05, BRANCH-ACCEPT-ABSENT-PLAINTEXT-MERKLE-ROOT-REFUSED
/// Contract: accept_operator_escalation refuses MerkleRootForm::PlaintextAbsent while admitting concrete root-bearing MerkleRootForm variants.
/// Arrange: PlaintextAbsent under FieldFrame and EvmAbi versus PlaintextKeyed and ClaimSet counterfactuals.
/// Act: invoke accept_operator_escalation across absent and concrete Merkle root forms.
/// Assert: PlaintextAbsent returns Err(AbsentPlaintextMerkleRootUnsupported { root_form }) while concrete forms succeed.
#[test]
fn accept_operator_escalation_refuses_absent_plaintext_merkle_root_forms() {
    // Arrange
    let deps = build_operator_escalation_acceptance_deps(OperatorEscalationAcceptanceDepsOverrides);
    let params = build_operator_escalation_acceptance_params(
        OperatorEscalationAcceptanceParamsOverrides::default(),
    );

    // Act & Assert
    for codec_kind in MerkleCodecKind::ALL {
        let root_form = MerkleRootForm::PlaintextAbsent { codec_kind };
        let payload = build_operator_escalation_acceptance_payload(
            OperatorEscalationAcceptancePayloadOverrides {
                upstream_descriptors: Some(Some(build_escalation_upstream_descriptor_bindings(
                    EscalationUpstreamDescriptorBindingsOverrides {
                        content_commitment_root_form: Some(Some(root_form)),
                        ..EscalationUpstreamDescriptorBindingsOverrides::default()
                    },
                ))),
                ..OperatorEscalationAcceptancePayloadOverrides::default()
            },
        );
        assert_eq!(
            accept_operator_escalation(&deps, params.clone(), payload),
            Err(
                OperatorEscalationCompositionRefusal::AbsentPlaintextMerkleRootUnsupported {
                    root_form,
                }
            )
        );
    }
    for root_form in [
        MerkleRootForm::PlaintextKeyed {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        MerkleRootForm::ClaimSet {
            codec_kind: MerkleCodecKind::EvmAbi,
        },
    ] {
        let payload = build_operator_escalation_acceptance_payload(
            OperatorEscalationAcceptancePayloadOverrides {
                upstream_descriptors: Some(Some(build_escalation_upstream_descriptor_bindings(
                    EscalationUpstreamDescriptorBindingsOverrides {
                        content_commitment_root_form: Some(Some(root_form)),
                        ..EscalationUpstreamDescriptorBindingsOverrides::default()
                    },
                ))),
                ..OperatorEscalationAcceptancePayloadOverrides::default()
            },
        );
        assert!(accept_operator_escalation(&deps, params.clone(), payload).is_ok());
    }
} // accept_operator_escalation_refuses_absent_plaintext_merkle_root_forms
