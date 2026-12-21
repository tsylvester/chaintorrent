//! Unit tests for cross-slot input descriptor alignment and full/active-slot composition acceptance in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key,
};
use package_host_port::declaration::PackageNamespaceIdentifier;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::key_commitment::{SignatureSchemeId, TlsProfileDescriptorFormDescriptor};
use protocol_products::merkle_commitment::{CommitmentSchemeId, PlaintextRootDisclosureMode};

use crate::declaration::{
    EscrowAuthorityPosture, EscrowProvenanceFormDescriptor, IngestAttestationSchemePolicy,
    IngestCallBudgetConstructorParamsOverrides, IngestCrashRepetition, IngestEffectPosture,
    IngestIdentifier, IngestInputFormBundleOverrides, IngestInputSlot, IngestOperationKind,
    IngestOutputFormBundleOverrides, IngestOutputSlot, IngestStagePlanParamsOverrides,
    ReleaseAttestationFormDescriptor, TarballMutabilityPosture, UpstreamTarballFormDescriptor,
    UpstreamTarballSizeCeilingConstructorParamsOverrides, build_ingest_call_budget,
    build_ingest_input_form_bundle, build_ingest_output_form_bundle,
    build_ingest_stage_plan_params, build_upstream_tarball_size_ceiling,
};

use super::{
    IngestAcceptanceDepsOverrides, IngestAcceptanceInputForms, IngestAcceptanceParamsOverrides,
    IngestAcceptancePayloadOverrides, IngestAcceptedCompositionOverrides, IngestCompositionRefusal,
    IngestReceivedSlotForm, admit_ingest_composition, build_ingest_acceptance_deps,
    build_ingest_acceptance_params, build_ingest_acceptance_payload,
    build_ingest_accepted_composition,
};

/// Covers: IC-05, FF-01, PC-02, LC08, S30, BRANCH-INPUT-SLOT-DESCRIPTOR-RELATION-MISMATCH
/// Contract: input-slot descriptors disagreeing with plan_params on tarball_ceiling, call_budget, tls_profile_form, scheme_policy, or commitment_scheme are refused with the exact slot-attributed refusal variant.
/// Arrange: valid input-side arm descriptors with targeted single-field mismatches on TarballFetchRequest, AttestationVerificationQuery, and EscrowProvenanceBindingInput across FullBundle and ActiveSlot.
/// Act: invoke admit_ingest_composition on each mismatched descriptor.
/// Assert: each invocation returns the exact InputSlotTarballCeilingMismatch, InputSlotCallBudgetMismatch, InvalidUpstreamTlsProfileForm, CrossSlotSchemePolicyMismatch, or NonCtMerkle512PlaintextScheme { slot: Some(..), .. } refusal.
#[test]
fn input_slot_descriptor_field_mismatches_are_refused() {
    // Arrange
    let deps = build_ingest_acceptance_deps(IngestAcceptanceDepsOverrides::default());
    let params = build_ingest_acceptance_params(IngestAcceptanceParamsOverrides::default());
    let plan = params.plan_params;

    let other_ceiling =
        build_upstream_tarball_size_ceiling(UpstreamTarballSizeCeilingConstructorParamsOverrides {
            max_bytes: Some(2_048),
        });
    let other_budget = build_ingest_call_budget(IngestCallBudgetConstructorParamsOverrides {
        deadline_millis: Some(9_999),
        max_attempts: Some(2),
        base_backoff_millis: Some(150),
    });

    // Act
    let res_ceiling = admit_ingest_composition(
        &deps,
        params.clone(),
        build_ingest_acceptance_payload(IngestAcceptancePayloadOverrides {
            input_forms: Some(IngestAcceptanceInputForms::FullBundle(
                build_ingest_input_form_bundle(IngestInputFormBundleOverrides {
                    tarball_fetch: Some(UpstreamTarballFormDescriptor::FetchRequest {
                        source_id: plan.source_id,
                        namespace: plan.namespace,
                        tarball_ceiling: other_ceiling,
                        call_budget: plan.call_budget,
                        mutability_posture: plan.mutability_posture,
                        tls_profile_form: plan.tls_profile_form,
                    }),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        }),
    );
    let res_budget = admit_ingest_composition(
        &deps,
        params.clone(),
        build_ingest_acceptance_payload(IngestAcceptancePayloadOverrides {
            input_forms: Some(IngestAcceptanceInputForms::ActiveSlot(
                IngestReceivedSlotForm::TarballFetch(UpstreamTarballFormDescriptor::FetchRequest {
                    source_id: plan.source_id,
                    namespace: plan.namespace,
                    tarball_ceiling: plan.tarball_ceiling,
                    call_budget: other_budget,
                    mutability_posture: plan.mutability_posture,
                    tls_profile_form: plan.tls_profile_form,
                }),
            )),
            ..Default::default()
        }),
    );
    let res_tls = admit_ingest_composition(
        &deps,
        params.clone(),
        build_ingest_acceptance_payload(IngestAcceptancePayloadOverrides {
            input_forms: Some(IngestAcceptanceInputForms::FullBundle(
                build_ingest_input_form_bundle(IngestInputFormBundleOverrides {
                    tarball_fetch: Some(UpstreamTarballFormDescriptor::FetchRequest {
                        source_id: plan.source_id,
                        namespace: plan.namespace,
                        tarball_ceiling: plan.tarball_ceiling,
                        call_budget: plan.call_budget,
                        mutability_posture: plan.mutability_posture,
                        tls_profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
                    }),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        }),
    );
    let res_attest_policy = admit_ingest_composition(
        &deps,
        params.clone(),
        build_ingest_acceptance_payload(IngestAcceptancePayloadOverrides {
            input_forms: Some(IngestAcceptanceInputForms::FullBundle(
                build_ingest_input_form_bundle(IngestInputFormBundleOverrides {
                    attestation_query: Some(ReleaseAttestationFormDescriptor::VerificationQuery {
                        source_id: plan.source_id,
                        namespace: plan.namespace,
                        scheme_policy: IngestAttestationSchemePolicy::EcdsaP256OrP384,
                        commitment_scheme: plan.commitment_scheme,
                    }),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        }),
    );
    let res_attest_scheme = admit_ingest_composition(
        &deps,
        params.clone(),
        build_ingest_acceptance_payload(IngestAcceptancePayloadOverrides {
            input_forms: Some(IngestAcceptanceInputForms::FullBundle(
                build_ingest_input_form_bundle(IngestInputFormBundleOverrides {
                    attestation_query: Some(ReleaseAttestationFormDescriptor::VerificationQuery {
                        source_id: plan.source_id,
                        namespace: plan.namespace,
                        scheme_policy: plan.scheme_policy,
                        commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
                    }),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        }),
    );
    let res_escrow_policy = admit_ingest_composition(
        &deps,
        params.clone(),
        build_ingest_acceptance_payload(IngestAcceptancePayloadOverrides {
            input_forms: Some(IngestAcceptanceInputForms::FullBundle(
                build_ingest_input_form_bundle(IngestInputFormBundleOverrides {
                    escrow_binding: Some(EscrowProvenanceFormDescriptor::BindingInput {
                        source_id: plan.source_id,
                        namespace: plan.namespace,
                        scheme_policy: IngestAttestationSchemePolicy::EcdsaP256OrP384,
                        commitment_scheme: plan.commitment_scheme,
                        deployment_id_form: plan.deployment_id_form,
                        parameter_set_form: plan.parameter_set_form,
                        authority_posture: plan.authority_posture,
                    }),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        }),
    );
    let res_escrow_scheme = admit_ingest_composition(
        &deps,
        params,
        build_ingest_acceptance_payload(IngestAcceptancePayloadOverrides {
            input_forms: Some(IngestAcceptanceInputForms::FullBundle(
                build_ingest_input_form_bundle(IngestInputFormBundleOverrides {
                    escrow_binding: Some(EscrowProvenanceFormDescriptor::BindingInput {
                        source_id: plan.source_id,
                        namespace: plan.namespace,
                        scheme_policy: plan.scheme_policy,
                        commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
                        deployment_id_form: plan.deployment_id_form,
                        parameter_set_form: plan.parameter_set_form,
                        authority_posture: plan.authority_posture,
                    }),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        }),
    );

    // Assert
    assert_eq!(
        res_ceiling,
        Err(IngestCompositionRefusal::InputSlotTarballCeilingMismatch {
            plan_ceiling: plan.tarball_ceiling,
            slot_ceiling: other_ceiling,
        })
    );
    assert_eq!(
        res_budget,
        Err(IngestCompositionRefusal::InputSlotCallBudgetMismatch {
            plan_budget: plan.call_budget,
            slot_budget: other_budget,
        })
    );
    assert_eq!(
        res_tls,
        Err(IngestCompositionRefusal::InvalidUpstreamTlsProfileForm {
            actual_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
        })
    );
    assert_eq!(
        res_attest_policy,
        Err(IngestCompositionRefusal::CrossSlotSchemePolicyMismatch {
            slot: IngestInputSlot::AttestationVerificationQuery,
            plan_policy: plan.scheme_policy,
            slot_policy: IngestAttestationSchemePolicy::EcdsaP256OrP384,
        })
    );
    assert_eq!(
        res_attest_scheme,
        Err(IngestCompositionRefusal::NonCtMerkle512PlaintextScheme {
            slot: Some(IngestInputSlot::AttestationVerificationQuery),
            actual_scheme: CommitmentSchemeId::Blake3Bao1k,
        })
    );
    assert_eq!(
        res_escrow_policy,
        Err(IngestCompositionRefusal::CrossSlotSchemePolicyMismatch {
            slot: IngestInputSlot::EscrowProvenanceBindingInput,
            plan_policy: plan.scheme_policy,
            slot_policy: IngestAttestationSchemePolicy::EcdsaP256OrP384,
        })
    );
    assert_eq!(
        res_escrow_scheme,
        Err(IngestCompositionRefusal::NonCtMerkle512PlaintextScheme {
            slot: Some(IngestInputSlot::EscrowProvenanceBindingInput),
            actual_scheme: CommitmentSchemeId::Blake3Bao1k,
        })
    );
} // input_slot_descriptor_field_mismatches_are_refused

/// Covers: IC-05, FF-01, PC-02, LC08, S30, BRANCH-ACCEPT-COMPOSITION-AND-COMPUTE-OUTPUT-FORMS
/// Contract: valid FullBundle and ActiveSlot compositions across all three operations, both attestation policies, and None/StageExecution/InnerFamilyCall keys produce exact IngestAcceptedComposition output forms and metadata.
/// Arrange: valid EcdsaP256OrP384 VerifyReleaseAttestation (ActiveSlot + StageExecution), EcdsaP256OrP384 BindEscrowProvenance (FullBundle + InnerFamilyCall), and EcdsaP256Only FetchUpstreamTarball (ActiveSlot + None) configurations.
/// Act: invoke admit_ingest_composition for each valid configuration.
/// Assert: each invocation returns Ok(IngestAcceptedComposition) carrying exact active slots, admitted_signature_schemes, completed accepted_input_forms, projected output_forms, postures, and narrowed ExecutionStageIdempotencyKey.
#[test]
fn valid_compositions_admit_full_bundle_and_active_slot_and_project_output_forms() {
    // Arrange
    let deps = build_ingest_acceptance_deps(IngestAcceptanceDepsOverrides::default());
    let pq_attest_query = ReleaseAttestationFormDescriptor::VerificationQuery {
        source_id: IngestIdentifier::Npm,
        namespace: PackageNamespaceIdentifier::Npm,
        scheme_policy: IngestAttestationSchemePolicy::EcdsaP256OrP384,
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
    };
    let pq_escrow_binding = EscrowProvenanceFormDescriptor::BindingInput {
        source_id: IngestIdentifier::Npm,
        namespace: PackageNamespaceIdentifier::Npm,
        scheme_policy: IngestAttestationSchemePolicy::EcdsaP256OrP384,
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        parameter_set_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        authority_posture: EscrowAuthorityPosture::ZeroMaintainerCommitmentNoPublisherGrant,
    };
    let pq_full_bundle = build_ingest_input_form_bundle(IngestInputFormBundleOverrides {
        attestation_query: Some(pq_attest_query),
        escrow_binding: Some(pq_escrow_binding),
        ..Default::default()
    });
    let pq_output_forms = build_ingest_output_form_bundle(IngestOutputFormBundleOverrides {
        validated_attestation: Some(ReleaseAttestationFormDescriptor::ValidatedAttestation {
            source_id: IngestIdentifier::Npm,
            namespace: PackageNamespaceIdentifier::Npm,
            scheme_policy: IngestAttestationSchemePolicy::EcdsaP256OrP384,
            commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        }),
        escrow_record: Some(EscrowProvenanceFormDescriptor::EscrowRecord {
            source_id: IngestIdentifier::Npm,
            namespace: PackageNamespaceIdentifier::Npm,
            scheme_policy: IngestAttestationSchemePolicy::EcdsaP256OrP384,
            commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            parameter_set_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
            authority_posture: EscrowAuthorityPosture::ZeroMaintainerCommitmentNoPublisherGrant,
        }),
        ..Default::default()
    });

    let stage_exec_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
            ..Default::default()
        },
    );
    let attest_params = build_ingest_acceptance_params(IngestAcceptanceParamsOverrides {
        plan_params: Some(build_ingest_stage_plan_params(
            IngestStagePlanParamsOverrides {
                operation_kind: Some(IngestOperationKind::VerifyReleaseAttestation),
                scheme_policy: Some(IngestAttestationSchemePolicy::EcdsaP256OrP384),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let attest_payload = build_ingest_acceptance_payload(IngestAcceptancePayloadOverrides {
        input_forms: Some(IngestAcceptanceInputForms::ActiveSlot(
            IngestReceivedSlotForm::AttestationQuery(pq_attest_query),
        )),
        execution_key: Some(Some(stage_exec_key.into_stage_idempotency_key())),
        required_attestation_schemes: Some(BTreeSet::from([
            SignatureSchemeId::EcdsaP256,
            SignatureSchemeId::EcdsaP384,
        ])),
        ..Default::default()
    });

    let inner_exec_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::InnerFamilyCall),
            ..Default::default()
        },
    );
    let escrow_params = build_ingest_acceptance_params(IngestAcceptanceParamsOverrides {
        plan_params: Some(build_ingest_stage_plan_params(
            IngestStagePlanParamsOverrides {
                operation_kind: Some(IngestOperationKind::BindEscrowProvenance),
                scheme_policy: Some(IngestAttestationSchemePolicy::EcdsaP256OrP384),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let escrow_payload = build_ingest_acceptance_payload(IngestAcceptancePayloadOverrides {
        input_forms: Some(IngestAcceptanceInputForms::FullBundle(pq_full_bundle)),
        execution_key: Some(Some(inner_exec_key.into_stage_idempotency_key())),
        required_attestation_schemes: Some(BTreeSet::from([
            SignatureSchemeId::EcdsaP256,
            SignatureSchemeId::EcdsaP384,
        ])),
        ..Default::default()
    });

    let fetch_params = build_ingest_acceptance_params(IngestAcceptanceParamsOverrides::default());
    let fetch_bundle = build_ingest_input_form_bundle(IngestInputFormBundleOverrides::default());
    let fetch_active_payload = build_ingest_acceptance_payload(IngestAcceptancePayloadOverrides {
        input_forms: Some(IngestAcceptanceInputForms::ActiveSlot(
            IngestReceivedSlotForm::TarballFetch(fetch_bundle.tarball_fetch),
        )),
        ..Default::default()
    });

    // Act
    let attest_result = admit_ingest_composition(&deps, attest_params, attest_payload);
    let escrow_result = admit_ingest_composition(&deps, escrow_params, escrow_payload);
    let fetch_active_result = admit_ingest_composition(&deps, fetch_params, fetch_active_payload);

    // Assert
    let expected_attest_comp =
        build_ingest_accepted_composition(IngestAcceptedCompositionOverrides {
            operation_kind: Some(IngestOperationKind::VerifyReleaseAttestation),
            active_input_slot: Some(IngestInputSlot::AttestationVerificationQuery),
            active_output_slot: Some(IngestOutputSlot::ValidatedReleaseAttestation),
            scheme_policy: Some(IngestAttestationSchemePolicy::EcdsaP256OrP384),
            admitted_signature_schemes: Some(BTreeSet::from([
                SignatureSchemeId::EcdsaP256,
                SignatureSchemeId::EcdsaP384,
            ])),
            mutability_posture: Some(TarballMutabilityPosture::ImmutableBytesRequired),
            plaintext_disclosure_mode: Some(PlaintextRootDisclosureMode::Public),
            authority_posture: Some(
                EscrowAuthorityPosture::ZeroMaintainerCommitmentNoPublisherGrant,
            ),
            accepted_input_forms: Some(pq_full_bundle),
            output_forms: Some(pq_output_forms),
            effect_posture: Some(IngestEffectPosture::ReadOnlyNonIrreversible),
            crash_repetition: Some(IngestCrashRepetition::SafeReadOnlyRepeatable),
            admitted_execution_key: Some(Some(stage_exec_key)),
            ..Default::default()
        });
    let expected_escrow_comp =
        build_ingest_accepted_composition(IngestAcceptedCompositionOverrides {
            operation_kind: Some(IngestOperationKind::BindEscrowProvenance),
            active_input_slot: Some(IngestInputSlot::EscrowProvenanceBindingInput),
            active_output_slot: Some(IngestOutputSlot::EscrowProvenanceRecord),
            scheme_policy: Some(IngestAttestationSchemePolicy::EcdsaP256OrP384),
            admitted_signature_schemes: Some(BTreeSet::from([
                SignatureSchemeId::EcdsaP256,
                SignatureSchemeId::EcdsaP384,
            ])),
            accepted_input_forms: Some(pq_full_bundle),
            output_forms: Some(pq_output_forms),
            admitted_execution_key: Some(Some(inner_exec_key)),
            ..Default::default()
        });
    let expected_fetch_comp =
        build_ingest_accepted_composition(IngestAcceptedCompositionOverrides::default());

    assert_eq!(attest_result, Ok(expected_attest_comp));
    assert_eq!(escrow_result, Ok(expected_escrow_comp));
    assert_eq!(fetch_active_result, Ok(expected_fetch_comp));
} // valid_compositions_admit_full_bundle_and_active_slot_and_project_output_forms
