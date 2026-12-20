//! Unit tests for closed policy/ordering spellings, canonical `Ord` / `BTreeSet` ordering, and composition-refusal `Display` and `Error::source`.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::{
    MAX_SECRET_BYTE_LENGTH, MIN_SECRET_BYTE_LENGTH, SecretFormDescriptor, SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::{
    MAX_SINGLE_USE_BYTE_LENGTH, MIN_SINGLE_USE_BYTE_LENGTH, SingleUseFormDescriptor,
};
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};
use protocol_products::merkle_commitment::{MerkleCodecKind, MerkleRootForm};

use crate::declaration::{
    EscalatedDurableJobState, EscalationProtocolProfile, OperatorEscalationAlertFormDescriptor,
    OperatorEscalationFinalityMode, OperatorEscalationIdentifier, OperatorEscalationIncidentKind,
    OperatorEscalationInputSlot,
};

use super::{
    EscalationFinalityOrderContext, EscalationStageRepetitionPolicy,
    EscalationUpstreamDescriptorBindingsOverrides, OperatorEscalationAcceptanceDepsOverrides,
    OperatorEscalationAcceptanceParamsOverrides, OperatorEscalationAcceptancePayloadOverrides,
    OperatorEscalationAcceptedFormsOverrides, OperatorEscalationCompositionRefusal,
    build_escalation_upstream_descriptor_bindings, build_operator_escalation_acceptance_deps,
    build_operator_escalation_acceptance_params, build_operator_escalation_acceptance_payload,
    build_operator_escalation_accepted_forms,
};

/// Covers: XA-04@v2, RO-05, BRANCH-POLICY-ENUM-SPELLING
/// Contract: EscalationStageRepetitionPolicy::name and EscalationFinalityOrderContext::name map every closed variant to its distinct canonical lowercase snake-case spelling.
/// Arrange: EscalationStageRepetitionPolicy::ALL and EscalationFinalityOrderContext::ALL.
/// Act: project spellings across both ALL arrays via name().
/// Assert: repetition policy spellings equal ["key_deduplicated_only", "crash_repetition_admitted"] and finality order spellings equal ["strictly_downstream", "concurrent_or_later_refusal_present"].
#[test]
fn policy_and_order_context_enums_expose_distinct_canonical_spellings() {
    // Arrange
    let repetition_all = EscalationStageRepetitionPolicy::ALL;
    let ordering_all = EscalationFinalityOrderContext::ALL;

    // Act
    let repetition_names = repetition_all.map(EscalationStageRepetitionPolicy::name);
    let ordering_names = ordering_all.map(EscalationFinalityOrderContext::name);

    // Assert
    assert_eq!(
        repetition_names,
        ["key_deduplicated_only", "crash_repetition_admitted"]
    );
    assert_eq!(
        ordering_names,
        ["strictly_downstream", "concurrent_or_later_refusal_present"]
    );
} // policy_and_order_context_enums_expose_distinct_canonical_spellings

/// Covers: XA-04@v2, RO-05, BRANCH-CLOSED-SET-ORDER
/// Contract: derived Ord across EscalationStageRepetitionPolicy, EscalationFinalityOrderContext, OperatorEscalationAcceptanceDeps, OperatorEscalationAcceptanceParams, EscalationUpstreamDescriptorBindings, OperatorEscalationAcceptancePayload, and OperatorEscalationAcceptedForms orders strictly in variant and field declaration order and reproduces canonical order in BTreeSet.
/// Arrange: ALL arrays for both closed enums plus field-varying built instances of Deps, Params, UpstreamDescriptorBindings, Payload, and AcceptedForms.
/// Act: compare adjacent pairs under Ord and collect reversed slices into BTreeSet.
/// Assert: every ALL slice is strictly ascending, BTreeSet reproduces ALL, unit Deps deduplicate, and field-varying structs order deterministically by declared fields.
#[test]
fn closed_sets_and_acceptance_records_order_strictly_ascending_under_ord_and_btree_set() {
    // Arrange
    let deps_a =
        build_operator_escalation_acceptance_deps(OperatorEscalationAcceptanceDepsOverrides);
    let deps_b =
        build_operator_escalation_acceptance_deps(OperatorEscalationAcceptanceDepsOverrides);
    let params_low =
        build_operator_escalation_acceptance_params(OperatorEscalationAcceptanceParamsOverrides {
            repetition_policy: Some(EscalationStageRepetitionPolicy::KeyDeduplicatedOnly),
            ..OperatorEscalationAcceptanceParamsOverrides::default()
        });
    let params_high =
        build_operator_escalation_acceptance_params(OperatorEscalationAcceptanceParamsOverrides {
            repetition_policy: Some(EscalationStageRepetitionPolicy::CrashRepetitionAdmitted),
            ..OperatorEscalationAcceptanceParamsOverrides::default()
        });
    let bindings_low = build_escalation_upstream_descriptor_bindings(
        EscalationUpstreamDescriptorBindingsOverrides {
            key_scope_kind: Some(Some(IdempotencyScopeKind::SagaRun)),
            ..EscalationUpstreamDescriptorBindingsOverrides::default()
        },
    );
    let bindings_high = build_escalation_upstream_descriptor_bindings(
        EscalationUpstreamDescriptorBindingsOverrides {
            key_scope_kind: Some(Some(IdempotencyScopeKind::StageExecution)),
            ..EscalationUpstreamDescriptorBindingsOverrides::default()
        },
    );
    let payload_low = build_operator_escalation_acceptance_payload(
        OperatorEscalationAcceptancePayloadOverrides {
            incident_alert_form: Some(
                OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
            ),
            upstream_descriptors: Some(None),
        },
    );
    let payload_high = build_operator_escalation_acceptance_payload(
        OperatorEscalationAcceptancePayloadOverrides {
            incident_alert_form: Some(
                OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease,
            ),
            upstream_descriptors: Some(None),
        },
    );
    let forms_low =
        build_operator_escalation_accepted_forms(OperatorEscalationAcceptedFormsOverrides {
            accepted_alert_form: Some(
                OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
            ),
            ..OperatorEscalationAcceptedFormsOverrides::default()
        });
    let forms_high =
        build_operator_escalation_accepted_forms(OperatorEscalationAcceptedFormsOverrides {
            accepted_alert_form: Some(
                OperatorEscalationAlertFormDescriptor::ChainPqProtocolCompensationAlert,
            ),
            ..OperatorEscalationAcceptedFormsOverrides::default()
        });

    // Act
    let rep_set: BTreeSet<_> = EscalationStageRepetitionPolicy::ALL
        .into_iter()
        .rev()
        .collect();
    let ord_set: BTreeSet<_> = EscalationFinalityOrderContext::ALL
        .into_iter()
        .rev()
        .collect();
    let deps_set: BTreeSet<_> = [deps_a, deps_b].into_iter().collect();
    let params_set: BTreeSet<_> = [params_high.clone(), params_low.clone()]
        .into_iter()
        .collect();
    let bindings_set: BTreeSet<_> = [bindings_high, bindings_low].into_iter().collect();
    let payload_set: BTreeSet<_> = [payload_high, payload_low].into_iter().collect();
    let forms_set: BTreeSet<_> = [forms_high, forms_low].into_iter().collect();

    // Assert
    assert!(EscalationStageRepetitionPolicy::ALL[0] < EscalationStageRepetitionPolicy::ALL[1]);
    assert!(EscalationFinalityOrderContext::ALL[0] < EscalationFinalityOrderContext::ALL[1]);
    assert_eq!(
        rep_set.into_iter().collect::<Vec<_>>(),
        EscalationStageRepetitionPolicy::ALL
    );
    assert_eq!(
        ord_set.into_iter().collect::<Vec<_>>(),
        EscalationFinalityOrderContext::ALL
    );
    assert_eq!(deps_set.len(), 1);
    assert!(params_low < params_high);
    assert_eq!(
        params_set.into_iter().collect::<Vec<_>>(),
        vec![params_low, params_high]
    );
    assert!(bindings_low < bindings_high);
    assert_eq!(
        bindings_set.into_iter().collect::<Vec<_>>(),
        vec![bindings_low, bindings_high]
    );
    assert!(payload_low < payload_high);
    assert_eq!(
        payload_set.into_iter().collect::<Vec<_>>(),
        vec![payload_low, payload_high]
    );
    assert!(forms_low < forms_high);
    assert_eq!(
        forms_set.into_iter().collect::<Vec<_>>(),
        vec![forms_low, forms_high]
    );
} // closed_sets_and_acceptance_records_order_strictly_ascending_under_ord_and_btree_set

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: XA-04@v2, RO-05, BRANCH-COMPOSITION-REFUSAL-DISPLAY-AND-SOURCE
/// Contract: every OperatorEscalationCompositionRefusal variant satisfies Send + Sync + 'static, formats deterministic secret-free messages via closed identifier spellings, SingleUseFormDescriptor Display, MerkleRootForm role/codec accessors, and decimal bounds without Debug formatting, and returns None from Error::source.
/// Arrange: table of all twenty OperatorEscalationCompositionRefusal variants paired with required canonical substrings and forbidden PascalCase Debug tokens.
/// Act: format each refusal via Display and query std::error::Error::source.
/// Assert: every formatted message is non-empty, contains each expected canonical substring, omits Debug tokens, and returns None from source().
#[test]
fn composition_refusals_render_secret_free_non_debug_display_messages_with_no_source_and_send_sync_bounds()
 {
    // Arrange
    assert_send_sync_static::<OperatorEscalationCompositionRefusal>();
    let cases: &[(OperatorEscalationCompositionRefusal, &[&str], &[&str])] = &[
        (
            OperatorEscalationCompositionRefusal::FinalityModeMismatch {
                expected_mode: OperatorEscalationFinalityMode::Compensable,
                declared_mode: OperatorEscalationFinalityMode::Resumable,
            },
            &["compensable", "resumable"],
            &["Compensable", "Resumable"],
        ),
        (
            OperatorEscalationCompositionRefusal::ResumableOrderingViolation,
            &["resumable"],
            &["ResumableOrderingViolation"],
        ),
        (
            OperatorEscalationCompositionRefusal::UnadmittedCrashRepetition {
                identifier: OperatorEscalationIdentifier::Ipc,
            },
            &["operator_escalation_ipc"],
            &["Ipc", "UnadmittedCrashRepetition"],
        ),
        (
            OperatorEscalationCompositionRefusal::PlanFormUnsupportedByMember {
                identifier: OperatorEscalationIdentifier::Ipc,
                expected_form: OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease,
            },
            &[
                "operator_escalation_ipc",
                "alert_evm_protocol_unresolvable_lease",
            ],
            &["EvmProtocolUnresolvableLease"],
        ),
        (
            OperatorEscalationCompositionRefusal::SlotFormUnsupportedByMember {
                slot: OperatorEscalationInputSlot::IncidentAlert,
                identifier: OperatorEscalationIdentifier::Ipc,
                received_form:
                    OperatorEscalationAlertFormDescriptor::ChainPqProtocolCompensationAlert,
            },
            &[
                "incident_alert",
                "operator_escalation_ipc",
                "alert_chain_pq_protocol_compensation_failure",
            ],
            &["IncidentAlert", "ChainPqProtocolCompensationAlert"],
        ),
        (
            OperatorEscalationCompositionRefusal::SlotFormDisagreesWithPlan {
                slot: OperatorEscalationInputSlot::IncidentAlert,
                expected_form: OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
                received_form: OperatorEscalationAlertFormDescriptor::HostProcessCompensationAlert,
            },
            &[
                "incident_alert",
                "alert_host_process_unresolvable_lease",
                "alert_host_process_compensation_failure",
            ],
            &[
                "HostProcessUnresolvableLease",
                "HostProcessCompensationAlert",
            ],
        ),
        (
            OperatorEscalationCompositionRefusal::IncompatibleIdempotencyScope {
                incident_kind: OperatorEscalationIncidentKind::UnresolvableLease,
                scope_kind: IdempotencyScopeKind::SagaCompensation,
            },
            &["unresolvable_lease", "saga_compensation"],
            &["UnresolvableLease", "SagaCompensation"],
        ),
        (
            OperatorEscalationCompositionRefusal::IncompatibleDurableJobState {
                incident_kind: OperatorEscalationIncidentKind::CompensationFailure,
                durable_job_state: EscalatedDurableJobState::LapsedInFlightUnresolvable,
            },
            &["compensation_failure", "lapsed_in_flight_unresolvable"],
            &["CompensationFailure", "LapsedInFlightUnresolvable"],
        ),
        (
            OperatorEscalationCompositionRefusal::MemoryOnlyCustodySecretForbidden {
                material_kind: SecretMaterialKind::DecryptedCredential,
            },
            &["decrypted_credential"],
            &["DecryptedCredential"],
        ),
        (
            OperatorEscalationCompositionRefusal::CustodiedSecretLengthOutOfBounds {
                declared_byte_length: 0,
                min_bytes: MIN_SECRET_BYTE_LENGTH,
                max_bytes: MAX_SECRET_BYTE_LENGTH,
            },
            &["0", "1", "8388608"],
            &["CustodiedSecretLengthOutOfBounds"],
        ),
        (
            OperatorEscalationCompositionRefusal::MemoryOnlySingleUseCustodyForbidden {
                single_use_form: SingleUseFormDescriptor::AssetScoped {
                    secret_form: SecretFormDescriptor::PieceGroupKey {
                        declared_byte_length: 32,
                    },
                },
            },
            &["asset_scope:piece_group_key:memory_only:32B"],
            &["AssetScoped", "PieceGroupKey"],
        ),
        (
            OperatorEscalationCompositionRefusal::CustodiedSingleUseLengthOutOfBounds {
                declared_byte_length: 9_000_000,
                min_bytes: MIN_SINGLE_USE_BYTE_LENGTH,
                max_bytes: MAX_SINGLE_USE_BYTE_LENGTH,
            },
            &["9000000", "1", "8388608"],
            &["CustodiedSingleUseLengthOutOfBounds"],
        ),
        (
            OperatorEscalationCompositionRefusal::AbsentPlaintextMerkleRootUnsupported {
                root_form: MerkleRootForm::PlaintextAbsent {
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
            },
            &["plaintext", "evm_abi"],
            &["PlaintextAbsent", "EvmAbi"],
        ),
        (
            OperatorEscalationCompositionRefusal::ProtocolAnchorForbiddenOnHostProfile {
                alert_form: OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
            },
            &["alert_host_process_unresolvable_lease"],
            &["HostProcessUnresolvableLease"],
        ),
        (
            OperatorEscalationCompositionRefusal::ChainNamespaceProfileMismatch {
                profile: EscalationProtocolProfile::BaseEvm,
                expected_namespace: Caip2ChainNamespace::Eip155,
                actual_namespace: Caip2ChainNamespace::ChainPq,
            },
            &["base_evm", "eip155", "chainpq"],
            &["BaseEvm", "Eip155", "ChainPq"],
        ),
        (
            OperatorEscalationCompositionRefusal::PrincipalFormProfileMismatch {
                profile: EscalationProtocolProfile::ChainPq,
                expected_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                actual_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
            &[
                "chain_pq",
                "principal_id_protocol_bytes64",
                "principal_id_evm_bytes20",
            ],
            &["ProtocolBytes64", "EvmBytes20"],
        ),
        (
            OperatorEscalationCompositionRefusal::EntitlementFormProfileMismatch {
                profile: EscalationProtocolProfile::BaseEvm,
                expected_form: EntitlementIdFormDescriptor::EvmUint256,
                actual_form: EntitlementIdFormDescriptor::ProtocolBytes64,
            },
            &[
                "base_evm",
                "entitlement_id_evm_uint256",
                "entitlement_id_protocol_bytes64",
            ],
            &["EvmUint256", "ProtocolBytes64"],
        ),
        (
            OperatorEscalationCompositionRefusal::ConflictingReplayWitnessForms {
                intent_form: SignedIntentFormDescriptor::EvmEip712,
                voucher_form: ClaimVoucherFormDescriptor::BaseDualSigned,
            },
            &["signed_intent_evm_eip712", "claim_voucher_base_dual_signed"],
            &["EvmEip712", "BaseDualSigned"],
        ),
        (
            OperatorEscalationCompositionRefusal::SignedIntentFormProfileMismatch {
                profile: EscalationProtocolProfile::BaseEvm,
                expected_namespace: Caip2ChainNamespace::Eip155,
                intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
            },
            &["base_evm", "eip155", "signed_intent_pq_native_ml_dsa_87"],
            &["PqNativeMlDsa87"],
        ),
        (
            OperatorEscalationCompositionRefusal::ClaimVoucherFormProfileMismatch {
                profile: EscalationProtocolProfile::ChainPq,
                expected_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                voucher_form: ClaimVoucherFormDescriptor::BaseDualSigned,
            },
            &[
                "chain_pq",
                "principal_id_protocol_bytes64",
                "claim_voucher_base_dual_signed",
            ],
            &["BaseDualSigned"],
        ),
    ];

    // Act & Assert
    for (refusal, expected_tokens, forbidden_debug_tokens) in cases {
        let rendered = refusal.to_string();
        assert!(!rendered.is_empty());
        for token in *expected_tokens {
            assert!(
                rendered.contains(token),
                "expected `{rendered}` to contain `{token}`"
            );
        }
        for forbidden in *forbidden_debug_tokens {
            assert!(
                !rendered.contains(forbidden),
                "expected `{rendered}` to omit Debug token `{forbidden}`"
            );
        }
        assert!(refusal.source().is_none());
    }
} // composition_refusals_render_secret_free_non_debug_display_messages_with_no_source_and_send_sync_bounds
