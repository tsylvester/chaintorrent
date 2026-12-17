//! Unit tests for [`super`] covering `KemCallDeps::Debug`, `KemInvocationEnvelope` projections and single-use recovery, test equality, and closed-set ordering.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use boundary_wrappers::single_use_wrapper::SingleUseScope;
use protocol_products::capsule_and_key_forms::CapsuleFormDescriptor;
use protocol_products::credential_forms::{
    CredentialProductFormDescriptor, IssuanceSecretFormDescriptor, ParameterSetFormDescriptor,
    SingleUseCredentialProductConstructorParamsOverrides, build_single_use_credential_product,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, EntitlementIdConstructorParamsOverrides,
    EntitlementIdFormDescriptor, build_entitlement_id,
};

use crate::declaration::{
    KemIdentifier, KemIdentityBindingForm, KemInputSlot, KemInputSlotForms, KemOperation,
};
use crate::error::KemUnconsumedInput;
use crate::port::{
    KemDecapsulateInputOverrides, KemEncapsulateInputOverrides,
    KemEntitlementIdentityBindingOverrides, KemIdentityBinding, KemIssueInputOverrides,
    KemPortInput, KemReissueInputOverrides, KemSetupInputOverrides, build_kem_decapsulate_input,
    build_kem_encapsulate_input, build_kem_entitlement_identity_binding, build_kem_issue_input,
    build_kem_reissue_input, build_kem_setup_input,
};

pub(super) use super::test_telemetry::{
    CallTelemetrySubscriber, CapturedCallTelemetry, RecordedEvent, RecordedSpan,
};
use super::{
    DeterministicTestKemMember, KemCallDepsOverrides, KemCallParamsOverrides,
    KemCallPayloadOverrides, KemConsumerContractCheck, KemContractCaseKind,
    KemContractRegressionCaseOverrides, KemInvocationEnvelope, KemPortMember,
    KemProducerContractCheck, TestKemFaultMode, build_kem_call_deps, build_kem_call_params,
    build_kem_call_payload, build_kem_contract_regression_case,
};

pub(super) fn poll_ready<T>(mut future: Pin<Box<dyn Future<Output = T> + Send + '_>>) -> T {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("in-memory kem-port test future must resolve synchronously"),
    }
}

/// Covers: CR-08, BRANCH-CALL-DEPS-DEBUG-IDENTIFIERS-ONLY
/// Contract: KemCallDeps::fmt for std::fmt::Debug renders only registered KemIdentifier canonical snake-case names in ascending BTreeMap order, including empty maps.
/// Arrange: one empty KemCallDeps and one KemCallDeps populated out of order with Bb1Bn254Halo2curves, DualC12Bls12_381, and C12MpCat5.
/// Act: format both KemCallDeps values via std::fmt::Debug.
/// Assert: empty map formats `members: []` and populated map formats `members: ["c12_mp_cat5", "dual_c12_bls12_381", "bb1_bn254_halo2curves"]` without member internals.
#[test]
fn kem_call_deps_debug_renders_sorted_member_identifiers_only() {
    // Arrange
    let empty_deps = build_kem_call_deps(KemCallDepsOverrides {
        members: Some(BTreeMap::new()),
    });
    let mut populated_map = BTreeMap::new();
    let m_bn: KemPortMember = Arc::new(DeterministicTestKemMember::new(
        KemIdentifier::Bb1Bn254Halo2curves,
    ));
    let m_dual: KemPortMember = Arc::new(DeterministicTestKemMember::new(
        KemIdentifier::DualC12Bls12_381,
    ));
    let m_cat5: KemPortMember = Arc::new(DeterministicTestKemMember::new(KemIdentifier::C12MpCat5));
    populated_map.insert(KemIdentifier::Bb1Bn254Halo2curves, m_bn);
    populated_map.insert(KemIdentifier::DualC12Bls12_381, m_dual);
    populated_map.insert(KemIdentifier::C12MpCat5, m_cat5);
    let populated_deps = build_kem_call_deps(KemCallDepsOverrides {
        members: Some(populated_map),
    });

    // Act
    let empty_debug = format!("{empty_deps:?}");
    let populated_debug = format!("{populated_deps:?}");

    // Assert
    assert_eq!(empty_debug, "KemCallDeps { members: [] }");
    assert_eq!(
        populated_debug,
        "KemCallDeps { members: [\"c12_mp_cat5\", \"dual_c12_bls12_381\", \"bb1_bn254_halo2curves\"] }"
    );
    assert!(!populated_debug.contains("DeterministicTestKemMember"));
} // kem_call_deps_debug_renders_sorted_member_identifiers_only

/// Covers: CD-08, CR-08, BRANCH-ENVELOPE-OPERATION-AND-INPUT-SLOT-PROJECTIONS
/// Contract: KemInvocationEnvelope::operation and input_slot_forms project all five KemPortInput variants and both KemIdentityBinding arms without consuming wrappers.
/// Arrange: build Setup, Asset Issue, Entitlement Reissue (with ProtocolBytes64 EntitlementId), Encapsulate, and Asset Decapsulate KemInvocationEnvelope instances.
/// Act: query operation() and input_slot_forms() on all five envelopes.
/// Assert: each envelope returns its exact KemOperation and KemInputSlotForms descriptor projection.
#[test]
fn kem_invocation_envelope_projects_operations_and_input_slot_forms_across_all_variants() {
    // Arrange
    let setup_env = KemInvocationEnvelope::Fresh(KemPortInput::Setup(build_kem_setup_input(
        KemSetupInputOverrides::default(),
    )));
    let issue_env = KemInvocationEnvelope::Fresh(KemPortInput::Issue(build_kem_issue_input(
        KemIssueInputOverrides::default(),
    )));
    let dual_source =
        build_single_use_credential_product(SingleUseCredentialProductConstructorParamsOverrides {
            form_descriptor: Some(CredentialProductFormDescriptor::AlternativeDDualEntitlement),
            view: None,
        });
    let pq_entitlement = build_entitlement_id(EntitlementIdConstructorParamsOverrides {
        form_descriptor: Some(EntitlementIdFormDescriptor::ProtocolBytes64),
        view: None,
    });
    let entitlement_binding = KemIdentityBinding::EntitlementToken(
        build_kem_entitlement_identity_binding(KemEntitlementIdentityBindingOverrides {
            entitlement_id: Some(pq_entitlement),
            ..KemEntitlementIdentityBindingOverrides::default()
        }),
    );
    let reissue_env = KemInvocationEnvelope::Fresh(KemPortInput::Reissue(build_kem_reissue_input(
        KemReissueInputOverrides {
            source_credential: Some(dual_source),
            identity_binding: Some(entitlement_binding),
            ..KemReissueInputOverrides::default()
        },
    )));
    let encap_env = KemInvocationEnvelope::Fresh(KemPortInput::Encapsulate(
        build_kem_encapsulate_input(KemEncapsulateInputOverrides::default()),
    ));
    let decap_env = KemInvocationEnvelope::Fresh(KemPortInput::Decapsulate(
        build_kem_decapsulate_input(KemDecapsulateInputOverrides::default()),
    ));

    // Act
    let ops = [
        setup_env.operation(),
        issue_env.operation(),
        reissue_env.operation(),
        encap_env.operation(),
        decap_env.operation(),
    ];
    let setup_forms = setup_env.input_slot_forms();
    let issue_forms = issue_env.input_slot_forms();
    let reissue_forms = reissue_env.input_slot_forms();
    let encap_forms = encap_env.input_slot_forms();
    let decap_forms = decap_env.input_slot_forms();

    // Assert
    assert_eq!(ops, KemOperation::ALL);
    assert_eq!(setup_forms, KemInputSlotForms::Setup);
    assert_eq!(
        issue_forms,
        KemInputSlotForms::Issue {
            parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
            issuance_secret_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
            identity_binding: KemIdentityBindingForm::AssetDeployment {
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            },
        }
    );
    assert_eq!(
        reissue_forms,
        KemInputSlotForms::Reissue {
            parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
            source_credential_form: CredentialProductFormDescriptor::AlternativeDDualEntitlement,
            source_single_use_scope: SingleUseScope::EntitlementScope,
            identity_binding: KemIdentityBindingForm::EntitlementToken {
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                entitlement_id_form: EntitlementIdFormDescriptor::ProtocolBytes64,
            },
        }
    );
    assert_eq!(
        encap_forms,
        KemInputSlotForms::Encapsulate {
            parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        }
    );
    assert_eq!(
        decap_forms,
        KemInputSlotForms::Decapsulate {
            parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
            credential_form: CredentialProductFormDescriptor::C12MpCat5Asset,
            capsule_form: CapsuleFormDescriptor::C12MpCat5Asset,
            identity_binding: KemIdentityBindingForm::AssetDeployment {
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            },
        }
    );
} // kem_invocation_envelope_projects_operations_and_input_slot_forms_across_all_variants

/// Covers: CD-08, CR-08, BRANCH-ENVELOPE-EXTRACT-SINGLE-USE-PRESENT
/// Contract: KemInvocationEnvelope::into_unconsumed_single_use extracts IssuanceSecretProduct on Issue and SingleUseCredentialProduct on Reissue intact by move.
/// Arrange: build two identical Issue inputs and two identical Reissue inputs so each extracted wrapper compares constant-time equal to its reference twin.
/// Act: invoke into_unconsumed_single_use on the Issue and Reissue envelopes.
/// Assert: Issue yields Some(KemUnconsumedInput::IssuanceSecret) equal to the expected secret, and Reissue yields Some(KemUnconsumedInput::Credential) equal to the expected credential.
#[test]
fn kem_invocation_envelope_extracts_single_use_inputs_by_move_on_issue_and_reissue() {
    // Arrange
    let issue_input = build_kem_issue_input(KemIssueInputOverrides::default());
    let expected_issue_secret =
        build_kem_issue_input(KemIssueInputOverrides::default()).issuance_secret;
    let reissue_input = build_kem_reissue_input(KemReissueInputOverrides::default());
    let expected_reissue_cred =
        build_kem_reissue_input(KemReissueInputOverrides::default()).source_credential;
    let issue_env = KemInvocationEnvelope::Fresh(KemPortInput::Issue(issue_input));
    let reissue_env = KemInvocationEnvelope::Fresh(KemPortInput::Reissue(reissue_input));

    // Act
    let recovered_issue = issue_env.into_unconsumed_single_use();
    let recovered_reissue = reissue_env.into_unconsumed_single_use();

    // Assert
    assert_eq!(
        recovered_issue,
        Some(KemUnconsumedInput::IssuanceSecret(expected_issue_secret))
    );
    assert_eq!(
        recovered_reissue,
        Some(KemUnconsumedInput::Credential(expected_reissue_cred))
    );
} // kem_invocation_envelope_extracts_single_use_inputs_by_move_on_issue_and_reissue

/// Covers: CR-08, BRANCH-ENVELOPE-EXTRACT-SINGLE-USE-NONE
/// Contract: KemInvocationEnvelope::into_unconsumed_single_use returns None across Setup, Encapsulate, and Decapsulate.
/// Arrange: build Setup, Encapsulate, and Decapsulate KemInvocationEnvelope instances.
/// Act: invoke into_unconsumed_single_use on all three envelopes.
/// Assert: all three calls return None.
#[test]
fn kem_invocation_envelope_extracts_none_on_setup_encapsulate_and_decapsulate() {
    // Arrange
    let setup_env = KemInvocationEnvelope::Fresh(KemPortInput::Setup(build_kem_setup_input(
        KemSetupInputOverrides::default(),
    )));
    let encap_env = KemInvocationEnvelope::Fresh(KemPortInput::Encapsulate(
        build_kem_encapsulate_input(KemEncapsulateInputOverrides::default()),
    ));
    let decap_env = KemInvocationEnvelope::Fresh(KemPortInput::Decapsulate(
        build_kem_decapsulate_input(KemDecapsulateInputOverrides::default()),
    ));

    // Act
    let setup_res = setup_env.into_unconsumed_single_use();
    let encap_res = encap_env.into_unconsumed_single_use();
    let decap_res = decap_env.into_unconsumed_single_use();

    // Assert
    assert_eq!(setup_res, None);
    assert_eq!(encap_res, None);
    assert_eq!(decap_res, None);
} // kem_invocation_envelope_extracts_none_on_setup_encapsulate_and_decapsulate

/// Covers: CR-08, BRANCH-ENVELOPE-AND-PAYLOAD-TEST-EQUALITY
/// Contract: PartialEq on KemInvocationEnvelope and KemCallPayload compares StageIdempotencyKey and inner KemPortInput values accurately.
/// Arrange: build two matching Setup payloads, one payload with a distinct StageIdempotencyKey, and one payload carrying an Issue envelope.
/// Act: compare the envelopes and payloads with `==` and `!=`.
/// Assert: matching envelopes and payloads compare equal, while differing idempotency keys or envelopes compare unequal.
#[test]
fn kem_invocation_envelope_and_payload_test_equality_compare_idempotency_key_and_inputs() {
    // Arrange
    let payload_a = build_kem_call_payload(KemCallPayloadOverrides::default());
    let payload_b = build_kem_call_payload(KemCallPayloadOverrides::default());
    let distinct_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        correlation_id: Some([0x99_u8; CORRELATION_ID_BYTE_LENGTH]),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let payload_diff_key = build_kem_call_payload(KemCallPayloadOverrides {
        idempotency_key: Some(distinct_key),
        envelope: None,
    });
    let payload_diff_env = build_kem_call_payload(KemCallPayloadOverrides {
        idempotency_key: None,
        envelope: Some(KemInvocationEnvelope::Fresh(KemPortInput::Issue(
            build_kem_issue_input(KemIssueInputOverrides::default()),
        ))),
    });

    // Act
    let same_payloads = payload_a == payload_b;
    let same_envelopes = payload_a.envelope == payload_b.envelope;
    let diff_key_equal = payload_a == payload_diff_key;
    let diff_env_equal = payload_a == payload_diff_env;

    // Assert
    assert!(same_payloads);
    assert!(same_envelopes);
    assert!(!diff_key_equal);
    assert!(!diff_env_equal);
} // kem_invocation_envelope_and_payload_test_equality_compare_idempotency_key_and_inputs

/// Covers: CR-08, BRANCH-CLOSED-SET-ORDER
/// Contract: closed sets (TestKemFaultMode, KemContractCaseKind, KemProducerContractCheck, KemConsumerContractCheck) order ALL strictly ascending, and composite records (KemCallParams, KemContractRegressionCase) order deterministically by field order.
/// Arrange: ALL arrays of all four closed enums plus pairs of KemCallParams and KemContractRegressionCase differing on declared fields.
/// Act: collect each ALL slice into a BTreeSet and compare composite record pairs under `<`.
/// Assert: every ALL slice is strictly ascending and equals BTreeSet iteration order, and composite records order by leading then trailing fields.
#[test]
fn closed_sets_and_composite_records_order_strictly_ascending() {
    // Arrange
    let params_low = build_kem_call_params(KemCallParamsOverrides {
        identifier: Some(KemIdentifier::C12MpCat5),
        plan_params: None,
    });
    let params_high = build_kem_call_params(KemCallParamsOverrides {
        identifier: Some(KemIdentifier::DualC12Bls12_381),
        plan_params: None,
    });
    let reg_low = build_kem_contract_regression_case(KemContractRegressionCaseOverrides {
        target_slot: Some(Some(KemInputSlot::ParameterSet)),
        shrink_step: Some(1),
        ..KemContractRegressionCaseOverrides::default()
    });
    let reg_high = build_kem_contract_regression_case(KemContractRegressionCaseOverrides {
        target_slot: Some(Some(KemInputSlot::ParameterSet)),
        shrink_step: Some(2),
        ..KemContractRegressionCaseOverrides::default()
    });

    // Act
    let fault_sorted: Vec<_> = TestKemFaultMode::ALL
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let case_sorted: Vec<_> = KemContractCaseKind::ALL
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let prod_sorted: Vec<_> = KemProducerContractCheck::ALL
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let cons_sorted: Vec<_> = KemConsumerContractCheck::ALL
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert!(TestKemFaultMode::ALL.windows(2).all(|w| w[0] < w[1]));
    assert!(KemContractCaseKind::ALL.windows(2).all(|w| w[0] < w[1]));
    assert!(
        KemProducerContractCheck::ALL
            .windows(2)
            .all(|w| w[0] < w[1])
    );
    assert!(
        KemConsumerContractCheck::ALL
            .windows(2)
            .all(|w| w[0] < w[1])
    );
    assert_eq!(fault_sorted, TestKemFaultMode::ALL);
    assert_eq!(case_sorted, KemContractCaseKind::ALL);
    assert_eq!(prod_sorted, KemProducerContractCheck::ALL);
    assert_eq!(cons_sorted, KemConsumerContractCheck::ALL);
    assert!(params_low < params_high);
    assert!(reg_low < reg_high);
} // closed_sets_and_composite_records_order_strictly_ascending
