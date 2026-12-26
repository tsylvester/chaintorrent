//! Unit tests proving canonical `Ord`, `ALL`, `wire_code`, projections, single-use recovery, and secret-free diagnostics for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use protocol_products::capsule_and_key_forms::{
    AES_256_PIECE_GROUP_KEY_BYTES, PieceGroupKeyFormDescriptor, PieceGroupKeyView,
    SingleUsePieceGroupKeyProduct, SingleUsePieceGroupKeyProductConstructorParams,
};
use protocol_products::piece_geometry::{CounterLayout, GroupIndex, GroupIndexConstructorParams};

use crate::declaration::{
    KeyCustodyLifecycleMode, SidecarPieceGroupKeyInput, SidecarStageIdentifier,
    SidecarStageOperationKind, SidecarStagePlanParams, SidecarUnconsumedSingleUseItem,
    SidecarWrapPlanParamsOverrides, build_sidecar_stage_member_declaration,
    build_sidecar_unwrap_plan_params, build_sidecar_wrap_plan_params,
};
use crate::error::SidecarUnconsumedItemDescriptor;
use crate::port::{
    SidecarStageInput, WrapPieceGroupKeyInputOverrides, build_wrap_piece_group_key_input,
};

use super::interface::{
    SidecarStageCallParams, SidecarStageCallPayload, SidecarStageInvocationEnvelope,
    SidecarStageRegisteredMember,
};
use super::interface_contract::{
    SidecarConsumerContractCheck, SidecarConsumerRefusalCategory, SidecarProducerContractCheck,
};
use super::mock::{
    SidecarContractRegressionRecordOverrides, SidecarStageCallDepsOverrides,
    SidecarStageCallParamsOverrides, SidecarStageCallPayloadOverrides,
    SidecarStageConsumerContractParamsOverrides, SidecarStageConsumerContractReportOverrides,
    SidecarStageProducerContractParamsOverrides, SidecarStageProducerContractReportOverrides,
    build_sidecar_contract_regression_record, build_sidecar_stage_call_deps,
    build_sidecar_stage_call_params, build_sidecar_stage_call_payload,
    build_sidecar_stage_consumer_contract_params, build_sidecar_stage_consumer_contract_report,
    build_sidecar_stage_producer_contract_params, build_sidecar_stage_producer_contract_report,
};
use super::mock_fixtures::{build_dep_id, default_execution_idempotency_key};
use super::mock_fixtures_ops::{
    BuildInputFixtureOptions, build_aligned_build_input, build_aligned_wrap_input,
};
use super::test_harness::{FaultMode, ReferenceSidecarStagePort};

/// Covers: CR-06@v3, CR-11@v3, BRANCH-CLOSED-SET-ORDER, BRANCH-CONTRACT-IDENTIFIER-SPELLING-AND-WIRE-CODE
/// Contract: SidecarStageCallParams, contract check/category ALL slices, wire codes, names, and contract parameter/regression/report records order canonically under BTreeSet and reserve wire code 0.
/// Arrange: differing SidecarStageCallParams, all three test-support closed identifier ALL slices, and differing parameter/regression/report record pairs.
/// Act: compare adjacent ALL elements, insert into BTreeSets, inspect name() and wire_code() uniqueness, and sort record pairs.
/// Assert: ALL and BTreeSet orders match identically, wire codes equal 1..=N reserving 0, names are unique lowercase snake_case, and record pairs order deterministically.
#[test]
fn closed_set_order_wire_codes_and_record_ordering_are_canonical() {
    // Arrange
    let p_wrap = build_sidecar_stage_call_params(SidecarStageCallParamsOverrides {
        identifier: Some(SidecarStageIdentifier::SidecarStage),
        plan_params: Some(SidecarStagePlanParams::WrapPieceGroupKey(
            build_sidecar_wrap_plan_params(Default::default()),
        )),
    });
    let p_unwrap = build_sidecar_stage_call_params(SidecarStageCallParamsOverrides {
        identifier: Some(SidecarStageIdentifier::SidecarStage),
        plan_params: Some(SidecarStagePlanParams::UnwrapPieceGroupKey(
            build_sidecar_unwrap_plan_params(Default::default()),
        )),
    });
    let reg_a =
        build_sidecar_contract_regression_record(SidecarContractRegressionRecordOverrides {
            case_index: Some(0),
            ..Default::default()
        });
    let reg_b =
        build_sidecar_contract_regression_record(SidecarContractRegressionRecordOverrides {
            case_index: Some(1),
            ..Default::default()
        });
    let pp_a =
        build_sidecar_stage_producer_contract_params(SidecarStageProducerContractParamsOverrides {
            cases_per_operation: Some(1),
            ..Default::default()
        });
    let pp_b =
        build_sidecar_stage_producer_contract_params(SidecarStageProducerContractParamsOverrides {
            cases_per_operation: Some(2),
            ..Default::default()
        });
    let pr_a =
        build_sidecar_stage_producer_contract_report(SidecarStageProducerContractReportOverrides {
            executed_case_count: Some(4),
            ..Default::default()
        });
    let pr_b =
        build_sidecar_stage_producer_contract_report(SidecarStageProducerContractReportOverrides {
            executed_case_count: Some(5),
            ..Default::default()
        });
    let cp_a =
        build_sidecar_stage_consumer_contract_params(SidecarStageConsumerContractParamsOverrides {
            cases_per_category: Some(1),
            ..Default::default()
        });
    let cp_b =
        build_sidecar_stage_consumer_contract_params(SidecarStageConsumerContractParamsOverrides {
            cases_per_category: Some(2),
            ..Default::default()
        });
    let cr_a =
        build_sidecar_stage_consumer_contract_report(SidecarStageConsumerContractReportOverrides {
            executed_case_count: Some(7),
            ..Default::default()
        });
    let cr_b =
        build_sidecar_stage_consumer_contract_report(SidecarStageConsumerContractReportOverrides {
            executed_case_count: Some(8),
            ..Default::default()
        });

    // Act
    let ordered_params: Vec<SidecarStageCallParams> =
        BTreeSet::from([p_unwrap, p_wrap]).into_iter().collect();
    let prod_all = SidecarProducerContractCheck::ALL;
    let prod_set: Vec<SidecarProducerContractCheck> = prod_all
        .iter()
        .copied()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let prod_codes: Vec<u8> = prod_all.iter().map(|c| c.wire_code()).collect();
    let prod_names: BTreeSet<&'static str> = prod_all.iter().map(|c| c.name()).collect();

    let cat_all = SidecarConsumerRefusalCategory::ALL;
    let cat_set: Vec<SidecarConsumerRefusalCategory> = cat_all
        .iter()
        .copied()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let cat_codes: Vec<u8> = cat_all.iter().map(|c| c.wire_code()).collect();
    let cat_names: BTreeSet<&'static str> = cat_all.iter().map(|c| c.name()).collect();

    let cons_all = SidecarConsumerContractCheck::ALL;
    let cons_set: Vec<SidecarConsumerContractCheck> = cons_all
        .iter()
        .copied()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let cons_codes: Vec<u8> = cons_all.iter().map(|c| c.wire_code()).collect();
    let cons_names: BTreeSet<&'static str> = cons_all.iter().map(|c| c.name()).collect();

    // Assert
    assert_eq!(ordered_params, vec![p_wrap, p_unwrap]);
    assert_eq!(prod_set, prod_all.to_vec());
    assert_eq!(prod_codes, vec![1, 2, 3, 4, 5, 6]);
    assert_eq!(prod_names.len(), 6);
    assert!(
        prod_names
            .iter()
            .all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'))
    );
    assert_eq!(cat_set, cat_all.to_vec());
    assert_eq!(cat_codes, vec![1, 2, 3, 4, 5, 6, 7]);
    assert_eq!(cat_names.len(), 7);
    assert!(
        cat_names
            .iter()
            .all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'))
    );
    assert_eq!(cons_set, cons_all.to_vec());
    assert_eq!(cons_codes, vec![1, 2, 3, 4, 5, 6, 7]);
    assert_eq!(cons_names.len(), 7);
    assert!(
        cons_names
            .iter()
            .all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'))
    );
    assert!(reg_a < reg_b);
    assert!(pp_a < pp_b);
    assert!(pr_a < pr_b);
    assert!(cp_a < cp_b);
    assert!(cr_a < cr_b);
} // closed_set_order_wire_codes_and_record_ordering_are_canonical

/// Covers: CR-06@v3, CR-11@v3, BRANCH-CALL-PARAMS-AND-ENVELOPE-PROJECTIONS
/// Contract: SidecarStageCallParams::operation_kind delegates to plan_params, Fresh envelopes and payloads project Some(operation_kind) and Some(received_input_form) without consuming custody, and ResumeByKey projects None.
/// Arrange: a WrapPieceGroupKey CallParams, a Fresh payload carrying WrapPieceGroupKeyInput, and a ResumeByKey payload.
/// Act: query operation_kind() and received_input_form() on params, envelopes, and payloads.
/// Assert: params and Fresh return WrapPieceGroupKey and matching received_input_form while ResumeByKey returns None for both.
#[test]
fn call_params_envelope_and_payload_projections_match_fresh_and_resume() {
    // Arrange
    let params = build_sidecar_stage_call_params(Default::default());
    let fresh_input =
        SidecarStageInput::WrapPieceGroupKey(build_wrap_piece_group_key_input(Default::default()));
    let expected_form = fresh_input.received_input_form();
    let fresh_payload = build_sidecar_stage_call_payload(SidecarStageCallPayloadOverrides {
        idempotency_key: None,
        envelope: Some(SidecarStageInvocationEnvelope::Fresh(Box::new(fresh_input))),
    });
    let resume_payload = build_sidecar_stage_call_payload(SidecarStageCallPayloadOverrides {
        idempotency_key: None,
        envelope: Some(SidecarStageInvocationEnvelope::ResumeByKey),
    });

    // Act
    let params_op = params.operation_kind();
    let fresh_env_op = fresh_payload.envelope.operation_kind();
    let fresh_env_form = fresh_payload.envelope.received_input_form();
    let fresh_pay_op = fresh_payload.operation_kind();
    let fresh_pay_form = fresh_payload.received_input_form();
    let resume_env_op = resume_payload.envelope.operation_kind();
    let resume_env_form = resume_payload.envelope.received_input_form();
    let resume_pay_op = resume_payload.operation_kind();
    let resume_pay_form = resume_payload.received_input_form();

    // Assert
    assert_eq!(params_op, SidecarStageOperationKind::WrapPieceGroupKey);
    assert_eq!(
        fresh_env_op,
        Some(SidecarStageOperationKind::WrapPieceGroupKey)
    );
    assert_eq!(fresh_env_form, Some(expected_form));
    assert_eq!(
        fresh_pay_op,
        Some(SidecarStageOperationKind::WrapPieceGroupKey)
    );
    assert_eq!(fresh_pay_form, Some(expected_form));
    assert_eq!(resume_env_op, None);
    assert_eq!(resume_env_form, None);
    assert_eq!(resume_pay_op, None);
    assert_eq!(resume_pay_form, None);
} // call_params_envelope_and_payload_projections_match_fresh_and_resume

/// Covers: CR-06@v3, CR-11@v3, BRANCH-ENVELOPE-AND-PAYLOAD-SINGLE-USE-RECOVERY
/// Contract: into_unconsumed_single_use_items extracts all move-only single-use wrappers from Fresh envelopes and payloads in deterministic caller slot-submission order and returns empty on ResumeByKey.
/// Arrange: a multi-slot single-use WrapPieceGroupKey payload, a multi-group BuildHeaderSidecar payload with single-use deployment id + piece-group keys + capsule coins, and a ResumeByKey payload.
/// Act: consume each payload via into_unconsumed_single_use_items().
/// Assert: Wrap recovers [EncapsulatedKey, PieceGroupKey], Build recovers [DeploymentIdentity, PieceGroupKey, CapsuleCoins, PieceGroupKey, CapsuleCoins], and ResumeByKey recovers empty Vec.
#[test]
fn envelope_and_payload_single_use_recovery_preserves_submission_order() {
    // Arrange
    let su_wrap_plan = build_sidecar_wrap_plan_params(SidecarWrapPlanParamsOverrides {
        encapsulated_key_custody: Some(KeyCustodyLifecycleMode::SingleUseMoveOnly),
        piece_group_key_custody: Some(KeyCustodyLifecycleMode::SingleUseMoveOnly),
        ..Default::default()
    });
    let wrap_payload = SidecarStageCallPayload {
        idempotency_key: default_execution_idempotency_key(),
        envelope: SidecarStageInvocationEnvelope::Fresh(Box::new(
            SidecarStageInput::WrapPieceGroupKey(build_aligned_wrap_input(su_wrap_plan, 0, 0x31)),
        )),
    };
    let su_build_plan = crate::declaration::build_sidecar_build_plan_params(
        crate::declaration::SidecarBuildPlanParamsOverrides {
            piece_group_key_custody: Some(KeyCustodyLifecycleMode::SingleUseMoveOnly),
            ..Default::default()
        },
    );
    let build_payload = SidecarStageCallPayload {
        idempotency_key: default_execution_idempotency_key(),
        envelope: SidecarStageInvocationEnvelope::Fresh(Box::new(
            SidecarStageInput::BuildHeaderSidecar(build_aligned_build_input(
                su_build_plan,
                BuildInputFixtureOptions {
                    piece_bytes: protocol_products::piece_geometry::MIN_PIECE_SIZE_BYTES,
                    group_bytes:
                        protocol_products::piece_geometry::PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
                    group_count: 2,
                    single_use_deployment_id: true,
                    attach_single_use_coins: true,
                    seed: 0x32,
                },
            )),
        )),
    };
    let resume_env = SidecarStageInvocationEnvelope::ResumeByKey;

    // Act
    let wrap_recovered = wrap_payload.into_unconsumed_single_use_items();
    let build_recovered = build_payload.into_unconsumed_single_use_items();
    let resume_recovered = resume_env.into_unconsumed_single_use_items();

    // Assert
    assert_eq!(wrap_recovered.len(), 2);
    assert!(matches!(
        wrap_recovered[0],
        SidecarUnconsumedSingleUseItem::EncapsulatedKey(_)
    ));
    assert!(matches!(
        wrap_recovered[1],
        SidecarUnconsumedSingleUseItem::PieceGroupKey(_)
    ));
    let build_descs: Vec<SidecarUnconsumedItemDescriptor> = build_recovered
        .iter()
        .map(SidecarUnconsumedItemDescriptor::from_item)
        .collect();
    assert_eq!(build_descs.len(), 5);
    assert!(matches!(
        build_descs[0],
        SidecarUnconsumedItemDescriptor::DeploymentIdentity(_)
    ));
    assert!(matches!(
        build_descs[1],
        SidecarUnconsumedItemDescriptor::PieceGroupKey(_)
    ));
    assert!(matches!(
        build_descs[2],
        SidecarUnconsumedItemDescriptor::CapsuleCoins(_)
    ));
    assert!(matches!(
        build_descs[3],
        SidecarUnconsumedItemDescriptor::PieceGroupKey(_)
    ));
    assert!(matches!(
        build_descs[4],
        SidecarUnconsumedItemDescriptor::CapsuleCoins(_)
    ));
    assert!(resume_recovered.is_empty());
} // envelope_and_payload_single_use_recovery_preserves_submission_order

/// Covers: CR-06@v3, CR-11@v3, BRANCH-REGISTERED-MEMBER-AND-PAYLOAD-SECRET-FREE-DIAGNOSTICS
/// Contract: RegisteredMember Debug emits declaration and "SharedSidecarStagePort", CallPayload Display emits idempotency scope_kind name and issued_at_unix_millis with envelope Display, all Debug/Display omit raw secret bytes, and test-config PartialEq delegates to constant-time input equality.
/// Arrange: a SidecarStageRegisteredMember, SidecarStageCallDeps, two equal Fresh payloads carrying an ASCII secret marker in a SingleUsePieceGroupKeyProduct, a differing Fresh payload, and a ResumeByKey payload.
/// Act: format Debug/Display across all four types and compare equal and unequal envelopes and payloads via PartialEq.
/// Assert: RegisteredMember Debug contains "SharedSidecarStagePort", payload Display contains scope name and timestamp, all formatted strings omit the secret marker, and constant-time equality distinguishes equal, differing, and ResumeByKey values.
#[test]
fn registered_member_and_payload_diagnostics_are_secret_free_and_ct_eq_works() {
    // Arrange
    let member = SidecarStageRegisteredMember {
        declaration: build_sidecar_stage_member_declaration(Default::default()),
        port: ReferenceSidecarStagePort::shared(FaultMode::Conformant),
    };
    let deps = build_sidecar_stage_call_deps(SidecarStageCallDepsOverrides {
        members: Some(
            [(SidecarStageIdentifier::SidecarStage, member.clone())]
                .into_iter()
                .collect(),
        ),
    });
    let make_marked_payload = |marker: &[u8; AES_256_PIECE_GROUP_KEY_BYTES]| {
        let key_mat = SecretWrapper::try_new(SecretWrapperConstructorParams {
            form_descriptor: SecretFormDescriptor::PieceGroupKey {
                declared_byte_length: AES_256_PIECE_GROUP_KEY_BYTES,
            },
            secret_bytes: marker.to_vec(),
        })
        .expect("32-byte PieceGroupKey secret wrapper constructs");
        let pgk = SingleUsePieceGroupKeyProduct::try_new(
            SingleUsePieceGroupKeyProductConstructorParams {
                form_descriptor: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
                view: PieceGroupKeyView {
                    deployment_id: build_dep_id(0x21),
                    group_index: GroupIndex::try_new(GroupIndexConstructorParams { index: 0 })
                        .expect("group index 0 valid"),
                    counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                    key_material: key_mat,
                },
            },
        )
        .expect("SingleUsePieceGroupKeyProduct constructs");
        let input = SidecarStageInput::WrapPieceGroupKey(build_wrap_piece_group_key_input(
            WrapPieceGroupKeyInputOverrides {
                piece_group_key: Some(SidecarPieceGroupKeyInput::SingleUseMoveOnly(pgk)),
                ..Default::default()
            },
        ));
        SidecarStageCallPayload {
            idempotency_key: default_execution_idempotency_key(),
            envelope: SidecarStageInvocationEnvelope::Fresh(Box::new(input)),
        }
    };
    let p1 = make_marked_payload(b"TOP_SECRET_CALL_PAYLOAD_KEY_0001");
    let p2 = make_marked_payload(b"TOP_SECRET_CALL_PAYLOAD_KEY_0001");
    let p3 = make_marked_payload(b"DIFFERENT_SECRET_PAYLOAD_KEY_002");
    let resume = SidecarStageCallPayload {
        idempotency_key: default_execution_idempotency_key(),
        envelope: SidecarStageInvocationEnvelope::ResumeByKey,
    };

    // Act
    let member_dbg = format!("{member:?}");
    let deps_dbg = format!("{deps:?}");
    let env_dbg = format!("{:?}", p1.envelope);
    let env_disp = format!("{}", p1.envelope);
    let pay_dbg = format!("{p1:?}");
    let pay_disp = format!("{p1}");
    let resume_disp = format!("{resume}");

    // Assert
    assert!(member_dbg.contains("SharedSidecarStagePort"));
    assert!(deps_dbg.contains("SharedSidecarStagePort"));
    assert!(pay_disp.contains(p1.idempotency_key.scope_kind().name()));
    assert!(pay_disp.contains(&p1.idempotency_key.issued_at_unix_millis().to_string()));
    assert!(resume_disp.contains("ResumeByKey"));
    for text in [&env_dbg, &env_disp, &pay_dbg, &pay_disp] {
        assert!(!text.contains("TOP_SECRET_CALL_PAYLOAD_KEY_0001"));
    }
    assert_eq!(p1, p2);
    assert_ne!(p1, p3);
    assert_ne!(p1, resume);
    assert_eq!(
        SidecarStageInvocationEnvelope::ResumeByKey,
        SidecarStageInvocationEnvelope::ResumeByKey
    );
} // registered_member_and_payload_diagnostics_are_secret_free_and_ct_eq_works
