//! Unit tests proving `StaticMemberDeclarationSet`, `CollectedChainServiceDeclaration`, and `CollectedChainServiceDeclarations` contracts for [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use chain_forms_port::declaration::{
    ChainFormsDeclarationOverrides, ChainFormsIdentifier, build_chain_forms_declaration,
};
use chain_port::declaration::{
    ChainDeclarationDomain, ChainDeclarationError, ChainMemberDeclarationOverrides,
    build_chain_member_declaration,
};
use chain_port::error::{
    ServiceDeclarationFailureDetail, ServiceDeclarationRefusal as ChainServiceDeclarationRefusal,
    ServiceDeclarationRefusalOverrides as ChainServiceDeclarationRefusalOverrides,
    build_service_declaration_refusal as build_chain_service_declaration_refusal,
};
use chain_port::ledger_views::{
    ChainIdentifier, SettlementReferenceOverrides, build_settlement_reference,
};
use chain_port::port::{
    ReadServiceDeclarationOutputOverrides, build_read_service_declaration_output,
};
use clock_port::declaration::ClockIdentifier;
use payment_port::declaration::{
    PaymentMemberDeclarationOverrides, build_payment_member_declaration,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
use telemetry_capture::capture::{ArmCaptureParamsOverrides, arm, build_arm_capture_params};

use crate::error::{
    OrchestratorFamilyIdentifier, OrchestratorRecoveryAction, ServiceDeclarationRefusal,
    ServiceDeclarationRefusalKind, ServiceDeclarationRefusalParams, StageId,
    StageIdConstructorParamsOverrides, build_stage_id,
};
use crate::plan_intake::AdmittedMemberSelection;

use super::interface::DeclarationGraphPrimitiveError;
use super::interface_envelope::{
    CollectedChainServiceDeclaration, CollectedChainServiceDeclarations,
};
use super::interface_static::{StaticMemberDeclaration, StaticMemberDeclarationSet};
use super::mock::{
    AcyclicDeclarationGraphOverrides, ChainServiceReadResultParamsOverrides,
    CollectedChainServiceDeclarationConstructorParamsOverrides,
    CollectedChainServiceDeclarationsConstructorParamsOverrides,
    EmptyCollectedChainServiceDeclarationsParamsOverrides,
    EmptyStaticMemberDeclarationSetParamsOverrides, LiftChainServiceRefusalParamsOverrides,
    StaticMemberDeclarationSetConstructorParamsOverrides, build_acyclic_declaration_graph,
    build_chain_service_read_result_params,
    build_collected_chain_service_declaration_constructor_params,
    build_collected_chain_service_declarations_constructor_params,
    build_empty_collected_chain_service_declarations_params,
    build_empty_static_member_declaration_set_params, build_lift_chain_service_refusal_params,
    build_static_member_declaration_set_constructor_params,
};
use super::mock_fixtures::{
    build_collected_chain_service_declaration_for_chain,
    build_static_member_declaration_for_selection,
};

const DECLARATION_GRAPH_TELEMETRY_TARGET: &str = "plan_orchestrator::declaration_graph";

fn stage_id(raw: &str) -> StageId {
    build_stage_id(StageIdConstructorParamsOverrides {
        raw: Some(raw.to_owned()),
    })
}

fn expected_chain_refusal(
    stage_id: Option<StageId>,
    kind: ServiceDeclarationRefusalKind,
    source: Option<ChainServiceDeclarationRefusal>,
) -> ServiceDeclarationRefusal {
    let boxed_source: Option<Box<dyn std::error::Error + Send + Sync>> = match source {
        Some(err) => Some(Box::new(err)),
        None => None,
    };
    ServiceDeclarationRefusal::new(ServiceDeclarationRefusalParams {
        family: OrchestratorFamilyIdentifier::Chain,
        stage_id,
        kind,
        source: boxed_source,
    })
}

/// Covers: IC-05, BRANCH-STATIC-SET-INVALID-UPSTREAM-DECLARATION, BRANCH-STATIC-SET-DUPLICATE-MEMBER, BRANCH-STATIC-SET-VALID-AND-ACCESSORS
/// Contract: StaticMemberDeclarationSet::try_new refuses invalid ChainFormsDeclaration and PaymentMemberDeclaration entries preserving exact upstream errors, refuses duplicate member selections, and indexes valid distinct declarations cleanly alongside infallible empty().
/// Arrange: an invalid ChainFormsDeclaration, an invalid PaymentMemberDeclaration, two duplicate Clock declarations, and two valid distinct declarations plus EmptyStaticMemberDeclarationSetParams.
/// Act: invoke StaticMemberDeclarationSet::try_new on each case, empty(), declarations(), and get().
/// Assert: invalid upstream entries return Err(ChainFormsDeclaration(_)) and Err(PaymentDeclaration(_)), duplicates return Err(DuplicateStaticDeclaration), valid set indexes both entries, and empty() returns an empty map.
#[test]
fn static_member_declaration_set_validates_upstream_deduplicates_and_exposes_accessors() {
    // Arrange
    let mut bad_cf = build_chain_forms_declaration(ChainFormsDeclarationOverrides {
        identifier: Some(ChainFormsIdentifier::Evm),
        ..ChainFormsDeclarationOverrides::default()
    });
    bad_cf.accepted_operations = &[];
    let expected_cf_err = bad_cf.validate().expect_err("must fail validate");

    let mut bad_pay =
        build_payment_member_declaration(PaymentMemberDeclarationOverrides::default());
    bad_pay.supported_chain_namespaces.clear();
    let expected_pay_err = bad_pay.validate().expect_err("must fail validate");

    let clock_sel = AdmittedMemberSelection::Clock(ClockIdentifier::OsClock);
    let entropy_sel =
        AdmittedMemberSelection::Entropy(entropy_port::declaration::EntropyIdentifier::Os);
    let clock_decl = build_static_member_declaration_for_selection(clock_sel).expect("Clock");
    let entropy_decl = build_static_member_declaration_for_selection(entropy_sel).expect("Entropy");

    // Act
    let try_static_set = |decls| {
        StaticMemberDeclarationSet::try_new(build_static_member_declaration_set_constructor_params(
            StaticMemberDeclarationSetConstructorParamsOverrides {
                declarations: Some(decls),
            },
        ))
    };
    let cf_res = try_static_set(vec![StaticMemberDeclaration::ChainForms(Box::new(bad_cf))]);
    let pay_res = try_static_set(vec![StaticMemberDeclaration::Payment(Box::new(bad_pay))]);
    let dup_res = try_static_set(vec![clock_decl.clone(), clock_decl.clone()]);
    let valid_set = try_static_set(vec![clock_decl.clone(), entropy_decl.clone()])
        .expect("distinct valid declarations must admit");
    let empty_set =
        StaticMemberDeclarationSet::empty(build_empty_static_member_declaration_set_params(
            EmptyStaticMemberDeclarationSetParamsOverrides::default(),
        ));

    // Assert
    assert_eq!(
        cf_res,
        Err(DeclarationGraphPrimitiveError::ChainFormsDeclaration(
            expected_cf_err
        ))
    );
    assert_eq!(
        pay_res,
        Err(DeclarationGraphPrimitiveError::PaymentDeclaration(
            expected_pay_err
        ))
    );
    assert_eq!(
        dup_res,
        Err(DeclarationGraphPrimitiveError::DuplicateStaticDeclaration {
            family: OrchestratorFamilyIdentifier::Clock,
        })
    );
    assert_eq!(valid_set.declarations().len(), 2);
    assert_eq!(valid_set.get(clock_sel), Some(&clock_decl));
    assert_eq!(valid_set.get(entropy_sel), Some(&entropy_decl));
    assert!(empty_set.declarations().is_empty());
    assert_eq!(empty_set.get(clock_sel), None);
} // static_member_declaration_set_validates_upstream_deduplicates_and_exposes_accessors

/// Covers: IC-05, BRANCH-CHAIN-DECL-IDENTITY-MISMATCH, BRANCH-CHAIN-DECL-VALID-AND-ACCESSORS, BRANCH-CHAIN-DECL-FROM-READ-RESULT-OK
/// Contract: CollectedChainServiceDeclaration::try_new and from_read_result(Ok(_)) refuse mismatched member_declaration or observed_head_reference ChainIdentifier with CapabilityReadFailed and admit matching Base and ChainPq declarations exposing all five const accessors.
/// Arrange: mismatched declaration/head ReadServiceDeclarationOutput pairs and matching Base and ChainPq read results.
/// Act: invoke try_new and from_read_result on mismatching and matching outputs and inspect all five accessors.
/// Assert: mismatches equal the whole expected CapabilityReadFailed ServiceDeclarationRefusal with zero opaque source; matching Base and ChainPq succeed with exact accessors.
#[test]
fn collected_chain_service_declaration_enforces_identity_and_exposes_accessors() {
    // Arrange
    let stage = stage_id("stage_chain");
    let base_decl = build_chain_member_declaration(ChainMemberDeclarationOverrides {
        identifier: Some(ChainIdentifier::Base),
        ..ChainMemberDeclarationOverrides::default()
    });
    let pq_head = build_settlement_reference(SettlementReferenceOverrides {
        chain_identifier: Some(ChainIdentifier::ChainPq),
        ..SettlementReferenceOverrides::default()
    });
    let mismatch_output =
        build_read_service_declaration_output(ReadServiceDeclarationOutputOverrides {
            member_declaration: Some(base_decl),
            observed_head_reference: Some(pq_head),
        });
    let member_mismatch_params = build_collected_chain_service_declaration_constructor_params(
        CollectedChainServiceDeclarationConstructorParamsOverrides {
            stage_id: Some(Some(stage.clone())),
            expected_chain: Some(ChainIdentifier::ChainPq),
            output: Some(mismatch_output.clone()),
        },
    );
    let head_mismatch_params = build_collected_chain_service_declaration_constructor_params(
        CollectedChainServiceDeclarationConstructorParamsOverrides {
            stage_id: Some(Some(stage.clone())),
            expected_chain: Some(ChainIdentifier::Base),
            output: Some(mismatch_output),
        },
    );
    let expected_refusal = expected_chain_refusal(
        Some(stage),
        ServiceDeclarationRefusalKind::CapabilityReadFailed,
        None,
    );

    // Act
    let member_mismatch_err = CollectedChainServiceDeclaration::try_new(member_mismatch_params)
        .expect_err("member mismatch must fail");
    let head_mismatch_err = CollectedChainServiceDeclaration::try_new(head_mismatch_params)
        .expect_err("head mismatch must fail");
    let ok_base = CollectedChainServiceDeclaration::from_read_result(
        build_chain_service_read_result_params(ChainServiceReadResultParamsOverrides {
            expected_chain: Some(ChainIdentifier::Base),
            ..ChainServiceReadResultParamsOverrides::default()
        }),
    )
    .expect("matching Base read result must admit");
    let ok_pq = build_collected_chain_service_declaration_for_chain(ChainIdentifier::ChainPq);

    // Assert
    for refusal in [&member_mismatch_err, &head_mismatch_err] {
        assert_eq!(refusal, &expected_refusal);
        assert!(
            refusal
                .downcast_source_ref::<ChainServiceDeclarationRefusal>()
                .is_none()
        );
    }
    assert_eq!(ok_base.chain_identifier(), ChainIdentifier::Base);
    assert_eq!(
        ok_base.selection(),
        AdmittedMemberSelection::Chain(ChainIdentifier::Base)
    );
    assert_eq!(
        ok_base.member_declaration().identifier(),
        ChainIdentifier::Base
    );
    assert_eq!(
        ok_base.service_capabilities(),
        ok_base.member_declaration().service_capabilities()
    );
    assert_eq!(
        ok_base.observed_head_reference().chain_identifier(),
        ChainIdentifier::Base
    );
    assert_eq!(ok_pq.chain_identifier(), ChainIdentifier::ChainPq);
    assert_eq!(
        ok_pq.selection(),
        AdmittedMemberSelection::Chain(ChainIdentifier::ChainPq)
    );
} // collected_chain_service_declaration_enforces_identity_and_exposes_accessors

/// Covers: IC-05, BRANCH-CHAIN-DECL-LIFT-REFUSAL
/// Contract: CollectedChainServiceDeclaration::lift_chain_refusal and from_read_result(Err(_)) exhaustively map all seven ServiceDeclarationFailureKind variants to the declared ServiceDeclarationRefusalKind and preserve the upstream chain_port::error::ServiceDeclarationRefusal intact for typed reference downcasting.
/// Arrange: all seven ServiceDeclarationFailureKind cases built through chain_port::error::build_service_declaration_refusal plus one Err ReadServiceDeclarationReturn.
/// Act: lift each refusal via lift_chain_refusal and lift the read error via from_read_result(Err(_)).
/// Assert: every lifted refusal equals the whole expected ServiceDeclarationRefusal with RestoreServiceReachabilityAndRetry recovery action, and downcast_source_ref::<chain_port::error::ServiceDeclarationRefusal>() equals the exact whole upstream refusal.
#[test]
fn lift_chain_refusal_maps_all_seven_failure_kinds_and_preserves_opaque_source() {
    // Arrange
    let stage = stage_id("stage_chain_lift");
    let cases = vec![
        (
            ServiceDeclarationFailureDetail::EndpointUnreachable {
                configured_endpoint_count: 3,
                reachable_endpoint_count: 0,
            },
            ServiceDeclarationRefusalKind::ReadSessionFailed,
        ),
        (
            ServiceDeclarationFailureDetail::TlsProfileRejected {
                expected_profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
            },
            ServiceDeclarationRefusalKind::ReadSessionFailed,
        ),
        (
            ServiceDeclarationFailureDetail::QuorumReadinessInsufficient {
                configured_endpoint_count: 3,
                agreeing_endpoint_count: 1,
                required_endpoint_count: 2,
            },
            ServiceDeclarationRefusalKind::ReadSessionFailed,
        ),
        (
            ServiceDeclarationFailureDetail::ChainIdMismatch {
                expected_chain: ChainIdentifier::Base,
                observed_chain_id: Some(999),
            },
            ServiceDeclarationRefusalKind::CapabilityReadFailed,
        ),
        (
            ServiceDeclarationFailureDetail::ContractBindingInvalid {
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                contract_principal: None,
            },
            ServiceDeclarationRefusalKind::CapabilityReadFailed,
        ),
        (
            ServiceDeclarationFailureDetail::CapabilityPolicyViolation {
                release_form: None,
                hash_card_form: None,
                declaration_error: None,
            },
            ServiceDeclarationRefusalKind::CapabilityReadFailed,
        ),
        (
            ServiceDeclarationFailureDetail::DeclarationInvariantRejected {
                declaration_error: ChainDeclarationError::UnknownIdentifierName {
                    domain: ChainDeclarationDomain::Operation,
                    unrecognized_name: "bad".to_owned(),
                },
            },
            ServiceDeclarationRefusalKind::DeclarationUnavailable,
        ),
    ];
    let expected_default_upstream =
        build_chain_service_declaration_refusal(ChainServiceDeclarationRefusalOverrides::default());

    // Act
    let make_upstream = |detail: ServiceDeclarationFailureDetail| {
        build_chain_service_declaration_refusal(ChainServiceDeclarationRefusalOverrides {
            chain_identifier: Some(ChainIdentifier::Base),
            failure_detail: Some(detail),
            member_source: Some(None),
        })
    };
    let lifted_cases: Vec<(
        ServiceDeclarationRefusal,
        ServiceDeclarationRefusal,
        ChainServiceDeclarationRefusal,
    )> = cases
        .into_iter()
        .map(|(detail, expected_orchestrator_kind)| {
            let expected_upstream = make_upstream(detail.clone());
            let expected_outer = expected_chain_refusal(
                Some(stage.clone()),
                expected_orchestrator_kind,
                Some(make_upstream(detail.clone())),
            );
            let lifted = CollectedChainServiceDeclaration::lift_chain_refusal(
                build_lift_chain_service_refusal_params(LiftChainServiceRefusalParamsOverrides {
                    stage_id: Some(Some(stage.clone())),
                    chain_refusal: Some(make_upstream(detail)),
                }),
            );
            (lifted, expected_outer, expected_upstream)
        })
        .collect();
    let read_err = CollectedChainServiceDeclaration::from_read_result(
        build_chain_service_read_result_params(ChainServiceReadResultParamsOverrides {
            stage_id: Some(Some(stage.clone())),
            expected_chain: Some(ChainIdentifier::Base),
            read_result: Some(Err(build_chain_service_declaration_refusal(
                ChainServiceDeclarationRefusalOverrides::default(),
            ))),
        }),
    )
    .expect_err("Err read result must lift into ServiceDeclarationRefusal");

    // Assert
    for (lifted, expected_outer, expected_upstream) in lifted_cases {
        assert_eq!(lifted, expected_outer);
        assert_eq!(
            lifted.recovery_action(),
            OrchestratorRecoveryAction::RestoreServiceReachabilityAndRetry
        );
        assert_eq!(
            lifted.downcast_source_ref::<ChainServiceDeclarationRefusal>(),
            Some(&expected_upstream)
        );
    }
    assert_eq!(
        read_err,
        expected_chain_refusal(
            Some(stage),
            ServiceDeclarationRefusalKind::ReadSessionFailed,
            Some(build_chain_service_declaration_refusal(
                ChainServiceDeclarationRefusalOverrides::default(),
            )),
        )
    );
    assert_eq!(
        read_err.downcast_source_ref::<ChainServiceDeclarationRefusal>(),
        Some(&expected_default_upstream)
    );
} // lift_chain_refusal_maps_all_seven_failure_kinds_and_preserves_opaque_source

/// Covers: IC-05, BRANCH-CHAIN-SET-DUPLICATE-OR-UNEXPECTED, BRANCH-CHAIN-SET-MISSING-REQUIRED-CHAIN, BRANCH-CHAIN-SET-VALID-AND-ACCESSORS
/// Contract: CollectedChainServiceDeclarations::try_new enforces exact bijection with acyclic_graph.required_chain_service_members(), refusing duplicates/unrequested chains with DeclarationUnavailable and missing required chains with MissingServiceDeclaration, admitting bijective collections with INFO telemetry alongside infallible empty().
/// Arrange: an AcyclicDeclarationGraph requiring Base alone, declarations for Base (single, duplicate, empty, and extra ChainPq), and armed telemetry_capture::capture.
/// Act: call CollectedChainServiceDeclarations::try_new across duplicate, unexpected, missing, and valid cases plus empty(), declarations(), and get().
/// Assert: duplicate, unexpected, and missing refusals equal their whole expected ServiceDeclarationRefusal values, valid admits Base with exact accessors, empty() is empty, and capture records three WARN refusal events and one INFO admission summary.
#[test]
fn collected_chain_service_declarations_enforces_bijection_and_telemetry() {
    // Arrange
    let stage_base = stage_id("stage_base");
    let base_sel = AdmittedMemberSelection::Chain(ChainIdentifier::Base);
    let graph = build_acyclic_declaration_graph(AcyclicDeclarationGraphOverrides {
        selected_stage_members: Some(BTreeMap::from([(stage_base.clone(), base_sel)])),
        reachable_members: Some(BTreeSet::from([base_sel])),
        attributing_stages: Some(BTreeMap::from([(base_sel, stage_base.clone())])),
        deepest_first_construction_order: Some(vec![base_sel]),
        ..AcyclicDeclarationGraphOverrides::default()
    });
    let base_decl = build_collected_chain_service_declaration_for_chain(ChainIdentifier::Base);
    let pq_decl = build_collected_chain_service_declaration_for_chain(ChainIdentifier::ChainPq);

    let guard = arm(build_arm_capture_params(ArmCaptureParamsOverrides {
        targets: Some(vec![DECLARATION_GRAPH_TELEMETRY_TARGET.to_owned()]),
        max_records: Some(32),
    }));

    // Act
    let collect = |decls| {
        CollectedChainServiceDeclarations::try_new(
            build_collected_chain_service_declarations_constructor_params(
                &graph,
                CollectedChainServiceDeclarationsConstructorParamsOverrides {
                    declarations: Some(decls),
                },
            ),
        )
    };
    let dup_err =
        collect(vec![base_decl.clone(), base_decl.clone()]).expect_err("duplicate Base must fail");
    let unexpected_err =
        collect(vec![base_decl.clone(), pq_decl]).expect_err("unrequested ChainPq must fail");
    let missing_err = collect(vec![]).expect_err("missing Base must fail");
    let valid = collect(vec![base_decl.clone()]).expect("exact Base bijection must admit");
    let captured = guard.finish();
    let empty = CollectedChainServiceDeclarations::empty(
        build_empty_collected_chain_service_declarations_params(
            EmptyCollectedChainServiceDeclarationsParamsOverrides::default(),
        ),
    );

    // Assert
    assert_eq!(
        dup_err,
        expected_chain_refusal(
            Some(stage_base.clone()),
            ServiceDeclarationRefusalKind::DeclarationUnavailable,
            None,
        )
    );
    assert_eq!(
        unexpected_err,
        expected_chain_refusal(
            None,
            ServiceDeclarationRefusalKind::DeclarationUnavailable,
            None,
        )
    );
    assert_eq!(
        missing_err,
        expected_chain_refusal(
            Some(stage_base),
            ServiceDeclarationRefusalKind::MissingServiceDeclaration,
            None,
        )
    );
    assert_eq!(valid.declarations().len(), 1);
    assert_eq!(valid.get(ChainIdentifier::Base), Some(&base_decl));
    assert_eq!(valid.get(ChainIdentifier::ChainPq), None);
    assert!(empty.declarations().is_empty());
    assert_eq!(captured.events.len(), 4);
    assert_eq!(captured.events[0].level, tracing::Level::WARN);
    assert_eq!(captured.events[1].level, tracing::Level::WARN);
    assert_eq!(captured.events[2].level, tracing::Level::WARN);
    assert_eq!(captured.events[3].level, tracing::Level::INFO);
    assert_eq!(captured.events[3].field("collected_chain_count"), Some("1"));
} // collected_chain_service_declarations_enforces_bijection_and_telemetry
