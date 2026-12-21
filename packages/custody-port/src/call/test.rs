//! Unit tests covering call parameter ordering, payload projections/conversions, and secret-free `Debug` diagnostics for [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};

use crate::declaration::{
    CustodyIdentifier, CustodyOperationKind, CustodyStagePlanParamsOverrides, DeviceRole,
    build_custody_stage_plan_params,
};
use crate::error::{CustodyUnconsumedInputsOverrides, build_custody_unconsumed_inputs};
use crate::port::{
    CustodyFamilyInput, CustodyInvocationEnvelope, ProvisionRootAuthorityRequestOverrides,
    build_provision_root_authority_request,
};

use super::interface::{CustodyCallDeps, CustodyCallMember, CustodyCallParams, CustodyCallPayload};
use super::mock::{
    CustodyCallDepsOverrides, CustodyCallMemberOverrides, CustodyCallParamsOverrides,
    CustodyCallPayloadOverrides, build_custody_call_deps, build_custody_call_member,
    build_custody_call_params, build_custody_call_payload,
};
use super::test_support_port::{ConfigurableTestCustodyPort, TestPortMode};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: IW-02@v2, BRANCH-CALL-PARAMS-ORDER
/// Contract: CustodyCallParams derived Ord orders deterministically by identifier then plan_params across Ord::cmp and BTreeSet insertions.
/// Arrange: two CustodyCallParams differing in plan_params device role (Root vs Reader).
/// Act: compare via Ord::cmp and insert into a BTreeSet in reverse order.
/// Assert: Root compares Ordering::Less than Reader, BTreeSet iteration matches canonical ascending order, and Send + Sync + 'static holds.
#[test]
fn custody_call_params_ord_is_deterministic_in_btree_set() {
    // Arrange
    let root = build_custody_call_params(CustodyCallParamsOverrides {
        plan_params: Some(build_custody_stage_plan_params(
            CustodyStagePlanParamsOverrides {
                device_role: Some(DeviceRole::Root),
                operation_kind: Some(CustodyOperationKind::ReadCustodiedMaterial),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let reader = build_custody_call_params(CustodyCallParamsOverrides {
        plan_params: Some(build_custody_stage_plan_params(
            CustodyStagePlanParamsOverrides {
                device_role: Some(DeviceRole::Reader),
                operation_kind: Some(CustodyOperationKind::ReadCustodiedMaterial),
                ..Default::default()
            },
        )),
        ..Default::default()
    });

    // Act
    let cmp_result = root.cmp(&reader);
    let ordered: Vec<CustodyCallParams> = BTreeSet::from([reader, root]).into_iter().collect();

    // Assert
    assert_eq!(cmp_result, Ordering::Less);
    assert!(root < reader);
    assert_eq!(ordered, vec![root, reader]);
    assert_send_sync_static::<CustodyCallParams>();
} // custody_call_params_ord_is_deterministic_in_btree_set

/// Covers: IW-02@v2, IW-04@v2, CR-07@v2, BRANCH-CALL-PAYLOAD-PROJECTIONS-AND-CONVERSIONS
/// Contract: CustodyCallPayload delegates is_resume_by_key and operation_kind, moves cleanly into CustodyPortPayload, and recovers unconsumed wrappers by move.
/// Arrange: Fresh ProvisionRootAuthority payloads, a twin expected CustodyUnconsumedInputs, and a ResumeByKey payload.
/// Act: query is_resume_by_key/operation_kind on both, move one into CustodyPortPayload, and consume another via into_unconsumed_inputs.
/// Assert: Fresh reports (false, Some(ProvisionRootAuthority)) and moves the exact expected unconsumed inputs; ResumeByKey reports (true, None) and moves empty unconsumed inputs.
#[test]
fn custody_call_payload_projects_flags_and_moves_into_port_or_unconsumed() {
    // Arrange
    assert_send_sync_static::<CustodyCallPayload>();
    assert_send_sync_static::<CustodyCallMember>();
    assert_send_sync_static::<CustodyCallDeps>();
    let fresh_for_port = build_custody_call_payload(CustodyCallPayloadOverrides::default());
    let expected_key = fresh_for_port.idempotency_key;
    let fresh_for_recovery = build_custody_call_payload(CustodyCallPayloadOverrides::default());
    let expected_unconsumed = build_custody_unconsumed_inputs(CustodyUnconsumedInputsOverrides {
        secrets: Some(vec![
            build_provision_root_authority_request(
                ProvisionRootAuthorityRequestOverrides::default(),
            )
            .holder_seed,
        ]),
        ..Default::default()
    });
    let resume = build_custody_call_payload(CustodyCallPayloadOverrides {
        envelope: Some(CustodyInvocationEnvelope::ResumeByKey),
        ..Default::default()
    });

    // Act
    let fresh_is_resume = fresh_for_port.is_resume_by_key();
    let fresh_op = fresh_for_port.operation_kind();
    let port_payload = fresh_for_port.into_port_payload();
    let recovered_fresh = fresh_for_recovery.into_unconsumed_inputs();
    let resume_is_resume = resume.is_resume_by_key();
    let resume_op = resume.operation_kind();
    let recovered_resume = resume.into_unconsumed_inputs();

    // Assert
    assert!(!fresh_is_resume);
    assert_eq!(fresh_op, Some(CustodyOperationKind::ProvisionRootAuthority));
    assert_eq!(port_payload.idempotency_key, expected_key);
    assert_eq!(
        port_payload.envelope.operation_kind(),
        Some(CustodyOperationKind::ProvisionRootAuthority)
    );
    assert_eq!(recovered_fresh, expected_unconsumed);
    assert!(resume_is_resume);
    assert_eq!(resume_op, None);
    assert!(recovered_resume.is_empty());
} // custody_call_payload_projects_flags_and_moves_into_port_or_unconsumed

/// Covers: IW-02@v2, CR-07@v2, BRANCH-CALL-DIAGNOSTIC-DEBUG-SECRET-FREE
/// Contract: CustodyCallMember, CustodyCallDeps, and CustodyCallPayload format secret-free Debug diagnostics without Debug on dyn ICustodyPort, and test PartialEq compares payload wrappers deterministically.
/// Arrange: a registered CustodyCallMember/CustodyCallDeps over ConfigurableTestCustodyPort, two identical Fresh payloads carrying marker secret bytes, and a third payload carrying distinct secret bytes.
/// Act: format Debug on member, deps, and payload and compare payload_a against payload_b and payload_c.
/// Assert: Debug output names CustodyCallMember/CustodyCallDeps/Keyring and omits raw secret marker bytes; equal payloads compare equal and distinct payloads compare unequal.
#[test]
fn call_member_deps_and_payload_debug_format_omit_raw_secret_bytes() {
    // Arrange
    let port = Arc::new(ConfigurableTestCustodyPort::new(TestPortMode::Conforming));
    let member = build_custody_call_member(port, CustodyCallMemberOverrides::default());
    let deps = build_custody_call_deps(CustodyCallDepsOverrides {
        members: Some(BTreeMap::from([(
            CustodyIdentifier::Keyring,
            member.clone(),
        )])),
    });
    let payload_a = build_custody_call_payload(CustodyCallPayloadOverrides {
        envelope: Some(CustodyInvocationEnvelope::Fresh(Box::new(
            CustodyFamilyInput::ProvisionRootAuthority(Box::new(
                build_provision_root_authority_request(ProvisionRootAuthorityRequestOverrides {
                    holder_seed: Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::HolderSeed {
                                declared_byte_length: 32,
                            }),
                            secret_bytes: Some(b"CALL_DIAGNOSTIC_SECRET_MARKER_99".to_vec()),
                        },
                    )),
                    ..Default::default()
                }),
            )),
        ))),
        ..Default::default()
    });
    let payload_b = build_custody_call_payload(CustodyCallPayloadOverrides {
        envelope: Some(CustodyInvocationEnvelope::Fresh(Box::new(
            CustodyFamilyInput::ProvisionRootAuthority(Box::new(
                build_provision_root_authority_request(ProvisionRootAuthorityRequestOverrides {
                    holder_seed: Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::HolderSeed {
                                declared_byte_length: 32,
                            }),
                            secret_bytes: Some(b"CALL_DIAGNOSTIC_SECRET_MARKER_99".to_vec()),
                        },
                    )),
                    ..Default::default()
                }),
            )),
        ))),
        ..Default::default()
    });
    let payload_c = build_custody_call_payload(CustodyCallPayloadOverrides {
        envelope: Some(CustodyInvocationEnvelope::Fresh(Box::new(
            CustodyFamilyInput::ProvisionRootAuthority(Box::new(
                build_provision_root_authority_request(ProvisionRootAuthorityRequestOverrides {
                    holder_seed: Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::HolderSeed {
                                declared_byte_length: 32,
                            }),
                            secret_bytes: Some(b"DIFFERENT_SECRET_PAYLOAD_BYTES00".to_vec()),
                        },
                    )),
                    ..Default::default()
                }),
            )),
        ))),
        ..Default::default()
    });

    // Act
    let member_dbg = format!("{member:?}");
    let deps_dbg = format!("{deps:?}");
    let payload_dbg = format!("{payload_a:?}");

    // Assert
    assert!(member_dbg.contains("CustodyCallMember"));
    assert!(member_dbg.contains("Keyring"));
    assert!(deps_dbg.contains("CustodyCallDeps"));
    assert!(deps_dbg.contains("Keyring"));
    assert!(!payload_dbg.contains("CALL_DIAGNOSTIC_SECRET_MARKER"));
    assert_eq!(payload_a, payload_b);
    assert_ne!(payload_a, payload_c);
} // call_member_deps_and_payload_debug_format_omit_raw_secret_bytes
