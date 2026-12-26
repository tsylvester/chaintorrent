//! Unit tests for member registration, dependency-map validation, call params ordering, and move-only payload projections, recovery, formatting, and test equality in [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use crate::declaration::{
    FIREWALL_PRESENCE_NONCE_BYTES, FirewallIdentifier,
    FirewallMemberDeclarationConstructorParamsOverrides, FirewallOperationKind,
    FirewallPresenceNonceConstructorParamsOverrides, FirewallPresenceSlotFormDescriptor,
    FirewallStageEffectMode, FirewallStagePlanParamsConstructorParamsOverrides,
    build_firewall_member_declaration, build_firewall_presence_nonce,
    build_firewall_stage_plan_params,
};
use crate::port::{
    FirewallInputPartsOverrides, FirewallInvocationEnvelope, FirewallInvocationEnvelopeKind,
    build_firewall_input,
};

use super::interface::{
    FirewallCallConstructionError, FirewallCallDeps, FirewallCallParams, FirewallPortHandle,
    FirewallRegisteredMember, FirewallRegisteredMemberMap,
};
use super::mock::{
    FirewallCallDepsConstructorParamsOverrides, FirewallCallParamsOverrides,
    FirewallCallPayloadOverrides, FirewallRegisteredMemberParamsOverrides,
    build_firewall_call_deps, build_firewall_call_deps_constructor_params,
    build_firewall_call_params, build_firewall_call_payload, build_firewall_registered_member,
    build_firewall_registered_member_params,
};
use super::test_harness::{LocalTestFirewallPort, TestPortFaultMode};

/// Covers: SI-19@v2, BRANCH-REGISTERED-MEMBER-NEW-AND-INSPECT
/// Contract: FirewallRegisteredMember::new seals declaration and port, projects exact declaration, identifier, port handle, port_ref, and secret-free Debug without requiring IFirewallPort: Debug.
/// Arrange: a Macos FirewallMemberDeclaration and a LocalTestFirewallPort handle.
/// Act: construct FirewallRegisteredMember::new and inspect declaration, identifier, port, port_ref, and Debug formatting on params and member.
/// Assert: declaration and identifier equal Macos, Arc::ptr_eq holds on port, port_ref points to the same port, and Debug renders "macos" with declaration metadata.
#[test]
fn registered_member_new_and_accessors_preserve_declaration_port_and_debug() {
    // Arrange
    let declaration =
        build_firewall_member_declaration(FirewallMemberDeclarationConstructorParamsOverrides {
            identifier: Some(FirewallIdentifier::Macos),
            ..Default::default()
        });
    let port: FirewallPortHandle =
        LocalTestFirewallPort::new(FirewallIdentifier::Macos, TestPortFaultMode::Healthy);
    let params = build_firewall_registered_member_params(
        port.clone(),
        FirewallRegisteredMemberParamsOverrides {
            declaration: Some(declaration.clone()),
        },
    );
    let params_debug = format!("{params:?}");

    // Act
    let member = FirewallRegisteredMember::new(params);
    let rendered = format!("{member:?}");

    // Assert
    assert!(params_debug.contains("FirewallRegisteredMemberParams"));
    assert!(params_debug.contains("macos"));
    assert_eq!(member.declaration(), &declaration);
    assert_eq!(member.identifier(), FirewallIdentifier::Macos);
    assert!(std::sync::Arc::ptr_eq(member.port(), &port));
    assert!(std::ptr::eq(
        std::ptr::from_ref(member.port_ref()).cast::<()>(),
        std::sync::Arc::as_ptr(&port).cast::<()>()
    ));
    assert!(rendered.contains("macos"));
    assert!(rendered.contains("FirewallRegisteredMember"));
} // registered_member_new_and_accessors_preserve_declaration_port_and_debug

/// Covers: SI-19@v2, BRANCH-CALL-DEPS-EMPTY-REFUSED, BRANCH-CALL-DEPS-KEY-IDENTIFIER-MISMATCH-REFUSED, BRANCH-CALL-DEPS-TRY-NEW-VALID-AND-LOOKUP, BRANCH-CALL-CONSTRUCTION-ERROR-DISPLAY-AND-SOURCE
/// Contract: FirewallCallDeps::try_new refuses empty maps and key/identifier mismatches at the earliest offending key, admits valid maps, exposes deterministic lookup and projection accessors, and formats FirewallCallConstructionError secret-free with None source.
/// Arrange: empty map, mismatched map (Windows -> Macos member, Macos -> Linux member), and valid two-member map (Windows + Linux).
/// Act: invoke FirewallCallDeps::try_new on all three maps and inspect errors, accessors, and Debug output.
/// Assert: empty fails with EmptyRegisteredMembers, mismatch fails at earliest ascending key Windows -> Macos, valid map resolves member/contains_identifier/registered_identifiers/member_count/Debug, and both errors format secret-free with None source.
#[test]
fn call_deps_try_new_refuses_empty_and_mismatched_keys_and_admits_valid_registry() {
    // Arrange
    let empty_params = build_firewall_call_deps_constructor_params(
        BTreeMap::new(),
        FirewallCallDepsConstructorParamsOverrides,
    );
    let macos_port: FirewallPortHandle =
        LocalTestFirewallPort::new(FirewallIdentifier::Macos, TestPortFaultMode::Healthy);
    let linux_port: FirewallPortHandle =
        LocalTestFirewallPort::new(FirewallIdentifier::Linux, TestPortFaultMode::Healthy);
    let windows_port: FirewallPortHandle =
        LocalTestFirewallPort::new(FirewallIdentifier::Windows, TestPortFaultMode::Healthy);

    let macos_member = build_firewall_registered_member(
        macos_port,
        FirewallRegisteredMemberParamsOverrides {
            declaration: Some(build_firewall_member_declaration(
                FirewallMemberDeclarationConstructorParamsOverrides {
                    identifier: Some(FirewallIdentifier::Macos),
                    ..Default::default()
                },
            )),
        },
    );
    let linux_member = build_firewall_registered_member(
        linux_port,
        FirewallRegisteredMemberParamsOverrides {
            declaration: Some(build_firewall_member_declaration(
                FirewallMemberDeclarationConstructorParamsOverrides {
                    identifier: Some(FirewallIdentifier::Linux),
                    ..Default::default()
                },
            )),
        },
    );
    let windows_member = build_firewall_registered_member(
        windows_port,
        FirewallRegisteredMemberParamsOverrides {
            declaration: Some(build_firewall_member_declaration(
                FirewallMemberDeclarationConstructorParamsOverrides {
                    identifier: Some(FirewallIdentifier::Windows),
                    ..Default::default()
                },
            )),
        },
    );

    let mut mismatched = FirewallRegisteredMemberMap::new();
    mismatched.insert(FirewallIdentifier::Windows, macos_member);
    mismatched.insert(FirewallIdentifier::Macos, linux_member.clone());
    let mismatched_params = build_firewall_call_deps_constructor_params(
        mismatched,
        FirewallCallDepsConstructorParamsOverrides,
    );

    let mut valid_map = FirewallRegisteredMemberMap::new();
    valid_map.insert(FirewallIdentifier::Linux, linux_member);
    valid_map.insert(FirewallIdentifier::Windows, windows_member);

    // Act
    let empty_err =
        FirewallCallDeps::try_new(empty_params).expect_err("empty member map must be refused");
    let mismatch_err = FirewallCallDeps::try_new(mismatched_params)
        .expect_err("mismatched key/identifier must fail at earliest key");
    let deps = build_firewall_call_deps(valid_map, FirewallCallDepsConstructorParamsOverrides);

    // Assert
    assert_eq!(
        empty_err,
        FirewallCallConstructionError::EmptyRegisteredMembers
    );
    assert!(
        empty_err
            .to_string()
            .contains("at least one registered member")
    );
    assert!(empty_err.source().is_none());
    assert_eq!(
        mismatch_err,
        FirewallCallConstructionError::MemberKeyIdentifierMismatch {
            map_key: FirewallIdentifier::Windows,
            declared_identifier: FirewallIdentifier::Macos,
        }
    );
    let mismatch_display = mismatch_err.to_string();
    assert!(mismatch_display.contains("windows"));
    assert!(mismatch_display.contains("macos"));
    assert!(mismatch_err.source().is_none());

    assert_eq!(deps.member_count(), 2);
    assert_eq!(deps.members().len(), 2);
    assert!(deps.contains_identifier(FirewallIdentifier::Windows));
    assert!(deps.contains_identifier(FirewallIdentifier::Linux));
    assert!(!deps.contains_identifier(FirewallIdentifier::Macos));
    assert_eq!(
        deps.member(FirewallIdentifier::Linux)
            .map(FirewallRegisteredMember::identifier),
        Some(FirewallIdentifier::Linux)
    );
    assert!(deps.member(FirewallIdentifier::Macos).is_none());
    assert_eq!(
        deps.registered_identifiers(),
        BTreeSet::from([FirewallIdentifier::Windows, FirewallIdentifier::Linux])
    );
    let debug_text = format!("{deps:?}");
    assert!(debug_text.contains("FirewallCallDeps"));
    assert!(debug_text.contains("member_count"));
} // call_deps_try_new_refuses_empty_and_mismatched_keys_and_admits_valid_registry

/// Covers: SI-19@v2, ST-06@v2, BRANCH-CALL-PARAMS-ORDER
/// Contract: FirewallCallParams sorts strictly by FirewallIdentifier declaration order then FirewallStagePlanParams field order in BTreeSet.
/// Arrange: FirewallCallParams across Windows, Macos, and Linux plus two Linux plans differing in operation kind.
/// Act: insert unsorted FirewallCallParams into BTreeSet and collect into Vec.
/// Assert: BTreeSet iteration order matches strictly ascending (identifier, plan_params) order.
#[test]
fn call_params_order_is_deterministic_across_identifiers_and_plan_params() {
    // Arrange
    let apply_plan = build_firewall_stage_plan_params(
        FirewallStagePlanParamsConstructorParamsOverrides::default(),
    );
    let query_plan =
        build_firewall_stage_plan_params(FirewallStagePlanParamsConstructorParamsOverrides {
            operation_kind: Some(FirewallOperationKind::QueryRule),
            effect_mode: Some(FirewallStageEffectMode::ReadOnlyInspection),
            ..Default::default()
        });
    let win = build_firewall_call_params(FirewallCallParamsOverrides {
        identifier: Some(FirewallIdentifier::Windows),
        plan_params: Some(apply_plan),
    });
    let mac = build_firewall_call_params(FirewallCallParamsOverrides {
        identifier: Some(FirewallIdentifier::Macos),
        plan_params: Some(apply_plan),
    });
    let lin_apply = build_firewall_call_params(FirewallCallParamsOverrides {
        identifier: Some(FirewallIdentifier::Linux),
        plan_params: Some(apply_plan),
    });
    let lin_query = build_firewall_call_params(FirewallCallParamsOverrides {
        identifier: Some(FirewallIdentifier::Linux),
        plan_params: Some(query_plan),
    });

    // Act
    let ordered: Vec<FirewallCallParams> = BTreeSet::from([lin_query, mac, lin_apply, win])
        .into_iter()
        .collect();

    // Assert
    assert_eq!(ordered, vec![win, mac, lin_apply, lin_query]);
} // call_params_order_is_deterministic_across_identifiers_and_plan_params

/// Covers: SI-19@v2, ST-06@v2, BRANCH-CALL-PAYLOAD-FRESH-PROJECTIONS-AND-RECOVERY, BRANCH-CALL-PAYLOAD-RESUME-BY-KEY-PROJECTIONS-AND-RECOVERY, BRANCH-CALL-PAYLOAD-DESCRIPTOR-ONLY-FORMAT-AND-TEST-EQ
/// Contract: FirewallCallPayload exposes exact envelope_kind, fresh_input, input_forms, into_port_payload, and into_unconsumed_presence_nonce across Fresh and ResumeByKey, formats descriptor-only without leaking raw nonce bytes, and implements constant-time test equality.
/// Arrange: two identical Fresh payloads with distinctive 0xAB nonce bytes, a distinct-nonce Fresh payload, and two ResumeByKey payloads.
/// Act: inspect projections, Debug/Display, PartialEq, into_port_payload, and into_unconsumed_presence_nonce.
/// Assert: Fresh and ResumeByKey projections match their envelopes, Debug/Display never leak raw nonce hex "abababab", PartialEq distinguishes differing nonces, and single-use extraction recovers exact nonce bytes by move.
#[test]
fn call_payload_fresh_and_resume_projections_recovery_formatting_and_test_eq() {
    // Arrange
    let sentinel_bytes = vec![0xAB_u8; FIREWALL_PRESENCE_NONCE_BYTES];
    let fresh_a = build_firewall_call_payload(FirewallCallPayloadOverrides {
        envelope: Some(FirewallInvocationEnvelope::Fresh(build_firewall_input(
            FirewallInputPartsOverrides {
                presence_authorization: Some(Some(build_firewall_presence_nonce(
                    FirewallPresenceNonceConstructorParamsOverrides {
                        slot_form: Some(
                            FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32,
                        ),
                        nonce_bytes: Some(vec![0xAB_u8; FIREWALL_PRESENCE_NONCE_BYTES]),
                    },
                ))),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });
    let fresh_b = build_firewall_call_payload(FirewallCallPayloadOverrides {
        envelope: Some(FirewallInvocationEnvelope::Fresh(build_firewall_input(
            FirewallInputPartsOverrides {
                presence_authorization: Some(Some(build_firewall_presence_nonce(
                    FirewallPresenceNonceConstructorParamsOverrides {
                        slot_form: Some(
                            FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32,
                        ),
                        nonce_bytes: Some(vec![0xAB_u8; FIREWALL_PRESENCE_NONCE_BYTES]),
                    },
                ))),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });
    let fresh_diff = build_firewall_call_payload(FirewallCallPayloadOverrides {
        envelope: Some(FirewallInvocationEnvelope::Fresh(build_firewall_input(
            FirewallInputPartsOverrides {
                presence_authorization: Some(Some(build_firewall_presence_nonce(
                    FirewallPresenceNonceConstructorParamsOverrides {
                        slot_form: Some(
                            FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32,
                        ),
                        nonce_bytes: Some(vec![0xCD_u8; FIREWALL_PRESENCE_NONCE_BYTES]),
                    },
                ))),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });
    let resume = build_firewall_call_payload(FirewallCallPayloadOverrides {
        envelope: Some(FirewallInvocationEnvelope::ResumeByKey),
        ..Default::default()
    });
    let resume_for_port = build_firewall_call_payload(FirewallCallPayloadOverrides {
        envelope: Some(FirewallInvocationEnvelope::ResumeByKey),
        ..Default::default()
    });

    // Act
    let fresh_kind = fresh_a.envelope_kind();
    let fresh_has_input = fresh_a.fresh_input().is_some();
    let fresh_presence_form = fresh_a.input_forms().map(|f| f.presence_authorization);
    let fresh_eq_same = fresh_a == fresh_b;
    let fresh_eq_diff = fresh_a == fresh_diff;
    let fresh_eq_resume = fresh_a == resume;
    let fresh_debug = format!("{fresh_a:?}");
    let fresh_display = fresh_a.to_string();
    let port_payload = fresh_a.into_port_payload();
    let recovered = fresh_b
        .into_unconsumed_presence_nonce()
        .expect("fresh payload must recover presence nonce by move");
    let resume_kind = resume.envelope_kind();
    let resume_has_input = resume.fresh_input().is_some();
    let resume_has_forms = resume.input_forms().is_some();
    let resume_display = resume.to_string();
    let resume_port = resume_for_port.into_port_payload();
    let resume_recovered = resume.into_unconsumed_presence_nonce();

    // Assert
    assert_eq!(fresh_kind, FirewallInvocationEnvelopeKind::Fresh);
    assert!(fresh_has_input);
    assert_eq!(
        fresh_presence_form,
        Some(FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32)
    );
    assert!(fresh_eq_same);
    assert!(!fresh_eq_diff);
    assert!(!fresh_eq_resume);
    assert!(fresh_debug.contains("stage_execution"));
    assert!(fresh_display.contains("stage_execution"));
    assert!(!fresh_debug.to_lowercase().contains("abababab"));
    assert!(!fresh_display.to_lowercase().contains("abababab"));
    assert_eq!(
        port_payload.envelope.kind(),
        FirewallInvocationEnvelopeKind::Fresh
    );
    assert_eq!(
        recovered
            .inspect_for_receipt(FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32)
            .expect("recovered nonce inspects cleanly"),
        sentinel_bytes.as_slice()
    );
    assert_eq!(resume_kind, FirewallInvocationEnvelopeKind::ResumeByKey);
    assert!(!resume_has_input);
    assert!(!resume_has_forms);
    assert!(resume_display.contains("ResumeByKey"));
    assert_eq!(
        resume_port.envelope.kind(),
        FirewallInvocationEnvelopeKind::ResumeByKey
    );
    assert!(resume_recovered.is_none());
} // call_payload_fresh_and_resume_projections_recovery_formatting_and_test_eq
