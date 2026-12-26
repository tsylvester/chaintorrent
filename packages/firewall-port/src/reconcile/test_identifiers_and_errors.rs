//! Unit tests covering closed-set identifiers, wire codes, and codec/construction error Display, Error::source, and compact footprint for [`super`].

use std::collections::BTreeSet;
use std::error::Error;
use std::mem::size_of;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParams,
    ObservedServiceSettlementConstructorParamsOverrides, ObservedSettlementFactKind,
    OutputSlotCustodyMode, SettledOutputSlotConstructorParamsOverrides,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, SettlementOutcomePayload,
    SettlementOutcomeRecordVersion, build_input_fingerprint, build_observed_service_settlement,
    build_settled_output_slot, build_settlement_outcome_envelope, build_stage_idempotency_key,
};
use idempotency_store_port::declaration::{
    IdempotencyNamespace, IdempotencyNamespaceConstructorParams,
    IdempotencyNamespaceConstructorParamsOverrides,
    IdempotencyOutcomeRecordConstructorParamsOverrides, IdempotencyStoreIdentifier,
    MultiUseOutputCustodyMode, OutcomeOutputSlotDeclaration, ValidOutcomeOutputSlotKind,
    ValidOutcomeOutputSlotParams, build_idempotency_namespace, build_idempotency_outcome_record,
};
use protocol_products::deployment_identity::DeploymentIdentityError;

use crate::declaration::{
    FirewallFinalityMode, FirewallIdentifier, FirewallOperationKind, FirewallRuleAppliedStatus,
    FirewallRuleLabel, FirewallRuleLabelConstructorParams,
    FirewallRuleLabelConstructorParamsOverrides, MAX_FIREWALL_RULE_LABEL_BYTES,
    build_firewall_rule_label,
};
use crate::port::{
    FIREWALL_RULE_OUTCOME_CUSTODY_MODE, FirewallOutputConstructorParamsOverrides,
    FirewallPortConstructionError, build_firewall_output,
};

use super::super::{
    FirewallEscalationDisposition, FirewallObservedFactEncodeParamsOverrides,
    FirewallOutcomeCodecError, FirewallOutcomeEncodingVersion, FirewallReconcileConstructionError,
    FirewallReconcileDomain, FirewallReconciliationResolutionKind, FirewallSettledOutcomeSlot,
    FirewallSettledOutcomeSlotConstructorParamsOverrides,
    FirewallSettledRecordDecodeParamsOverrides, MAX_FIREWALL_OBSERVED_FACT_BYTES,
    MIN_FIREWALL_OBSERVED_FACT_BYTES, ReconcileFirewallParamsOverrides,
    build_firewall_observed_fact_encode_params, build_firewall_settled_outcome_slot,
    build_firewall_settled_record_decode_params, build_reconcile_firewall_params,
};

/// Covers: XA-03@v2, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: all four closed unit identifiers order identically to ALL with strictly ascending nonzero wire codes, round-trip name and wire-code admission, refuse unknown spellings and wire codes (including 0_u8), and ReconcileFirewallParams orders deterministically in BTreeSet.
/// Arrange: all four closed identifier ALL slices plus two ReconcileFirewallParams values differing in firewall_identifier.
/// Act: collect into BTreeSet, round-trip try_from_name/TryFrom<&str> and try_from_wire_code/TryFrom<u8>, and probe unknown names and wire codes.
/// Assert: BTreeSet matches ALL verbatim, wire codes are strictly ascending and nonzero, valid inputs return Ok, and unknown inputs return exact domain/version errors.
#[test]
fn closed_set_identifiers_preserve_strict_ord_all_spellings_and_wire_codes() {
    // Arrange
    let win = build_reconcile_firewall_params(ReconcileFirewallParamsOverrides {
        firewall_identifier: Some(FirewallIdentifier::Windows),
        ..Default::default()
    });
    let linux = build_reconcile_firewall_params(ReconcileFirewallParamsOverrides {
        firewall_identifier: Some(FirewallIdentifier::Linux),
        ..Default::default()
    });

    // Act
    let domains: Vec<_> = FirewallReconcileDomain::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let versions: Vec<_> = FirewallOutcomeEncodingVersion::ALL
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let kinds: Vec<_> = FirewallReconciliationResolutionKind::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let escalations: Vec<_> = FirewallEscalationDisposition::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_params: Vec<_> = BTreeSet::from([linux.clone(), win.clone()])
        .into_iter()
        .collect();

    // Assert
    assert_eq!(domains.as_slice(), FirewallReconcileDomain::ALL.as_slice());
    let mut prev_code = 0_u8;
    for item in FirewallReconcileDomain::ALL {
        assert!(item.wire_code() > prev_code);
        prev_code = item.wire_code();
        assert_eq!(
            FirewallReconcileDomain::try_from_name(item.name()),
            Ok(item)
        );
        assert_eq!(FirewallReconcileDomain::try_from(item.name()), Ok(item));
        assert_eq!(
            FirewallReconcileDomain::try_from_wire_code(item.wire_code()),
            Ok(item)
        );
        assert_eq!(
            FirewallReconcileDomain::try_from(item.wire_code()),
            Ok(item)
        );
    }
    assert_eq!(
        FirewallReconcileDomain::try_from_name("unknown_domain"),
        Err(FirewallOutcomeCodecError::UnknownIdentifierName {
            domain: FirewallReconcileDomain::Domain,
            unrecognized_name: "unknown_domain".to_owned(),
        })
    );
    assert_eq!(
        FirewallReconcileDomain::try_from_wire_code(0_u8),
        Err(FirewallOutcomeCodecError::UnknownWireCode {
            domain: FirewallReconcileDomain::Domain,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        FirewallReconcileDomain::try_from_wire_code(99_u8),
        Err(FirewallOutcomeCodecError::UnknownWireCode {
            domain: FirewallReconcileDomain::Domain,
            wire_code: 99_u8,
        })
    );

    assert_eq!(
        versions.as_slice(),
        FirewallOutcomeEncodingVersion::ALL.as_slice()
    );
    assert_eq!(FirewallOutcomeEncodingVersion::V1.name(), "v1");
    assert_eq!(FirewallOutcomeEncodingVersion::V1.wire_code(), 1_u8);
    assert_eq!(
        FirewallOutcomeEncodingVersion::try_from("v1"),
        Ok(FirewallOutcomeEncodingVersion::V1)
    );
    assert_eq!(
        FirewallOutcomeEncodingVersion::try_from(1_u8),
        Ok(FirewallOutcomeEncodingVersion::V1)
    );
    assert_eq!(
        FirewallOutcomeEncodingVersion::try_from_name("v2"),
        Err(FirewallOutcomeCodecError::UnknownIdentifierName {
            domain: FirewallReconcileDomain::OutcomeEncodingVersion,
            unrecognized_name: "v2".to_owned(),
        })
    );
    assert_eq!(
        FirewallOutcomeEncodingVersion::try_from_wire_code(0_u8),
        Err(FirewallOutcomeCodecError::UnsupportedEncodingVersion { wire_code: 0_u8 })
    );
    assert_eq!(
        FirewallOutcomeEncodingVersion::try_from_wire_code(2_u8),
        Err(FirewallOutcomeCodecError::UnsupportedEncodingVersion { wire_code: 2_u8 })
    );

    assert_eq!(
        kinds.as_slice(),
        FirewallReconciliationResolutionKind::ALL.as_slice()
    );
    let mut prev_kind = 0_u8;
    for item in FirewallReconciliationResolutionKind::ALL {
        assert!(item.wire_code() > prev_kind);
        prev_kind = item.wire_code();
        assert_eq!(
            FirewallReconciliationResolutionKind::try_from(item.name()),
            Ok(item)
        );
        assert_eq!(
            FirewallReconciliationResolutionKind::try_from(item.wire_code()),
            Ok(item)
        );
    }
    assert_eq!(
        FirewallReconciliationResolutionKind::try_from_name("other"),
        Err(FirewallOutcomeCodecError::UnknownIdentifierName {
            domain: FirewallReconcileDomain::ResolutionKind,
            unrecognized_name: "other".to_owned(),
        })
    );
    assert_eq!(
        FirewallReconciliationResolutionKind::try_from_wire_code(0_u8),
        Err(FirewallOutcomeCodecError::UnknownWireCode {
            domain: FirewallReconcileDomain::ResolutionKind,
            wire_code: 0_u8,
        })
    );

    assert_eq!(
        escalations.as_slice(),
        FirewallEscalationDisposition::ALL.as_slice()
    );
    let mut prev_esc = 0_u8;
    for item in FirewallEscalationDisposition::ALL {
        assert!(item.wire_code() > prev_esc);
        prev_esc = item.wire_code();
        assert_eq!(
            FirewallEscalationDisposition::try_from(item.name()),
            Ok(item)
        );
        assert_eq!(
            FirewallEscalationDisposition::try_from(item.wire_code()),
            Ok(item)
        );
    }
    assert_eq!(
        FirewallEscalationDisposition::try_from_name("ignore"),
        Err(FirewallOutcomeCodecError::UnknownIdentifierName {
            domain: FirewallReconcileDomain::EscalationDisposition,
            unrecognized_name: "ignore".to_owned(),
        })
    );
    assert_eq!(
        FirewallEscalationDisposition::try_from_wire_code(0_u8),
        Err(FirewallOutcomeCodecError::UnknownWireCode {
            domain: FirewallReconcileDomain::EscalationDisposition,
            wire_code: 0_u8,
        })
    );
    assert_eq!(ordered_params, vec![win, linux]);
} // closed_set_identifiers_preserve_strict_ord_all_spellings_and_wire_codes

/// Covers: XA-03@v2, BRANCH-CODEC-AND-CONSTRUCTION-ERROR-DISPLAY-AND-SOURCE
/// Contract: FirewallOutcomeCodecError and FirewallReconcileConstructionError stay < 128 bytes, format canonical Display strings without raw secrets, and delegate Error::source exclusively on the five upstream codec variants.
/// Arrange: representative variants across all 17 FirewallOutcomeCodecError arms and all 4 FirewallReconcileConstructionError arms.
/// Act: check size_of, format Display, and inspect std::error::Error::source on every variant.
/// Assert: both error types are < 128 bytes, Display is non-empty on every arm, source() is Some on the 5 upstream arms and None on all local and construction arms.
#[test]
fn codec_and_construction_errors_render_secret_free_display_source_and_stay_compact() {
    // Arrange
    let decl_err = FirewallRuleLabel::try_new(FirewallRuleLabelConstructorParams {
        label: String::new(),
    })
    .expect_err("empty label fails");
    let port_err = FirewallPortConstructionError::MissingSettledFencingToken {
        output_form: build_firewall_output(FirewallOutputConstructorParamsOverrides::default())
            .output_form(),
    };
    let id_err = DeploymentIdentityError::UnsupportedEncodingVersion { wire_code: 9 };
    let prim_err = FencingToken::try_new(FencingTokenConstructorParams { sequence: 0 })
        .expect_err("zero fencing token fails");
    let store_decl_err = IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
        namespace: String::new(),
    })
    .expect_err("empty ns fails");

    let upstream_variants = [
        FirewallOutcomeCodecError::Declaration(Box::new(decl_err)),
        FirewallOutcomeCodecError::PortConstruction(Box::new(port_err)),
        FirewallOutcomeCodecError::DeploymentIdentity(Box::new(id_err)),
        FirewallOutcomeCodecError::IdempotencyPrimitive(prim_err),
        FirewallOutcomeCodecError::IdempotencyStoreDeclaration(Box::new(store_decl_err)),
    ];
    let local_variants = [
        FirewallOutcomeCodecError::UnknownIdentifierName {
            domain: FirewallReconcileDomain::ResolutionKind,
            unrecognized_name: "bad".to_owned(),
        },
        FirewallOutcomeCodecError::UnknownWireCode {
            domain: FirewallReconcileDomain::EscalationDisposition,
            wire_code: 7,
        },
        FirewallOutcomeCodecError::UnsupportedEncodingVersion { wire_code: 0 },
        FirewallOutcomeCodecError::UnexpectedOutputSlotIndex {
            expected_slot_index: 0,
            actual_slot_index: 2,
        },
        FirewallOutcomeCodecError::UnexpectedOutputCustodyMode {
            expected_mode: OutputSlotCustodyMode::PublicMultiUse,
            actual_mode: OutputSlotCustodyMode::EncryptedMultiUse,
        },
        FirewallOutcomeCodecError::UnexpectedSlotCount { actual_count: 3 },
        FirewallOutcomeCodecError::ObservedSettlementCannotDecodeAsOutput {
            fact_kind: ObservedSettlementFactKind::NoEffectObserved,
        },
        FirewallOutcomeCodecError::EncodedFrameLengthOutOfBounds {
            actual_bytes: 10,
            min_bytes: 49,
            max_bytes: 256,
        },
        FirewallOutcomeCodecError::TrailingEncodedBytes {
            consumed_bytes: 49,
            total_bytes: 52,
        },
        FirewallOutcomeCodecError::InvalidUtf8RuleLabel,
        FirewallOutcomeCodecError::NonCanonicalReencoding,
        FirewallOutcomeCodecError::ReadOnlyOutputForbiddenInSettlement,
    ];
    let construction_variants = [
        FirewallReconcileConstructionError::EmptyFirewallMembers,
        FirewallReconcileConstructionError::FirewallMemberKeyMismatch {
            map_key: FirewallIdentifier::Windows,
            declared_identifier: FirewallIdentifier::Linux,
        },
        FirewallReconcileConstructionError::EmptyIdempotencyStoreMembers,
        FirewallReconcileConstructionError::IdempotencyStoreMemberKeyMismatch {
            map_key: IdempotencyStoreIdentifier::Redb,
            declared_identifier: IdempotencyStoreIdentifier::Redb,
        },
    ];

    // Act
    let codec_size = size_of::<FirewallOutcomeCodecError>();
    let construction_size = size_of::<FirewallReconcileConstructionError>();

    // Assert
    assert!(codec_size < 128);
    assert!(construction_size < 128);
    for err in &upstream_variants {
        assert!(!err.to_string().is_empty());
        assert!(err.source().is_some());
    }
    for err in &local_variants {
        assert!(!err.to_string().is_empty());
        assert!(err.source().is_none());
    }
    for err in &construction_variants {
        assert!(!err.to_string().is_empty());
        assert!(err.source().is_none());
    }
} // codec_and_construction_errors_render_secret_free_display_source_and_stay_compact

/// Covers: XA-03@v2, BRANCH-OUTCOME-RECORD-OBSERVED-SETTLEMENT-OR-SLOT-COUNT-REFUSED, BRANCH-OUTCOME-RECORD-DECODE-VALID, BRANCH-OBSERVED-FACT-ENCODE-READ-ONLY-REFUSED, BRANCH-OBSERVED-FACT-ENCODE-VALID
/// Contract: decode_outcome_record rejects ObservedSettlement and multi-slot OutputProducts records while decoding single-slot OutputProducts validly; encode_observed_fact refuses QueryRule and emits 11..=138 byte V1 frames for mutating operations.
/// Arrange: an ObservedSettlement outcome record, a 2-slot OutputProducts record, a valid 1-slot OutputProducts record, a read-only QueryRule fact request, and min/max mutating fact requests.
/// Act: call decode_outcome_record and encode_observed_fact across all inputs.
/// Assert: ObservedSettlement and 2-slot records return exact errors, 1-slot decodes identically, QueryRule returns ReadOnlyOutputForbiddenInSettlement, and valid facts lie within MIN..=MAX with leading V1 wire code.
#[test]
fn outcome_record_decode_and_observed_fact_encoding_enforce_arm_slot_count_and_mutation_only() {
    // Arrange
    let ns = build_idempotency_namespace(IdempotencyNamespaceConstructorParamsOverrides {
        namespace: Some("firewall.reconcile.test".to_owned()),
    });
    let stage_key = build_stage_idempotency_key(Default::default());
    let settled_at = stage_key.issued_at_unix_millis().saturating_add(100);
    let fp = build_input_fingerprint(Default::default());
    let valid_output = build_firewall_output(FirewallOutputConstructorParamsOverrides::default());
    let expected_form = valid_output.output_form();
    let encoded =
        build_firewall_settled_outcome_slot(FirewallSettledOutcomeSlotConstructorParamsOverrides {
            output: Some(valid_output.clone()),
        });

    let obs_env =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            record_version: Some(SettlementOutcomeRecordVersion::V1),
            fencing_token: Some(FencingToken::initial()),
            settled_at_unix_millis: Some(settled_at),
            payload: Some(SettlementOutcomePayload::ObservedSettlement(
                build_observed_service_settlement(
                    ObservedServiceSettlementConstructorParamsOverrides {
                        fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
                        observed_at_unix_millis: Some(settled_at),
                        observed_fact_bytes: Some(vec![1, 2, 3]),
                    },
                ),
            )),
        });
    let obs_rec =
        build_idempotency_outcome_record(IdempotencyOutcomeRecordConstructorParamsOverrides {
            namespace: Some(ns.clone()),
            stage_key: Some(stage_key),
            input_fingerprint: Some(fp),
            deduplication_identity: Some(None),
            envelope: Some(obs_env),
            output_slot_declarations: Some(Vec::new()),
        });

    let slot0_decl = OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
        slot_index: 0,
        slot_kind: ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::PublicCanonical),
    });
    let slot1_decl = OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
        slot_index: 1,
        slot_kind: ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::PublicCanonical),
    });
    let second_slot = build_settled_output_slot(SettledOutputSlotConstructorParamsOverrides {
        slot_index: Some(1),
        custody_mode: Some(FIREWALL_RULE_OUTCOME_CUSTODY_MODE),
        encoded_bytes: Some(encoded.slot().encoded_bytes().to_vec()),
    });
    let two_slot_env =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            record_version: Some(SettlementOutcomeRecordVersion::V1),
            fencing_token: Some(FencingToken::initial()),
            settled_at_unix_millis: Some(settled_at),
            payload: Some(SettlementOutcomePayload::OutputProducts {
                slots: vec![encoded.slot().clone(), second_slot],
            }),
        });
    let two_slot_rec =
        build_idempotency_outcome_record(IdempotencyOutcomeRecordConstructorParamsOverrides {
            namespace: Some(ns.clone()),
            stage_key: Some(stage_key),
            input_fingerprint: Some(fp),
            deduplication_identity: Some(None),
            envelope: Some(two_slot_env),
            output_slot_declarations: Some(vec![slot0_decl, slot1_decl]),
        });

    let one_slot_env =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            record_version: Some(SettlementOutcomeRecordVersion::V1),
            fencing_token: Some(FencingToken::initial()),
            settled_at_unix_millis: Some(settled_at),
            payload: Some(SettlementOutcomePayload::OutputProducts {
                slots: vec![encoded.into_slot()],
            }),
        });
    let one_slot_rec =
        build_idempotency_outcome_record(IdempotencyOutcomeRecordConstructorParamsOverrides {
            namespace: Some(ns),
            stage_key: Some(stage_key),
            input_fingerprint: Some(fp),
            deduplication_identity: Some(None),
            envelope: Some(one_slot_env),
            output_slot_declarations: Some(vec![slot0_decl]),
        });

    // Act
    let obs_res = FirewallSettledOutcomeSlot::decode_outcome_record(
        build_firewall_settled_record_decode_params(
            &obs_rec,
            FirewallSettledRecordDecodeParamsOverrides {
                expected_output_form: Some(expected_form),
            },
        ),
    );
    let two_slot_res = FirewallSettledOutcomeSlot::decode_outcome_record(
        build_firewall_settled_record_decode_params(
            &two_slot_rec,
            FirewallSettledRecordDecodeParamsOverrides {
                expected_output_form: Some(expected_form),
            },
        ),
    );
    let one_slot_res = FirewallSettledOutcomeSlot::decode_outcome_record(
        build_firewall_settled_record_decode_params(
            &one_slot_rec,
            FirewallSettledRecordDecodeParamsOverrides {
                expected_output_form: Some(expected_form),
            },
        ),
    );
    let query_fact_res = FirewallSettledOutcomeSlot::encode_observed_fact(
        build_firewall_observed_fact_encode_params(FirewallObservedFactEncodeParamsOverrides {
            planned_operation: Some(FirewallOperationKind::QueryRule),
            ..Default::default()
        }),
    );
    let min_fact = FirewallSettledOutcomeSlot::encode_observed_fact(
        build_firewall_observed_fact_encode_params(FirewallObservedFactEncodeParamsOverrides {
            planned_operation: Some(FirewallOperationKind::ApplyRule),
            finality_mode: Some(FirewallFinalityMode::Compensable),
            observed_status: Some(FirewallRuleAppliedStatus::CommittedActive),
            rule_label: Some(build_firewall_rule_label(
                FirewallRuleLabelConstructorParamsOverrides {
                    label: Some("x".to_owned()),
                },
            )),
            ..Default::default()
        }),
    )
    .expect("min observed fact encodes");
    let max_fact = FirewallSettledOutcomeSlot::encode_observed_fact(
        build_firewall_observed_fact_encode_params(FirewallObservedFactEncodeParamsOverrides {
            planned_operation: Some(FirewallOperationKind::CompensateRule),
            finality_mode: Some(FirewallFinalityMode::Resumable),
            observed_status: Some(FirewallRuleAppliedStatus::Provisional),
            rule_label: Some(build_firewall_rule_label(
                FirewallRuleLabelConstructorParamsOverrides {
                    label: Some("R".repeat(MAX_FIREWALL_RULE_LABEL_BYTES)),
                },
            )),
            ..Default::default()
        }),
    )
    .expect("max observed fact encodes");

    // Assert
    assert_eq!(
        obs_res,
        Err(
            FirewallOutcomeCodecError::ObservedSettlementCannotDecodeAsOutput {
                fact_kind: ObservedSettlementFactKind::NoEffectObserved,
            }
        )
    );
    assert_eq!(
        two_slot_res,
        Err(FirewallOutcomeCodecError::UnexpectedSlotCount { actual_count: 2 })
    );
    assert_eq!(one_slot_res, Ok(valid_output));
    assert_eq!(
        query_fact_res,
        Err(FirewallOutcomeCodecError::ReadOnlyOutputForbiddenInSettlement)
    );
    assert_eq!(min_fact.len(), MIN_FIREWALL_OBSERVED_FACT_BYTES);
    assert_eq!(min_fact[0], FirewallOutcomeEncodingVersion::V1.wire_code());
    assert_eq!(max_fact.len(), 138);
    assert!(max_fact.len() <= MAX_FIREWALL_OBSERVED_FACT_BYTES);
} // outcome_record_decode_and_observed_fact_encoding_enforce_arm_slot_count_and_mutation_only
