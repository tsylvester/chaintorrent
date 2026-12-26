//! Unit tests covering additive V1 outcome-slot encode/decode bounds, framing validation, and canonical round-tripping for [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParamsOverrides, IdempotencyPrimitiveError,
    OutputSlotCustodyMode, SettledOutputSlotConstructorParamsOverrides, build_fencing_token,
    build_settled_output_slot,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor,
    PrincipalIdReceiptParams, ProtocolBytes64PrincipalView, arb_malformed_principal_id,
    build_principal_id,
};
use protocol_products::swarm_locators::{
    Ipv4PeerEndpointOverrides, Ipv6PeerEndpoint, Ipv6PeerEndpointOverrides,
    build_ipv4_peer_endpoint, build_ipv6_peer_endpoint,
};

use crate::declaration::{
    FirewallActiveConsentPolicy, FirewallConsentPolicy, FirewallIdentifier, FirewallInterfaceScope,
    FirewallInterfaceTargetConstructorParamsOverrides, FirewallInterfaceTargetKind,
    FirewallOutputFormDescriptor, FirewallPortMappingPolicy,
    FirewallPortRangeConstructorParamsOverrides, FirewallPortSelectionMode, FirewallPrivilegeScope,
    FirewallRuleAppliedStatus, FirewallRuleBaseFormOverrides,
    FirewallRuleLabelConstructorParamsOverrides, FirewallTransportProtocol,
    MAX_FIREWALL_RULE_LABEL_BYTES, build_firewall_interface_target, build_firewall_port_range,
    build_firewall_rule_base_form, build_firewall_rule_label,
};
use crate::port::{
    FIREWALL_RULE_OUTCOME_CUSTODY_MODE, FIREWALL_RULE_OUTCOME_SLOT_INDEX,
    FirewallConsentTraceDisposition, FirewallOutputConstructorParamsOverrides,
    FirewallPortConstructionError, FirewallPortMappingStatus, build_firewall_output,
};

use super::super::{
    FirewallOutcomeCodecError, FirewallOutcomeEncodingVersion, FirewallReconcileDomain,
    FirewallSettledOutcomeSlot, FirewallSettledOutcomeSlotConstructorParamsOverrides,
    FirewallSettledSlotDecodeParamsOverrides, MAX_FIREWALL_OUTCOME_SLOT_ENCODED_BYTES,
    MIN_FIREWALL_OUTCOME_SLOT_ENCODED_BYTES, build_firewall_settled_outcome_slot,
    build_firewall_settled_outcome_slot_constructor_params,
    build_firewall_settled_slot_decode_params,
};

/// Covers: XA-03@v2, SI-19@v2, ST-06@v2, BRANCH-OUTCOME-ENCODE-READ-ONLY-REFUSED, BRANCH-OUTCOME-ENCODE-PRINCIPAL-RECEIPT-REFUSED, BRANCH-OUTCOME-ENCODE-VALID-AND-INSPECT, BRANCH-OUTCOME-DECODE-VALID
/// Contract: FirewallSettledOutcomeSlot::try_new refuses ObservedRuleStatus outputs and malformed PrincipalIds, and canonically encodes/decodes minimum 49-byte and maximum 238-byte V1 frames across all interface targets.
/// Arrange: a read-only ObservedRuleStatus output, a mutating output with a malformed PrincipalId, a minimum 49-byte EvmBytes20/AllInterfaces/1-byte-label output, a maximum 238-byte ProtocolBytes64/SpecificIpv6/128-byte-label output, and an IPv4 CompensatedRuleRemoved output.
/// Act: encode each candidate via FirewallSettledOutcomeSlot::try_new and decode valid outputs via decode_slot.
/// Assert: read-only returns ReadOnlyOutputForbiddenInSettlement, malformed principal returns exact DeploymentIdentity, min frame is 49 bytes, max frame is 238 bytes (<= 256), and decode_slot reproduces exact outputs.
#[test]
fn outcome_slot_encode_refuses_read_only_and_malformed_principal_and_round_trips_min_max_frames() {
    // Arrange
    let ro_form = FirewallOutputFormDescriptor::ObservedRuleStatus {
        base: build_firewall_rule_base_form(FirewallRuleBaseFormOverrides::default()),
        consent_policy: FirewallConsentPolicy::Prompt,
    };
    let ro_output = build_firewall_output(FirewallOutputConstructorParamsOverrides {
        output_form: Some(ro_form),
        applied_status: Some(FirewallRuleAppliedStatus::Absent),
        port_mapping_status: Some(FirewallPortMappingStatus::Unmapped),
        consent_trace_disposition: Some(FirewallConsentTraceDisposition::ReadOnlyNoPrompt),
        settled_fencing_token: Some(None),
        ..Default::default()
    });
    let malformed_principal = {
        use proptest::strategy::{Strategy, ValueTree};
        use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
        let mut runner = TestRunner::new_with_rng(
            Config::default(),
            TestRng::from_seed(RngAlgorithm::ChaCha, &[0x21_u8; 32]),
        );
        let strat = arb_malformed_principal_id(PrincipalIdFormDescriptor::EvmBytes20);
        strat
            .new_tree(&mut runner)
            .expect("malformed principal draws")
            .current()
    };
    let expected_principal_err = malformed_principal
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: PrincipalIdFormDescriptor::EvmBytes20,
        })
        .expect_err("malformed principal fails receipt decode");
    let bad_principal_output = build_firewall_output(FirewallOutputConstructorParamsOverrides {
        authorizing_principal: Some(malformed_principal),
        ..Default::default()
    });
    let min_output = build_firewall_output(FirewallOutputConstructorParamsOverrides {
        rule_label: Some(build_firewall_rule_label(
            FirewallRuleLabelConstructorParamsOverrides {
                label: Some("a".to_owned()),
            },
        )),
        ..Default::default()
    });
    let ipv6_ep: Ipv6PeerEndpoint = build_ipv6_peer_endpoint(Ipv6PeerEndpointOverrides {
        port: Some(6_881),
        ..Default::default()
    });
    let max_base = build_firewall_rule_base_form(FirewallRuleBaseFormOverrides {
        platform: Some(FirewallIdentifier::Macos),
        protocol: Some(FirewallTransportProtocol::Tcp),
        port_selection_mode: Some(FirewallPortSelectionMode::ExplicitPort),
        interface_scope: Some(FirewallInterfaceScope::SpecificEndpoint),
        port_mapping: Some(FirewallPortMappingPolicy::Off),
        privilege_scope: Some(FirewallPrivilegeScope::ElevatedSystemRule),
        principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
    });
    let max_form = FirewallOutputFormDescriptor::CommittedRuleActive {
        base: max_base,
        consent_policy: FirewallActiveConsentPolicy::PreConsented,
    };
    let max_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: Some(
            protocol_products::deployment_identity::PrincipalIdView::ProtocolBytes64(
                ProtocolBytes64PrincipalView {
                    bytes: [0xAB_u8; BYTES64_IDENTIFIER_BYTES],
                },
            ),
        ),
    });
    let max_output = build_firewall_output(FirewallOutputConstructorParamsOverrides {
        rule_label: Some(build_firewall_rule_label(
            FirewallRuleLabelConstructorParamsOverrides {
                label: Some("Z".repeat(MAX_FIREWALL_RULE_LABEL_BYTES)),
            },
        )),
        output_form: Some(max_form),
        applied_status: Some(FirewallRuleAppliedStatus::CommittedActive),
        effective_port_range: Some(build_firewall_port_range(
            FirewallPortRangeConstructorParamsOverrides {
                start_port: Some(6_881),
                end_port: Some(6_881),
            },
        )),
        effective_interface_target: Some(build_firewall_interface_target(
            FirewallInterfaceTargetConstructorParamsOverrides {
                target: Some(FirewallInterfaceTargetKind::SpecificIpv6(ipv6_ep)),
            },
        )),
        port_mapping_status: Some(FirewallPortMappingStatus::NotRequested),
        consent_trace_disposition: Some(FirewallConsentTraceDisposition::PreConsentedApplied),
        authorizing_principal: Some(max_principal),
        settled_fencing_token: Some(Some(build_fencing_token(
            FencingTokenConstructorParamsOverrides { sequence: Some(42) },
        ))),
    });
    let ipv4_ep = build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
        octets: Some([127, 0, 0, 1]),
        port: Some(6_881),
    });
    let ipv4_form = FirewallOutputFormDescriptor::CompensatedRuleRemoved {
        base: build_firewall_rule_base_form(FirewallRuleBaseFormOverrides {
            interface_scope: Some(FirewallInterfaceScope::SpecificEndpoint),
            ..Default::default()
        }),
        consent_policy: FirewallConsentPolicy::Disabled,
    };
    let ipv4_output = build_firewall_output(FirewallOutputConstructorParamsOverrides {
        output_form: Some(ipv4_form),
        applied_status: Some(FirewallRuleAppliedStatus::CompensatedRemoved),
        effective_interface_target: Some(build_firewall_interface_target(
            FirewallInterfaceTargetConstructorParamsOverrides {
                target: Some(FirewallInterfaceTargetKind::SpecificIpv4(ipv4_ep)),
            },
        )),
        port_mapping_status: Some(FirewallPortMappingStatus::Unmapped),
        consent_trace_disposition: Some(FirewallConsentTraceDisposition::CompensationNoPrompt),
        settled_fencing_token: Some(Some(FencingToken::initial())),
        ..Default::default()
    });

    // Act
    let ro_res = FirewallSettledOutcomeSlot::try_new(
        build_firewall_settled_outcome_slot_constructor_params(
            FirewallSettledOutcomeSlotConstructorParamsOverrides {
                output: Some(ro_output),
            },
        ),
    );
    let principal_res = FirewallSettledOutcomeSlot::try_new(
        build_firewall_settled_outcome_slot_constructor_params(
            FirewallSettledOutcomeSlotConstructorParamsOverrides {
                output: Some(bad_principal_output),
            },
        ),
    );
    let min_encoded = FirewallSettledOutcomeSlot::try_new(
        build_firewall_settled_outcome_slot_constructor_params(
            FirewallSettledOutcomeSlotConstructorParamsOverrides {
                output: Some(min_output.clone()),
            },
        ),
    )
    .expect("min frame encodes");
    let min_decoded =
        FirewallSettledOutcomeSlot::decode_slot(build_firewall_settled_slot_decode_params(
            min_encoded.slot(),
            FirewallSettledSlotDecodeParamsOverrides {
                expected_output_form: Some(min_output.output_form()),
            },
        ))
        .expect("min frame decodes");
    let max_encoded = FirewallSettledOutcomeSlot::try_new(
        build_firewall_settled_outcome_slot_constructor_params(
            FirewallSettledOutcomeSlotConstructorParamsOverrides {
                output: Some(max_output.clone()),
            },
        ),
    )
    .expect("max frame encodes");
    let max_encoded_len = max_encoded.slot().encoded_bytes().len();
    let max_slot = max_encoded.into_slot();
    let max_decoded =
        FirewallSettledOutcomeSlot::decode_slot(build_firewall_settled_slot_decode_params(
            &max_slot,
            FirewallSettledSlotDecodeParamsOverrides {
                expected_output_form: Some(max_form),
            },
        ))
        .expect("max frame decodes");
    let ipv4_encoded =
        build_firewall_settled_outcome_slot(FirewallSettledOutcomeSlotConstructorParamsOverrides {
            output: Some(ipv4_output.clone()),
        });
    let ipv4_decoded =
        FirewallSettledOutcomeSlot::decode_slot(build_firewall_settled_slot_decode_params(
            ipv4_encoded.slot(),
            FirewallSettledSlotDecodeParamsOverrides {
                expected_output_form: Some(ipv4_form),
            },
        ));

    // Assert
    assert_eq!(
        ro_res,
        Err(FirewallOutcomeCodecError::ReadOnlyOutputForbiddenInSettlement)
    );
    assert_eq!(
        principal_res,
        Err(FirewallOutcomeCodecError::DeploymentIdentity(Box::new(
            expected_principal_err
        )))
    );
    assert_eq!(
        min_encoded.encoding_version(),
        FirewallOutcomeEncodingVersion::V1
    );
    assert_eq!(
        min_encoded.slot().encoded_bytes().len(),
        MIN_FIREWALL_OUTCOME_SLOT_ENCODED_BYTES
    );
    assert_eq!(min_decoded, min_output);
    assert_eq!(max_encoded_len, 238);
    assert!(max_encoded_len <= MAX_FIREWALL_OUTCOME_SLOT_ENCODED_BYTES);
    assert_eq!(max_decoded, max_output);
    assert_eq!(ipv4_decoded, Ok(ipv4_output));
} // outcome_slot_encode_refuses_read_only_and_malformed_principal_and_round_trips_min_max_frames

/// Covers: XA-03@v2, BRANCH-OUTCOME-DECODE-SLOT-METADATA-MISMATCH, BRANCH-OUTCOME-DECODE-FRAME-LENGTH-OR-VERSION-REFUSED, BRANCH-OUTCOME-DECODE-MALFORMED-FIELDS-OR-TRAILING-BYTES
/// Contract: decode_slot rejects wrong slot index, wrong custody mode, out-of-bounds lengths, 0_u8 and unsupported versions, unknown inner tags, invalid UTF-8 labels, zero FencingToken, trailing bytes, and expected_output_form mismatches.
/// Arrange: one valid encoded V1 FirewallSettledOutcomeSlot plus mutated slot fixtures targeting each validation guard.
/// Act: invoke FirewallSettledOutcomeSlot::decode_slot across every malformed case.
/// Assert: each case returns the exact expected whole FirewallOutcomeCodecError value.
#[test]
fn outcome_slot_decode_refuses_metadata_length_version_malformed_fields_trailing_and_form_mismatch()
{
    // Arrange
    let valid_output = build_firewall_output(FirewallOutputConstructorParamsOverrides::default());
    let expected_form = valid_output.output_form();
    let valid_slot =
        build_firewall_settled_outcome_slot(FirewallSettledOutcomeSlotConstructorParamsOverrides {
            output: Some(valid_output),
        });
    let canonical_bytes = valid_slot.slot().encoded_bytes().to_vec();

    let wrong_index_slot = build_settled_output_slot(SettledOutputSlotConstructorParamsOverrides {
        slot_index: Some(1),
        custody_mode: Some(FIREWALL_RULE_OUTCOME_CUSTODY_MODE),
        encoded_bytes: Some(canonical_bytes.clone()),
    });
    let wrong_mode_slot = build_settled_output_slot(SettledOutputSlotConstructorParamsOverrides {
        slot_index: Some(FIREWALL_RULE_OUTCOME_SLOT_INDEX),
        custody_mode: Some(OutputSlotCustodyMode::EncryptedMultiUse),
        encoded_bytes: Some(canonical_bytes.clone()),
    });
    let short_slot = build_settled_output_slot(SettledOutputSlotConstructorParamsOverrides {
        slot_index: Some(FIREWALL_RULE_OUTCOME_SLOT_INDEX),
        custody_mode: Some(FIREWALL_RULE_OUTCOME_CUSTODY_MODE),
        encoded_bytes: Some(vec![1_u8; MIN_FIREWALL_OUTCOME_SLOT_ENCODED_BYTES - 1]),
    });
    let oversized_slot = build_settled_output_slot(SettledOutputSlotConstructorParamsOverrides {
        slot_index: Some(FIREWALL_RULE_OUTCOME_SLOT_INDEX),
        custody_mode: Some(FIREWALL_RULE_OUTCOME_CUSTODY_MODE),
        encoded_bytes: Some(vec![1_u8; MAX_FIREWALL_OUTCOME_SLOT_ENCODED_BYTES + 1]),
    });
    let mut zero_ver = canonical_bytes.clone();
    zero_ver[0] = 0_u8;
    let zero_ver_slot = build_settled_output_slot(SettledOutputSlotConstructorParamsOverrides {
        encoded_bytes: Some(zero_ver),
        ..Default::default()
    });
    let mut bad_ver = canonical_bytes.clone();
    bad_ver[0] = 2_u8;
    let bad_ver_slot = build_settled_output_slot(SettledOutputSlotConstructorParamsOverrides {
        encoded_bytes: Some(bad_ver),
        ..Default::default()
    });
    let mut bad_tag = canonical_bytes.clone();
    bad_tag[1] = 0x7F_u8;
    let bad_tag_slot = build_settled_output_slot(SettledOutputSlotConstructorParamsOverrides {
        encoded_bytes: Some(bad_tag),
        ..Default::default()
    });
    let mut bad_utf8 = canonical_bytes.clone();
    bad_utf8[28] = 0xFF_u8;
    let bad_utf8_slot = build_settled_output_slot(SettledOutputSlotConstructorParamsOverrides {
        encoded_bytes: Some(bad_utf8),
        ..Default::default()
    });
    let mut zero_token = canonical_bytes.clone();
    zero_token[17..25].fill(0_u8);
    let zero_token_slot = build_settled_output_slot(SettledOutputSlotConstructorParamsOverrides {
        encoded_bytes: Some(zero_token),
        ..Default::default()
    });
    let mut trailing = canonical_bytes.clone();
    trailing.push(0xAA_u8);
    let trailing_slot = build_settled_output_slot(SettledOutputSlotConstructorParamsOverrides {
        encoded_bytes: Some(trailing),
        ..Default::default()
    });
    let mismatched_form = FirewallOutputFormDescriptor::CommittedRuleActive {
        base: expected_form.base(),
        consent_policy: FirewallActiveConsentPolicy::Prompt,
    };

    // Act
    let wrong_index_res =
        FirewallSettledOutcomeSlot::decode_slot(build_firewall_settled_slot_decode_params(
            &wrong_index_slot,
            FirewallSettledSlotDecodeParamsOverrides {
                expected_output_form: Some(expected_form),
            },
        ));
    let wrong_mode_res =
        FirewallSettledOutcomeSlot::decode_slot(build_firewall_settled_slot_decode_params(
            &wrong_mode_slot,
            FirewallSettledSlotDecodeParamsOverrides {
                expected_output_form: Some(expected_form),
            },
        ));
    let short_res =
        FirewallSettledOutcomeSlot::decode_slot(build_firewall_settled_slot_decode_params(
            &short_slot,
            FirewallSettledSlotDecodeParamsOverrides {
                expected_output_form: Some(expected_form),
            },
        ));
    let oversized_res =
        FirewallSettledOutcomeSlot::decode_slot(build_firewall_settled_slot_decode_params(
            &oversized_slot,
            FirewallSettledSlotDecodeParamsOverrides {
                expected_output_form: Some(expected_form),
            },
        ));
    let zero_ver_res =
        FirewallSettledOutcomeSlot::decode_slot(build_firewall_settled_slot_decode_params(
            &zero_ver_slot,
            FirewallSettledSlotDecodeParamsOverrides {
                expected_output_form: Some(expected_form),
            },
        ));
    let bad_ver_res =
        FirewallSettledOutcomeSlot::decode_slot(build_firewall_settled_slot_decode_params(
            &bad_ver_slot,
            FirewallSettledSlotDecodeParamsOverrides {
                expected_output_form: Some(expected_form),
            },
        ));
    let bad_tag_res =
        FirewallSettledOutcomeSlot::decode_slot(build_firewall_settled_slot_decode_params(
            &bad_tag_slot,
            FirewallSettledSlotDecodeParamsOverrides {
                expected_output_form: Some(expected_form),
            },
        ));
    let bad_utf8_res =
        FirewallSettledOutcomeSlot::decode_slot(build_firewall_settled_slot_decode_params(
            &bad_utf8_slot,
            FirewallSettledSlotDecodeParamsOverrides {
                expected_output_form: Some(expected_form),
            },
        ));
    let zero_token_res =
        FirewallSettledOutcomeSlot::decode_slot(build_firewall_settled_slot_decode_params(
            &zero_token_slot,
            FirewallSettledSlotDecodeParamsOverrides {
                expected_output_form: Some(expected_form),
            },
        ));
    let trailing_res =
        FirewallSettledOutcomeSlot::decode_slot(build_firewall_settled_slot_decode_params(
            &trailing_slot,
            FirewallSettledSlotDecodeParamsOverrides {
                expected_output_form: Some(expected_form),
            },
        ));
    let mismatched_form_res =
        FirewallSettledOutcomeSlot::decode_slot(build_firewall_settled_slot_decode_params(
            valid_slot.slot(),
            FirewallSettledSlotDecodeParamsOverrides {
                expected_output_form: Some(mismatched_form),
            },
        ));

    // Assert
    assert_eq!(
        wrong_index_res,
        Err(FirewallOutcomeCodecError::UnexpectedOutputSlotIndex {
            expected_slot_index: FIREWALL_RULE_OUTCOME_SLOT_INDEX,
            actual_slot_index: 1,
        })
    );
    assert_eq!(
        wrong_mode_res,
        Err(FirewallOutcomeCodecError::UnexpectedOutputCustodyMode {
            expected_mode: FIREWALL_RULE_OUTCOME_CUSTODY_MODE,
            actual_mode: OutputSlotCustodyMode::EncryptedMultiUse,
        })
    );
    assert_eq!(
        short_res,
        Err(FirewallOutcomeCodecError::EncodedFrameLengthOutOfBounds {
            actual_bytes: MIN_FIREWALL_OUTCOME_SLOT_ENCODED_BYTES - 1,
            min_bytes: MIN_FIREWALL_OUTCOME_SLOT_ENCODED_BYTES,
            max_bytes: MAX_FIREWALL_OUTCOME_SLOT_ENCODED_BYTES,
        })
    );
    assert_eq!(
        oversized_res,
        Err(FirewallOutcomeCodecError::EncodedFrameLengthOutOfBounds {
            actual_bytes: MAX_FIREWALL_OUTCOME_SLOT_ENCODED_BYTES + 1,
            min_bytes: MIN_FIREWALL_OUTCOME_SLOT_ENCODED_BYTES,
            max_bytes: MAX_FIREWALL_OUTCOME_SLOT_ENCODED_BYTES,
        })
    );
    assert_eq!(
        zero_ver_res,
        Err(FirewallOutcomeCodecError::UnsupportedEncodingVersion { wire_code: 0_u8 })
    );
    assert_eq!(
        bad_ver_res,
        Err(FirewallOutcomeCodecError::UnsupportedEncodingVersion { wire_code: 2_u8 })
    );
    assert_eq!(
        bad_tag_res,
        Err(FirewallOutcomeCodecError::UnknownWireCode {
            domain: FirewallReconcileDomain::OutcomeEncodingVersion,
            wire_code: 0x7F_u8,
        })
    );
    assert_eq!(
        bad_utf8_res,
        Err(FirewallOutcomeCodecError::InvalidUtf8RuleLabel)
    );
    assert_eq!(
        zero_token_res,
        Err(FirewallOutcomeCodecError::IdempotencyPrimitive(
            IdempotencyPrimitiveError::ZeroFencingToken
        ))
    );
    assert_eq!(
        trailing_res,
        Err(FirewallOutcomeCodecError::TrailingEncodedBytes {
            consumed_bytes: canonical_bytes.len(),
            total_bytes: canonical_bytes.len() + 1,
        })
    );
    assert_eq!(
        mismatched_form_res,
        Err(FirewallOutcomeCodecError::PortConstruction(Box::new(
            FirewallPortConstructionError::OutputFormMismatch {
                expected_form: mismatched_form,
                actual_form: expected_form,
            },
        )))
    );
} // outcome_slot_decode_refuses_metadata_length_version_malformed_fields_trailing_and_form_mismatch
