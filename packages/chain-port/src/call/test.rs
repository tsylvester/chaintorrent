//! Unit tests for closed-set ordering, identifier spellings and wire codes, and input/envelope/output projections.

use std::collections::BTreeSet;

use protocol_products::deployment_identity::{
    DeploymentIdConstructorParamsOverrides, EntitlementIdConstructorParamsOverrides,
    PrincipalIdConstructorParamsOverrides, SettlementTierIdentifier, build_deployment_id,
    build_entitlement_id, build_principal_id,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, IntentActionKind,
    IntentNonceConstructorParamsOverrides, build_caip2_chain_id, build_intent_nonce,
};
use protocol_products::merkle_commitment::{
    MerkleRootConstructorParamsOverrides, build_merkle_root,
};

use crate::declaration::{
    ChainInputSlot, ChainOperation, ChainOutputSlot, ResourceEstimationInputForm,
};
use crate::ledger_views::{
    ArchiveEnvelopeLookupKeyOverrides, AttemptContextOverrides,
    AuthorizationEvaluationBatchRequestOverrides, ChainIdentifier, SettlementReferenceOverrides,
    build_archive_envelope_lookup_key, build_attempt_context,
    build_authorization_evaluation_batch_request, build_settlement_reference,
};
use crate::port::{
    AssetLedgerQueryTarget, CurrentSettlementReferenceOutputOverrides,
    EstimateFeeAndResourcesOutputOverrides, EvaluateAuthorizationBatchOutputOverrides,
    EvaluateAuthorizationOutputOverrides, InspectReferenceTierOutputOverrides,
    ReadAccountAndEnvelopeKeysOutputOverrides, ReadAssetSupplyAndParameterSetsOutputOverrides,
    ReadDeploymentAndLocatorsOutputOverrides, ReadEntitlementTransitionsAndLocksOutputOverrides,
    ReadGrantRequestsBatchOutputOverrides, RecoverArchiveEnvelopeOutputOverrides,
    ResourceEstimationTarget, VerifyStateAndEventProofsOutputOverrides,
    build_current_settlement_reference_output, build_estimate_fee_and_resources_output,
    build_evaluate_authorization_batch_output, build_evaluate_authorization_output,
    build_inspect_reference_tier_output, build_read_account_and_envelope_keys_output,
    build_read_asset_supply_and_parameter_sets_output, build_read_deployment_and_locators_output,
    build_read_entitlement_transitions_and_locks_output, build_read_grant_requests_batch_output,
    build_recover_archive_envelope_output, build_verify_state_and_event_proofs_output,
};

use super::interface::{
    ChainCallDepsBuildError, ChainCallDomain, ChainCallInput, ChainCallOutput,
    ChainEndpointOrdinal, ChainInvocationEnvelope, MAX_CONFIGURED_ENDPOINTS_PER_CHAIN,
    PRIMARY_CHAIN_ENDPOINT_INDEX,
};
use super::interface_contract::{ChainContractRunnerSuite, ChainContractVerificationCategory};
use super::mock::{
    ChainCallParamsOverrides, ChainEndpointOrdinalConstructorParamsOverrides,
    build_chain_call_params, build_chain_endpoint_ordinal,
};
use super::test_port_fixture::TestPortMode;

/// Covers: XA-06@v3, BRANCH-CLOSED-SET-ORDER
/// Contract: derived Ord orders ChainCallDomain::ALL, ChainContractRunnerSuite::ALL, ChainContractVerificationCategory::ALL, TestPortMode::ALL, ChainEndpointOrdinal values, and ChainCallParams in strictly ascending order matching wire codes and BTreeSet iteration.
/// Arrange: ALL slices for all four closed enums, all 16 valid ChainEndpointOrdinal values, and two ChainCallParams differing by endpoint_ordinal.
/// Act: check pairwise Ord and wire_code strict monotonicity and collect into BTreeSet.
/// Assert: every ALL slice equals its BTreeSet iteration order, PRIMARY_CHAIN_ENDPOINT_INDEX sorts first, and ChainCallParams sorts deterministically.
#[test]
fn closed_set_enums_ordinals_and_call_params_order_strictly_ascending() {
    // Arrange
    let domains = ChainCallDomain::ALL;
    let suites = ChainContractRunnerSuite::ALL;
    let categories = ChainContractVerificationCategory::ALL;
    let port_modes = TestPortMode::ALL;
    let ordinals: Vec<ChainEndpointOrdinal> = (0_u8..MAX_CONFIGURED_ENDPOINTS_PER_CHAIN)
        .map(|ordinal| {
            build_chain_endpoint_ordinal(ChainEndpointOrdinalConstructorParamsOverrides {
                ordinal: Some(ordinal),
            })
        })
        .collect();
    let p0 = build_chain_call_params(ChainCallParamsOverrides {
        endpoint_ordinal: Some(ordinals[0]),
        ..ChainCallParamsOverrides::default()
    });
    let p1 = build_chain_call_params(ChainCallParamsOverrides {
        endpoint_ordinal: Some(ordinals[1]),
        ..ChainCallParamsOverrides::default()
    });

    // Act
    let domain_set: Vec<ChainCallDomain> = domains
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let suite_set: Vec<ChainContractRunnerSuite> = suites
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let cat_set: Vec<ChainContractVerificationCategory> = categories
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let mode_set: Vec<TestPortMode> = port_modes
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ord_set: Vec<ChainEndpointOrdinal> = ordinals
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert!(
        domains
            .windows(2)
            .all(|w| w[0] < w[1] && w[0].wire_code() < w[1].wire_code())
    );
    assert!(
        suites
            .windows(2)
            .all(|w| w[0] < w[1] && w[0].wire_code() < w[1].wire_code())
    );
    assert!(
        categories
            .windows(2)
            .all(|w| w[0] < w[1] && w[0].wire_code() < w[1].wire_code())
    );
    assert!(port_modes.windows(2).all(|w| w[0] < w[1]));
    assert_eq!(domain_set, domains);
    assert_eq!(suite_set, suites);
    assert_eq!(cat_set, categories);
    assert_eq!(mode_set, port_modes);
    assert_eq!(ord_set, ordinals);
    assert_eq!(ord_set[0].index(), PRIMARY_CHAIN_ENDPOINT_INDEX);
    assert!(p0 < p1);
} // closed_set_enums_ordinals_and_call_params_order_strictly_ascending

/// Covers: XA-06@v3, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: ChainCallDomain, ChainContractRunnerSuite, and ChainContractVerificationCategory map every variant to distinct snake-case spellings and nonzero wire codes, round-trip known inputs, and fail closed on unknown spellings, 0_u8, and out-of-range wire codes.
/// Arrange: all variants across the three closed identifier sets plus invalid spellings and wire codes (0 and 99).
/// Act: call name, wire_code, try_from_name/TryFrom<&str>, and try_from_wire_code/TryFrom<u8> across valid and invalid inputs.
/// Assert: every valid variant round-trips identically and every invalid input yields the exact UnknownDomainSpelling or UnrecognizedWireTag error.
#[test]
fn closed_identifier_admissions_round_trip_and_refuse_unknowns() {
    // Arrange
    let bad_names = ["", "CALL_DOMAIN", " call_domain", "unknown_value"];
    let bad_codes = [0_u8, 99_u8];

    // Act
    let domain_round_trips: Vec<_> = ChainCallDomain::ALL
        .into_iter()
        .map(|v| {
            (
                v,
                ChainCallDomain::try_from_name(v.name()),
                ChainCallDomain::try_from(v.name()),
                ChainCallDomain::try_from_wire_code(v.wire_code()),
                ChainCallDomain::try_from(v.wire_code()),
            )
        })
        .collect();
    let suite_round_trips: Vec<_> = ChainContractRunnerSuite::ALL
        .into_iter()
        .map(|v| {
            (
                v,
                ChainContractRunnerSuite::try_from_name(v.name()),
                ChainContractRunnerSuite::try_from(v.name()),
                ChainContractRunnerSuite::try_from_wire_code(v.wire_code()),
                ChainContractRunnerSuite::try_from(v.wire_code()),
            )
        })
        .collect();
    let category_round_trips: Vec<_> = ChainContractVerificationCategory::ALL
        .into_iter()
        .map(|v| {
            (
                v,
                ChainContractVerificationCategory::try_from_name(v.name()),
                ChainContractVerificationCategory::try_from(v.name()),
                ChainContractVerificationCategory::try_from_wire_code(v.wire_code()),
                ChainContractVerificationCategory::try_from(v.wire_code()),
            )
        })
        .collect();
    let name_refusals: Vec<_> = bad_names
        .into_iter()
        .map(|bad| {
            (
                ChainCallDomain::try_from_name(bad),
                ChainContractRunnerSuite::try_from_name(bad),
                ChainContractVerificationCategory::try_from_name(bad),
            )
        })
        .collect();
    let code_refusals: Vec<_> = bad_codes
        .into_iter()
        .map(|bad_code| {
            (
                bad_code,
                ChainCallDomain::try_from_wire_code(bad_code),
                ChainContractRunnerSuite::try_from_wire_code(bad_code),
                ChainContractVerificationCategory::try_from_wire_code(bad_code),
            )
        })
        .collect();

    // Assert
    for (v, by_name, try_name, by_code, try_code) in domain_round_trips {
        assert_eq!(by_name, Ok(v));
        assert_eq!(try_name, Ok(v));
        assert_eq!(by_code, Ok(v));
        assert_eq!(try_code, Ok(v));
    }
    for (v, by_name, try_name, by_code, try_code) in suite_round_trips {
        assert_eq!(by_name, Ok(v));
        assert_eq!(try_name, Ok(v));
        assert_eq!(by_code, Ok(v));
        assert_eq!(try_code, Ok(v));
    }
    for (v, by_name, try_name, by_code, try_code) in category_round_trips {
        assert_eq!(by_name, Ok(v));
        assert_eq!(try_name, Ok(v));
        assert_eq!(by_code, Ok(v));
        assert_eq!(try_code, Ok(v));
    }
    for (d_err, s_err, c_err) in name_refusals {
        assert_eq!(
            d_err,
            Err(ChainCallDepsBuildError::UnknownDomainSpelling {
                domain: ChainCallDomain::Domain,
            })
        );
        assert_eq!(
            s_err,
            Err(ChainCallDepsBuildError::UnknownDomainSpelling {
                domain: ChainCallDomain::RunnerSuite,
            })
        );
        assert_eq!(
            c_err,
            Err(ChainCallDepsBuildError::UnknownDomainSpelling {
                domain: ChainCallDomain::VerificationCategory,
            })
        );
    }
    for (bad_code, d_err, s_err, c_err) in code_refusals {
        assert_eq!(
            d_err,
            Err(ChainCallDepsBuildError::UnrecognizedWireTag {
                domain: ChainCallDomain::Domain,
                wire_code: bad_code,
            })
        );
        assert_eq!(
            s_err,
            Err(ChainCallDepsBuildError::UnrecognizedWireTag {
                domain: ChainCallDomain::RunnerSuite,
                wire_code: bad_code,
            })
        );
        assert_eq!(
            c_err,
            Err(ChainCallDepsBuildError::UnrecognizedWireTag {
                domain: ChainCallDomain::VerificationCategory,
                wire_code: bad_code,
            })
        );
    }
} // closed_identifier_admissions_round_trip_and_refuse_unknowns

/// Covers: LC-01, LC-04, LC-06, LC-12, XA-06@v3, BRANCH-INPUT-ENVELOPE-AND-OUTPUT-PROJECTIONS
/// Contract: all twelve ChainCallInput variants (including AssetRoot vs AliasKey), ChainInvocationEnvelope arms, and all twelve ChainCallOutput variants project exact ChainOperation, ChainInputSlot, resume bool, and ChainOutputSlot values.
/// Arrange: thirteen ChainCallInput fixtures (including both AssetLedgerQueryTarget arms), Fresh and ResumeByKey envelopes, and all twelve ChainCallOutput variants.
/// Act: invoke operation(), primary_input_slot(), is_resume_by_key(), and output_slot().
/// Assert: every projection matches its exact expected enum variant or bool.
#[test]
fn input_envelope_and_output_projections_cover_all_post_admission_variants() {
    // Arrange
    let reference = build_settlement_reference(SettlementReferenceOverrides::default());
    let principal = build_principal_id(PrincipalIdConstructorParamsOverrides::default());
    let entitlement = build_entitlement_id(EntitlementIdConstructorParamsOverrides::default());
    let root = build_merkle_root(MerkleRootConstructorParamsOverrides::default());
    let dep_id = build_deployment_id(DeploymentIdConstructorParamsOverrides::default());
    let inputs: Vec<(ChainCallInput<'_>, ChainOperation, ChainInputSlot)> = vec![
        (
            ChainCallInput::CurrentSettlementReference {
                target_tier: SettlementTierIdentifier::Soft,
            },
            ChainOperation::CurrentSettlementReference,
            ChainInputSlot::TargetSettlementTier,
        ),
        (
            ChainCallInput::InspectReferenceTier {
                checkpoint: reference,
                observed_now_unix_seconds: 1_700_000_060,
            },
            ChainOperation::InspectReferenceTier,
            ChainInputSlot::ReferenceCheckpoint,
        ),
        (
            ChainCallInput::EvaluateAuthorization {
                reference,
                attempt_context: build_attempt_context(AttemptContextOverrides::default()),
            },
            ChainOperation::EvaluateAuthorization,
            ChainInputSlot::SingleAttemptContext,
        ),
        (
            ChainCallInput::EvaluateAuthorizationBatch {
                batch_request: build_authorization_evaluation_batch_request(
                    AuthorizationEvaluationBatchRequestOverrides::default(),
                ),
            },
            ChainOperation::EvaluateAuthorizationBatch,
            ChainInputSlot::AttemptContextBatch,
        ),
        (
            ChainCallInput::ReadDeploymentAndLocators {
                reference,
                deployment_id: dep_id,
            },
            ChainOperation::ReadDeploymentAndLocators,
            ChainInputSlot::DeploymentLookup,
        ),
        (
            ChainCallInput::ReadAssetSupplyAndParameterSets {
                reference,
                query: AssetLedgerQueryTarget::AssetRoot {
                    asset_root: root,
                    root_product: None,
                },
            },
            ChainOperation::ReadAssetSupplyAndParameterSets,
            ChainInputSlot::AssetRootQuery,
        ),
        (
            ChainCallInput::ReadAssetSupplyAndParameterSets {
                reference,
                query: AssetLedgerQueryTarget::AliasKey {
                    namespace: "crates.io".to_owned(),
                    opaque_version_key: vec![0x11_u8; 4],
                },
            },
            ChainOperation::ReadAssetSupplyAndParameterSets,
            ChainInputSlot::AliasLookupQuery,
        ),
        (
            ChainCallInput::ReadEntitlementTransitionsAndLocks {
                reference,
                entitlement_contract: principal.clone(),
                entitlement_id: entitlement,
                target_interval: None,
            },
            ChainOperation::ReadEntitlementTransitionsAndLocks,
            ChainInputSlot::EntitlementLookup,
        ),
        (
            ChainCallInput::ReadGrantRequestsBatch {
                include_closed_requests: false,
                reference,
                asset_root: root,
                requester_filter: None,
                page_offset: 0,
                max_page_items: 16,
            },
            ChainOperation::ReadGrantRequestsBatch,
            ChainInputSlot::GrantRequestFilter,
        ),
        (
            ChainCallInput::ReadAccountAndEnvelopeKeys {
                suite_filter: None,
                reference,
                account_principal: principal.clone(),
            },
            ChainOperation::ReadAccountAndEnvelopeKeys,
            ChainInputSlot::AccountPrincipalQuery,
        ),
        (
            ChainCallInput::VerifyStateAndEventProofs {
                reference,
                state_slot_queries: Vec::new(),
                event_log_queries: Vec::new(),
                supplied_proof_bundle: None,
            },
            ChainOperation::VerifyStateAndEventProofs,
            ChainInputSlot::StateAndEventProofQuery,
        ),
        (
            ChainCallInput::RecoverArchiveEnvelope {
                minimum_reference: Some(reference),
                lookup_key: build_archive_envelope_lookup_key(
                    ArchiveEnvelopeLookupKeyOverrides::default(),
                ),
            },
            ChainOperation::RecoverArchiveEnvelope,
            ChainInputSlot::ArchiveEnvelopeQuery,
        ),
        (
            ChainCallInput::EstimateFeeAndResources {
                input_form: ResourceEstimationInputForm::UnsignedIntentTranscript(
                    ChainIdentifier::Base
                        .chain_forms_identifier()
                        .intent_transcript_form(),
                ),
                is_priced_settlement: false,
                reference,
                target: ResourceEstimationTarget::UnsignedIntentCall {
                    action_kind: IntentActionKind::Deliver,
                    caip2_chain_id: build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
                        namespace: Some(Caip2ChainNamespace::Eip155),
                        chain_id: Some(8_453),
                    }),
                    acting_principal: principal.clone(),
                    target_contract: principal,
                    intent_nonce: build_intent_nonce(
                        IntentNonceConstructorParamsOverrides::default(),
                    ),
                    call_payload_bytes: vec![0xAA_u8; 4],
                },
            },
            ChainOperation::EstimateFeeAndResources,
            ChainInputSlot::ResourceEstimationTarget,
        ),
    ];

    let outputs: Vec<(ChainCallOutput, ChainOperation, ChainOutputSlot)> = vec![
        (
            ChainCallOutput::CurrentSettlementReference(build_current_settlement_reference_output(
                CurrentSettlementReferenceOutputOverrides::default(),
            )),
            ChainOperation::CurrentSettlementReference,
            ChainOutputSlot::CurrentReference,
        ),
        (
            ChainCallOutput::InspectReferenceTier(build_inspect_reference_tier_output(
                InspectReferenceTierOutputOverrides::default(),
            )),
            ChainOperation::InspectReferenceTier,
            ChainOutputSlot::InspectedReferenceStatus,
        ),
        (
            ChainCallOutput::EvaluateAuthorization(build_evaluate_authorization_output(
                EvaluateAuthorizationOutputOverrides::default(),
            )),
            ChainOperation::EvaluateAuthorization,
            ChainOutputSlot::SingleAuthorizationEvaluation,
        ),
        (
            ChainCallOutput::EvaluateAuthorizationBatch(build_evaluate_authorization_batch_output(
                EvaluateAuthorizationBatchOutputOverrides::default(),
            )),
            ChainOperation::EvaluateAuthorizationBatch,
            ChainOutputSlot::PaginatedAuthorizationBatch,
        ),
        (
            ChainCallOutput::ReadDeploymentAndLocators(build_read_deployment_and_locators_output(
                ReadDeploymentAndLocatorsOutputOverrides::default(),
            )),
            ChainOperation::ReadDeploymentAndLocators,
            ChainOutputSlot::DeploymentAndLocatorsRecord,
        ),
        (
            ChainCallOutput::ReadAssetSupplyAndParameterSets(
                build_read_asset_supply_and_parameter_sets_output(
                    ReadAssetSupplyAndParameterSetsOutputOverrides::default(),
                ),
            ),
            ChainOperation::ReadAssetSupplyAndParameterSets,
            ChainOutputSlot::AssetSupplyAndParameterSetsRecord,
        ),
        (
            ChainCallOutput::ReadEntitlementTransitionsAndLocks(
                build_read_entitlement_transitions_and_locks_output(
                    ReadEntitlementTransitionsAndLocksOutputOverrides::default(),
                ),
            ),
            ChainOperation::ReadEntitlementTransitionsAndLocks,
            ChainOutputSlot::EntitlementTransitionsAndLocksRecord,
        ),
        (
            ChainCallOutput::ReadGrantRequestsBatch(build_read_grant_requests_batch_output(
                ReadGrantRequestsBatchOutputOverrides::default(),
            )),
            ChainOperation::ReadGrantRequestsBatch,
            ChainOutputSlot::PaginatedGrantRequests,
        ),
        (
            ChainCallOutput::ReadAccountAndEnvelopeKeys(
                build_read_account_and_envelope_keys_output(
                    ReadAccountAndEnvelopeKeysOutputOverrides::default(),
                ),
            ),
            ChainOperation::ReadAccountAndEnvelopeKeys,
            ChainOutputSlot::AccountAndEnvelopeKeysRecord,
        ),
        (
            ChainCallOutput::VerifyStateAndEventProofs(build_verify_state_and_event_proofs_output(
                VerifyStateAndEventProofsOutputOverrides::default(),
            )),
            ChainOperation::VerifyStateAndEventProofs,
            ChainOutputSlot::VerifiedStateAndEventProofs,
        ),
        (
            ChainCallOutput::RecoverArchiveEnvelope(build_recover_archive_envelope_output(
                RecoverArchiveEnvelopeOutputOverrides::default(),
            )),
            ChainOperation::RecoverArchiveEnvelope,
            ChainOutputSlot::RecoveredEnvelopeRecord,
        ),
        (
            ChainCallOutput::EstimateFeeAndResources(build_estimate_fee_and_resources_output(
                EstimateFeeAndResourcesOutputOverrides::default(),
            )),
            ChainOperation::EstimateFeeAndResources,
            ChainOutputSlot::ResourceAndSponsorshipEstimate,
        ),
    ];

    // Act
    let projected_inputs: Vec<_> = inputs
        .into_iter()
        .map(|(input, expected_op, expected_slot)| {
            let op = input.operation();
            let slot = input.primary_input_slot();
            let is_resume = ChainInvocationEnvelope::Fresh(Box::new(input)).is_resume_by_key();
            (op, expected_op, slot, expected_slot, is_resume)
        })
        .collect();
    let resume_flag = ChainInvocationEnvelope::ResumeByKey.is_resume_by_key();
    let projected_outputs: Vec<_> = outputs
        .into_iter()
        .map(|(output, expected_op, expected_slot)| {
            (
                output.operation(),
                expected_op,
                output.output_slot(),
                expected_slot,
            )
        })
        .collect();

    // Assert
    for (op, expected_op, slot, expected_slot, is_resume) in projected_inputs {
        assert_eq!(op, expected_op);
        assert_eq!(slot, expected_slot);
        assert!(!is_resume);
    }
    assert!(resume_flag);
    for (op, expected_op, slot, expected_slot) in projected_outputs {
        assert_eq!(op, expected_op);
        assert_eq!(slot, expected_slot);
    }
} // input_envelope_and_output_projections_cover_all_post_admission_variants
