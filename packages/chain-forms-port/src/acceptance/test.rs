//! Unit tests proving identifier spellings, wire codes, boundary admissions, refusal diagnostics and source recovery, canonical closed-set ordering, `mock_accept_chain_forms`, pre-operation declaration/plan validation, and `DerivePrincipal` acceptance.

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::delivery_statements::DeliveryStatementFormDescriptor;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::envelope_and_pop_forms::PopStatementFormDescriptor;
use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;

use crate::declaration::{
    ChainAssembleIntentInputFormsOverrides, ChainDeliveryTranscriptFormDescriptor,
    ChainExtractIntentInputFormsOverrides, ChainFormsDeclarationError, ChainFormsIdentifier,
    ChainFormsOperationInputForms, ChainFormsOperationOutputForms,
    ChainIntentTranscriptFormDescriptor, ChainPopTranscriptFormDescriptor,
    ChainStatementInputForms, ChainStatementTranscriptFormDescriptor,
    ChainUnsignedIntentInputFormsOverrides, ChainWordLayout, DeliveryStatementInputFormsOverrides,
    PQ_CHAIN_FORMS_DECLARATION, RecipientPopInputFormsOverrides,
    build_chain_assemble_intent_input_forms, build_chain_extract_intent_input_forms,
    build_chain_unsigned_intent_input_forms, build_delivery_statement_input_forms,
    build_recipient_pop_input_forms,
};

use super::{
    AcceptChainFormsFn, ChainFormsAcceptanceDepsOverrides, ChainFormsAcceptanceDomain,
    ChainFormsAcceptanceParamsOverrides, ChainFormsAcceptancePayloadOverrides,
    ChainFormsAcceptanceSlot, ChainFormsCompositionRefusal, ChainFormsSingleUseInspection,
    build_chain_forms_acceptance_deps, build_chain_forms_acceptance_params,
    build_chain_forms_acceptance_payload, mock_accept_chain_forms,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: IC-05, BRANCH-ACCEPTANCE-IDENTIFIER-SPELLING-AND-WIRE-CODE
/// Contract: every closed variant of ChainFormsAcceptanceDomain, ChainFormsAcceptanceSlot, and ChainFormsSingleUseInspection projects its distinct canonical snake-case spelling and nonzero u8 wire code.
/// Arrange: ChainFormsAcceptanceDomain::ALL (3 variants), ChainFormsAcceptanceSlot::ALL (29 variants), FoldDeclarationOnly, and ReceiptWrapper.
/// Act: project (name, wire_code) pairs across all variants and (mode_name, mode_wire_code) across both inspection modes.
/// Assert: domain pairs match 1..=3, all 29 slot spellings from "member_declaration" to "single_use_custody" match 1..=29 with zero duplicates, and inspection modes match ("fold_declaration_only", 1) and ("receipt_wrapper", 2).
#[test]
fn acceptance_identifiers_project_distinct_spellings_and_nonzero_wire_codes() {
    // Arrange
    let domains = ChainFormsAcceptanceDomain::ALL;
    let slots = ChainFormsAcceptanceSlot::ALL;
    let fold_mode = ChainFormsSingleUseInspection::FoldDeclarationOnly;
    let receipt_mode =
        ChainFormsSingleUseInspection::ReceiptWrapper(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::DeploymentId,
            declared_byte_length: 65,
        });
    let expected_slots = [
        ("member_declaration", 1_u8),
        ("stage_plan_params", 2_u8),
        ("identity_derivation", 3_u8),
        ("handshake_commitment", 4_u8),
        ("post_quantum_anchor", 5_u8),
        ("did_document_anchor", 6_u8),
        ("delivery_statement", 7_u8),
        ("recipient_pop", 8_u8),
        ("compatibility_suite", 9_u8),
        ("release_compatibility_set", 10_u8),
        ("principal_address", 11_u8),
        ("entitlement_token", 12_u8),
        ("interval_transition", 13_u8),
        ("asset_root_commitment", 14_u8),
        ("parameter_set_digest", 15_u8),
        ("settlement_tier", 16_u8),
        ("deployment_hash_card", 17_u8),
        ("content_terms", 18_u8),
        ("payment_asset", 19_u8),
        ("caip2_namespace", 20_u8),
        ("word_layout", 21_u8),
        ("replay_keying", 22_u8),
        ("deployment_allocation", 23_u8),
        ("claim_voucher", 24_u8),
        ("unsigned_intent_transcript", 25_u8),
        ("signer_scheme", 26_u8),
        ("signer_key_commitment", 27_u8),
        ("signed_intent", 28_u8),
        ("single_use_custody", 29_u8),
    ];

    // Act
    let domain_pairs = domains.map(|d| (d.name(), d.wire_code()));
    let slot_pairs = slots.map(|s| (s.name(), s.wire_code()));
    let mode_pairs = [
        (fold_mode.mode_name(), fold_mode.mode_wire_code()),
        (receipt_mode.mode_name(), receipt_mode.mode_wire_code()),
    ];

    // Assert
    assert_eq!(
        domain_pairs,
        [
            ("acceptance_domain", 1_u8),
            ("acceptance_slot", 2_u8),
            ("single_use_inspection_mode", 3_u8),
        ]
    );
    assert_eq!(slot_pairs, expected_slots);
    assert_eq!(
        mode_pairs,
        [("fold_declaration_only", 1_u8), ("receipt_wrapper", 2_u8)]
    );
} // acceptance_identifiers_project_distinct_spellings_and_nonzero_wire_codes

/// Covers: IC-05, BRANCH-ACCEPTANCE-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-ACCEPTANCE-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-ACCEPTANCE-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-ACCEPTANCE-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> admit every declared member of ChainFormsAcceptanceDomain and ChainFormsAcceptanceSlot and fail closed on unknown spellings, reserved 0_u8, and out-of-range codes.
/// Arrange: ALL members of both closed identifier enums plus invalid text ("", uppercase, padded, unknown) and invalid wire codes (0_u8, 4_u8, 30_u8, u8::MAX).
/// Act: evaluate try_from_name, TryFrom::try_from(&str), try_from_wire_code, and TryFrom::try_from(u8) across valid and invalid inputs.
/// Assert: every declared member round-trips by name and wire code, and every invalid input returns UnknownIdentifierName or UnknownWireCode tagged with its target ChainFormsAcceptanceDomain.
#[test]
fn acceptance_identifiers_admit_known_names_and_wire_codes_and_refuse_unknown_inputs() {
    // Arrange
    let invalid_names = [
        "",
        "ACCEPTANCE_DOMAIN",
        " member_declaration ",
        "not_a_slot",
    ];

    // Act
    let domain_zero = ChainFormsAcceptanceDomain::try_from_wire_code(0_u8);
    let domain_oob = ChainFormsAcceptanceDomain::try_from(4_u8);
    let slot_zero = ChainFormsAcceptanceSlot::try_from_wire_code(0_u8);
    let slot_oob = ChainFormsAcceptanceSlot::try_from(30_u8);
    let slot_max = ChainFormsAcceptanceSlot::try_from_wire_code(u8::MAX);

    // Assert
    for domain in ChainFormsAcceptanceDomain::ALL {
        assert_eq!(
            ChainFormsAcceptanceDomain::try_from_name(domain.name()),
            Ok(domain)
        );
        assert_eq!(
            ChainFormsAcceptanceDomain::try_from(domain.name()),
            Ok(domain)
        );
        assert_eq!(
            ChainFormsAcceptanceDomain::try_from_wire_code(domain.wire_code()),
            Ok(domain)
        );
        assert_eq!(
            ChainFormsAcceptanceDomain::try_from(domain.wire_code()),
            Ok(domain)
        );
    }
    for slot in ChainFormsAcceptanceSlot::ALL {
        assert_eq!(
            ChainFormsAcceptanceSlot::try_from_name(slot.name()),
            Ok(slot)
        );
        assert_eq!(ChainFormsAcceptanceSlot::try_from(slot.name()), Ok(slot));
        assert_eq!(
            ChainFormsAcceptanceSlot::try_from_wire_code(slot.wire_code()),
            Ok(slot)
        );
        assert_eq!(
            ChainFormsAcceptanceSlot::try_from(slot.wire_code()),
            Ok(slot)
        );
    }
    for bad in invalid_names {
        assert_eq!(
            ChainFormsAcceptanceDomain::try_from_name(bad),
            Err(ChainFormsCompositionRefusal::UnknownIdentifierName {
                domain: ChainFormsAcceptanceDomain::Domain,
                unrecognized_name: bad.to_owned(),
            })
        );
        assert_eq!(
            ChainFormsAcceptanceSlot::try_from(bad),
            Err(ChainFormsCompositionRefusal::UnknownIdentifierName {
                domain: ChainFormsAcceptanceDomain::CheckedSlot,
                unrecognized_name: bad.to_owned(),
            })
        );
    }
    assert_eq!(
        domain_zero,
        Err(ChainFormsCompositionRefusal::UnknownWireCode {
            domain: ChainFormsAcceptanceDomain::Domain,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        domain_oob,
        Err(ChainFormsCompositionRefusal::UnknownWireCode {
            domain: ChainFormsAcceptanceDomain::Domain,
            wire_code: 4_u8,
        })
    );
    assert_eq!(
        slot_zero,
        Err(ChainFormsCompositionRefusal::UnknownWireCode {
            domain: ChainFormsAcceptanceDomain::CheckedSlot,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        slot_oob,
        Err(ChainFormsCompositionRefusal::UnknownWireCode {
            domain: ChainFormsAcceptanceDomain::CheckedSlot,
            wire_code: 30_u8,
        })
    );
    assert_eq!(
        slot_max,
        Err(ChainFormsCompositionRefusal::UnknownWireCode {
            domain: ChainFormsAcceptanceDomain::CheckedSlot,
            wire_code: u8::MAX,
        })
    );
} // acceptance_identifiers_admit_known_names_and_wire_codes_and_refuse_unknown_inputs

/// Covers: IC-05, LC04, BS33, BRANCH-COMPOSITION-REFUSAL-DISPLAY-AND-SOURCE-NONE, BRANCH-COMPOSITION-REFUSAL-SOURCE-DECLARATION-ERROR
/// Contract: ChainFormsCompositionRefusal satisfies Send + Sync + 'static, formats secret-free diagnostics from canonical name() spellings with Error::source() == None on domain-local variants, and recovers ChainFormsDeclarationError via Error::source() on all four upstream-wrapping variants.
/// Arrange: representative domain-local ChainFormsCompositionRefusal variants and all four ChainFormsDeclarationError-wrapping variants.
/// Act: format each refusal via Display and inspect Error::source() with downcast_ref::<ChainFormsDeclarationError>().
/// Assert: domain-local variants yield None from Error::source() with non-empty canonical-spelling messages, and all four wrapping variants downcast intact to their underlying ChainFormsDeclarationError.
#[test]
fn composition_refusal_formats_secret_free_diagnostics_and_recovers_declaration_error_sources() {
    // Arrange
    assert_send_sync_static::<ChainFormsCompositionRefusal>();
    let local_variants = [
        ChainFormsCompositionRefusal::UnknownIdentifierName {
            domain: ChainFormsAcceptanceDomain::CheckedSlot,
            unrecognized_name: "bad_slot".to_owned(),
        },
        ChainFormsCompositionRefusal::UnknownWireCode {
            domain: ChainFormsAcceptanceDomain::Domain,
            wire_code: 0_u8,
        },
        ChainFormsCompositionRefusal::SelectedMemberDisagreement {
            declared_member: ChainFormsIdentifier::Evm,
            expected_member: ChainFormsIdentifier::Pq,
        },
        ChainFormsCompositionRefusal::WordLayoutConflict {
            slot: ChainFormsAcceptanceSlot::WordLayout,
            expected_layout: ChainWordLayout::PqWords512,
            actual_layout: ChainWordLayout::EvmWords256,
        },
        ChainFormsCompositionRefusal::PrincipalWidthConflict {
            slot: ChainFormsAcceptanceSlot::PrincipalAddress,
            expected_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            actual_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        },
        ChainFormsCompositionRefusal::PlanExpectationViolated {
            slot: ChainFormsAcceptanceSlot::DeploymentHashCard,
        },
        ChainFormsCompositionRefusal::SecretMaterialOnPublicChainSlot {
            slot: ChainFormsAcceptanceSlot::SignedIntent,
            material_kind: SecretMaterialKind::PieceGroupKey,
            custody_class: SecretCustodyClass::MemoryOnly,
        },
    ];
    let decl_err = ChainFormsDeclarationError::InconsistentDeclaration {
        identifier: ChainFormsIdentifier::Evm,
    };
    let plan_err = ChainFormsDeclarationError::InconsistentPlanParams {
        identifier: ChainFormsIdentifier::Pq,
    };
    let delivery_err = ChainFormsDeclarationError::UnsupportedStatementFormForChain {
        chain_forms: ChainFormsIdentifier::Pq,
        statement_form: DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
    };
    let pop_err = ChainFormsDeclarationError::PairwisePopDisallowedOnChain {
        pop_form: PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding,
    };
    let wrapped_cases = [
        (
            ChainFormsCompositionRefusal::InvalidDeclaration {
                slot: ChainFormsAcceptanceSlot::MemberDeclaration,
                source: decl_err.clone(),
            },
            decl_err,
            "member_declaration",
        ),
        (
            ChainFormsCompositionRefusal::InvalidPlanParams {
                slot: ChainFormsAcceptanceSlot::StagePlanParams,
                source: plan_err.clone(),
            },
            plan_err,
            "stage_plan_params",
        ),
        (
            ChainFormsCompositionRefusal::DeliveryTranscriptResolutionFailed {
                chain_forms: ChainFormsIdentifier::Pq,
                statement_form: DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
                source: delivery_err.clone(),
            },
            delivery_err,
            "pq",
        ),
        (
            ChainFormsCompositionRefusal::PopTranscriptResolutionFailed {
                chain_forms: ChainFormsIdentifier::Evm,
                pop_form: PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding,
                source: pop_err.clone(),
            },
            pop_err,
            "evm",
        ),
    ];

    // Act
    let local_rendered: Vec<(String, bool)> = local_variants
        .iter()
        .map(|err| (err.to_string(), err.source().is_none()))
        .collect();

    // Assert
    for (message, has_no_source) in &local_rendered {
        assert!(!message.is_empty());
        assert!(*has_no_source);
    }
    assert!(local_rendered[3].0.contains("pq_words_512"));
    assert!(
        local_rendered[4]
            .0
            .contains("principal_id_protocol_bytes64")
    );
    assert!(local_rendered[6].0.contains("piece_group_key"));
    assert!(local_rendered[6].0.contains("memory_only"));

    for (refusal, expected_inner, expected_token) in wrapped_cases {
        let rendered = refusal.to_string();
        assert!(rendered.contains(expected_token));
        assert!(rendered.contains(&expected_inner.to_string()));
        assert_eq!(
            refusal
                .source()
                .and_then(|src| src.downcast_ref::<ChainFormsDeclarationError>()),
            Some(&expected_inner)
        );
    }
} // composition_refusal_formats_secret_free_diagnostics_and_recovers_declaration_error_sources

/// Covers: IC-05, BRANCH-CLOSED-SET-ORDER
/// Contract: ChainFormsAcceptanceDomain::ALL and ChainFormsAcceptanceSlot::ALL are strictly ascending under derived Ord and wire_code with BTreeSet reproducing ALL, and ChainFormsSingleUseInspection orders FoldDeclarationOnly before ReceiptWrapper(_) and orders ReceiptWrapper values by their carried SingleUseFormDescriptor.
/// Arrange: ALL arrays of ChainFormsAcceptanceDomain and ChainFormsAcceptanceSlot, plus FoldDeclarationOnly and two ReceiptWrapper instances differing in their carried SingleUseFormDescriptor.
/// Act: compare adjacent pairs, collect reversed ALL arrays into BTreeSet, and evaluate Ord and mode_wire_code across ChainFormsSingleUseInspection variants.
/// Assert: every adjacent pair in ALL is strictly ascending under Ord and wire_code, BTreeSet iteration equals ALL, FoldDeclarationOnly < ReceiptWrapper(a) < ReceiptWrapper(b), and mode_wire_code ascends across distinct variants.
#[test]
fn acceptance_closed_sets_obey_canonical_derived_ord_and_wire_code_order() {
    // Arrange
    let fold = ChainFormsSingleUseInspection::FoldDeclarationOnly;
    let receipt_deployment =
        ChainFormsSingleUseInspection::ReceiptWrapper(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::DeploymentId,
            declared_byte_length: 65,
        });
    let receipt_intent =
        ChainFormsSingleUseInspection::ReceiptWrapper(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: 128,
        });

    // Act
    let reversed_domains: BTreeSet<ChainFormsAcceptanceDomain> = ChainFormsAcceptanceDomain::ALL
        .iter()
        .rev()
        .copied()
        .collect();
    let ordered_domains: Vec<ChainFormsAcceptanceDomain> = reversed_domains.into_iter().collect();
    let reversed_slots: BTreeSet<ChainFormsAcceptanceSlot> = ChainFormsAcceptanceSlot::ALL
        .iter()
        .rev()
        .copied()
        .collect();
    let ordered_slots: Vec<ChainFormsAcceptanceSlot> = reversed_slots.into_iter().collect();

    // Assert
    for pair in ChainFormsAcceptanceDomain::ALL.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }
    assert_eq!(ordered_domains.as_slice(), &ChainFormsAcceptanceDomain::ALL);

    for pair in ChainFormsAcceptanceSlot::ALL.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }
    assert_eq!(ordered_slots.as_slice(), &ChainFormsAcceptanceSlot::ALL);

    assert!(fold < receipt_deployment);
    assert!(fold.mode_wire_code() < receipt_deployment.mode_wire_code());
    assert!(receipt_deployment < receipt_intent);
} // acceptance_closed_sets_obey_canonical_derived_ord_and_wire_code_order

/// Covers: IC-05, LC04, BS33, BRANCH-TEST-SUPPORT-MOCK-ACCEPT-CHAIN-FORMS
/// Contract: mock_accept_chain_forms satisfies AcceptChainFormsFn with zero extra parameters and projects valid ChainFormsOperationOutputForms matching (params.declaration.identifier, payload.input_forms).
/// Arrange: AcceptChainFormsFn pointer bound to mock_accept_chain_forms, Evm and Pq acceptance params, and payloads across all five operations (including delivery and PoP statements).
/// Act: invoke mock_fn on every (member, operation) combination.
/// Assert: every call returns Ok(ChainFormsOperationOutputForms) matching the member's addressing/word-layout/transcript/signed-intent projections.
#[test]
fn mock_accept_chain_forms_projects_default_output_forms_for_every_operation_and_member() {
    // Arrange
    let mock_fn: AcceptChainFormsFn = mock_accept_chain_forms;
    let deps = build_chain_forms_acceptance_deps(ChainFormsAcceptanceDepsOverrides);
    let evm_params =
        build_chain_forms_acceptance_params(ChainFormsAcceptanceParamsOverrides::default());
    let pq_params = build_chain_forms_acceptance_params(ChainFormsAcceptanceParamsOverrides {
        declaration: Some(PQ_CHAIN_FORMS_DECLARATION),
        ..ChainFormsAcceptanceParamsOverrides::default()
    });
    let pq_delivery = build_delivery_statement_input_forms(DeliveryStatementInputFormsOverrides {
        statement_form: Some(DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset),
        word_layout: Some(ChainWordLayout::PqWords512),
        ..DeliveryStatementInputFormsOverrides::default()
    });
    let evm_pop = build_recipient_pop_input_forms(RecipientPopInputFormsOverrides::default());

    // Act
    let evm_derived = mock_fn(
        &deps,
        evm_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides::default()),
    );
    let pq_stmt = mock_fn(
        &deps,
        pq_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(ChainFormsOperationInputForms::EncodeStatementTranscript(
                ChainStatementInputForms::DeliveryStatement(pq_delivery),
            )),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );
    let evm_pop_out = mock_fn(
        &deps,
        evm_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(ChainFormsOperationInputForms::EncodeStatementTranscript(
                ChainStatementInputForms::RecipientPopRegistration(evm_pop),
            )),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );
    let pq_unsigned = mock_fn(
        &deps,
        pq_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(
                ChainFormsOperationInputForms::EncodeUnsignedIntentTranscript(
                    build_chain_unsigned_intent_input_forms(
                        ChainUnsignedIntentInputFormsOverrides::default(),
                    ),
                ),
            ),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );
    let pq_assembled = mock_fn(
        &deps,
        pq_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(ChainFormsOperationInputForms::AssembleSignedIntent(
                build_chain_assemble_intent_input_forms(
                    ChainAssembleIntentInputFormsOverrides::default(),
                ),
            )),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );
    let evm_extracted = mock_fn(
        &deps,
        evm_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(
                ChainFormsOperationInputForms::ExtractSignedIntentTranscript(
                    build_chain_extract_intent_input_forms(
                        ChainExtractIntentInputFormsOverrides::default(),
                    ),
                ),
            ),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );

    // Assert
    assert_eq!(
        evm_derived,
        Ok(ChainFormsOperationOutputForms::DerivedPrincipal {
            principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            word_layout: ChainWordLayout::EvmWords256,
        })
    );
    assert_eq!(
        pq_stmt,
        Ok(ChainFormsOperationOutputForms::StatementTranscript(
            ChainStatementTranscriptFormDescriptor::Delivery(
                ChainDeliveryTranscriptFormDescriptor::PqUnchainedLnp22,
            ),
        ))
    );
    assert_eq!(
        evm_pop_out,
        Ok(ChainFormsOperationOutputForms::StatementTranscript(
            ChainStatementTranscriptFormDescriptor::RecipientPop(
                ChainPopTranscriptFormDescriptor::EvmClassicalSchnorr,
            ),
        ))
    );
    assert_eq!(
        pq_unsigned,
        Ok(ChainFormsOperationOutputForms::UnsignedIntentTranscript(
            ChainIntentTranscriptFormDescriptor::PqMlDsa87,
        ))
    );
    assert_eq!(
        pq_assembled,
        Ok(ChainFormsOperationOutputForms::AssembledSignedIntent(
            SignedIntentFormDescriptor::PqNativeMlDsa87,
        ))
    );
    assert_eq!(
        evm_extracted,
        Ok(ChainFormsOperationOutputForms::ExtractedIntentTranscript(
            ChainIntentTranscriptFormDescriptor::EvmEip712,
        ))
    );
} // mock_accept_chain_forms_projects_default_output_forms_for_every_operation_and_member
