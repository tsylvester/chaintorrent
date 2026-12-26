//! Unit tests for Stage-1 `Base` EVM chain-forms static member declaration constants, closed enums, and static projections (`CR-09`, `LC-13`, `BS33`, `S32`, `X33`).

use std::collections::BTreeSet;

use boundary_wrappers::single_use_wrapper::PublicSingleUseMaterialKind;
use chain_forms_port::declaration::{
    ChainDeliveryTranscriptFormDescriptor, ChainFormsCrashRepetition, ChainFormsEffectPosture,
    ChainFormsIdentifier, ChainFormsInnerSelections, ChainFormsOperationKind,
    ChainFormsPlanParamsOverrides, ChainIdentityFormDescriptor,
    ChainIntentTranscriptFormDescriptor, ChainPopTranscriptFormDescriptor,
    ChainStatementTranscriptFormDescriptor, ChainWordLayout, EVM_CHAIN_FORMS_DECLARATION,
    EVM_TRANSCRIPT_DIGEST_BYTES, EVM_WORD_BYTES, build_chain_forms_plan_params,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteChainFormsIdentifier,
};
use protocol_products::credential_forms::AlgebraicCapabilityChoice;
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimVoucherFormDescriptor, EIP712_HASH_BYTES, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier, SignatureSchemeId,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;

use crate::declaration::{
    EVM_ADMITTED_CAPABILITY_CHOICES, EVM_ADMITTED_COMMITMENT_SCHEMES,
    EVM_ADMITTED_COMPATIBILITY_STATEMENT_FORMS, EVM_ADMITTED_DELIVERY_TRANSCRIPT_FORMS,
    EVM_ADMITTED_DEVICE_REGISTRY_SIGNER_SCHEMES, EVM_ADMITTED_OPERATIONS,
    EVM_ADMITTED_POP_TRANSCRIPT_FORMS, EVM_ADMITTED_SINGLE_USE_MATERIAL_KINDS,
    EVM_ADMITTED_STATEMENT_TRANSCRIPT_FORMS, EVM_CHAIN_FORMS_MEMBER_DECLARATION,
    EVM_PQ_ROTATION_AUTHORITY_SCHEMES, EvmChainFormsDeclaration,
    EvmChainFormsDeclarationConstructorParamsOverrides, EvmChainFormsDeclarationDepsOverrides,
    EvmChainFormsDeclarationOverrides, EvmChainFormsDeclarationParamsOverrides,
    EvmChainFormsDeclarationPayloadOverrides, EvmChainFormsDeclarationRefusalKind,
    EvmDeliveryTranscriptFamily, EvmIntentSignerAuthorityClass, EvmPopTranscriptFamily,
    EvmStagePlanCheck, ResolveEvmChainFormsDeclarationFn, build_evm_chain_forms_declaration,
    build_evm_chain_forms_declaration_constructor_params, build_evm_chain_forms_declaration_deps,
    build_evm_chain_forms_declaration_params, build_evm_chain_forms_declaration_payload,
    mock_resolve_evm_chain_forms_declaration,
};
use crate::settings::{EvmChainFormsSettingsOverrides, build_evm_chain_forms_settings};

fn assert_strictly_ascending_and_btreeset_roundtrip<T: Copy + Ord + std::fmt::Debug>(
    label: &str,
    items: &[T],
) {
    assert!(
        items.windows(2).all(|pair| pair[0] < pair[1]),
        "table `{label}` must be strictly ascending under Ord with zero duplicates",
    );
    let round_trip: Vec<T> = items
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    assert_eq!(
        round_trip.as_slice(),
        items,
        "table `{label}` reversed BTreeSet round-trip must reproduce original order",
    );
}

/// Covers: CR-09@v2, LC-13, BS33, S32, X33, BRANCH-CLOSED-SET-ORDER
/// Contract: every closed enum ALL slice, EvmStagePlanCheck Ord ordering, and every EVM_ADMITTED_* and EVM_PQ_ROTATION_AUTHORITY_SCHEMES const table strictly ascends under Ord with zero duplicates and reproduces identically under reversed BTreeSet collection.
/// Arrange: all four closed enum ALL arrays, three ordered EvmStagePlanCheck values (GraphDiscoveryOnly, Evm StagePlan, Pq StagePlan), and all ten static const tables.
/// Act: check adjacent Ord comparisons and BTreeSet round-trips across every enum ALL array, EvmStagePlanCheck sequence, and const table, and compare upstream-complete tables against upstream ALL arrays.
/// Assert: every closed enum ALL slice, EvmStagePlanCheck sequence, and const table strictly ascends and round-trips through BTreeSet; capability, compatibility, commitment, operations, and device-registry tables equal upstream ALL; PQ rotation authority table equals [MlDsa87]; single-use material kinds equal [DeploymentId, SignedIntent, ClaimVoucher]; statement transcript forms equal the 3 EVM delivery forms followed by the 3 EVM PoP forms.
#[test]
fn closed_set_tables_and_enums_strictly_ascend_and_reproduce_in_btreeset() {
    // Arrange
    let evm_plan = build_chain_forms_plan_params(ChainFormsPlanParamsOverrides {
        expected_chain_forms: Some(ChainFormsIdentifier::Evm),
        ..Default::default()
    });
    let pq_plan = build_chain_forms_plan_params(ChainFormsPlanParamsOverrides {
        expected_chain_forms: Some(ChainFormsIdentifier::Pq),
        ..Default::default()
    });
    let plan_checks = [
        EvmStagePlanCheck::GraphDiscoveryOnly,
        EvmStagePlanCheck::StagePlan(evm_plan),
        EvmStagePlanCheck::StagePlan(pq_plan),
    ];

    // Act
    let round_trip_delivery: Vec<EvmDeliveryTranscriptFamily> = EvmDeliveryTranscriptFamily::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let round_trip_checks: Vec<EvmStagePlanCheck> = plan_checks
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(
        round_trip_delivery,
        EvmDeliveryTranscriptFamily::ALL.to_vec()
    );
    assert_eq!(round_trip_checks, plan_checks.to_vec());
    assert_strictly_ascending_and_btreeset_roundtrip(
        "EvmDeliveryTranscriptFamily::ALL",
        &EvmDeliveryTranscriptFamily::ALL,
    );
    assert_strictly_ascending_and_btreeset_roundtrip(
        "EvmPopTranscriptFamily::ALL",
        &EvmPopTranscriptFamily::ALL,
    );
    assert_strictly_ascending_and_btreeset_roundtrip(
        "EvmIntentSignerAuthorityClass::ALL",
        &EvmIntentSignerAuthorityClass::ALL,
    );
    assert_strictly_ascending_and_btreeset_roundtrip(
        "EvmChainFormsDeclarationRefusalKind::ALL",
        &EvmChainFormsDeclarationRefusalKind::ALL,
    );
    assert_strictly_ascending_and_btreeset_roundtrip("EvmStagePlanCheck", &plan_checks);
    assert_strictly_ascending_and_btreeset_roundtrip(
        "EVM_ADMITTED_CAPABILITY_CHOICES",
        &EVM_ADMITTED_CAPABILITY_CHOICES,
    );
    assert_strictly_ascending_and_btreeset_roundtrip(
        "EVM_ADMITTED_COMPATIBILITY_STATEMENT_FORMS",
        &EVM_ADMITTED_COMPATIBILITY_STATEMENT_FORMS,
    );
    assert_strictly_ascending_and_btreeset_roundtrip(
        "EVM_ADMITTED_COMMITMENT_SCHEMES",
        &EVM_ADMITTED_COMMITMENT_SCHEMES,
    );
    assert_strictly_ascending_and_btreeset_roundtrip(
        "EVM_ADMITTED_DELIVERY_TRANSCRIPT_FORMS",
        &EVM_ADMITTED_DELIVERY_TRANSCRIPT_FORMS,
    );
    assert_strictly_ascending_and_btreeset_roundtrip(
        "EVM_ADMITTED_POP_TRANSCRIPT_FORMS",
        &EVM_ADMITTED_POP_TRANSCRIPT_FORMS,
    );
    assert_strictly_ascending_and_btreeset_roundtrip(
        "EVM_ADMITTED_STATEMENT_TRANSCRIPT_FORMS",
        &EVM_ADMITTED_STATEMENT_TRANSCRIPT_FORMS,
    );
    assert_strictly_ascending_and_btreeset_roundtrip(
        "EVM_ADMITTED_OPERATIONS",
        &EVM_ADMITTED_OPERATIONS,
    );
    assert_strictly_ascending_and_btreeset_roundtrip(
        "EVM_ADMITTED_SINGLE_USE_MATERIAL_KINDS",
        &EVM_ADMITTED_SINGLE_USE_MATERIAL_KINDS,
    );
    assert_strictly_ascending_and_btreeset_roundtrip(
        "EVM_ADMITTED_DEVICE_REGISTRY_SIGNER_SCHEMES",
        &EVM_ADMITTED_DEVICE_REGISTRY_SIGNER_SCHEMES,
    );
    assert_strictly_ascending_and_btreeset_roundtrip(
        "EVM_PQ_ROTATION_AUTHORITY_SCHEMES",
        &EVM_PQ_ROTATION_AUTHORITY_SCHEMES,
    );

    assert_eq!(
        EVM_ADMITTED_CAPABILITY_CHOICES,
        AlgebraicCapabilityChoice::ALL
    );
    assert_eq!(
        EVM_ADMITTED_COMPATIBILITY_STATEMENT_FORMS,
        CompatibilityStatementFormDescriptor::ALL
    );
    assert_eq!(EVM_ADMITTED_COMMITMENT_SCHEMES, CommitmentSchemeId::ALL);
    assert_eq!(EVM_ADMITTED_OPERATIONS, ChainFormsOperationKind::ALL);
    assert_eq!(
        EVM_ADMITTED_DEVICE_REGISTRY_SIGNER_SCHEMES,
        SignatureSchemeId::ALL
    );
    assert_eq!(
        EVM_PQ_ROTATION_AUTHORITY_SCHEMES,
        [SignatureSchemeId::MlDsa87]
    );
    assert_eq!(
        EVM_ADMITTED_SINGLE_USE_MATERIAL_KINDS,
        [
            PublicSingleUseMaterialKind::DeploymentId,
            PublicSingleUseMaterialKind::SignedIntent,
            PublicSingleUseMaterialKind::ClaimVoucher,
        ]
    );
    assert_eq!(
        EVM_ADMITTED_STATEMENT_TRANSCRIPT_FORMS,
        [
            ChainStatementTranscriptFormDescriptor::Delivery(
                ChainDeliveryTranscriptFormDescriptor::EvmChainedSchnorr,
            ),
            ChainStatementTranscriptFormDescriptor::Delivery(
                ChainDeliveryTranscriptFormDescriptor::EvmUnchainedLnp22,
            ),
            ChainStatementTranscriptFormDescriptor::Delivery(
                ChainDeliveryTranscriptFormDescriptor::EvmAlternativeDConjunctive,
            ),
            ChainStatementTranscriptFormDescriptor::RecipientPop(
                ChainPopTranscriptFormDescriptor::EvmClassicalSchnorr,
            ),
            ChainStatementTranscriptFormDescriptor::RecipientPop(
                ChainPopTranscriptFormDescriptor::EvmMlweT1ShortKey,
            ),
            ChainStatementTranscriptFormDescriptor::RecipientPop(
                ChainPopTranscriptFormDescriptor::EvmAlternativeDDual,
            ),
        ]
    );
} // closed_set_tables_and_enums_strictly_ascend_and_reproduce_in_btreeset

/// Covers: CR-09@v2, LC-13, BS33, S32, X33, BRANCH-CLOSED-ENUM-NAME-AND-PROJECTION, BRANCH-DELIVERY-FAMILY-SHARED-T3-CONJUNCTIVE, BRANCH-DELIVERY-FAMILY-SHARED-T3-STANDARD
/// Contract: closed enums map exhaustively to distinct lowercase snake-case spellings, delivery and PoP families project bijectively onto Stage-1 Base EVM port descriptors, and carries_shared_t3_context_digest returns true solely for AlternativeDConjunctive.
/// Arrange: ALL arrays of EvmDeliveryTranscriptFamily, EvmPopTranscriptFamily, EvmIntentSignerAuthorityClass, and EvmChainFormsDeclarationRefusalKind.
/// Act: evaluate name(), to_port_descriptor(), and carries_shared_t3_context_digest() across every closed variant.
/// Assert: every spelling array matches its exact canonical lowercase snake-case specification with zero duplicates, port projections match EVM_ADMITTED_DELIVERY_TRANSCRIPT_FORMS and EVM_ADMITTED_POP_TRANSCRIPT_FORMS, and carries_shared_t3_context_digest returns [false, false, true].
#[test]
fn closed_enums_name_projections_and_shared_t3_digest_flags() {
    // Arrange
    let delivery_all = EvmDeliveryTranscriptFamily::ALL;
    let pop_all = EvmPopTranscriptFamily::ALL;
    let authority_all = EvmIntentSignerAuthorityClass::ALL;
    let refusal_all = EvmChainFormsDeclarationRefusalKind::ALL;

    // Act
    let delivery_names = delivery_all.map(EvmDeliveryTranscriptFamily::name);
    let delivery_port = delivery_all.map(EvmDeliveryTranscriptFamily::to_port_descriptor);
    let delivery_shared_t3 =
        delivery_all.map(EvmDeliveryTranscriptFamily::carries_shared_t3_context_digest);
    let pop_names = pop_all.map(EvmPopTranscriptFamily::name);
    let pop_port = pop_all.map(EvmPopTranscriptFamily::to_port_descriptor);
    let authority_names = authority_all.map(EvmIntentSignerAuthorityClass::name);
    let refusal_names = refusal_all.map(EvmChainFormsDeclarationRefusalKind::name);

    // Assert
    assert_eq!(
        delivery_names,
        [
            "chained_schnorr",
            "unchained_lnp22",
            "alternative_d_conjunctive",
        ]
    );
    assert_eq!(delivery_port, EVM_ADMITTED_DELIVERY_TRANSCRIPT_FORMS);
    assert_eq!(delivery_shared_t3, [false, false, true]);
    assert!(
        EvmDeliveryTranscriptFamily::AlternativeDConjunctive.carries_shared_t3_context_digest()
    );
    assert!(!EvmDeliveryTranscriptFamily::ChainedSchnorr.carries_shared_t3_context_digest());
    assert!(!EvmDeliveryTranscriptFamily::UnchainedLnp22.carries_shared_t3_context_digest());
    assert_eq!(
        pop_names,
        [
            "classical_schnorr",
            "mlwe_t1_short_key",
            "alternative_d_dual",
        ]
    );
    assert_eq!(pop_port, EVM_ADMITTED_POP_TRANSCRIPT_FORMS);
    assert_eq!(
        authority_names,
        ["device_registry_account", "post_quantum_rotation_anchor"]
    );
    assert_eq!(
        refusal_names,
        [
            "member_mismatch",
            "plan_params_member_mismatch",
            "disallowed_delivery_purpose",
            "pairwise_pop_refusal",
            "signer_authority_refusal",
            "port_declaration_failure",
        ]
    );
    assert_eq!(
        refusal_names.into_iter().collect::<BTreeSet<_>>().len(),
        refusal_all.len(),
    );
} // closed_enums_name_projections_and_shared_t3_digest_flags

/// Covers: CR-09@v2, LC-13, BS33, S32, X33, BRANCH-EVM-DECLARATION-CONSTRUCT-AND-PROJECT
/// Contract: EvmChainFormsDeclaration::new constructs the Stage-1 Base EVM member declaration from admitted EvmChainFormsSettings and projects every identity, addressing, intent, voucher, anchor, posture, and admitted-slice invariant; mock_resolve_evm_chain_forms_declaration conforms to ResolveEvmChainFormsDeclarationFn.
/// Arrange: builder-produced EvmChainFormsSettings, EvmChainFormsDeclarationConstructorParams, and four-slot mock inputs.
/// Act: construct EvmChainFormsDeclaration::new, invoke every static projection and slice accessor, validate port_declaration(), and invoke mock_resolve_evm_chain_forms_declaration via ResolveEvmChainFormsDeclarationFn.
/// Assert: every projection and static slice equals the exact Stage-1 Base EVM contract values and EVM_CHAIN_FORMS_DECLARATION, performs_irreversible_effect() is false, and the function mock returns Ok(declaration).
#[test]
fn evm_declaration_construct_and_static_projections() {
    // Arrange
    let settings = build_evm_chain_forms_settings(EvmChainFormsSettingsOverrides::default());
    let constructor_params = build_evm_chain_forms_declaration_constructor_params(
        EvmChainFormsDeclarationConstructorParamsOverrides {
            settings: Some(settings),
        },
    );
    let built = build_evm_chain_forms_declaration(EvmChainFormsDeclarationOverrides::default());
    let mock_fn: ResolveEvmChainFormsDeclarationFn = mock_resolve_evm_chain_forms_declaration;
    let deps =
        build_evm_chain_forms_declaration_deps(EvmChainFormsDeclarationDepsOverrides::default());
    let params = build_evm_chain_forms_declaration_params(
        EvmChainFormsDeclarationParamsOverrides::default(),
    );
    let payload = build_evm_chain_forms_declaration_payload(
        EvmChainFormsDeclarationPayloadOverrides::default(),
    );

    // Act
    let declaration = EvmChainFormsDeclaration::new(constructor_params);
    let mock_result = mock_fn(&deps, params, payload);

    // Assert
    assert_eq!(declaration, built);
    assert_eq!(mock_result, Ok(declaration));
    assert_eq!(
        EVM_CHAIN_FORMS_MEMBER_DECLARATION,
        EVM_CHAIN_FORMS_DECLARATION
    );
    assert_eq!(declaration.settings(), settings);
    assert_eq!(declaration.port_declaration(), EVM_CHAIN_FORMS_DECLARATION);
    assert!(declaration.port_declaration().validate().is_ok());
    assert_eq!(declaration.member_identifier(), ChainFormsIdentifier::Evm);
    assert_eq!(
        declaration.suite_chain_forms(),
        SuiteChainFormsIdentifier::Evm
    );
    assert_eq!(declaration.word_layout(), ChainWordLayout::EvmWords256);
    assert_eq!(declaration.word_layout().word_bytes(), EVM_WORD_BYTES);
    assert_eq!(EVM_WORD_BYTES, 32);
    assert_eq!(
        declaration.word_layout().transcript_digest_bytes(),
        EVM_TRANSCRIPT_DIGEST_BYTES,
    );
    assert_eq!(EVM_TRANSCRIPT_DIGEST_BYTES, 32);
    assert_eq!(EIP712_HASH_BYTES, 32);
    assert_eq!(
        declaration.identity_form(),
        ChainIdentityFormDescriptor::EvmBytes20
    );
    assert_eq!(
        declaration.principal_form(),
        PrincipalIdFormDescriptor::EvmBytes20
    );
    assert_eq!(
        declaration.entitlement_form(),
        EntitlementIdFormDescriptor::EvmUint256
    );
    assert_eq!(declaration.caip2_namespace(), Caip2ChainNamespace::Eip155);
    assert_eq!(
        declaration.intent_transcript_form(),
        ChainIntentTranscriptFormDescriptor::EvmEip712,
    );
    assert_eq!(
        declaration.signed_intent_form(),
        SignedIntentFormDescriptor::EvmEip712
    );
    assert_eq!(
        declaration.claim_voucher_form(),
        ClaimVoucherFormDescriptor::BaseDualSigned,
    );
    assert_eq!(
        declaration.required_pq_anchor_form(),
        PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
    );
    assert_eq!(
        declaration.required_replay_keying_mode(),
        ReplayKeyingModeIdentifier::IntentCounter,
    );
    assert!(declaration.requires_handshake_key_commitment_slot());
    assert_eq!(
        declaration.effect_posture(),
        ChainFormsEffectPosture::PureStatelessTransform,
    );
    assert!(!declaration.effect_posture().performs_irreversible_effect());
    assert_eq!(
        declaration.crash_repetition(),
        ChainFormsCrashRepetition::PureDeterministicIdempotent,
    );
    assert_eq!(
        declaration.inner_selections(),
        ChainFormsInnerSelections::None
    );
    assert!(declaration.can_raise_post_admission_refusal());
    assert!(declaration.requires_secret_free_keyed_digest());
    assert_eq!(
        declaration.admitted_delivery_transcript_families(),
        &EvmDeliveryTranscriptFamily::ALL,
    );
    assert_eq!(
        declaration.admitted_pop_transcript_families(),
        &EvmPopTranscriptFamily::ALL,
    );
    assert_eq!(
        declaration.admitted_capability_choices(),
        &EVM_ADMITTED_CAPABILITY_CHOICES,
    );
    assert_eq!(
        declaration.admitted_compatibility_statement_forms(),
        &EVM_ADMITTED_COMPATIBILITY_STATEMENT_FORMS,
    );
    assert_eq!(
        declaration.admitted_commitment_schemes(),
        &EVM_ADMITTED_COMMITMENT_SCHEMES,
    );
    assert_eq!(
        declaration.admitted_single_use_material_kinds(),
        &EVM_ADMITTED_SINGLE_USE_MATERIAL_KINDS,
    );
    assert_eq!(declaration.admitted_operations(), &EVM_ADMITTED_OPERATIONS);
} // evm_declaration_construct_and_static_projections
