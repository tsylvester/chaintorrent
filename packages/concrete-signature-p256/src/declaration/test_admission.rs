//! Unit tests for deterministic `RFC 6979` `ECDSA P-256` closed-set layer-role, message-form, and
//! context-policy admission predicates (`CR-03`, `IW-07`, `LC-13`, `LC08`).

use signature_port::declaration::{
    SignatureContextPolicy, SignatureLayerRole, SignatureMessageFormDescriptor,
};

use crate::declaration::{
    P256_ACCEPTED_MESSAGE_FORMS, P256_ADMITTED_LAYER_ROLES, P256_SCHEME_ID,
    P256DeclarationParamsOverrides, build_p256_declaration,
};

/// Covers: CR-03, IW-07, LC-13, LC08, BRANCH-ADMIT-P256-LAYER-ROLE, BRANCH-REFUSE-DISALLOWED-LAYER-ROLE
/// Contract: admits_layer_role returns true for ClaimVoucherAttestation, BaseChainAccountAndIntent, and UpstreamIngestAttestation and false for all five disallowed layer roles, partitioning SignatureLayerRole::ALL cleanly.
/// Arrange: built P256Declaration and an eight-row case table spanning all SignatureLayerRole::ALL variants with their expected admission outcome and branch tag.
/// Act: evaluate declaration.admits_layer_role across each row and filter SignatureLayerRole::ALL.
/// Assert: P256_ADMITTED_LAYER_ROLES matches the three admitted roles, each row matches its expected boolean and layer_role.admits_scheme(P256_SCHEME_ID), and the admitted subset of SignatureLayerRole::ALL equals P256_ADMITTED_LAYER_ROLES exactly.
#[test]
fn admits_layer_role_partitions_admitted_and_disallowed_layer_roles() {
    use SignatureLayerRole as Role;

    // Arrange
    let declaration = build_p256_declaration(P256DeclarationParamsOverrides::default());
    let cases = [
        (
            "claim_voucher_BRANCH-ADMIT-P256-LAYER-ROLE",
            Role::ClaimVoucherAttestation,
            true,
        ),
        (
            "base_chain_BRANCH-ADMIT-P256-LAYER-ROLE",
            Role::BaseChainAccountAndIntent,
            true,
        ),
        (
            "upstream_ingest_BRANCH-ADMIT-P256-LAYER-ROLE",
            Role::UpstreamIngestAttestation,
            true,
        ),
        (
            "handshake_BRANCH-REFUSE-DISALLOWED-LAYER-ROLE",
            Role::HandshakeAndContent,
            false,
        ),
        (
            "did_rfc9964_BRANCH-REFUSE-DISALLOWED-LAYER-ROLE",
            Role::DidRfc9964Profile,
            false,
        ),
        (
            "chain_pq_native_BRANCH-REFUSE-DISALLOWED-LAYER-ROLE",
            Role::ChainPqNativeIntent,
            false,
        ),
        (
            "chain_pq_contract_BRANCH-REFUSE-DISALLOWED-LAYER-ROLE",
            Role::ChainPqContractSigner,
            false,
        ),
        (
            "pq_rotation_BRANCH-REFUSE-DISALLOWED-LAYER-ROLE",
            Role::PqAnchorRotationAndMigration,
            false,
        ),
    ];

    // Act
    let outcomes: Vec<(&str, bool, bool, bool)> = cases
        .into_iter()
        .map(|(case_name, role, expected)| {
            (
                case_name,
                expected,
                declaration.admits_layer_role(role),
                role.admits_scheme(P256_SCHEME_ID),
            )
        })
        .collect();
    let admitted_from_all: Vec<Role> = Role::ALL
        .into_iter()
        .filter(|&role| declaration.admits_layer_role(role))
        .collect();

    // Assert
    assert_eq!(
        P256_ADMITTED_LAYER_ROLES,
        [
            Role::ClaimVoucherAttestation,
            Role::BaseChainAccountAndIntent,
            Role::UpstreamIngestAttestation,
        ],
    );
    for (case_name, expected, actual, scheme_admitted) in outcomes {
        assert_eq!(actual, expected, "{case_name}");
        assert_eq!(actual, scheme_admitted, "{case_name}");
    }
    assert_eq!(admitted_from_all.as_slice(), &P256_ADMITTED_LAYER_ROLES);
} // admits_layer_role_partitions_admitted_and_disallowed_layer_roles

/// Covers: CR-03, IW-07, LC-13, LC08, BRANCH-ADMIT-P256-MESSAGE-FORM, BRANCH-REFUSE-DISALLOWED-MESSAGE-FORM
/// Contract: admits_message_form returns true solely for the four P256_ACCEPTED_MESSAGE_FORMS and false for all six disallowed message forms including Secp256k1-only BaseChainEip712DigestIntent, partitioning SignatureMessageFormDescriptor::ALL cleanly.
/// Arrange: built P256Declaration and a ten-row case table spanning all SignatureMessageFormDescriptor::ALL variants with their expected admission outcome and branch tag.
/// Act: evaluate declaration.admits_message_form across each row and filter SignatureMessageFormDescriptor::ALL.
/// Assert: P256_ACCEPTED_MESSAGE_FORMS matches the four accepted forms, each row matches its expected boolean, message_form.admits_scheme(P256_SCHEME_ID), and membership in member_declaration().accepted_message_forms(), and the admitted subset of SignatureMessageFormDescriptor::ALL equals P256_ACCEPTED_MESSAGE_FORMS exactly.
#[test]
fn admits_message_form_partitions_accepted_and_disallowed_message_forms() {
    use SignatureMessageFormDescriptor as Form;

    // Arrange
    let declaration = build_p256_declaration(P256DeclarationParamsOverrides::default());
    let cases = [
        (
            "claim_voucher_BRANCH-ADMIT-P256-MESSAGE-FORM",
            Form::ClaimVoucherNonEmptyContext,
            true,
        ),
        (
            "base_explicit_BRANCH-ADMIT-P256-MESSAGE-FORM",
            Form::BaseChainExplicitContextIntent,
            true,
        ),
        (
            "ingest_empty_BRANCH-ADMIT-P256-MESSAGE-FORM",
            Form::UpstreamIngestEmptyContext,
            true,
        ),
        (
            "ingest_non_empty_BRANCH-ADMIT-P256-MESSAGE-FORM",
            Form::UpstreamIngestNonEmptyContext,
            true,
        ),
        (
            "handshake_BRANCH-REFUSE-DISALLOWED-MESSAGE-FORM",
            Form::HandshakeAndContentNonEmptyContext,
            false,
        ),
        (
            "did_rfc9964_BRANCH-REFUSE-DISALLOWED-MESSAGE-FORM",
            Form::DidRfc9964EmptyContext,
            false,
        ),
        (
            "base_eip712_BRANCH-REFUSE-DISALLOWED-MESSAGE-FORM",
            Form::BaseChainEip712DigestIntent,
            false,
        ),
        (
            "chain_pq_native_BRANCH-REFUSE-DISALLOWED-MESSAGE-FORM",
            Form::ChainPqNativeIntentNonEmptyContext,
            false,
        ),
        (
            "chain_pq_contract_BRANCH-REFUSE-DISALLOWED-MESSAGE-FORM",
            Form::ChainPqContractIntentNonEmptyContext,
            false,
        ),
        (
            "pq_rotation_BRANCH-REFUSE-DISALLOWED-MESSAGE-FORM",
            Form::PqAnchorRotationNonEmptyContext,
            false,
        ),
    ];

    // Act
    let outcomes: Vec<(&str, bool, bool, bool, bool)> = cases
        .into_iter()
        .map(|(case_name, form, expected)| {
            (
                case_name,
                expected,
                declaration.admits_message_form(form),
                form.admits_scheme(P256_SCHEME_ID),
                declaration
                    .member_declaration()
                    .accepted_message_forms()
                    .contains(&form),
            )
        })
        .collect();
    let admitted_from_all: Vec<Form> = Form::ALL
        .into_iter()
        .filter(|&form| declaration.admits_message_form(form))
        .collect();

    // Assert
    assert_eq!(
        P256_ACCEPTED_MESSAGE_FORMS,
        [
            Form::ClaimVoucherNonEmptyContext,
            Form::BaseChainExplicitContextIntent,
            Form::UpstreamIngestEmptyContext,
            Form::UpstreamIngestNonEmptyContext,
        ],
    );
    for (case_name, expected, actual, scheme_admitted, in_member) in outcomes {
        assert_eq!(actual, expected, "{case_name}");
        assert_eq!(actual, scheme_admitted, "{case_name}");
        assert_eq!(in_member, expected, "{case_name}");
    }
    assert_eq!(admitted_from_all.as_slice(), &P256_ACCEPTED_MESSAGE_FORMS);
} // admits_message_form_partitions_accepted_and_disallowed_message_forms

/// Covers: CR-03, LC08, BRANCH-ADMIT-P256-CONTEXT-POLICY, BRANCH-REFUSE-DISALLOWED-CONTEXT-POLICY
/// Contract: admits_context_policy returns true solely for the four admitted (layer_role, context_policy) pairs and false for EmptyExternalStandard on ClaimVoucherAttestation and BaseChainAccountAndIntent and for both policies on every disallowed layer role, matching layer_role.admits_context_policy(P256_SCHEME_ID, context_policy) across the full 16-pair matrix.
/// Arrange: built P256Declaration and a sixteen-row case table spanning the complete SignatureLayerRole::ALL x SignatureContextPolicy::ALL matrix with each row's expected boolean and branch tag.
/// Act: evaluate declaration.admits_context_policy across each row and across the full 16-pair matrix.
/// Assert: every row matches its expected boolean and layer_role.admits_context_policy(P256_SCHEME_ID, context_policy), with exactly 4 admitted and 12 refused pairs across SignatureLayerRole::ALL x SignatureContextPolicy::ALL.
#[test]
fn admits_context_policy_partitions_full_layer_policy_matrix() {
    use SignatureContextPolicy::{EmptyExternalStandard as Empty, RequiredNonEmpty as NonEmpty};
    use SignatureLayerRole as Role;

    // Arrange
    let declaration = build_p256_declaration(P256DeclarationParamsOverrides::default());
    let cases = [
        (
            "claim_voucher_non_empty_BRANCH-ADMIT-P256-CONTEXT-POLICY",
            Role::ClaimVoucherAttestation,
            NonEmpty,
            true,
        ),
        (
            "base_chain_non_empty_BRANCH-ADMIT-P256-CONTEXT-POLICY",
            Role::BaseChainAccountAndIntent,
            NonEmpty,
            true,
        ),
        (
            "upstream_ingest_empty_BRANCH-ADMIT-P256-CONTEXT-POLICY",
            Role::UpstreamIngestAttestation,
            Empty,
            true,
        ),
        (
            "upstream_ingest_non_empty_BRANCH-ADMIT-P256-CONTEXT-POLICY",
            Role::UpstreamIngestAttestation,
            NonEmpty,
            true,
        ),
        (
            "claim_voucher_empty_BRANCH-REFUSE-DISALLOWED-CONTEXT-POLICY",
            Role::ClaimVoucherAttestation,
            Empty,
            false,
        ),
        (
            "base_chain_empty_BRANCH-REFUSE-DISALLOWED-CONTEXT-POLICY",
            Role::BaseChainAccountAndIntent,
            Empty,
            false,
        ),
        (
            "handshake_non_empty_BRANCH-REFUSE-DISALLOWED-CONTEXT-POLICY",
            Role::HandshakeAndContent,
            NonEmpty,
            false,
        ),
        (
            "handshake_empty_BRANCH-REFUSE-DISALLOWED-CONTEXT-POLICY",
            Role::HandshakeAndContent,
            Empty,
            false,
        ),
        (
            "did_non_empty_BRANCH-REFUSE-DISALLOWED-CONTEXT-POLICY",
            Role::DidRfc9964Profile,
            NonEmpty,
            false,
        ),
        (
            "did_empty_BRANCH-REFUSE-DISALLOWED-CONTEXT-POLICY",
            Role::DidRfc9964Profile,
            Empty,
            false,
        ),
        (
            "chain_pq_native_non_empty_BRANCH-REFUSE-DISALLOWED-CONTEXT-POLICY",
            Role::ChainPqNativeIntent,
            NonEmpty,
            false,
        ),
        (
            "chain_pq_native_empty_BRANCH-REFUSE-DISALLOWED-CONTEXT-POLICY",
            Role::ChainPqNativeIntent,
            Empty,
            false,
        ),
        (
            "chain_pq_contract_non_empty_BRANCH-REFUSE-DISALLOWED-CONTEXT-POLICY",
            Role::ChainPqContractSigner,
            NonEmpty,
            false,
        ),
        (
            "chain_pq_contract_empty_BRANCH-REFUSE-DISALLOWED-CONTEXT-POLICY",
            Role::ChainPqContractSigner,
            Empty,
            false,
        ),
        (
            "pq_rotation_non_empty_BRANCH-REFUSE-DISALLOWED-CONTEXT-POLICY",
            Role::PqAnchorRotationAndMigration,
            NonEmpty,
            false,
        ),
        (
            "pq_rotation_empty_BRANCH-REFUSE-DISALLOWED-CONTEXT-POLICY",
            Role::PqAnchorRotationAndMigration,
            Empty,
            false,
        ),
    ];

    // Act
    let case_outcomes: Vec<(&str, bool, bool, bool)> = cases
        .into_iter()
        .map(|(case_name, role, policy, expected)| {
            (
                case_name,
                expected,
                declaration.admits_context_policy(role, policy),
                role.admits_context_policy(P256_SCHEME_ID, policy),
            )
        })
        .collect();
    let mut matrix_outcomes = Vec::new();
    let mut admitted_count = 0_usize;
    let mut refused_count = 0_usize;
    for role in Role::ALL {
        for policy in SignatureContextPolicy::ALL {
            let actual = declaration.admits_context_policy(role, policy);
            let expected = role.admits_context_policy(P256_SCHEME_ID, policy);
            matrix_outcomes.push((role, policy, actual, expected));
            if actual {
                admitted_count = admitted_count.saturating_add(1);
            } else {
                refused_count = refused_count.saturating_add(1);
            }
        }
    }

    // Assert
    for (case_name, expected, actual, scheme_admitted) in case_outcomes {
        assert_eq!(actual, expected, "{case_name}");
        assert_eq!(actual, scheme_admitted, "{case_name}");
    }
    for (role, policy, actual, expected) in matrix_outcomes {
        assert_eq!(
            actual, expected,
            "context-policy parity mismatch for ({role:?}, {policy:?})",
        );
    }
    assert_eq!(admitted_count, 4);
    assert_eq!(refused_count, 12);
} // admits_context_policy_partitions_full_layer_policy_matrix
