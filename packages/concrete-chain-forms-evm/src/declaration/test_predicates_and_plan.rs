//! Unit tests for Stage-1 `Base` EVM chain-forms closed-set admission predicates and stage plan builder (`CR-09`, `LC-13`, `BS33`, `S32`, `X33`).

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use chain_forms_port::declaration::{
    ChainFormsIdentifier, ChainFormsPlanConstructorParams, ChainFormsPlanParams, ChainWordLayout,
    ContentTermsFormExpectation, EVM_CHAIN_FORMS_DECLARATION, HashCardFormExpectation,
    PaymentAssetFormExpectation,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
    ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::credential_forms::AlgebraicCapabilityChoice;
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, EntitlementIdFormDescriptor, PaymentAssetIdFormDescriptor,
    PrincipalIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimVoucherFormDescriptor,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;

use crate::declaration::{
    EvmChainFormsDeclarationOverrides, EvmStagePlanParamsOverrides,
    build_evm_chain_forms_declaration, build_evm_stage_plan_params,
};

/// Covers: CR-09@v2, BS33, S32, BRANCH-EVM-DECLARATION-CAPABILITY-AND-COMMITMENT-ADMISSION
/// Contract: capability, compatibility-statement, commitment-scheme, DID-anchor, and handshake-key-commitment predicates agree exactly with EVM_CHAIN_FORMS_DECLARATION across every closed upstream variant.
/// Arrange: admitted EvmChainFormsDeclaration and all closed upstream ALL arrays.
/// Act: evaluate all five closed-set predicates across every variant of their input enums.
/// Assert: all 5 capability choices, all 3 compatibility statements, and both commitment schemes return true; DID anchor admits solely OnChainJcsDigest; handshake key commitment admits PostQuantumOrHybridHandshake and LaunchStageHandshake and refuses AnySchemeSigner.
#[test]
fn evm_declaration_capability_commitment_did_and_handshake_predicates() {
    // Arrange
    let declaration =
        build_evm_chain_forms_declaration(EvmChainFormsDeclarationOverrides::default());

    // Act
    let capability_outcomes: Vec<(AlgebraicCapabilityChoice, bool)> =
        AlgebraicCapabilityChoice::ALL
            .into_iter()
            .map(|choice| (choice, declaration.admits_capability_choice(choice)))
            .collect();
    let statement_outcomes: Vec<(CompatibilityStatementFormDescriptor, bool)> =
        CompatibilityStatementFormDescriptor::ALL
            .into_iter()
            .map(|form| (form, declaration.admits_compatibility_statement_form(form)))
            .collect();
    let commitment_outcomes: Vec<(CommitmentSchemeId, bool)> = CommitmentSchemeId::ALL
        .into_iter()
        .map(|scheme| (scheme, declaration.admits_commitment_scheme(scheme)))
        .collect();
    let did_outcomes: Vec<(DidDocumentAnchorFormDescriptor, bool)> =
        DidDocumentAnchorFormDescriptor::ALL
            .into_iter()
            .map(|form| (form, declaration.admits_did_anchor_form(form)))
            .collect();
    let handshake_outcomes: Vec<(HandshakeKeyCommitmentFormDescriptor, bool)> =
        HandshakeKeyCommitmentFormDescriptor::ALL
            .into_iter()
            .map(|form| (form, declaration.admits_handshake_key_commitment_form(form)))
            .collect();

    // Assert
    for (choice, admitted) in capability_outcomes {
        assert!(admitted);
        assert_eq!(
            admitted,
            EVM_CHAIN_FORMS_DECLARATION
                .accepted_capability_choices
                .contains(&choice),
        );
    }
    for (form, admitted) in statement_outcomes {
        assert!(admitted);
        assert_eq!(
            admitted,
            EVM_CHAIN_FORMS_DECLARATION
                .accepted_compatibility_statement_forms
                .contains(&form),
        );
    }
    for (scheme, admitted) in commitment_outcomes {
        assert!(admitted);
        assert_eq!(
            admitted,
            EVM_CHAIN_FORMS_DECLARATION
                .accepted_asset_root_schemes
                .contains(&scheme),
        );
    }
    for (form, admitted) in did_outcomes {
        let expected = matches!(form, DidDocumentAnchorFormDescriptor::OnChainJcsDigest);
        assert_eq!(admitted, expected);
        assert_eq!(
            admitted,
            EVM_CHAIN_FORMS_DECLARATION
                .accepted_did_anchor_forms
                .contains(&form),
        );
    }
    for (form, admitted) in handshake_outcomes {
        let expected = matches!(
            form,
            HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake
                | HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake
        );
        assert_eq!(admitted, expected);
        assert_eq!(
            admitted,
            EVM_CHAIN_FORMS_DECLARATION
                .accepted_handshake_commitment_forms
                .contains(&form),
        );
    }
} // evm_declaration_capability_commitment_did_and_handshake_predicates

/// Covers: CR-09@v2, LC-13, X33, BRANCH-EVM-DECLARATION-SINGLE-USE-FORM-ADMITTED, BRANCH-EVM-DECLARATION-SINGLE-USE-FORM-REFUSED
/// Contract: admits_single_use_form admits non-zero-length PublicUnscoped DeploymentId, SignedIntent, and ClaimVoucher forms and refuses secret-backed forms, PayloadCipherIv, PresenceConfirmationNonce, and zero-length forms.
/// Arrange: admitted EvmChainFormsDeclaration, all five PublicSingleUseMaterialKind variants at byte lengths 0, 1, and 64, and all three secret-backed SingleUseFormDescriptor variants.
/// Act: evaluate admits_single_use_form across every public and secret-backed descriptor.
/// Assert: DeploymentId, SignedIntent, and ClaimVoucher with length >= 1 return true; length 0, PayloadCipherIv, PresenceConfirmationNonce, and Unscoped/AssetScoped/EntitlementScoped all return false.
#[test]
fn evm_declaration_single_use_form_admission_and_refusal() {
    // Arrange
    let declaration =
        build_evm_chain_forms_declaration(EvmChainFormsDeclarationOverrides::default());
    let all_public_kinds = [
        PublicSingleUseMaterialKind::DeploymentId,
        PublicSingleUseMaterialKind::PayloadCipherIv,
        PublicSingleUseMaterialKind::SignedIntent,
        PublicSingleUseMaterialKind::ClaimVoucher,
        PublicSingleUseMaterialKind::PresenceConfirmationNonce,
    ];
    let secret_form = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: 32,
    };
    let secret_backed_forms = [
        SingleUseFormDescriptor::Unscoped { secret_form },
        SingleUseFormDescriptor::AssetScoped { secret_form },
        SingleUseFormDescriptor::EntitlementScoped { secret_form },
    ];

    // Act
    let public_results: Vec<(PublicSingleUseMaterialKind, usize, bool)> = all_public_kinds
        .into_iter()
        .flat_map(|material_kind| {
            [0_usize, 1_usize, 64_usize]
                .into_iter()
                .map(move |byte_length| {
                    let descriptor = SingleUseFormDescriptor::PublicUnscoped {
                        material_kind,
                        declared_byte_length: byte_length,
                    };
                    (
                        material_kind,
                        byte_length,
                        declaration.admits_single_use_form(descriptor),
                    )
                })
        })
        .collect();
    let secret_results: Vec<bool> = secret_backed_forms
        .into_iter()
        .map(|descriptor| declaration.admits_single_use_form(descriptor))
        .collect();

    // Assert
    for (material_kind, byte_length, admitted) in public_results {
        let expected = byte_length >= 1
            && matches!(
                material_kind,
                PublicSingleUseMaterialKind::DeploymentId
                    | PublicSingleUseMaterialKind::SignedIntent
                    | PublicSingleUseMaterialKind::ClaimVoucher
            );
        assert_eq!(admitted, expected);
    }
    assert!(secret_results.into_iter().all(|admitted| !admitted));
} // evm_declaration_single_use_form_admission_and_refusal

/// Covers: CR-09@v2, LC-13, BS33, BRANCH-EVM-DECLARATION-PLAN-PARAMS-FOR-STAGE
/// Contract: plan_params_for_stage delegates to ChainFormsPlanParams::for_identifier with fixed ChainFormsIdentifier::Evm, preserving explicit stage expectations and passing ChainFormsPlanParams::validate().
/// Arrange: admitted EvmChainFormsDeclaration and two explicit EvmStagePlanParams fixtures (unconstrained DualStage/Soft and fully constrained PostQuantumOnly/Settled).
/// Act: invoke plan_params_for_stage on each fixture.
/// Assert: each result equals ChainFormsPlanParams::for_identifier for ChainFormsIdentifier::Evm, projects Eip155/EvmWords256/EvmBytes20/EvmUint256/BaseDualSigned, preserves all five explicit stage parameters, and passes validate().
#[test]
fn evm_declaration_plan_params_for_stage_derives_coherent_evm_plan() {
    // Arrange
    let declaration =
        build_evm_chain_forms_declaration(EvmChainFormsDeclarationOverrides::default());
    let cases = [
        build_evm_stage_plan_params(EvmStagePlanParamsOverrides::default()),
        build_evm_stage_plan_params(EvmStagePlanParamsOverrides {
            release_compatibility_form: Some(
                ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
            ),
            expected_settlement_tier_floor: Some(SettlementTierIdentifier::Settled),
            expected_hash_card_form: Some(HashCardFormExpectation::Required(
                DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder,
            )),
            expected_content_terms_form: Some(ContentTermsFormExpectation::Required(
                ContentTermsFormDescriptor::RightsHolder,
            )),
            expected_payment_asset_form: Some(PaymentAssetFormExpectation::Required(
                PaymentAssetIdFormDescriptor::Caip19ContractAsset,
            )),
        }),
    ];

    // Act
    let actual_plans: Vec<ChainFormsPlanParams> = cases
        .into_iter()
        .map(|stage_params| declaration.plan_params_for_stage(stage_params))
        .collect();

    // Assert
    for (stage_params, actual) in cases.into_iter().zip(actual_plans) {
        let expected = ChainFormsPlanParams::for_identifier(ChainFormsPlanConstructorParams {
            identifier: ChainFormsIdentifier::Evm,
            release_compatibility_form: stage_params.release_compatibility_form,
            expected_settlement_tier_floor: stage_params.expected_settlement_tier_floor,
            expected_hash_card_form: stage_params.expected_hash_card_form,
            expected_content_terms_form: stage_params.expected_content_terms_form,
            expected_payment_asset_form: stage_params.expected_payment_asset_form,
        });
        assert_eq!(actual, expected);
        assert_eq!(actual.expected_chain_forms, ChainFormsIdentifier::Evm);
        assert_eq!(actual.expected_caip2_namespace, Caip2ChainNamespace::Eip155);
        assert_eq!(actual.expected_word_layout, ChainWordLayout::EvmWords256);
        assert_eq!(
            actual.expected_principal_form,
            PrincipalIdFormDescriptor::EvmBytes20,
        );
        assert_eq!(
            actual.expected_entitlement_form,
            EntitlementIdFormDescriptor::EvmUint256,
        );
        assert_eq!(
            actual.expected_claim_voucher_form,
            ClaimVoucherFormDescriptor::BaseDualSigned,
        );
        assert!(actual.validate().is_ok());
    }
} // evm_declaration_plan_params_for_stage_derives_coherent_evm_plan
