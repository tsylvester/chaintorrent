//! Unit tests for `AttemptAuthorizationFormDescriptor` and `DecryptAndZeroizationFormDescriptor` in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor, PieceGroupKeyFormDescriptor,
    WrappedPieceGroupKeyFormDescriptor,
};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::credential_forms::{
    CredentialForm, CredentialProductFormDescriptor, ParameterSetFormDescriptor,
};
use protocol_products::deployment_identity::{
    DeploymentIdentityError, EntitlementIdFormDescriptor, PrincipalIdFormDescriptor,
    SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, EnvelopeSecretKeyFormDescriptor,
};
use protocol_products::key_commitment::HandshakeKeyCommitmentFormDescriptor;
use protocol_products::piece_geometry::CounterLayout;

use super::interface::{
    AttemptAuthorizationFormDescriptor, ConsumptionDeclarationError,
    DecryptAndZeroizationFormDescriptor,
};
use super::mock::{
    AttemptAuthorizationFormParamsOverrides, DecryptAndZeroizationFormParamsOverrides,
    build_attempt_authorization_form_params, build_decrypt_and_zeroization_form_params,
};

/// Covers: EC-03, EC-04, EC-05, XA-06, BRANCH-AUTHORIZATION-FORM-PRICING-TIER-REFUSED, BRANCH-AUTHORIZATION-FORM-INCONSISTENT, BRANCH-AUTHORIZATION-FORM-VALID
/// Contract: AttemptAuthorizationFormDescriptor propagates pricing-tier refusals, refuses principal/entitlement/handshake-key/Chain_PQ-proof mismatches, and admits valid EVM and ChainPq descriptors.
/// Arrange: priced Included refusal, principal/entitlement/AnySchemeSigner/LaunchStage-on-ChainPq/proof-flag mismatches, and valid EVM and ChainPq params.
/// Act: invoke AttemptAuthorizationFormDescriptor::try_new across all cases.
/// Assert: priced Included delegates DeploymentIdentity error, every mismatch returns AuthorizationFormInconsistent, and both valid descriptors succeed.
#[test]
fn attempt_authorization_form_descriptor_enforces_pricing_and_chain_rules() {
    // Arrange
    let priced_included =
        build_attempt_authorization_form_params(AttemptAuthorizationFormParamsOverrides {
            min_settlement_tier: Some(SettlementTierIdentifier::Included),
            is_priced: Some(true),
            ..Default::default()
        });
    let inconsistent_cases = [
        (
            "principal_width_mismatch",
            "BRANCH-AUTHORIZATION-FORM-INCONSISTENT",
            build_attempt_authorization_form_params(AttemptAuthorizationFormParamsOverrides {
                principal_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
                ..Default::default()
            }),
        ),
        (
            "entitlement_width_mismatch",
            "BRANCH-AUTHORIZATION-FORM-INCONSISTENT",
            build_attempt_authorization_form_params(AttemptAuthorizationFormParamsOverrides {
                entitlement_form: Some(EntitlementIdFormDescriptor::EvmUint256),
                ..Default::default()
            }),
        ),
        (
            "handshake_any_scheme_signer_refused",
            "BRANCH-AUTHORIZATION-FORM-INCONSISTENT",
            build_attempt_authorization_form_params(AttemptAuthorizationFormParamsOverrides {
                handshake_key_form: Some(HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner),
                ..Default::default()
            }),
        ),
        (
            "device_launch_stage_on_chain_pq_refused",
            "BRANCH-AUTHORIZATION-FORM-INCONSISTENT",
            build_attempt_authorization_form_params(AttemptAuthorizationFormParamsOverrides {
                device_key_form: Some(HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake),
                ..Default::default()
            }),
        ),
        (
            "chain_pq_missing_proof_requirement",
            "BRANCH-AUTHORIZATION-FORM-INCONSISTENT",
            build_attempt_authorization_form_params(AttemptAuthorizationFormParamsOverrides {
                require_chain_pq_state_and_receipt_proofs: Some(false),
                ..Default::default()
            }),
        ),
        (
            "evm_unexpected_chain_pq_proof_flag",
            "BRANCH-AUTHORIZATION-FORM-INCONSISTENT",
            build_attempt_authorization_form_params(AttemptAuthorizationFormParamsOverrides {
                chain_forms: Some(SuiteChainFormsIdentifier::Evm),
                require_chain_pq_state_and_receipt_proofs: Some(true),
                ..Default::default()
            }),
        ),
    ];
    let valid_chain_pq =
        build_attempt_authorization_form_params(AttemptAuthorizationFormParamsOverrides::default());
    let valid_evm =
        build_attempt_authorization_form_params(AttemptAuthorizationFormParamsOverrides {
            chain_forms: Some(SuiteChainFormsIdentifier::Evm),
            handshake_key_form: Some(HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake),
            device_key_form: Some(HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake),
            min_settlement_tier: Some(SettlementTierIdentifier::Included),
            is_priced: Some(false),
            ..Default::default()
        });

    // Act
    let pricing_res = AttemptAuthorizationFormDescriptor::try_new(priced_included);
    let inconsistent_results: Vec<(
        &str,
        &str,
        Result<AttemptAuthorizationFormDescriptor, ConsumptionDeclarationError>,
    )> = inconsistent_cases
        .iter()
        .map(|(case_name, branch, params)| {
            (
                *case_name,
                *branch,
                AttemptAuthorizationFormDescriptor::try_new(*params),
            )
        })
        .collect();
    let valid_chain_pq_res = AttemptAuthorizationFormDescriptor::try_new(valid_chain_pq);
    let valid_evm_res = AttemptAuthorizationFormDescriptor::try_new(valid_evm);

    // Assert
    assert_eq!(
        pricing_res,
        Err(ConsumptionDeclarationError::DeploymentIdentity(
            DeploymentIdentityError::PricedDeploymentRequiresSoftOrHigherTier {
                attempted_tier: SettlementTierIdentifier::Included,
            }
        ))
    );
    for (case_name, branch, res) in inconsistent_results {
        assert_eq!(
            res,
            Err(ConsumptionDeclarationError::AuthorizationFormInconsistent),
            "case {case_name} ({branch})"
        );
    }
    let valid_chain_pq = valid_chain_pq_res.expect("priced ChainPq descriptor is admitted");
    assert_eq!(
        valid_chain_pq.chain_forms(),
        SuiteChainFormsIdentifier::ChainPq
    );
    assert!(valid_chain_pq.require_chain_pq_state_and_receipt_proofs());
    assert!(valid_chain_pq.is_priced());
    let valid_evm = valid_evm_res.expect("free EVM launch-stage descriptor is admitted");
    assert_eq!(valid_evm.chain_forms(), SuiteChainFormsIdentifier::Evm);
    assert!(!valid_evm.require_chain_pq_state_and_receipt_proofs());
    assert!(!valid_evm.is_priced());
} // attempt_authorization_form_descriptor_enforces_pricing_and_chain_rules

/// Covers: EC-06, EC-07, EC-08, CR-01, CR-04, CR-07, CR-08, BRANCH-DECRYPT-FORM-PAIRWISE-ALGEBRA-REFUSED, BRANCH-DECRYPT-FORM-NON-MEMORY-ONLY-SINGLE-USE-REFUSED, BRANCH-DECRYPT-FORM-ZEROIZATION-TIER-INVALID, BRANCH-DECRYPT-FORM-INCONSISTENT, BRANCH-DECRYPT-FORM-VALID
/// Contract: DecryptAndZeroizationFormDescriptor refuses pairwise algebras, non-MemoryOnly single-use forms, non-Hard zeroization or > Hard stop tiers, and cross-form mismatches, and admits aligned recipient-delivery forms.
/// Arrange: pairwise envelope/secret-key cases, public and custody-protected single-use cases, invalid tier cases, mismatched credential/wrap/counter-layout cases, and a valid descriptor.
/// Act: invoke DecryptAndZeroizationFormDescriptor::try_new across all cases.
/// Assert: each invalid case returns its exact ConsumptionDeclarationError and the valid descriptor exposes exact getters.
#[test]
fn decrypt_and_zeroization_form_descriptor_enforces_recipient_custody_and_hard_tier() {
    // Arrange
    let public_su = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: 32,
    };
    let custody_su = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::RecipientEnvelopeSecret {
            declared_byte_length: 32,
        },
    };
    let invalid_cases = [
        (
            "pairwise_envelope_form",
            "BRANCH-DECRYPT-FORM-PAIRWISE-ALGEBRA-REFUSED",
            build_decrypt_and_zeroization_form_params(DecryptAndZeroizationFormParamsOverrides {
                envelope_form: Some(EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync),
                ..Default::default()
            }),
            ConsumptionDeclarationError::PairwiseEnvelopeAlgebraRefused {
                algebra: EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
            },
        ),
        (
            "pairwise_envelope_secret_key",
            "BRANCH-DECRYPT-FORM-PAIRWISE-ALGEBRA-REFUSED",
            build_decrypt_and_zeroization_form_params(DecryptAndZeroizationFormParamsOverrides {
                envelope_secret_key_form: Some(
                    EnvelopeSecretKeyFormDescriptor::MlKem1024P384PairwiseEphemeral,
                ),
                ..Default::default()
            }),
            ConsumptionDeclarationError::PairwiseEnvelopeAlgebraRefused {
                algebra: EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise,
            },
        ),
        (
            "public_single_use_refused",
            "BRANCH-DECRYPT-FORM-NON-MEMORY-ONLY-SINGLE-USE-REFUSED",
            build_decrypt_and_zeroization_form_params(DecryptAndZeroizationFormParamsOverrides {
                single_use_decrypt_input_form: Some(public_su),
                ..Default::default()
            }),
            ConsumptionDeclarationError::NonMemoryOnlySingleUseFormRefused {
                actual_form: public_su,
            },
        ),
        (
            "custody_single_use_refused",
            "BRANCH-DECRYPT-FORM-NON-MEMORY-ONLY-SINGLE-USE-REFUSED",
            build_decrypt_and_zeroization_form_params(DecryptAndZeroizationFormParamsOverrides {
                single_use_decrypt_input_form: Some(custody_su),
                ..Default::default()
            }),
            ConsumptionDeclarationError::NonMemoryOnlySingleUseFormRefused {
                actual_form: custody_su,
            },
        ),
        (
            "zeroization_tier_not_hard",
            "BRANCH-DECRYPT-FORM-ZEROIZATION-TIER-INVALID",
            build_decrypt_and_zeroization_form_params(DecryptAndZeroizationFormParamsOverrides {
                zeroization_tier: Some(SettlementTierIdentifier::Soft),
                ..Default::default()
            }),
            ConsumptionDeclarationError::ZeroizationTierMustBeHard {
                actual_tier: SettlementTierIdentifier::Soft,
            },
        ),
        (
            "stop_tier_exceeds_hard",
            "BRANCH-DECRYPT-FORM-ZEROIZATION-TIER-INVALID",
            build_decrypt_and_zeroization_form_params(DecryptAndZeroizationFormParamsOverrides {
                stop_attempts_tier: Some(SettlementTierIdentifier::Settled),
                ..Default::default()
            }),
            ConsumptionDeclarationError::StopAttemptsTierExceedsHard {
                actual_tier: SettlementTierIdentifier::Settled,
            },
        ),
        (
            "parameter_set_mismatch",
            "BRANCH-DECRYPT-FORM-INCONSISTENT",
            build_decrypt_and_zeroization_form_params(DecryptAndZeroizationFormParamsOverrides {
                parameter_set_form: Some(ParameterSetFormDescriptor::C12MpCat3Asset),
                ..Default::default()
            }),
            ConsumptionDeclarationError::DecryptFormInconsistent,
        ),
        (
            "credential_product_mismatch",
            "BRANCH-DECRYPT-FORM-INCONSISTENT",
            build_decrypt_and_zeroization_form_params(DecryptAndZeroizationFormParamsOverrides {
                credential_product_form: Some(CredentialProductFormDescriptor::C12MpCat3Asset),
                ..Default::default()
            }),
            ConsumptionDeclarationError::DecryptFormInconsistent,
        ),
        (
            "capsule_mismatch",
            "BRANCH-DECRYPT-FORM-INCONSISTENT",
            build_decrypt_and_zeroization_form_params(DecryptAndZeroizationFormParamsOverrides {
                capsule_form: Some(CapsuleFormDescriptor::C12MpCat3Asset),
                ..Default::default()
            }),
            ConsumptionDeclarationError::DecryptFormInconsistent,
        ),
        (
            "encapsulated_key_mismatch",
            "BRANCH-DECRYPT-FORM-INCONSISTENT",
            build_decrypt_and_zeroization_form_params(DecryptAndZeroizationFormParamsOverrides {
                encapsulated_key_form: Some(EncapsulatedKeyFormDescriptor::C12MpCat3Asset),
                ..Default::default()
            }),
            ConsumptionDeclarationError::DecryptFormInconsistent,
        ),
        (
            "wrap_suite_mismatch",
            "BRANCH-DECRYPT-FORM-INCONSISTENT",
            build_decrypt_and_zeroization_form_params(DecryptAndZeroizationFormParamsOverrides {
                wrapped_key_form: Some(
                    WrappedPieceGroupKeyFormDescriptor::Blake3KeyedSixtyFourIvSixtyFour,
                ),
                ..Default::default()
            }),
            ConsumptionDeclarationError::DecryptFormInconsistent,
        ),
        (
            "counter_layout_mismatch",
            "BRANCH-DECRYPT-FORM-INCONSISTENT",
            build_decrypt_and_zeroization_form_params(DecryptAndZeroizationFormParamsOverrides {
                piece_group_key_form: Some(PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo),
                ..Default::default()
            }),
            ConsumptionDeclarationError::DecryptFormInconsistent,
        ),
    ];

    // Act
    let actual_errors: Vec<(
        &str,
        &str,
        Result<DecryptAndZeroizationFormDescriptor, ConsumptionDeclarationError>,
    )> = invalid_cases
        .iter()
        .map(|(case_name, branch, params, _)| {
            (
                *case_name,
                *branch,
                DecryptAndZeroizationFormDescriptor::try_new(*params),
            )
        })
        .collect();
    let valid =
        DecryptAndZeroizationFormDescriptor::try_new(build_decrypt_and_zeroization_form_params(
            DecryptAndZeroizationFormParamsOverrides::default(),
        ));

    // Assert
    for ((case_name, branch, res), (_, _, _, expected_err)) in
        actual_errors.into_iter().zip(invalid_cases.iter())
    {
        assert_eq!(
            res,
            Err(expected_err.clone()),
            "case {case_name} ({branch})"
        );
    }
    let valid = valid.expect("aligned recipient decrypt form is admitted");
    assert_eq!(valid.credential_form(), CredentialForm::C12MpCat5Asset);
    assert_eq!(valid.stop_attempts_tier(), SettlementTierIdentifier::Soft);
    assert_eq!(valid.zeroization_tier(), SettlementTierIdentifier::Hard);
    assert_eq!(
        valid.piece_group_key_form().counter_layout(),
        CounterLayout::SixtyFourIvSixtyFour
    );
} // decrypt_and_zeroization_form_descriptor_enforces_recipient_custody_and_hard_tier
