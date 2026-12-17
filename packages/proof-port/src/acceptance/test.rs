//! Unit tests for admitted delivery-proof stage modes (`BRANCH-ACCEPT-PROVE-UNCHAINED-LNP22-ADMITTED`, `BRANCH-ACCEPT-PROVE-ALTERNATIVE-D-CONJUNCTIVE-ADMITTED`, `BRANCH-ACCEPT-PROVE-CHAINED-SCHNORR-ADMITTED`, `BRANCH-ACCEPT-VERIFY-ADMITTED`).

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteChainFormsIdentifier, SuiteHashToScalarIdentifier,
    SuiteTargetGroupEncodingIdentifier,
};
use protocol_products::credential_forms::{CredentialForm, IdentityScope};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryPurpose, DeliveryStatementFormDescriptor, VerifierForm,
};
use protocol_products::envelope_and_pop_forms::{
    ELGAMAL_SECRET_KEY_ENCODED_BYTES, EnvelopeSecretKeyFormDescriptor,
    MAX_ALTERNATIVE_D_SECRET_KEY_ENCODED_BYTES,
};

use crate::declaration::{
    DeliveryProofChainingMode, DeliveryProofCrashRepetitionPolicy, DeliveryProofFinalityPosture,
    DeliveryProofIdentifier, DeliveryProofMemberDeclarationOverrides, DeliveryProofOperationKind,
    DeliveryProofOutputForm, DeliveryProofSoundnessMode, DeliveryProofStagePlanParamsOverrides,
    EXACT_LNP22_NORM_RELAXATION_C_BAR, EXACT_LNP22_NORM_SLACK_ALPHA,
    FORBIDDEN_OUTER_PARALLEL_REPETITIONS, LNP22_QROM_CHALLENGE_DIGEST_BITS,
    LNP22_QROM_FIAT_SHAMIR_ROUNDS, build_delivery_proof_member_declaration,
    build_delivery_proof_stage_plan_params,
};

use super::{
    DeliveryProofAcceptanceCaseOverrides, DeliveryProofAcceptanceDepsOverrides,
    DeliveryProofAcceptanceParamsOverrides, DeliveryProofAcceptancePayloadOverrides,
    accept_delivery_proof_forms, build_delivery_proof_acceptance_case,
    build_delivery_proof_acceptance_deps, build_delivery_proof_acceptance_params,
    build_delivery_proof_acceptance_payload,
};

/// Covers: CR-09, IC-05, BRANCH-ACCEPT-PROVE-UNCHAINED-LNP22-ADMITTED
/// Contract: accept_delivery_proof_forms admits pure post-quantum 1-step unchained LNP22 ProveMint and ProveTransfer stages with exact c_bar = 1, alpha = 1, 4 QROM rounds, 512-bit challenge digests, 0 outer parallel repetitions, None pairing collaborators, and None author secret key.
/// Arrange: default Lnp22VeCat5 ProveMint case on ChainPq and Lnp22VeCat3 ProveTransfer Grant case on Evm.
/// Act: invoke accept_delivery_proof_forms on both cases.
/// Assert: Cat5 ProveMint projects OneStepUnchainedEn, QromExactLnp22ZeroOuterRepetition, exact QROM soundness constants, None pairing collaborators and author secret, !chains_previous_envelope(), !carries_shared_t3_context_digest(), requires_prover_entropy, NoIrreversibleEffect, FreshSingleUseInputsAfterCrash, and EmittedDeliveryProof, while Cat3 ProveTransfer projects OneStepUnchainedEn, None author secret slot and descriptor, !chains_previous_envelope(), and EmittedDeliveryProof.
#[test]
fn accept_unchained_lnp22_prove_mint_and_prove_transfer_admits_without_author_secret() {
    // Arrange
    let deps = build_delivery_proof_acceptance_deps(DeliveryProofAcceptanceDepsOverrides);
    let cat5_mint_case =
        build_delivery_proof_acceptance_case(DeliveryProofAcceptanceCaseOverrides::default());
    let cat3_transfer_case =
        build_delivery_proof_acceptance_case(DeliveryProofAcceptanceCaseOverrides {
            params: Some(build_delivery_proof_acceptance_params(
                DeliveryProofAcceptanceParamsOverrides {
                    declaration: Some(build_delivery_proof_member_declaration(
                        DeliveryProofMemberDeclarationOverrides {
                            identifier: Some(DeliveryProofIdentifier::Lnp22VeCat3),
                            ..Default::default()
                        },
                    )),
                    plan_params: Some(build_delivery_proof_stage_plan_params(
                        DeliveryProofStagePlanParamsOverrides {
                            operation: Some(DeliveryProofOperationKind::ProveTransfer),
                            purpose: Some(DeliveryPurpose::Grant),
                            verifier_form: Some(VerifierForm::Lnp22VeCat3RegimeA),
                            credential_form: Some(CredentialForm::C12MpCat3Asset),
                            chain_forms: Some(SuiteChainFormsIdentifier::Evm),
                        },
                    )),
                },
            )),
            payload: None,
        });

    // Act
    let cat5_accepted =
        accept_delivery_proof_forms(&deps, cat5_mint_case.params, cat5_mint_case.payload)
            .expect("Lnp22VeCat5 ProveMint admitted");
    let cat3_accepted =
        accept_delivery_proof_forms(&deps, cat3_transfer_case.params, cat3_transfer_case.payload)
            .expect("Lnp22VeCat3 ProveTransfer Grant admitted");

    // Assert
    assert_eq!(
        cat5_accepted.chaining_mode,
        DeliveryProofChainingMode::OneStepUnchainedEn
    );
    assert_eq!(
        cat5_accepted.soundness_mode,
        DeliveryProofSoundnessMode::QromExactLnp22ZeroOuterRepetition
    );
    let soundness = cat5_accepted
        .lnp22_soundness_profile
        .expect("LNP22 member carries QROM soundness profile");
    assert_eq!(
        soundness.norm_relaxation_c_bar(),
        EXACT_LNP22_NORM_RELAXATION_C_BAR
    );
    assert_eq!(soundness.norm_slack_alpha(), EXACT_LNP22_NORM_SLACK_ALPHA);
    assert_eq!(
        soundness.fiat_shamir_rounds(),
        LNP22_QROM_FIAT_SHAMIR_ROUNDS
    );
    assert_eq!(
        soundness.challenge_digest_bits(),
        LNP22_QROM_CHALLENGE_DIGEST_BITS
    );
    assert_eq!(
        soundness.outer_parallel_repetitions(),
        FORBIDDEN_OUTER_PARALLEL_REPETITIONS
    );
    assert_eq!(cat5_accepted.hash_to_scalar, None);
    assert_eq!(cat5_accepted.target_group_encoding, None);
    assert_eq!(cat5_accepted.accepted_author_secret_descriptor, None);
    assert!(!cat5_accepted.chains_previous_envelope());
    assert!(!cat5_accepted.carries_shared_t3_context_digest());
    assert!(cat5_accepted.requires_prover_entropy);
    assert_eq!(
        cat5_accepted.finality_posture,
        DeliveryProofFinalityPosture::NoIrreversibleEffect
    );
    assert_eq!(
        cat5_accepted.crash_repetition_policy(),
        DeliveryProofCrashRepetitionPolicy::FreshSingleUseInputsAfterCrash
    );
    assert_eq!(
        cat5_accepted.output_form(),
        DeliveryProofOutputForm::EmittedDeliveryProof {
            proof_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
            statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
            credential_form: CredentialForm::C12MpCat5Asset,
            chain_forms: SuiteChainFormsIdentifier::ChainPq,
        }
    );

    assert_eq!(
        cat3_accepted.chaining_mode,
        DeliveryProofChainingMode::OneStepUnchainedEn
    );
    assert!(cat3_accepted.slot_profile.author_secret_key_slot.is_none());
    assert_eq!(cat3_accepted.accepted_author_secret_descriptor, None);
    assert!(!cat3_accepted.chains_previous_envelope());
    assert_eq!(
        cat3_accepted.output_form(),
        DeliveryProofOutputForm::EmittedDeliveryProof {
            proof_form: DeliveryProofFormDescriptor::Lnp22VeCat3RegimeA,
            statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeAAsset,
            credential_form: CredentialForm::C12MpCat3Asset,
            chain_forms: SuiteChainFormsIdentifier::Evm,
        }
    );
} // accept_unchained_lnp22_prove_mint_and_prove_transfer_admits_without_author_secret

/// Covers: CR-09, IC-05, S32, BRANCH-ACCEPT-PROVE-ALTERNATIVE-D-CONJUNCTIVE-ADMITTED
/// Contract: accept_delivery_proof_forms admits Alternative D conjunctive ProveMint without author secret key and ProveTransfer with AlternativeDDualRecipient CustodyProtected author secret key under IdentityScope::Entitlement, shared T3 digest, CShake256Wide, and Bls12_381CfrgEip2537.
/// Arrange: DualLnp22SchnorrBls12_381 ProveMint Mint case on ChainPq and ProveTransfer Resale case on Evm.
/// Act: invoke accept_delivery_proof_forms on both cases.
/// Assert: ProveMint projects HybridDualCombiner, Entitlement scope, ConjunctiveHybridSharedT3Context, carries_shared_t3_context_digest(), !chains_previous_envelope(), Some(Lnp22QromSoundnessProfile), Some(CShake256Wide), Some(Bls12_381CfrgEip2537), None author secret slot and descriptor, and requires_prover_entropy, while ProveTransfer projects chains_previous_envelope(), carries_shared_t3_context_digest(), Some(AlternativeDDualRecipient), Some(RecipientEnvelopeSecret), and EmittedDeliveryProof.
#[test]
fn accept_alternative_d_conjunctive_prove_mint_and_prove_transfer_enforces_shared_t3_and_transfer_secret()
 {
    // Arrange
    let deps = build_delivery_proof_acceptance_deps(DeliveryProofAcceptanceDepsOverrides);
    let dual_decl =
        build_delivery_proof_member_declaration(DeliveryProofMemberDeclarationOverrides {
            identifier: Some(DeliveryProofIdentifier::DualLnp22SchnorrBls12_381),
            ..Default::default()
        });
    let mint_case = build_delivery_proof_acceptance_case(DeliveryProofAcceptanceCaseOverrides {
        params: Some(build_delivery_proof_acceptance_params(
            DeliveryProofAcceptanceParamsOverrides {
                declaration: Some(dual_decl.clone()),
                plan_params: Some(build_delivery_proof_stage_plan_params(
                    DeliveryProofStagePlanParamsOverrides {
                        operation: Some(DeliveryProofOperationKind::ProveMint),
                        purpose: Some(DeliveryPurpose::Mint),
                        verifier_form: Some(VerifierForm::AlternativeDConjunctiveRegimeB),
                        credential_form: Some(CredentialForm::AlternativeDDualEntitlement),
                        chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
                    },
                )),
            },
        )),
        payload: None,
    });
    let transfer_case =
        build_delivery_proof_acceptance_case(DeliveryProofAcceptanceCaseOverrides {
            params: Some(build_delivery_proof_acceptance_params(
                DeliveryProofAcceptanceParamsOverrides {
                    declaration: Some(dual_decl),
                    plan_params: Some(build_delivery_proof_stage_plan_params(
                        DeliveryProofStagePlanParamsOverrides {
                            operation: Some(DeliveryProofOperationKind::ProveTransfer),
                            purpose: Some(DeliveryPurpose::Resale),
                            verifier_form: Some(VerifierForm::AlternativeDConjunctiveRegimeA),
                            credential_form: Some(CredentialForm::AlternativeDDualEntitlement),
                            chain_forms: Some(SuiteChainFormsIdentifier::Evm),
                        },
                    )),
                },
            )),
            payload: None,
        });

    // Act
    let mint_accepted = accept_delivery_proof_forms(&deps, mint_case.params, mint_case.payload)
        .expect("Alternative D ProveMint admitted");
    let transfer_accepted =
        accept_delivery_proof_forms(&deps, transfer_case.params, transfer_case.payload)
            .expect("Alternative D ProveTransfer admitted");

    // Assert
    assert_eq!(
        mint_accepted.compatibility_statement_form,
        CompatibilityStatementFormDescriptor::HybridDualCombiner
    );
    assert_eq!(mint_accepted.identity_scope, IdentityScope::Entitlement);
    assert_eq!(
        mint_accepted.chaining_mode,
        DeliveryProofChainingMode::ConjunctiveHybridSharedT3Context
    );
    assert!(mint_accepted.carries_shared_t3_context_digest());
    assert!(!mint_accepted.chains_previous_envelope());
    assert!(mint_accepted.lnp22_soundness_profile.is_some());
    assert_eq!(
        mint_accepted.hash_to_scalar,
        Some(SuiteHashToScalarIdentifier::CShake256Wide)
    );
    assert_eq!(
        mint_accepted.target_group_encoding,
        Some(SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537)
    );
    assert!(mint_accepted.slot_profile.author_secret_key_slot.is_none());
    assert_eq!(mint_accepted.accepted_author_secret_descriptor, None);
    assert!(mint_accepted.requires_prover_entropy);

    assert!(transfer_accepted.chains_previous_envelope());
    assert!(transfer_accepted.carries_shared_t3_context_digest());
    assert_eq!(
        transfer_accepted
            .slot_profile
            .author_secret_key_slot
            .map(|slot| slot.secret_key_form),
        Some(EnvelopeSecretKeyFormDescriptor::AlternativeDDualRecipient)
    );
    assert_eq!(
        transfer_accepted.accepted_author_secret_descriptor,
        Some(SecretFormDescriptor::RecipientEnvelopeSecret {
            declared_byte_length: MAX_ALTERNATIVE_D_SECRET_KEY_ENCODED_BYTES,
        })
    );
    assert_eq!(
        transfer_accepted.output_form(),
        DeliveryProofOutputForm::EmittedDeliveryProof {
            proof_form: DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeATransfer,
            statement_form: DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeATransfer,
            credential_form: CredentialForm::AlternativeDDualEntitlement,
            chain_forms: SuiteChainFormsIdentifier::Evm,
        }
    );
} // accept_alternative_d_conjunctive_prove_mint_and_prove_transfer_enforces_shared_t3_and_transfer_secret

/// Covers: CR-09, IC-05, BRANCH-ACCEPT-PROVE-CHAINED-SCHNORR-ADMITTED
/// Contract: accept_delivery_proof_forms admits classical E_o-chained Schnorr ProveMint without author secret key and ProveTransfer with ElGamal*Recipient author secret key on SuiteChainFormsIdentifier::Evm, carrying None LNP22 soundness profile and Some(Keccak256).
/// Arrange: SchnorrBls12_381Arkworks ProveMint Replacement case on Evm and SchnorrBn254Halo2curves ProveTransfer Resale case on Evm.
/// Act: invoke accept_delivery_proof_forms on both classical stages.
/// Assert: BLS12-381 ProveMint projects ClassicalPairingLaunch, PreviousEnvelopeEoChainedTransfer, ClassicalRomPairingSchnorr, None LNP22 soundness profile, Some(Keccak256), Some(Bls12_381CfrgEip2537), None author secret slot and descriptor, !chains_previous_envelope(), and requires_prover_entropy, while BN254 ProveTransfer projects PreviousEnvelopeEoChainedTransfer, None LNP22 soundness profile, Some(Keccak256), Some(Bn254Eip197), chains_previous_envelope(), Some(ElGamalBn254Recipient), Some(RecipientEnvelopeSecret), and EmittedDeliveryProof.
#[test]
fn accept_chained_schnorr_prove_mint_and_prove_transfer_admits_classical_evm_stages() {
    // Arrange
    let deps = build_delivery_proof_acceptance_deps(DeliveryProofAcceptanceDepsOverrides);
    let bls_mint_case =
        build_delivery_proof_acceptance_case(DeliveryProofAcceptanceCaseOverrides {
            params: Some(build_delivery_proof_acceptance_params(
                DeliveryProofAcceptanceParamsOverrides {
                    declaration: Some(build_delivery_proof_member_declaration(
                        DeliveryProofMemberDeclarationOverrides {
                            identifier: Some(DeliveryProofIdentifier::SchnorrBls12_381Arkworks),
                            ..Default::default()
                        },
                    )),
                    plan_params: Some(build_delivery_proof_stage_plan_params(
                        DeliveryProofStagePlanParamsOverrides {
                            operation: Some(DeliveryProofOperationKind::ProveMint),
                            purpose: Some(DeliveryPurpose::Replacement),
                            verifier_form: Some(VerifierForm::SchnorrG2Direct),
                            credential_form: Some(CredentialForm::BonehBoyenBls12_381Entitlement),
                            chain_forms: Some(SuiteChainFormsIdentifier::Evm),
                        },
                    )),
                },
            )),
            payload: None,
        });
    let bn_transfer_case =
        build_delivery_proof_acceptance_case(DeliveryProofAcceptanceCaseOverrides {
            params: Some(build_delivery_proof_acceptance_params(
                DeliveryProofAcceptanceParamsOverrides {
                    declaration: Some(build_delivery_proof_member_declaration(
                        DeliveryProofMemberDeclarationOverrides {
                            identifier: Some(DeliveryProofIdentifier::SchnorrBn254Halo2curves),
                            ..Default::default()
                        },
                    )),
                    plan_params: Some(build_delivery_proof_stage_plan_params(
                        DeliveryProofStagePlanParamsOverrides {
                            operation: Some(DeliveryProofOperationKind::ProveTransfer),
                            purpose: Some(DeliveryPurpose::Resale),
                            verifier_form: Some(VerifierForm::SchnorrBn254G2FirstMessage),
                            credential_form: Some(CredentialForm::BonehBoyenBn254Asset),
                            chain_forms: Some(SuiteChainFormsIdentifier::Evm),
                        },
                    )),
                },
            )),
            payload: None,
        });

    // Act
    let bls_accepted =
        accept_delivery_proof_forms(&deps, bls_mint_case.params, bls_mint_case.payload)
            .expect("SchnorrBls12_381Arkworks ProveMint admitted");
    let bn_accepted =
        accept_delivery_proof_forms(&deps, bn_transfer_case.params, bn_transfer_case.payload)
            .expect("SchnorrBn254Halo2curves ProveTransfer admitted");

    // Assert
    assert_eq!(
        bls_accepted.compatibility_statement_form,
        CompatibilityStatementFormDescriptor::ClassicalPairingLaunch
    );
    assert_eq!(
        bls_accepted.chaining_mode,
        DeliveryProofChainingMode::PreviousEnvelopeEoChainedTransfer
    );
    assert_eq!(
        bls_accepted.soundness_mode,
        DeliveryProofSoundnessMode::ClassicalRomPairingSchnorr
    );
    assert_eq!(bls_accepted.lnp22_soundness_profile, None);
    assert_eq!(
        bls_accepted.hash_to_scalar,
        Some(SuiteHashToScalarIdentifier::Keccak256)
    );
    assert_eq!(
        bls_accepted.target_group_encoding,
        Some(SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537)
    );
    assert!(bls_accepted.slot_profile.author_secret_key_slot.is_none());
    assert_eq!(bls_accepted.accepted_author_secret_descriptor, None);
    assert!(!bls_accepted.chains_previous_envelope());
    assert!(bls_accepted.requires_prover_entropy);

    assert_eq!(
        bn_accepted.chaining_mode,
        DeliveryProofChainingMode::PreviousEnvelopeEoChainedTransfer
    );
    assert_eq!(bn_accepted.lnp22_soundness_profile, None);
    assert_eq!(
        bn_accepted.hash_to_scalar,
        Some(SuiteHashToScalarIdentifier::Keccak256)
    );
    assert_eq!(
        bn_accepted.target_group_encoding,
        Some(SuiteTargetGroupEncodingIdentifier::Bn254Eip197)
    );
    assert!(bn_accepted.chains_previous_envelope());
    assert_eq!(
        bn_accepted
            .slot_profile
            .author_secret_key_slot
            .map(|slot| slot.secret_key_form),
        Some(EnvelopeSecretKeyFormDescriptor::ElGamalBn254Recipient)
    );
    assert_eq!(
        bn_accepted.accepted_author_secret_descriptor,
        Some(SecretFormDescriptor::RecipientEnvelopeSecret {
            declared_byte_length: ELGAMAL_SECRET_KEY_ENCODED_BYTES,
        })
    );
    assert_eq!(
        bn_accepted.output_form(),
        DeliveryProofOutputForm::EmittedDeliveryProof {
            proof_form: DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageTransfer,
            statement_form: DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetTransfer,
            credential_form: CredentialForm::BonehBoyenBn254Asset,
            chain_forms: SuiteChainFormsIdentifier::Evm,
        }
    );
} // accept_chained_schnorr_prove_mint_and_prove_transfer_admits_classical_evm_stages

/// Covers: CR-09, IC-05, S32, BRANCH-ACCEPT-VERIFY-ADMITTED
/// Contract: accept_delivery_proof_forms admits stateless Verify across OneStepUnchainedEn, ConjunctiveHybridSharedT3Context, and PreviousEnvelopeEoChainedTransfer with witness/wrap-coins/author-secret slots None, requires_prover_entropy == false, SafeStatelessReplay, and VerifiedDelivery.
/// Arrange: Verify cases for Lnp22VeCat5 (fold with companion_forms), DualLnp22SchnorrBls12_381 (receipt with companion_forms: None), and SchnorrBls12_381Halo2curves (fold with companion_forms).
/// Act: invoke accept_delivery_proof_forms on all three Verify cases.
/// Assert: every stage returns Ok carrying VerifiedDelivery, SafeStatelessReplay, requires_prover_entropy == false, consumes_single_use_inputs() == false, and None across all three secret/single-use slots.
#[test]
fn accept_verify_admits_stateless_verification_across_all_three_chaining_modes() {
    // Arrange
    let deps = build_delivery_proof_acceptance_deps(DeliveryProofAcceptanceDepsOverrides);
    let lnp22_verify = build_delivery_proof_acceptance_case(DeliveryProofAcceptanceCaseOverrides {
        params: Some(build_delivery_proof_acceptance_params(
            DeliveryProofAcceptanceParamsOverrides {
                declaration: None,
                plan_params: Some(build_delivery_proof_stage_plan_params(
                    DeliveryProofStagePlanParamsOverrides {
                        operation: Some(DeliveryProofOperationKind::Verify),
                        purpose: Some(DeliveryPurpose::Grant),
                        verifier_form: Some(VerifierForm::Lnp22VeCat5RegimeB),
                        credential_form: Some(CredentialForm::C12MpCat5Asset),
                        chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
                    },
                )),
            },
        )),
        payload: None,
    });
    let dual_verify_params =
        build_delivery_proof_acceptance_params(DeliveryProofAcceptanceParamsOverrides {
            declaration: Some(build_delivery_proof_member_declaration(
                DeliveryProofMemberDeclarationOverrides {
                    identifier: Some(DeliveryProofIdentifier::DualLnp22SchnorrBls12_381),
                    ..Default::default()
                },
            )),
            plan_params: Some(build_delivery_proof_stage_plan_params(
                DeliveryProofStagePlanParamsOverrides {
                    operation: Some(DeliveryProofOperationKind::Verify),
                    purpose: Some(DeliveryPurpose::Resale),
                    verifier_form: Some(VerifierForm::AlternativeDConjunctiveRegimeB),
                    credential_form: Some(CredentialForm::AlternativeDDualEntitlement),
                    chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
                },
            )),
        });
    let dual_receipt_payload = build_delivery_proof_acceptance_payload(
        DeliveryProofAcceptancePayloadOverrides {
            input_forms: Some(crate::declaration::build_delivery_proof_input_form_set(
                crate::declaration::DeliveryProofInputFormSetOverrides {
                    parameter_set_form: Some(
                        protocol_products::credential_forms::ParameterSetFormDescriptor::AlternativeDDualEntitlement,
                    ),
                    statement_form: Some(
                        DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBTransfer,
                    ),
                    interval_forms: Some(
                        crate::declaration::build_delivery_proof_interval_slot_forms(
                            crate::declaration::DeliveryProofIntervalSlotFormsOverrides {
                                old_interval_form: Some(
                                    protocol_products::deployment_identity::IntervalIndexFormDescriptor::UnconstrainedU64,
                                ),
                                new_interval_form: Some(
                                    protocol_products::deployment_identity::IntervalIndexFormDescriptor::PostGenesisPositive,
                                ),
                            },
                        ),
                    ),
                    single_use_witness_form: Some(None),
                    witness_single_use_descriptor: Some(None),
                    single_use_wrap_coins_form: Some(None),
                    wrap_coins_single_use_descriptor: Some(None),
                    delivery_proof_form: Some(Some(
                        DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBTransfer,
                    )),
                    ..Default::default()
                },
            )),
            companion_forms: Some(None),
        },
    );
    let schnorr_verify =
        build_delivery_proof_acceptance_case(DeliveryProofAcceptanceCaseOverrides {
            params: Some(build_delivery_proof_acceptance_params(
                DeliveryProofAcceptanceParamsOverrides {
                    declaration: Some(build_delivery_proof_member_declaration(
                        DeliveryProofMemberDeclarationOverrides {
                            identifier: Some(DeliveryProofIdentifier::SchnorrBls12_381Halo2curves),
                            ..Default::default()
                        },
                    )),
                    plan_params: Some(build_delivery_proof_stage_plan_params(
                        DeliveryProofStagePlanParamsOverrides {
                            operation: Some(DeliveryProofOperationKind::Verify),
                            purpose: Some(DeliveryPurpose::Mint),
                            verifier_form: Some(VerifierForm::SchnorrG2Direct),
                            credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
                            chain_forms: Some(SuiteChainFormsIdentifier::Evm),
                        },
                    )),
                },
            )),
            payload: None,
        });

    // Act
    let lnp22_accepted =
        accept_delivery_proof_forms(&deps, lnp22_verify.params, lnp22_verify.payload)
            .expect("Lnp22VeCat5 Verify admitted");
    let dual_accepted =
        accept_delivery_proof_forms(&deps, dual_verify_params, dual_receipt_payload)
            .expect("DualLnp22SchnorrBls12_381 receipt Verify admitted");
    let schnorr_accepted =
        accept_delivery_proof_forms(&deps, schnorr_verify.params, schnorr_verify.payload)
            .expect("SchnorrBls12_381Halo2curves Verify admitted");

    // Assert
    for accepted in [&lnp22_accepted, &dual_accepted, &schnorr_accepted] {
        assert!(!accepted.requires_prover_entropy);
        assert!(!accepted.consumes_single_use_inputs());
        assert_eq!(
            accepted.crash_repetition_policy(),
            DeliveryProofCrashRepetitionPolicy::SafeStatelessReplay
        );
        assert!(accepted.slot_profile.witness_slot.is_none());
        assert!(accepted.slot_profile.wrap_coins_slot.is_none());
        assert!(accepted.slot_profile.author_secret_key_slot.is_none());
        assert!(accepted.slot_profile.delivery_proof_input_form.is_some());
        assert_eq!(accepted.accepted_witness_single_use_descriptor, None);
        assert_eq!(accepted.accepted_wrap_coins_single_use_descriptor, None);
        assert_eq!(accepted.accepted_author_secret_descriptor, None);
        assert!(!accepted.output_form().operation_produces_proof_product());
    }
    assert_eq!(
        dual_accepted.output_form(),
        DeliveryProofOutputForm::VerifiedDelivery {
            statement_form: DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBTransfer,
            proof_form: DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBTransfer,
            credential_form: CredentialForm::AlternativeDDualEntitlement,
            chain_forms: SuiteChainFormsIdentifier::ChainPq,
        }
    );
} // accept_verify_admits_stateless_verification_across_all_three_chaining_modes
