//! Unit tests for `DeliveryProofCompositionRefusal` `Display` and `Error::source` (`BRANCH-COMPOSITION-REFUSAL-DISPLAY-AND-SOURCE`), canonical derived `Ord` ordering (`BRANCH-CLOSED-SET-ORDER`), and multi-sample seeded `proptest` acceptance strategies.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use proptest::prelude::ProptestConfig;
use proptest::proptest;
use proptest::strategy::{Just, Strategy};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteChainFormsIdentifier,
    SuiteEnvelopeConstructionIdentifier, SuiteHashToScalarIdentifier,
    SuiteKemConstructionIdentifier, SuiteProofConstructionIdentifier,
    SuiteTargetGroupEncodingIdentifier,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope, ParameterSetFormDescriptor,
    ReissueWitnessFormDescriptor,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryPurpose, DeliveryStatementFormDescriptor,
    DeliveryStatementVersion, VerifierForm,
};
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, IntervalIndexFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    EnvelopeSecretKeyFormDescriptor, WrapCoinsFormDescriptor,
};

use crate::declaration::{
    DeliveryProofDeclarationError, DeliveryProofIdentifier, DeliveryProofInputFormSetOverrides,
    DeliveryProofInputSlot, DeliveryProofIntervalSlotForms,
    DeliveryProofMemberDeclarationOverrides, DeliveryProofOperationKind,
    DeliveryProofStagePlanParamsOverrides, arb_delivery_proof_identifier,
    build_delivery_proof_input_form_set, build_delivery_proof_member_declaration,
    build_delivery_proof_stage_plan_params,
};

use super::{
    DeliveryProofAcceptanceCaseOverrides, DeliveryProofAcceptanceDepsOverrides,
    DeliveryProofAcceptanceParamsOverrides, DeliveryProofAcceptancePayloadOverrides,
    DeliveryProofAcceptedFormsOverrides, DeliveryProofCompanionFormsOverrides,
    DeliveryProofCompositionRefusal, accept_delivery_proof_forms,
    arb_admitted_delivery_proof_acceptance_case,
    arb_admitted_delivery_proof_acceptance_case_for_member, build_delivery_proof_acceptance_case,
    build_delivery_proof_acceptance_deps, build_delivery_proof_acceptance_params,
    build_delivery_proof_acceptance_payload, build_delivery_proof_accepted_forms,
    build_delivery_proof_companion_forms,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

struct LeafDisplayExpectation {
    refusal: DeliveryProofCompositionRefusal,
    expected_tokens: &'static [&'static str],
}

/// Covers: IC-05, BRANCH-COMPOSITION-REFUSAL-DISPLAY-AND-SOURCE
/// Contract: DeliveryProofCompositionRefusal satisfies Send + Sync + 'static, delegates StageDeclaration Display and Error::source to DeliveryProofDeclarationError, and formats all 19 leaf refusal variants with canonical .name() spellings, numeric byte bounds, and form-descriptor Display summaries while returning None from Error::source.
/// Arrange: one StageDeclaration refusal wrapping HolderAssistedGrantRefusedForEntitlementScope and all 19 leaf DeliveryProofCompositionRefusal variants paired with their expected diagnostic tokens.
/// Act: assert Send + Sync + 'static, format every variant via Display, and query Error::source on StageDeclaration and all 19 leaf variants.
/// Assert: StageDeclaration returns Some(&inner) from source() and renders inner text; every leaf variant returns None from source() and includes all expected canonical spellings, bounds, or descriptor summaries.
#[test]
fn composition_refusal_display_and_error_source_render_secret_free_diagnostics_across_all_variants()
{
    // Arrange
    assert_send_sync_static::<DeliveryProofCompositionRefusal>();
    let inner_decl_error =
        DeliveryProofDeclarationError::HolderAssistedGrantRefusedForEntitlementScope {
            credential_form: CredentialForm::AlternativeDDualEntitlement,
            identity_scope: IdentityScope::Entitlement,
        };
    let stage_refusal = DeliveryProofCompositionRefusal::StageDeclaration(inner_decl_error.clone());

    let leaf_cases = [
        LeafDisplayExpectation {
            refusal: DeliveryProofCompositionRefusal::ParameterSetFormMismatch {
                expected_form: ParameterSetFormDescriptor::C12MpCat5Asset,
                actual_form: ParameterSetFormDescriptor::C12MpCat3Asset,
            },
            expected_tokens: &[
                "parameter_set_c12_mp_cat5_asset",
                "parameter_set_c12_mp_cat3_asset",
            ],
        },
        LeafDisplayExpectation {
            refusal: DeliveryProofCompositionRefusal::DeliveryStatementFormMismatch {
                expected_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
                actual_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeAAsset,
            },
            expected_tokens: &[
                "delivery_statement_unchained_lnp22_cat5_regime_b_asset",
                "delivery_statement_unchained_lnp22_cat5_regime_a_asset",
            ],
        },
        LeafDisplayExpectation {
            refusal: DeliveryProofCompositionRefusal::PrincipalFormMismatch {
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
                expected_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                actual_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
            expected_tokens: &[
                "pq",
                "principal_id_protocol_bytes64",
                "principal_id_evm_bytes20",
            ],
        },
        LeafDisplayExpectation {
            refusal: DeliveryProofCompositionRefusal::EntitlementFormMismatch {
                chain_forms: SuiteChainFormsIdentifier::Evm,
                expected_form: EntitlementIdFormDescriptor::EvmUint256,
                actual_form: EntitlementIdFormDescriptor::ProtocolBytes64,
            },
            expected_tokens: &[
                "evm",
                "entitlement_id_evm_uint256",
                "entitlement_id_protocol_bytes64",
            ],
        },
        LeafDisplayExpectation {
            refusal: DeliveryProofCompositionRefusal::IntervalSlotFormsMismatch {
                purpose: DeliveryPurpose::Mint,
                expected_forms: DeliveryProofIntervalSlotForms {
                    old_interval_form: IntervalIndexFormDescriptor::GenesisZero,
                    new_interval_form: IntervalIndexFormDescriptor::GenesisZero,
                },
                actual_forms: DeliveryProofIntervalSlotForms {
                    old_interval_form: IntervalIndexFormDescriptor::UnconstrainedU64,
                    new_interval_form: IntervalIndexFormDescriptor::PostGenesisPositive,
                },
            },
            expected_tokens: &[
                "mint",
                "interval_index_genesis_zero",
                "interval_index_post_genesis_positive",
            ],
        },
        LeafDisplayExpectation {
            refusal: DeliveryProofCompositionRefusal::MissingRequiredInputSlot {
                operation: DeliveryProofOperationKind::ProveMint,
                slot: DeliveryProofInputSlot::SingleUseWitness,
            },
            expected_tokens: &["prove_mint", "single_use_witness"],
        },
        LeafDisplayExpectation {
            refusal: DeliveryProofCompositionRefusal::UnexpectedInputSlot {
                operation: DeliveryProofOperationKind::Verify,
                slot: DeliveryProofInputSlot::AuthorEnvelopeSecretKey,
            },
            expected_tokens: &["verify", "author_envelope_secret_key"],
        },
        LeafDisplayExpectation {
            refusal: DeliveryProofCompositionRefusal::NonRecipientEnvelopeAlgebra {
                slot: DeliveryProofInputSlot::SingleUseWrapCoins,
                actual_algebra: EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
            },
            expected_tokens: &["single_use_wrap_coins", "ml_kem_1024_pairwise"],
        },
        LeafDisplayExpectation {
            refusal: DeliveryProofCompositionRefusal::WitnessFormMismatch {
                expected_form: ReissueWitnessFormDescriptor::C12MpCat5AssetMint,
                actual_form: ReissueWitnessFormDescriptor::C12MpCat5AssetTransfer,
            },
            expected_tokens: &[
                "reissue_witness_c12_mp_cat5_asset_mint",
                "reissue_witness_c12_mp_cat5_asset_transfer",
            ],
        },
        LeafDisplayExpectation {
            refusal: DeliveryProofCompositionRefusal::WrapCoinsFormMismatch {
                expected_form: WrapCoinsFormDescriptor::C12MpCat5AssetMlwe,
                actual_form: WrapCoinsFormDescriptor::C12MpCat3AssetMlwe,
            },
            expected_tokens: &[
                "wrap_coins_c12_mp_cat5_asset_mlwe",
                "wrap_coins_c12_mp_cat3_asset_mlwe",
            ],
        },
        LeafDisplayExpectation {
            refusal: DeliveryProofCompositionRefusal::AuthorSecretKeyFormMismatch {
                expected_form: EnvelopeSecretKeyFormDescriptor::AlternativeDDualRecipient,
                actual_form: EnvelopeSecretKeyFormDescriptor::ElGamalBn254Recipient,
            },
            expected_tokens: &[
                "envelope_secret_key_alternative_d_dual_recipient",
                "envelope_secret_key_elgamal_bn254_recipient",
            ],
        },
        LeafDisplayExpectation {
            refusal: DeliveryProofCompositionRefusal::DeliveryProofFormMismatch {
                expected_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
                actual_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeA,
            },
            expected_tokens: &[
                "delivery_proof_lnp22_ve_cat5_regime_b",
                "delivery_proof_lnp22_ve_cat5_regime_a",
            ],
        },
        LeafDisplayExpectation {
            refusal: DeliveryProofCompositionRefusal::WrapperByteLengthOutOfBounds {
                slot: DeliveryProofInputSlot::SingleUseWitness,
                min_bytes: 1,
                max_bytes: 131_297,
                actual_bytes: 0,
            },
            expected_tokens: &["single_use_witness", "1", "131297", "0"],
        },
        LeafDisplayExpectation {
            refusal: DeliveryProofCompositionRefusal::SingleUseWrapperDescriptorMismatch {
                slot: DeliveryProofInputSlot::SingleUseWrapCoins,
                expected_descriptor: SingleUseFormDescriptor::AssetScoped {
                    secret_form: SecretFormDescriptor::ProtocolWitness {
                        declared_byte_length: 64,
                    },
                },
                actual_descriptor: SingleUseFormDescriptor::Unscoped {
                    secret_form: SecretFormDescriptor::ProtocolWitness {
                        declared_byte_length: 64,
                    },
                },
            },
            expected_tokens: &[
                "single_use_wrap_coins",
                "asset_scope:protocol_witness:memory_only:64B",
                "unscoped:protocol_witness:memory_only:64B",
            ],
        },
        LeafDisplayExpectation {
            refusal: DeliveryProofCompositionRefusal::AuthorSecretDescriptorMismatch {
                expected_descriptor: SecretFormDescriptor::RecipientEnvelopeSecret {
                    declared_byte_length: 161,
                },
                actual_descriptor: SecretFormDescriptor::ProtocolWitness {
                    declared_byte_length: 161,
                },
            },
            expected_tokens: &[
                "recipient_envelope_secret:custody_protected:161B",
                "protocol_witness:memory_only:161B",
            ],
        },
        LeafDisplayExpectation {
            refusal: DeliveryProofCompositionRefusal::CompanionKemMismatch {
                expected_construction: SuiteKemConstructionIdentifier::C12Mp,
                actual_construction: SuiteKemConstructionIdentifier::Bb1DepthOne,
                expected_credential_form: CredentialForm::C12MpCat5Asset,
                actual_credential_form: CredentialForm::BonehBoyenBls12_381Asset,
                expected_identity_scope: IdentityScope::Asset,
                actual_identity_scope: IdentityScope::Entitlement,
                expected_capability_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
                actual_capability_choice: AlgebraicCapabilityChoice::Bls12_381,
            },
            expected_tokens: &["c12_mp", "bb1_depth_one", "c12_mp_cat5_asset", "bls12_381"],
        },
        LeafDisplayExpectation {
            refusal: DeliveryProofCompositionRefusal::CompanionEnvelopeMismatch {
                expected_construction: SuiteEnvelopeConstructionIdentifier::MlweEnvelope,
                actual_construction: SuiteEnvelopeConstructionIdentifier::PairingElGamal,
                expected_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
                actual_algebra: EnvelopeAlgebraIdentifier::ElGamalBls12_381,
                expected_public_key_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                actual_public_key_form: EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient,
                expected_envelope_form: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
                actual_envelope_form:
                    EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal,
            },
            expected_tokens: &[
                "mlwe_envelope",
                "pairing_elgamal",
                "envelope_public_key_module_lwe_cat5_recipient",
                "envelope_boneh_boyen_bls12_381_asset_elgamal",
            ],
        },
        LeafDisplayExpectation {
            refusal: DeliveryProofCompositionRefusal::CompanionChainOrVerifierMismatch {
                expected_chain_forms: SuiteChainFormsIdentifier::ChainPq,
                actual_chain_forms: SuiteChainFormsIdentifier::Evm,
                expected_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                actual_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                expected_entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
                actual_entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
                expected_statement_version: DeliveryStatementVersion::UnchainedLnp22,
                actual_statement_version: DeliveryStatementVersion::ChainedSchnorr,
                expected_verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
                actual_verifier_form: VerifierForm::SchnorrG2Direct,
            },
            expected_tokens: &["pq", "evm", "unchained_lnp22", "schnorr_g2_direct"],
        },
        LeafDisplayExpectation {
            refusal: DeliveryProofCompositionRefusal::CompanionSuiteCollaboratorMismatch {
                expected_statement_form:
                    CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                actual_statement_form: CompatibilityStatementFormDescriptor::HybridDualCombiner,
                expected_proof_construction: SuiteProofConstructionIdentifier::Lnp22Ve,
                actual_proof_construction:
                    SuiteProofConstructionIdentifier::AlternativeDDualLnp22Schnorr,
                expected_hash_to_scalar: None,
                actual_hash_to_scalar: Some(SuiteHashToScalarIdentifier::CShake256Wide),
                expected_target_group_encoding: None,
                actual_target_group_encoding: Some(
                    SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537,
                ),
            },
            expected_tokens: &[
                "compatibility_statement_pure_pq_lattice",
                "compatibility_statement_hybrid_dual_combiner",
                "none",
                "cshake256_wide",
                "bls12_381_cfrg_eip2537_fp12_be",
            ],
        },
    ];

    // Act
    let stage_rendered = stage_refusal.to_string();
    let stage_source = stage_refusal
        .source()
        .and_then(|err| err.downcast_ref::<DeliveryProofDeclarationError>());

    // Assert
    assert_eq!(stage_rendered, inner_decl_error.to_string());
    assert_eq!(stage_source, Some(&inner_decl_error));
    for case in leaf_cases {
        let rendered = case.refusal.to_string();
        assert!(case.refusal.source().is_none(), "{rendered}");
        for token in case.expected_tokens {
            assert!(
                rendered.contains(token),
                "expected '{token}' in '{rendered}'"
            );
        }
    }
} // composition_refusal_display_and_error_source_render_secret_free_diagnostics_across_all_variants

/// Covers: IC-05, BRANCH-CLOSED-SET-ORDER
/// Contract: derived PartialOrd and Ord order DeliveryProofAcceptanceDeps, DeliveryProofCompanionForms, DeliveryProofAcceptanceParams, DeliveryProofAcceptancePayload, DeliveryProofAcceptedForms, and DeliveryProofAcceptanceCase deterministically by declared field order and preserve Eq consistency in BTreeSet.
/// Arrange: equal fieldless DeliveryProofAcceptanceDeps instances plus single-field ordered pairs across DeliveryProofCompanionForms, DeliveryProofAcceptanceParams, DeliveryProofAcceptancePayload, DeliveryProofAcceptedForms, and DeliveryProofAcceptanceCase.
/// Act: compare each ordered pair under Ord::cmp and insert reversed pairs into BTreeSet collections.
/// Assert: equal Deps compare Equal and collapse to one BTreeSet entry, every low/high pair satisfies low < high, and BTreeSet iteration yields [low, high].
#[test]
fn owned_acceptance_records_obey_canonical_derived_ord_and_btreeset_ordering() {
    // Arrange
    let deps_a = build_delivery_proof_acceptance_deps(DeliveryProofAcceptanceDepsOverrides);
    let deps_b = build_delivery_proof_acceptance_deps(DeliveryProofAcceptanceDepsOverrides);

    let companion_low =
        build_delivery_proof_companion_forms(DeliveryProofCompanionFormsOverrides {
            compatibility_statement_form: Some(
                CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
            ),
            ..Default::default()
        });
    let companion_high =
        build_delivery_proof_companion_forms(DeliveryProofCompanionFormsOverrides {
            compatibility_statement_form: Some(
                CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            ),
            ..Default::default()
        });

    let params_low =
        build_delivery_proof_acceptance_params(DeliveryProofAcceptanceParamsOverrides {
            declaration: Some(build_delivery_proof_member_declaration(
                DeliveryProofMemberDeclarationOverrides {
                    identifier: Some(DeliveryProofIdentifier::Lnp22VeCat5),
                    ..Default::default()
                },
            )),
            plan_params: Some(build_delivery_proof_stage_plan_params(
                DeliveryProofStagePlanParamsOverrides {
                    operation: Some(DeliveryProofOperationKind::ProveMint),
                    ..Default::default()
                },
            )),
        });
    let params_high =
        build_delivery_proof_acceptance_params(DeliveryProofAcceptanceParamsOverrides {
            declaration: Some(build_delivery_proof_member_declaration(
                DeliveryProofMemberDeclarationOverrides {
                    identifier: Some(DeliveryProofIdentifier::Lnp22VeCat5),
                    ..Default::default()
                },
            )),
            plan_params: Some(build_delivery_proof_stage_plan_params(
                DeliveryProofStagePlanParamsOverrides {
                    operation: Some(DeliveryProofOperationKind::Verify),
                    ..Default::default()
                },
            )),
        });

    let payload_low =
        build_delivery_proof_acceptance_payload(DeliveryProofAcceptancePayloadOverrides {
            input_forms: Some(build_delivery_proof_input_form_set(
                DeliveryProofInputFormSetOverrides::default(),
            )),
            companion_forms: Some(None),
        });
    let payload_high =
        build_delivery_proof_acceptance_payload(DeliveryProofAcceptancePayloadOverrides {
            input_forms: Some(build_delivery_proof_input_form_set(
                DeliveryProofInputFormSetOverrides::default(),
            )),
            companion_forms: Some(Some(companion_low)),
        });

    let accepted_low = build_delivery_proof_accepted_forms(DeliveryProofAcceptedFormsOverrides {
        requires_prover_entropy: Some(false),
        ..Default::default()
    });
    let accepted_high = build_delivery_proof_accepted_forms(DeliveryProofAcceptedFormsOverrides {
        requires_prover_entropy: Some(true),
        ..Default::default()
    });

    let case_low = build_delivery_proof_acceptance_case(DeliveryProofAcceptanceCaseOverrides {
        params: Some(params_low.clone()),
        payload: Some(payload_low),
    });
    let case_high = build_delivery_proof_acceptance_case(DeliveryProofAcceptanceCaseOverrides {
        params: Some(params_low.clone()),
        payload: Some(payload_high),
    });

    // Act
    let deps_set = BTreeSet::from([deps_b, deps_a]);
    let companion_set: Vec<_> = BTreeSet::from([companion_high, companion_low])
        .into_iter()
        .collect();
    let params_set: Vec<_> = BTreeSet::from([params_high.clone(), params_low.clone()])
        .into_iter()
        .collect();
    let payload_set: Vec<_> = BTreeSet::from([payload_high, payload_low])
        .into_iter()
        .collect();
    let accepted_set: Vec<_> = BTreeSet::from([accepted_high.clone(), accepted_low.clone()])
        .into_iter()
        .collect();
    let case_set: Vec<_> = BTreeSet::from([case_high.clone(), case_low.clone()])
        .into_iter()
        .collect();

    // Assert
    assert_eq!(deps_a.cmp(&deps_b), std::cmp::Ordering::Equal);
    assert_eq!(deps_set.len(), 1);
    assert!(companion_low < companion_high);
    assert_eq!(companion_set, vec![companion_low, companion_high]);
    assert!(params_low < params_high);
    assert_eq!(params_set, vec![params_low, params_high]);
    assert!(payload_low < payload_high);
    assert_eq!(payload_set, vec![payload_low, payload_high]);
    assert!(accepted_low < accepted_high);
    assert_eq!(accepted_set, vec![accepted_low, accepted_high]);
    assert!(case_low < case_high);
    assert_eq!(case_set, vec![case_low, case_high]);
} // owned_acceptance_records_obey_canonical_derived_ord_and_btreeset_ordering

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 96,
        failure_persistence: None,
        .. ProptestConfig::default()
    })]

    /// Covers: CR-09, IC-05, S32, BRANCH-ACCEPT-PROVE-UNCHAINED-LNP22-ADMITTED, BRANCH-ACCEPT-PROVE-ALTERNATIVE-D-CONJUNCTIVE-ADMITTED, BRANCH-ACCEPT-PROVE-CHAINED-SCHNORR-ADMITTED, BRANCH-ACCEPT-VERIFY-ADMITTED, BRANCH-ACCEPTED-FORMS-PROJECTIONS-AND-EXPECTED-COMPANION
    /// Contract: every stage acceptance case sampled from arb_admitted_delivery_proof_acceptance_case_for_member and arb_admitted_delivery_proof_acceptance_case passes accept_delivery_proof_forms and round-trips expected_companion_forms() identically.
    /// Arrange: seeded proptest draws from arb_delivery_proof_identifier paired with arb_admitted_delivery_proof_acceptance_case_for_member and standalone arb_admitted_delivery_proof_acceptance_case.
    /// Act: invoke accept_delivery_proof_forms on both generated cases and re-run with Some(accepted.expected_companion_forms()).
    /// Assert: both accept_delivery_proof_forms calls return Ok with matching member_identifier, plan_params, wrapper custody descriptors, and round-trip companion equality.
    #[test]
    fn seeded_admitted_acceptance_case_strategies_pass_accept_delivery_proof_forms_across_all_members(
        (member, member_case) in arb_delivery_proof_identifier().prop_flat_map(|m| {
            (Just(m), arb_admitted_delivery_proof_acceptance_case_for_member(m))
        }),
        any_case in arb_admitted_delivery_proof_acceptance_case(),
    ) {
        // Arrange
        let deps = build_delivery_proof_acceptance_deps(DeliveryProofAcceptanceDepsOverrides);
        let expected_witness_desc = member_case.payload.input_forms.witness_single_use_descriptor;
        let expected_coins_desc = member_case.payload.input_forms.wrap_coins_single_use_descriptor;
        let expected_author_desc = member_case.payload.input_forms.author_secret_descriptor;

        // Act
        let member_accepted = accept_delivery_proof_forms(
            &deps,
            member_case.params.clone(),
            member_case.payload,
        )
        .expect("arb_admitted_delivery_proof_acceptance_case_for_member produces admitted stage");
        let companion_roundtrip = accept_delivery_proof_forms(
            &deps,
            member_case.params.clone(),
            build_delivery_proof_acceptance_payload(DeliveryProofAcceptancePayloadOverrides {
                input_forms: Some(member_case.payload.input_forms),
                companion_forms: Some(Some(member_accepted.expected_companion_forms())),
            }),
        )
        .expect("expected_companion_forms round-trips cleanly");
        let any_accepted = accept_delivery_proof_forms(
            &deps,
            any_case.params.clone(),
            any_case.payload,
        )
        .expect("arb_admitted_delivery_proof_acceptance_case produces admitted stage");

        // Assert
        assert_eq!(member_accepted.member_identifier(), member);
        assert_eq!(member_accepted.plan_params(), member_case.params.plan_params);
        assert_eq!(member_accepted.accepted_witness_single_use_descriptor, expected_witness_desc);
        assert_eq!(member_accepted.accepted_wrap_coins_single_use_descriptor, expected_coins_desc);
        assert_eq!(member_accepted.accepted_author_secret_descriptor, expected_author_desc);
        assert_eq!(companion_roundtrip, member_accepted);
        assert_eq!(any_accepted.plan_params(), any_case.params.plan_params);
    } // seeded_admitted_acceptance_case_strategies_pass_accept_delivery_proof_forms_across_all_members
}
