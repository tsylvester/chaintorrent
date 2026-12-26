//! Unit tests for Stage-1 `Base` EVM chain-forms signer authority, delivery/PoP transcript family resolution, and pre-fold declaration refusals (`CR-09`, `LC-13`, `BS33`, `S32`, `X33`).

use std::error::Error;

use chain_forms_port::declaration::{ChainFormsDeclarationError, ChainFormsIdentifier};
use protocol_products::delivery_statements::{
    DeliveryPurpose, DeliveryStatementFormDescriptor, DeliveryStatementVersion,
};
use protocol_products::envelope_and_pop_forms::PopStatementFormDescriptor;
use protocol_products::intent_and_voucher_forms::IntentActionKind;
use protocol_products::key_commitment::SignatureSchemeId;

use crate::declaration::{
    EvmChainFormsDeclarationError, EvmChainFormsDeclarationOverrides,
    EvmChainFormsDeclarationRefusalKind, EvmDeliveryTranscriptFamily,
    EvmDeliveryTranscriptResolveParamsOverrides, EvmIntentSignerAuthorityClass,
    EvmIntentSignerCheckParamsOverrides, EvmPopTranscriptFamily,
    EvmPopTranscriptResolveParamsOverrides, build_evm_chain_forms_declaration,
    build_evm_delivery_transcript_resolve_params, build_evm_intent_signer_check_params,
    build_evm_pop_transcript_resolve_params,
};

const fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: LC-13, X33, BRANCH-INTENT-SIGNER-ROTATION-ML-DSA-87-ADMITTED, BRANCH-INTENT-SIGNER-ROTATION-NON-ML-DSA-87-REFUSED, BRANCH-INTENT-SIGNER-DEVICE-REGISTRY-ADMITTED
/// Contract: RotatePqKeyCommitment classifies as PostQuantumRotationAnchor admitting MlDsa87 alone and refusing all 7 non-MlDsa87 schemes including Secp256k1; all 25 other IntentActionKind variants classify as DeviceRegistryAccount admitting all 8 SignatureSchemeId variants.
/// Arrange: admitted EvmChainFormsDeclaration and exhaustive Cartesian product of IntentActionKind::ALL (26) by SignatureSchemeId::ALL (8).
/// Act: evaluate intent_signer_authority_class, admits_intent_signer_scheme, and admit_intent_signer_scheme across all 208 (action_kind, scheme_id) pairs.
/// Assert: RotatePqKeyCommitment + MlDsa87 returns Ok(PostQuantumRotationAnchor) (1 pair), RotatePqKeyCommitment + non-MlDsa87 returns Err(IntentSignerSchemeRefused) (7 pairs), and all 200 non-rotation pairs return Ok(DeviceRegistryAccount).
#[test]
fn intent_signer_authority_class_and_admission_across_all_actions_and_schemes() {
    // Arrange
    let declaration =
        build_evm_chain_forms_declaration(EvmChainFormsDeclarationOverrides::default());
    let mut rotation_admitted_count: usize = 0;
    let mut rotation_refused_count: usize = 0;
    let mut device_registry_admitted_count: usize = 0;

    // Act
    let evaluated: Vec<_> = IntentActionKind::ALL
        .into_iter()
        .flat_map(|action_kind| {
            let authority_class = declaration.intent_signer_authority_class(action_kind);
            SignatureSchemeId::ALL.into_iter().map(move |scheme_id| {
                let check_params =
                    build_evm_intent_signer_check_params(EvmIntentSignerCheckParamsOverrides {
                        scheme_id: Some(scheme_id),
                        action_kind: Some(action_kind),
                    });
                (
                    action_kind,
                    scheme_id,
                    authority_class,
                    declaration.admits_intent_signer_scheme(scheme_id, action_kind),
                    declaration.admit_intent_signer_scheme(check_params),
                )
            })
        })
        .collect();

    // Assert
    for (action_kind, scheme_id, authority_class, predicate, outcome) in evaluated {
        let is_rotation = matches!(action_kind, IntentActionKind::RotatePqKeyCommitment);
        assert_eq!(
            authority_class,
            if is_rotation {
                EvmIntentSignerAuthorityClass::PostQuantumRotationAnchor
            } else {
                EvmIntentSignerAuthorityClass::DeviceRegistryAccount
            },
        );
        if is_rotation && matches!(scheme_id, SignatureSchemeId::MlDsa87) {
            assert!(predicate);
            assert_eq!(
                outcome,
                Ok(EvmIntentSignerAuthorityClass::PostQuantumRotationAnchor),
            );
            rotation_admitted_count = rotation_admitted_count.saturating_add(1);
        } else if is_rotation {
            assert!(!predicate);
            assert_eq!(
                outcome,
                Err(EvmChainFormsDeclarationError::IntentSignerSchemeRefused {
                    scheme_id,
                    action_kind,
                }),
            );
            rotation_refused_count = rotation_refused_count.saturating_add(1);
        } else {
            assert!(predicate);
            assert_eq!(
                outcome,
                Ok(EvmIntentSignerAuthorityClass::DeviceRegistryAccount),
            );
            device_registry_admitted_count = device_registry_admitted_count.saturating_add(1);
        }
    }

    assert_eq!(rotation_admitted_count, 1);
    assert_eq!(rotation_refused_count, 7);
    assert_eq!(device_registry_admitted_count, 200);
} // intent_signer_authority_class_and_admission_across_all_actions_and_schemes

/// Covers: CR-09@v2, BS33, S32, BRANCH-DELIVERY-TRANSCRIPT-PURPOSE-REFUSED, BRANCH-DELIVERY-TRANSCRIPT-CHAINED-SCHNORR, BRANCH-DELIVERY-TRANSCRIPT-UNCHAINED-LNP22, BRANCH-DELIVERY-TRANSCRIPT-ALTERNATIVE-D-CONJUNCTIVE
/// Contract: resolve_delivery_transcript_family refuses disallowed (statement_form, purpose) combinations including Grant on Entitlement/AlternativeD forms and maps every admitted pair to ChainedSchnorr, UnchainedLnp22, or AlternativeDConjunctive.
/// Arrange: admitted EvmChainFormsDeclaration and exhaustive Cartesian product of DeliveryStatementFormDescriptor::ALL (16) by DeliveryPurpose::ALL (4).
/// Act: invoke resolve_delivery_transcript_family over all 64 pairs via build_evm_delivery_transcript_resolve_params.
/// Assert: disallowed pairs return exact PurposeDisallowedForStatementForm, admitted pairs map to the exact EvmDeliveryTranscriptFamily matching statement_version() and carries_shared_t3_context_digest(), and every branch executes at least once.
#[test]
fn resolve_delivery_transcript_family_across_all_statement_forms_and_purposes() {
    // Arrange
    let declaration =
        build_evm_chain_forms_declaration(EvmChainFormsDeclarationOverrides::default());
    let mut refused_count: usize = 0;
    let mut chained_schnorr_count: usize = 0;
    let mut unchained_lnp22_count: usize = 0;
    let mut alternative_d_count: usize = 0;

    // Act
    let outcomes: Vec<_> = DeliveryStatementFormDescriptor::ALL
        .into_iter()
        .flat_map(|statement_form| {
            DeliveryPurpose::ALL.into_iter().map(move |purpose| {
                let params = build_evm_delivery_transcript_resolve_params(
                    EvmDeliveryTranscriptResolveParamsOverrides {
                        statement_form: Some(statement_form),
                        purpose: Some(purpose),
                    },
                );
                (
                    statement_form,
                    purpose,
                    declaration.resolve_delivery_transcript_family(params),
                )
            })
        })
        .collect();

    // Assert
    for (statement_form, purpose, actual) in outcomes {
        if !statement_form.admits_purpose(purpose) {
            assert_eq!(
                actual,
                Err(
                    EvmChainFormsDeclarationError::PurposeDisallowedForStatementForm {
                        statement_form,
                        purpose,
                    }
                ),
            );
            refused_count = refused_count.saturating_add(1);
        } else {
            let (expected_family, expected_shared_t3) = match statement_form.statement_version() {
                DeliveryStatementVersion::ChainedSchnorr => {
                    chained_schnorr_count = chained_schnorr_count.saturating_add(1);
                    (EvmDeliveryTranscriptFamily::ChainedSchnorr, false)
                }
                DeliveryStatementVersion::UnchainedLnp22 => {
                    unchained_lnp22_count = unchained_lnp22_count.saturating_add(1);
                    (EvmDeliveryTranscriptFamily::UnchainedLnp22, false)
                }
                DeliveryStatementVersion::AlternativeDConjunctive => {
                    alternative_d_count = alternative_d_count.saturating_add(1);
                    (EvmDeliveryTranscriptFamily::AlternativeDConjunctive, true)
                }
            };
            assert_eq!(actual, Ok(expected_family));
            if let Ok(family) = actual {
                assert_eq!(
                    family.carries_shared_t3_context_digest(),
                    expected_shared_t3
                );
            }
        }
    }

    assert!(refused_count > 0);
    assert!(chained_schnorr_count > 0);
    assert!(unchained_lnp22_count > 0);
    assert!(alternative_d_count > 0);
    assert_eq!(
        declaration.resolve_delivery_transcript_family(
            build_evm_delivery_transcript_resolve_params(
                EvmDeliveryTranscriptResolveParamsOverrides {
                    statement_form: Some(
                        DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBTransfer,
                    ),
                    purpose: Some(DeliveryPurpose::Grant),
                },
            ),
        ),
        Err(
            EvmChainFormsDeclarationError::PurposeDisallowedForStatementForm {
                statement_form:
                    DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBTransfer,
                purpose: DeliveryPurpose::Grant,
            }
        ),
    );
} // resolve_delivery_transcript_family_across_all_statement_forms_and_purposes

/// Covers: CR-09@v2, BS33, S32, BRANCH-POP-TRANSCRIPT-PAIRWISE-REFUSED, BRANCH-POP-TRANSCRIPT-CLASSICAL-SCHNORR, BRANCH-POP-TRANSCRIPT-MLWE-T1-SHORT-KEY, BRANCH-POP-TRANSCRIPT-ALTERNATIVE-D-DUAL
/// Contract: resolve_pop_transcript_family refuses both off-chain Q17g pairwise PoP forms with PairwisePopDisallowedOnChain and maps Schnorr*, Mlwe*T1ShortKeyPop, and AlternativeDDualPop to ClassicalSchnorr, MlweT1ShortKey, and AlternativeDDual.
/// Arrange: admitted EvmChainFormsDeclaration and all 7 PopStatementFormDescriptor::ALL variants.
/// Act: invoke resolve_pop_transcript_family across every PopStatementFormDescriptor via build_evm_pop_transcript_resolve_params.
/// Assert: each pairwise form returns PairwisePopDisallowedOnChain and each on-chain recipient PoP form maps to its exact EvmPopTranscriptFamily.
#[test]
fn resolve_pop_transcript_family_across_all_pop_forms() {
    // Arrange
    let declaration =
        build_evm_chain_forms_declaration(EvmChainFormsDeclarationOverrides::default());

    // Act
    let outcomes: Vec<_> = PopStatementFormDescriptor::ALL
        .into_iter()
        .map(|pop_form| {
            let params =
                build_evm_pop_transcript_resolve_params(EvmPopTranscriptResolveParamsOverrides {
                    pop_form: Some(pop_form),
                });
            (pop_form, declaration.resolve_pop_transcript_family(params))
        })
        .collect();

    // Assert
    for (pop_form, actual) in outcomes {
        let expected = match pop_form {
            PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding
            | PopStatementFormDescriptor::MlKem1024P384PairwiseDeviceBinding => {
                Err(EvmChainFormsDeclarationError::PairwisePopDisallowedOnChain { pop_form })
            }
            PopStatementFormDescriptor::SchnorrBls12_381Pop
            | PopStatementFormDescriptor::SchnorrBn254Pop => {
                Ok(EvmPopTranscriptFamily::ClassicalSchnorr)
            }
            PopStatementFormDescriptor::MlweCat5T1ShortKeyPop
            | PopStatementFormDescriptor::MlweCat3T1ShortKeyPop => {
                Ok(EvmPopTranscriptFamily::MlweT1ShortKey)
            }
            PopStatementFormDescriptor::AlternativeDDualPop => {
                Ok(EvmPopTranscriptFamily::AlternativeDDual)
            }
        };
        assert_eq!(actual, expected);
    }
} // resolve_pop_transcript_family_across_all_pop_forms

/// Covers: CR-09@v2, LC-13, BS33, S32, X33, BRANCH-EVM-DECLARATION-ERROR-CLASSIFY-AND-RENDER, BRANCH-EVM-DECLARATION-ERROR-SOURCE-NONE, BRANCH-EVM-DECLARATION-ERROR-SOURCE-PORT
/// Contract: EvmChainFormsDeclarationError is Send + Sync + 'static, maps every variant to its matching EvmChainFormsDeclarationRefusalKind, always reports Evm as expected_member, formats secret-free canonical name() spellings via Display, returns None from Error::source on all 5 local variants, and returns Some(&ChainFormsDeclarationError) on PortDeclaration.
/// Arrange: all 6 variants of EvmChainFormsDeclarationError alongside their expected refusal kinds and diagnostic fragments.
/// Act: evaluate kind(), expected_member(), source(), and to_string() on each variant.
/// Assert: every variant matches its exact kind, expects Evm, renders expected typed spellings, exposes source() == None on local variants, and downcasts source() to the exact inner ChainFormsDeclarationError on PortDeclaration.
#[test]
fn declaration_error_classifies_renders_and_exposes_source_chain() {
    // Arrange
    assert_send_sync_static::<EvmChainFormsDeclarationError>();
    let inner_port_error = ChainFormsDeclarationError::InconsistentPlanParams {
        identifier: ChainFormsIdentifier::Evm,
    };
    let local_cases = [
        (
            "non_evm_member",
            EvmChainFormsDeclarationError::NonEvmMemberRequested {
                actual: ChainFormsIdentifier::Pq,
            },
            EvmChainFormsDeclarationRefusalKind::MemberMismatch,
            vec!["member_mismatch", "evm", "pq"],
        ),
        (
            "non_evm_plan_params",
            EvmChainFormsDeclarationError::NonEvmPlanParams {
                actual: ChainFormsIdentifier::Pq,
            },
            EvmChainFormsDeclarationRefusalKind::PlanParamsMemberMismatch,
            vec!["plan_params_member_mismatch", "evm", "pq"],
        ),
        (
            "disallowed_delivery_purpose",
            EvmChainFormsDeclarationError::PurposeDisallowedForStatementForm {
                statement_form: DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBMint,
                purpose: DeliveryPurpose::Grant,
            },
            EvmChainFormsDeclarationRefusalKind::DisallowedDeliveryPurpose,
            vec![
                "disallowed_delivery_purpose",
                "evm",
                DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBMint.name(),
                DeliveryPurpose::Grant.name(),
            ],
        ),
        (
            "pairwise_pop",
            EvmChainFormsDeclarationError::PairwisePopDisallowedOnChain {
                pop_form: PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding,
            },
            EvmChainFormsDeclarationRefusalKind::PairwisePopRefusal,
            vec![
                "pairwise_pop_refusal",
                "evm",
                PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding.name(),
            ],
        ),
        (
            "signer_authority",
            EvmChainFormsDeclarationError::IntentSignerSchemeRefused {
                scheme_id: SignatureSchemeId::Secp256k1,
                action_kind: IntentActionKind::RotatePqKeyCommitment,
            },
            EvmChainFormsDeclarationRefusalKind::SignerAuthorityRefusal,
            vec![
                "signer_authority_refusal",
                "evm",
                SignatureSchemeId::Secp256k1.name(),
                IntentActionKind::RotatePqKeyCommitment.name(),
            ],
        ),
    ];
    let wrapped = EvmChainFormsDeclarationError::PortDeclaration(inner_port_error.clone());

    // Act
    let evaluated_locals: Vec<_> = local_cases
        .into_iter()
        .map(|(case_label, error, expected_kind, expected_fragments)| {
            let kind = error.kind();
            let expected_member = error.expected_member();
            let has_source = error.source().is_some();
            let rendered = error.to_string();
            (
                case_label,
                kind,
                expected_kind,
                expected_member,
                has_source,
                rendered,
                expected_fragments,
            )
        })
        .collect();
    let wrapped_kind = wrapped.kind();
    let wrapped_expected_member = wrapped.expected_member();
    let wrapped_rendered = wrapped.to_string();
    let downcast = wrapped
        .source()
        .and_then(|source| source.downcast_ref::<ChainFormsDeclarationError>());

    // Assert
    for (
        case_label,
        kind,
        expected_kind,
        expected_member,
        has_source,
        rendered,
        expected_fragments,
    ) in evaluated_locals
    {
        assert_eq!(kind, expected_kind, "case `{case_label}` kind");
        assert_eq!(
            expected_member,
            ChainFormsIdentifier::Evm,
            "case `{case_label}` expected_member",
        );
        assert!(
            !has_source,
            "case `{case_label}` local refusal must have source None",
        );
        for fragment in expected_fragments {
            assert!(
                rendered.contains(fragment),
                "case `{case_label}` Display `{rendered}` missing `{fragment}`",
            );
        }
    }

    assert_eq!(
        wrapped_kind,
        EvmChainFormsDeclarationRefusalKind::PortDeclarationFailure,
    );
    assert_eq!(wrapped_expected_member, ChainFormsIdentifier::Evm);
    assert_eq!(downcast, Some(&inner_port_error));
    assert!(wrapped_rendered.contains("port_declaration_failure"));
    assert!(wrapped_rendered.contains("evm"));
    assert!(wrapped_rendered.contains(&inner_port_error.to_string()));
} // declaration_error_classifies_renders_and_exposes_source_chain
