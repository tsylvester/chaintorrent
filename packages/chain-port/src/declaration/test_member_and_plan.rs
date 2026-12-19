//! Unit tests for relational scope/capability witnesses, [`ChainMemberDeclaration`], and declaration `KMAC256` fingerprinting.

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, SecretWrapperError, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use chain_forms_port::declaration::ChainFormsIdentifier;
use protocol_products::deployment_identity::{
    EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    ProductKeyedDigestParamsOverrides, build_principal_id, build_product_keyed_digest_params,
};
use protocol_products::envelope_and_pop_forms::EnvelopeProductFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, build_caip2_chain_id,
};

use crate::ledger_views::ChainIdentifier;

use super::{
    BaseChainAccessScopeOverrides, CHAIN_OPERATION_DECLARATIONS, ChainAccessScopeOverrides,
    ChainContractTargetScope, ChainCrashRepetitionPolicy, ChainDeclarationError,
    ChainDeclaredEffect, ChainEffectPosture, ChainFinalityMode, ChainInputSlot,
    ChainMemberDeclaration, ChainMemberDeclarationConstructorParamsOverrides,
    ChainMemberDeclarationOverrides, ChainNamespaceTargetScope, ChainOperation,
    ChainOperationSlotDeclaration, ChainPqChainAccessScopeOverrides,
    ChainPqRecipientArchiveEnvelopeForm, ChainPqServiceCapabilitiesOverrides,
    ChainServiceCapabilities, ValidatedBaseScopeAndCapabilitiesParamsOverrides,
    ValidatedChainMemberBinding, ValidatedChainMemberDeclarationParamsOverrides,
    ValidatedChainPqScopeAndCapabilitiesParamsOverrides, VerifiedBaseScopeAndCapabilities,
    VerifiedBaseScopeAndCapabilitiesConstructorParamsOverrides,
    VerifiedChainPqScopeAndCapabilities,
    VerifiedChainPqScopeAndCapabilitiesConstructorParamsOverrides, build_base_chain_access_scope,
    build_chain_access_scope, build_chain_member_declaration,
    build_chain_member_declaration_constructor_params, build_chain_pq_chain_access_scope,
    build_chain_pq_service_capabilities, build_validated_base_scope_and_capabilities_params,
    build_validated_chain_member_declaration_params,
    build_validated_chain_pq_scope_and_capabilities_params,
    build_verified_base_scope_and_capabilities_constructor_params,
    build_verified_chain_pq_scope_and_capabilities_constructor_params,
};

const EMPTY_OP_TABLE: [ChainOperationSlotDeclaration; 0] = [];

/// Covers: LC-05, FF-04, LC04, BS29, BRANCH-MEMBER-DECLARATION-SCOPE-FORMS-TABLE-OR-EFFECT-REFUSAL
/// Contract: VerifiedBaseScopeAndCapabilities::try_new, VerifiedChainPqScopeAndCapabilities::try_new, and ChainMemberDeclaration::try_new refuse mismatched CAIP-2 IDs, mismatched scope/service chains, mismatched ChainFormsIdentifier, empty/pairwise/classical-on-PQ archive envelope forms, malformed operation tables, and non-read-only effect/crash-repetition/refusal claims.
/// Arrange: mismatched CAIP-2 scope/capabilities pairs, ChainPq scope and ChainPq service capabilities on Base declarations, Pq chain_forms on Base, empty archive forms, Q17g MlKem1024PairwiseSecretSync archive form, BonehBoyenBls12_381AssetElGamal on ChainPq, empty operation table, IrreversibleMutation effect posture, NonIdempotentWrite policy, and can_raise_post_admission_refusal = false.
/// Act: evaluate try_new on the relational witnesses and ChainMemberDeclaration across each invalid case.
/// Assert: each invalid input returns its exact whole ChainDeclarationError.
#[test]
fn member_declaration_and_relational_witnesses_refuse_chain_caip2_forms_envelope_table_and_effect_violations()
 {
    // Arrange
    let alt_base_scope = build_base_chain_access_scope(BaseChainAccessScopeOverrides {
        caip2_chain_id: Some(build_caip2_chain_id(
            Caip2ChainIdConstructorParamsOverrides {
                namespace: Some(Caip2ChainNamespace::Eip155),
                chain_id: Some(1),
            },
        )),
        ..BaseChainAccessScopeOverrides::default()
    });
    let alt_pq_scope = build_chain_pq_chain_access_scope(ChainPqChainAccessScopeOverrides {
        caip2_chain_id: Some(build_caip2_chain_id(
            Caip2ChainIdConstructorParamsOverrides {
                namespace: Some(Caip2ChainNamespace::ChainPq),
                chain_id: Some(777_777),
            },
        )),
        ..ChainPqChainAccessScopeOverrides::default()
    });
    let pq_scope = build_chain_access_scope(ChainAccessScopeOverrides {
        chain_identifier: Some(ChainIdentifier::ChainPq),
        ..ChainAccessScopeOverrides::default()
    });

    // Act
    let base_caip2_mismatch = VerifiedBaseScopeAndCapabilities::try_new(
        build_verified_base_scope_and_capabilities_constructor_params(
            VerifiedBaseScopeAndCapabilitiesConstructorParamsOverrides {
                access_scope: Some(alt_base_scope.clone()),
                ..VerifiedBaseScopeAndCapabilitiesConstructorParamsOverrides::default()
            },
        ),
    );
    let pq_caip2_mismatch = VerifiedChainPqScopeAndCapabilities::try_new(
        build_verified_chain_pq_scope_and_capabilities_constructor_params(
            VerifiedChainPqScopeAndCapabilitiesConstructorParamsOverrides {
                access_scope: Some(alt_pq_scope),
                ..VerifiedChainPqScopeAndCapabilitiesConstructorParamsOverrides::default()
            },
        ),
    );
    let chain_mismatch =
        ChainMemberDeclaration::try_new(build_chain_member_declaration_constructor_params(
            ChainMemberDeclarationConstructorParamsOverrides {
                identifier: Some(ChainIdentifier::Base),
                access_scope: Some(pq_scope),
                ..ChainMemberDeclarationConstructorParamsOverrides::default()
            },
        ));
    let service_chain_mismatch =
        ChainMemberDeclaration::try_new(build_chain_member_declaration_constructor_params(
            ChainMemberDeclarationConstructorParamsOverrides {
                identifier: Some(ChainIdentifier::Base),
                service_capabilities: Some(ChainServiceCapabilities::ChainPq(
                    build_chain_pq_service_capabilities(
                        ChainPqServiceCapabilitiesOverrides::default(),
                    ),
                )),
                ..ChainMemberDeclarationConstructorParamsOverrides::default()
            },
        ));
    let decl_caip2_mismatch =
        ChainMemberDeclaration::try_new(build_chain_member_declaration_constructor_params(
            ChainMemberDeclarationConstructorParamsOverrides {
                access_scope: Some(alt_base_scope.into_access_scope()),
                ..ChainMemberDeclarationConstructorParamsOverrides::default()
            },
        ));
    let forms_mismatch =
        ChainMemberDeclaration::try_new(build_chain_member_declaration_constructor_params(
            ChainMemberDeclarationConstructorParamsOverrides {
                identifier: Some(ChainIdentifier::Base),
                expected_chain_forms: Some(ChainFormsIdentifier::Pq),
                ..ChainMemberDeclarationConstructorParamsOverrides::default()
            },
        ));
    let empty_envelopes =
        ChainMemberDeclaration::try_new(build_chain_member_declaration_constructor_params(
            ChainMemberDeclarationConstructorParamsOverrides {
                admitted_archive_envelope_forms: Some(BTreeSet::new()),
                ..ChainMemberDeclarationConstructorParamsOverrides::default()
            },
        ));
    let pairwise_envelope =
        ChainMemberDeclaration::try_new(build_chain_member_declaration_constructor_params(
            ChainMemberDeclarationConstructorParamsOverrides {
                admitted_archive_envelope_forms: Some(BTreeSet::from([
                    EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync,
                ])),
                ..ChainMemberDeclarationConstructorParamsOverrides::default()
            },
        ));
    let classical_pq_envelope =
        ChainMemberDeclaration::try_new(build_chain_member_declaration_constructor_params(
            ChainMemberDeclarationConstructorParamsOverrides {
                identifier: Some(ChainIdentifier::ChainPq),
                admitted_archive_envelope_forms: Some(BTreeSet::from([
                    EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal,
                ])),
                ..ChainMemberDeclarationConstructorParamsOverrides::default()
            },
        ));
    let bad_table =
        ChainMemberDeclaration::try_new(build_chain_member_declaration_constructor_params(
            ChainMemberDeclarationConstructorParamsOverrides {
                operation_declarations: Some(&EMPTY_OP_TABLE),
                ..ChainMemberDeclarationConstructorParamsOverrides::default()
            },
        ));
    let non_read_only =
        ChainMemberDeclaration::try_new(build_chain_member_declaration_constructor_params(
            ChainMemberDeclarationConstructorParamsOverrides {
                declared_effect: Some(ChainDeclaredEffect::IrreversibleMutation {
                    finality_mode: ChainFinalityMode::Terminal,
                    refusal_can_follow_own_effect: true,
                }),
                ..ChainMemberDeclarationConstructorParamsOverrides::default()
            },
        ));
    let non_idempotent_write =
        ChainMemberDeclaration::try_new(build_chain_member_declaration_constructor_params(
            ChainMemberDeclarationConstructorParamsOverrides {
                crash_repetition_policy: Some(ChainCrashRepetitionPolicy::NonIdempotentWrite),
                ..ChainMemberDeclarationConstructorParamsOverrides::default()
            },
        ));
    let no_post_admission_refusal =
        ChainMemberDeclaration::try_new(build_chain_member_declaration_constructor_params(
            ChainMemberDeclarationConstructorParamsOverrides {
                can_raise_post_admission_refusal: Some(false),
                ..ChainMemberDeclarationConstructorParamsOverrides::default()
            },
        ));

    // Assert
    assert_eq!(
        base_caip2_mismatch,
        Err(ChainDeclarationError::MemberCaip2ChainIdMismatch)
    );
    assert_eq!(
        pq_caip2_mismatch,
        Err(ChainDeclarationError::MemberCaip2ChainIdMismatch)
    );
    assert_eq!(
        chain_mismatch,
        Err(ChainDeclarationError::MemberChainMismatch {
            declared_chain: ChainIdentifier::Base,
            actual_chain: ChainIdentifier::ChainPq,
        })
    );
    assert_eq!(
        service_chain_mismatch,
        Err(ChainDeclarationError::MemberChainMismatch {
            declared_chain: ChainIdentifier::Base,
            actual_chain: ChainIdentifier::ChainPq,
        })
    );
    assert_eq!(
        decl_caip2_mismatch,
        Err(ChainDeclarationError::MemberCaip2ChainIdMismatch)
    );
    assert_eq!(
        forms_mismatch,
        Err(ChainDeclarationError::ChainFormsMismatch {
            expected_forms: ChainFormsIdentifier::Evm,
            actual_forms: ChainFormsIdentifier::Pq,
        })
    );
    assert_eq!(
        empty_envelopes,
        Err(ChainDeclarationError::EmptyAdmittedFormSet)
    );
    assert_eq!(
        pairwise_envelope,
        Err(ChainDeclarationError::DisallowedArchiveEnvelopeForm {
            envelope_form: EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync,
        })
    );
    assert_eq!(
        classical_pq_envelope,
        Err(ChainDeclarationError::DisallowedArchiveEnvelopeForm {
            envelope_form: EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal,
        })
    );
    assert_eq!(
        bad_table,
        Err(ChainDeclarationError::InvalidOperationDeclarationTable)
    );
    assert_eq!(
        non_read_only,
        Err(ChainDeclarationError::NonReadOnlyChainEffectDeclared {
            effect_posture: ChainEffectPosture::IrreversibleMutation,
            crash_repetition: ChainCrashRepetitionPolicy::IdempotentReadOnlyQuery,
            can_raise_post_admission_refusal: true,
        })
    );
    assert_eq!(
        non_idempotent_write,
        Err(ChainDeclarationError::NonReadOnlyChainEffectDeclared {
            effect_posture: ChainEffectPosture::ReadOnlyExternalView,
            crash_repetition: ChainCrashRepetitionPolicy::NonIdempotentWrite,
            can_raise_post_admission_refusal: true,
        })
    );
    assert_eq!(
        no_post_admission_refusal,
        Err(ChainDeclarationError::NonReadOnlyChainEffectDeclared {
            effect_posture: ChainEffectPosture::ReadOnlyExternalView,
            crash_repetition: ChainCrashRepetitionPolicy::IdempotentReadOnlyQuery,
            can_raise_post_admission_refusal: false,
        })
    );
} // member_declaration_and_relational_witnesses_refuse_chain_caip2_forms_envelope_table_and_effect_violations

/// Covers: LC-05, LC-07, FF-04, LC04, BS29, BRANCH-MEMBER-DECLARATION-TRY-NEW-INFALLIBLE-VALID-AND-ACCESSORS
/// Contract: VerifiedBaseScopeAndCapabilities::from_validated, VerifiedChainPqScopeAndCapabilities::from_validated, ChainMemberDeclaration::try_new, and ChainMemberDeclaration::from_validated construct read-only declarations exposing all 13 strictly ascending CHAIN_OPERATION_DECLARATIONS entries and PublicUnscoped DeploymentId single-use form.
/// Arrange: Base and Chain_PQ validated scope/capabilities and member declaration parameters.
/// Act: construct Base and Chain_PQ declarations via try_new and from_validated and inspect accessors, deployment_id_single_use_form, and all 13 operation_declaration entries.
/// Assert: performs_irreversible_effect is false, finality_mode is None, single_use_consumed_input_slots is empty on all 13 operations, borrowed_single_use_inspection_slots holds ResourceEstimationTarget solely on EstimateFeeAndResources, and every slice in CHAIN_OPERATION_DECLARATIONS is strictly ascending.
#[test]
fn member_declaration_try_new_from_validated_and_operation_table_expose_read_only_slot_metadata() {
    // Arrange
    let base_val = VerifiedBaseScopeAndCapabilities::from_validated(
        build_validated_base_scope_and_capabilities_params(
            ValidatedBaseScopeAndCapabilitiesParamsOverrides::default(),
        ),
    );
    let pq_val = VerifiedChainPqScopeAndCapabilities::from_validated(
        build_validated_chain_pq_scope_and_capabilities_params(
            ValidatedChainPqScopeAndCapabilitiesParamsOverrides::default(),
        ),
    );
    let pq_decl_params = build_validated_chain_member_declaration_params(
        ValidatedChainMemberDeclarationParamsOverrides {
            member_binding: Some(ValidatedChainMemberBinding::ChainPq {
                scope_and_capabilities: pq_val,
                primary_archive_envelope_form: ChainPqRecipientArchiveEnvelopeForm::Cat5AssetMlwe,
                additional_archive_envelope_forms: BTreeSet::from([
                    ChainPqRecipientArchiveEnvelopeForm::ConjunctiveAlternativeDEntitlement,
                ]),
            }),
            ..ValidatedChainMemberDeclarationParamsOverrides::default()
        },
    );

    // Act
    let base_decl = build_chain_member_declaration(ChainMemberDeclarationOverrides::default());
    let pq_decl = ChainMemberDeclaration::from_validated(pq_decl_params);

    // Assert
    assert_eq!(
        base_val.access_scope().as_access_scope().caip2_chain_id(),
        base_val.service_capabilities().caip2_chain_id()
    );
    assert_eq!(base_decl.identifier(), ChainIdentifier::Base);
    assert_eq!(base_decl.expected_chain_forms(), ChainFormsIdentifier::Evm);
    assert_eq!(pq_decl.identifier(), ChainIdentifier::ChainPq);
    assert_eq!(pq_decl.expected_chain_forms(), ChainFormsIdentifier::Pq);
    assert!(!pq_decl.performs_irreversible_effect());
    assert_eq!(pq_decl.finality_mode(), None);
    assert!(!pq_decl.refusal_can_follow_own_effect());
    assert!(pq_decl.can_raise_post_admission_refusal());
    assert_eq!(
        pq_decl.deployment_id_single_use_form(),
        SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::DeploymentId,
            declared_byte_length: 65,
        }
    );
    assert_eq!(
        pq_decl.operation_declarations(),
        &CHAIN_OPERATION_DECLARATIONS
    );
    for (idx, op) in ChainOperation::ALL.into_iter().enumerate() {
        let entry = pq_decl.operation_declaration(op);
        assert_eq!(entry.operation, op);
        assert_eq!(entry, &CHAIN_OPERATION_DECLARATIONS[idx]);
        assert!(entry.single_use_consumed_input_slots.is_empty());
        if op == ChainOperation::EstimateFeeAndResources {
            assert_eq!(
                entry.borrowed_single_use_inspection_slots,
                &[ChainInputSlot::ResourceEstimationTarget]
            );
        } else {
            assert!(entry.borrowed_single_use_inspection_slots.is_empty());
        }
        for pair in entry.input_slots.windows(2) {
            assert!(pair[0] < pair[1]);
        }
        for pair in entry.output_slots.windows(2) {
            assert!(pair[0] < pair[1]);
        }
        for pair in entry.cross_slot_relations.windows(2) {
            assert!(pair[0] < pair[1]);
        }
        for pair in entry.output_inheritances.windows(2) {
            assert!(pair[0] < pair[1]);
        }
        for inh in entry.output_inheritances {
            for pair in inh.inherited_from_inputs.windows(2) {
                assert!(pair[0] < pair[1]);
            }
        }
    }
} // member_declaration_try_new_from_validated_and_operation_table_expose_read_only_slot_metadata

/// Covers: LC-01, LC04, BRANCH-MEMBER-DECLARATION-FINGERPRINT-VALID
/// Contract: ChainMemberDeclaration::fingerprint_declaration computes deterministic non-zero 64B InputFingerprints under CHAIN_DECLARATION_KEYED_DIGEST_CUSTOMIZATION and distinguishes distinct member identities, contract/namespace scopes, and caller contexts.
/// Arrange: default Base ChainMemberDeclaration, two Base declarations with distinct AllowlistedPrincipals and NoAliasNamespaceReads, Chain_PQ ChainMemberDeclaration, a valid SecretWrapper, a 32B KMAC256 digest key, and two distinct caller contexts.
/// Act: fingerprint default Base twice with identical context, once with a different context, fingerprint both allowlisted-contract Base declarations, and fingerprint Chain_PQ with the first context.
/// Assert: identical (declaration, context) calls yield equal InputFingerprints while changing context, contract allowlist/namespace scope, or member declaration yields distinct InputFingerprints.
#[test]
fn member_declaration_fingerprint_produces_deterministic_domain_separated_input_fingerprints() {
    // Arrange
    let base_decl = build_chain_member_declaration(ChainMemberDeclarationOverrides {
        identifier: Some(ChainIdentifier::Base),
        ..ChainMemberDeclarationOverrides::default()
    });
    let allow_p1 = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [0x31_u8; EVM_PRINCIPAL_ID_BYTES],
        })),
    });
    let allow_p2 = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [0x32_u8; EVM_PRINCIPAL_ID_BYTES],
        })),
    });
    let base_allow_p1_decl = build_chain_member_declaration(ChainMemberDeclarationOverrides {
        identifier: Some(ChainIdentifier::Base),
        access_scope: Some(build_chain_access_scope(ChainAccessScopeOverrides {
            chain_identifier: Some(ChainIdentifier::Base),
            contract_scope: Some(ChainContractTargetScope::AllowlistedPrincipals(
                BTreeSet::from([allow_p1]),
            )),
            namespace_scope: Some(ChainNamespaceTargetScope::NoAliasNamespaceReads),
            ..ChainAccessScopeOverrides::default()
        })),
        ..ChainMemberDeclarationOverrides::default()
    });
    let base_allow_p2_decl = build_chain_member_declaration(ChainMemberDeclarationOverrides {
        identifier: Some(ChainIdentifier::Base),
        access_scope: Some(build_chain_access_scope(ChainAccessScopeOverrides {
            chain_identifier: Some(ChainIdentifier::Base),
            contract_scope: Some(ChainContractTargetScope::AllowlistedPrincipals(
                BTreeSet::from([allow_p2]),
            )),
            namespace_scope: Some(ChainNamespaceTargetScope::NoAliasNamespaceReads),
            ..ChainAccessScopeOverrides::default()
        })),
        ..ChainMemberDeclarationOverrides::default()
    });
    let pq_decl = build_chain_member_declaration(ChainMemberDeclarationOverrides {
        identifier: Some(ChainIdentifier::ChainPq),
        ..ChainMemberDeclarationOverrides::default()
    });
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides::default());
    let key = b"chaintorrent-declaration-test-key";

    // Act
    let fp_a1 = base_decl
        .fingerprint_declaration(build_product_keyed_digest_params(
            &secret,
            key,
            b"stage-ctx-a",
            ProductKeyedDigestParamsOverrides,
        ))
        .expect("valid Base declaration fingerprint");
    let fp_a2 = base_decl
        .fingerprint_declaration(build_product_keyed_digest_params(
            &secret,
            key,
            b"stage-ctx-a",
            ProductKeyedDigestParamsOverrides,
        ))
        .expect("deterministic repeat fingerprint");
    let fp_b = base_decl
        .fingerprint_declaration(build_product_keyed_digest_params(
            &secret,
            key,
            b"stage-ctx-b",
            ProductKeyedDigestParamsOverrides,
        ))
        .expect("distinct context fingerprint");
    let fp_allow_p1 = base_allow_p1_decl
        .fingerprint_declaration(build_product_keyed_digest_params(
            &secret,
            key,
            b"stage-ctx-a",
            ProductKeyedDigestParamsOverrides,
        ))
        .expect("allowlisted p1 declaration fingerprint");
    let fp_allow_p2 = base_allow_p2_decl
        .fingerprint_declaration(build_product_keyed_digest_params(
            &secret,
            key,
            b"stage-ctx-a",
            ProductKeyedDigestParamsOverrides,
        ))
        .expect("allowlisted p2 declaration fingerprint");
    let fp_pq = pq_decl
        .fingerprint_declaration(build_product_keyed_digest_params(
            &secret,
            key,
            b"stage-ctx-a",
            ProductKeyedDigestParamsOverrides,
        ))
        .expect("distinct Chain_PQ fingerprint");

    // Assert
    assert_eq!(fp_a1, fp_a2);
    assert_ne!(fp_a1, fp_b);
    assert_ne!(fp_a1, fp_allow_p1);
    assert_ne!(fp_allow_p1, fp_allow_p2);
    assert_ne!(fp_a1, fp_pq);
} // member_declaration_fingerprint_produces_deterministic_domain_separated_input_fingerprints

/// Covers: LC-01, BRANCH-MEMBER-DECLARATION-FINGERPRINT-BOUNDS-OR-WRAPPER-REFUSAL
/// Contract: ChainMemberDeclaration::fingerprint_declaration refuses context slices exceeding MAX_PRODUCT_DIGEST_CONTEXT_BYTES (32_768) and propagates SecretWrapperError intact on empty digest keys.
/// Arrange: default Base ChainMemberDeclaration, SecretWrapper, 32_769-byte oversized context, and empty digest key slice.
/// Act: evaluate fingerprint_declaration on oversized context and empty digest key.
/// Assert: oversized context returns DigestContextExceedsMaximum { actual_bytes: 32_769, max_bytes: 32_768 } and empty key returns SecretWrapper(EmptyDigestKey) with downcastable Error::source.
#[test]
fn member_declaration_fingerprint_refuses_oversized_context_and_propagates_secret_wrapper_refusals()
{
    // Arrange
    let decl = build_chain_member_declaration(ChainMemberDeclarationOverrides::default());
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides::default());
    let oversized_ctx = vec![0xAB_u8; MAX_PRODUCT_DIGEST_CONTEXT_BYTES + 1];

    // Act
    let over_res = decl.fingerprint_declaration(build_product_keyed_digest_params(
        &secret,
        b"valid-key",
        &oversized_ctx,
        ProductKeyedDigestParamsOverrides,
    ));
    let empty_key_err = decl
        .fingerprint_declaration(build_product_keyed_digest_params(
            &secret,
            &[],
            b"ctx",
            ProductKeyedDigestParamsOverrides,
        ))
        .expect_err("empty digest key must fail");

    // Assert
    assert_eq!(
        over_res,
        Err(ChainDeclarationError::DigestContextExceedsMaximum {
            actual_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES + 1,
            max_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
        })
    );
    assert_eq!(
        empty_key_err,
        ChainDeclarationError::SecretWrapper(SecretWrapperError::EmptyDigestKey)
    );
    assert_eq!(
        empty_key_err
            .source()
            .and_then(|s| s.downcast_ref::<SecretWrapperError>()),
        Some(&SecretWrapperError::EmptyDigestKey)
    );
} // member_declaration_fingerprint_refuses_oversized_context_and_propagates_secret_wrapper_refusals
