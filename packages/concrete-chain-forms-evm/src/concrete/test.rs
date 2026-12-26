//! Unit tests for [`EvmChainFormsConcrete`] construction, static projections, domain constants, and `IChainFormsPort::derive_principal` (`CR-09`, `LC-13`, `BS33`, `S32`, `X33`).

use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use chain_forms_port::acceptance::{ChainFormsAcceptanceSlot, ChainFormsCompositionRefusal};
use chain_forms_port::declaration::{
    ChainFormsIdentifier, ChainFormsOperationKind, ChainFormsPlanParamsOverrides,
    ChainIdentityFormDescriptor, ChainIdentityInputForms, ChainWordLayout,
    EvmIdentityInputFormsOverrides, PqIdentityInputFormsOverrides, build_chain_forms_plan_params,
    build_evm_identity_input_forms, build_pq_identity_input_forms,
};
use chain_forms_port::error::{
    ChainFormsDisposition, ChainFormsError, ChainFormsErrorCause, ChainFormsErrorContext,
    ChainFormsErrorParams, ChainFormsFailureClassification, ChainFormsInputSlot,
    ChainFormsMemberContext, ChainFormsRefusalDetail, ChainFormsStageKeyContext,
};
use chain_forms_port::port::{
    DerivePrincipalInput, DerivePrincipalInvocationEnvelope, DerivePrincipalParamsOverrides,
    DerivePrincipalPayload, EvmPrincipalBindingInputOverrides, IChainFormsPort,
    PqPrincipalBindingInputOverrides, build_derive_principal_params,
    build_evm_principal_binding_input, build_pq_principal_binding_input,
};
use proptest::strategy::ValueTree;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::compatibility_suite::{
    CompatibilityStatementCommonContextOverrides, CompatibilityStatementConstructorParamsOverrides,
    CompatibilityStatementFormDescriptor, CompatibilityStatementView,
    PurePostQuantumCompatibilityStatementViewOverrides, SuiteChainFormsIdentifier,
    arb_malformed_compatibility_statement_product, build_compatibility_statement_common_context,
    build_compatibility_statement_product, build_pure_post_quantum_compatibility_statement_view,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, PrincipalIdFormDescriptor,
    PrincipalIdReceiptParams, PrincipalIdView,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorConstructorParamsOverrides, DidDocumentAnchorFormDescriptor,
    HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor,
    arb_malformed_did_document_anchor, arb_malformed_handshake_key_commitment,
    arb_malformed_pq_key_commitment, build_did_document_anchor, build_handshake_key_commitment,
    build_pq_key_commitment,
};

use crate::declaration::{
    EVM_CHAIN_FORMS_MEMBER_DECLARATION, EvmChainFormsDeclarationOverrides,
    build_evm_chain_forms_declaration,
};
use crate::error::EvmChainFormsErrorDetail;
use crate::settings::{EvmChainFormsSettingsOverrides, build_evm_chain_forms_settings};

use super::test_intents::assert_evm_value_refusal;

use super::{
    EVM_EIP712_DOMAIN_NAME, EVM_EIP712_DOMAIN_TYPEHASH_SIGNATURE, EVM_EIP712_DOMAIN_VERSION,
    EVM_EIP712_INTENT_TYPEHASH_SIGNATURE, EVM_INTENT_ATTACHMENTS_DOMAIN_TAG,
    EVM_PRINCIPAL_DERIVATION_DOMAIN_TAG, EVM_UNSIGNED_TXID_DOMAIN_TAG, EvmChainFormsConcrete,
    EvmChainFormsConcreteConstructorParams, EvmChainFormsConcreteConstructorParamsOverrides,
    build_evm_chain_forms_concrete, build_evm_chain_forms_concrete_constructor_params,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

fn sample_strategy_value<S: proptest::strategy::Strategy>(
    strategy: S,
    seed: [u8; 32],
) -> Result<S::Value, Box<dyn std::error::Error>> {
    let config = Config {
        cases: 1,
        failure_persistence: None,
        ..Config::default()
    };
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &seed);
    let mut runner = TestRunner::new_with_rng(config, rng);
    strategy
        .new_tree(&mut runner)
        .map(|tree| tree.current())
        .map_err(|reason| format!("proptest strategy failed: {reason}").into())
}

/// Covers: CR-09@v2, LC-13, BS33, S32, X33, BRANCH-CONCRETE-CONSTRUCT-AND-PROJECT
/// Contract: EvmChainFormsConcrete::new constructs a Send + Sync + 'static member projecting admitted settings, static Stage-1 Base EVM declaration, EVM_CHAIN_FORMS_MEMBER_DECLARATION, and ChainFormsIdentifier::Evm, while pinning all domain-separation and EIP-712 constants.
/// Arrange: admitted EvmChainFormsSettings and EvmChainFormsConcreteConstructorParams via test-support builders.
/// Act: construct EvmChainFormsConcrete::new and build_evm_chain_forms_concrete, query all projections, and verify Send + Sync + 'static.
/// Assert: both instances compare equal, projections match Stage-1 Base EVM invariants, and every domain/EIP-712 constant matches its exact specification value.
#[test]
fn concrete_construct_and_project_invariants_hold() {
    // Arrange
    assert_send_sync_static::<EvmChainFormsConcrete>();
    let settings = build_evm_chain_forms_settings(EvmChainFormsSettingsOverrides {});
    let params = build_evm_chain_forms_concrete_constructor_params(
        EvmChainFormsConcreteConstructorParamsOverrides {
            settings: Some(settings),
        },
    );
    let expected_decl = build_evm_chain_forms_declaration(EvmChainFormsDeclarationOverrides {
        settings: Some(settings),
    });

    // Act
    let direct = EvmChainFormsConcrete::new(EvmChainFormsConcreteConstructorParams { settings });
    let built = build_evm_chain_forms_concrete(EvmChainFormsConcreteConstructorParamsOverrides {
        settings: Some(settings),
    });

    // Assert
    assert_eq!(params, EvmChainFormsConcreteConstructorParams { settings });
    assert_eq!(direct, built);
    assert_eq!(direct.settings(), settings);
    assert_eq!(direct.declaration(), expected_decl);
    assert_eq!(
        direct.port_declaration(),
        EVM_CHAIN_FORMS_MEMBER_DECLARATION
    );
    assert_eq!(direct.member_identifier(), ChainFormsIdentifier::Evm);
    assert_eq!(EVM_PRINCIPAL_DERIVATION_DOMAIN_TAG, b"CT-EVM-PRINCIPAL-V1");
    assert_eq!(EVM_INTENT_ATTACHMENTS_DOMAIN_TAG, b"CT-EVM-INTENT-ATT-V1");
    assert_eq!(EVM_UNSIGNED_TXID_DOMAIN_TAG, b"CT-EVM-UNSIGNED-TXID-V1");
    assert_eq!(EVM_EIP712_DOMAIN_NAME, "ChainTorrentBaseIntent");
    assert_eq!(EVM_EIP712_DOMAIN_VERSION, "1");
    assert_eq!(
        EVM_EIP712_DOMAIN_TYPEHASH_SIGNATURE,
        "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)",
    );
    assert_eq!(
        EVM_EIP712_INTENT_TYPEHASH_SIGNATURE,
        "ChainTorrentIntent(bytes32 caip2ChainIdHash,address targetContract,address actingIdentity,uint8 actionKind,uint64 intentNonce,uint64 expiresAtUnixSeconds,bytes32 callPayloadHash,bytes32 attachmentsDigest)",
    );
} // concrete_construct_and_project_invariants_hold

/// Covers: CR-09@v2, LC-13, BS33, X33, BRANCH-DERIVE-PRINCIPAL-RESUME-BY-KEY-REFUSED@v2
/// Contract: IChainFormsPort::derive_principal refuses ResumeByKey fail-closed with PreEffectFailure, Selected(Evm), Bound(stage_key), KeyPayloadMismatch, and zero unconsumed inputs.
/// Arrange: EvmChainFormsConcrete behind Arc<dyn IChainFormsPort>, Stage-1 Base EVM DerivePrincipalParams, and a ResumeByKey payload carrying a bound StageIdempotencyKey.
/// Act: invoke derive_principal on the dynamic trait object.
/// Assert: returns Err(ChainFormsError) matching exact PreEffectFailure disposition, context, KeyPayloadMismatch detail, and empty unconsumed single-use inputs.
#[test]
fn derive_principal_refuses_resume_by_key_fail_closed() {
    // Arrange
    let port: Arc<dyn IChainFormsPort> = Arc::new(build_evm_chain_forms_concrete(
        EvmChainFormsConcreteConstructorParamsOverrides::default(),
    ));
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let params = build_derive_principal_params(DerivePrincipalParamsOverrides::default());
    let payload = DerivePrincipalPayload {
        idempotency_key: stage_key,
        envelope: DerivePrincipalInvocationEnvelope::ResumeByKey,
    };

    // Act
    let outcome = port.derive_principal(params, payload);

    // Assert
    let expected_err = ChainFormsError::new(ChainFormsErrorParams {
        context: ChainFormsErrorContext {
            member: ChainFormsMemberContext::Selected(ChainFormsIdentifier::Evm),
            operation: ChainFormsOperationKind::DerivePrincipal,
            stage_key: ChainFormsStageKeyContext::Bound(stage_key),
        },
        classification: ChainFormsFailureClassification::WithoutInputRecovery {
            disposition: ChainFormsDisposition::PreEffectFailure,
            cause: ChainFormsErrorCause::RefusalDetail(ChainFormsRefusalDetail::KeyPayloadMismatch),
        },
    });
    assert_eq!(outcome, Err(expected_err));
} // derive_principal_refuses_resume_by_key_fail_closed

/// Covers: CR-09@v2, LC-13, BS33, X33, BRANCH-DERIVE-PRINCIPAL-SLOT-OR-ACCEPTANCE-REFUSED@v2
/// Contract: IChainFormsPort::derive_principal refuses PqNativePrincipal inputs, non-EvmBytes20 expectations, mismatched pre-decode descriptors, and accept_chain_forms refusals with ValueRefusal and recoverable EvmChainFormsError member source.
/// Arrange: six pre-decode refusal cases spanning PqNativePrincipal arm, PqBytes64Native expected_identity_form, mismatched handshake descriptor, non-on-chain DID anchor, Pq plan_params acceptance refusal, and PqBytes64Native input_forms.
/// Act: invoke derive_principal for each case.
/// Assert: every case equals its whole expected ChainFormsError and downcasts to its whole expected EvmChainFormsError carrying PrincipalDerivation or ReceiptAcceptance detail.
#[test]
fn derive_principal_refuses_slot_mismatches_and_acceptance_conflicts() {
    // Arrange
    let concrete =
        build_evm_chain_forms_concrete(EvmChainFormsConcreteConstructorParamsOverrides::default());
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let default_params = build_derive_principal_params(DerivePrincipalParamsOverrides::default());
    let default_evm_input = DerivePrincipalInput::EvmAccount(build_evm_principal_binding_input(
        EvmPrincipalBindingInputOverrides::default(),
    ));
    let cases = [
        (
            "pq_native_input_arm",
            default_params,
            DerivePrincipalInput::PqNativePrincipal(build_pq_principal_binding_input(
                PqPrincipalBindingInputOverrides::default(),
            )),
            EvmChainFormsErrorDetail::PrincipalDerivation {
                slot: ChainFormsInputSlot::HandshakeKeyCommitment,
                expected_byte_length: EVM_PRINCIPAL_ID_BYTES,
                actual_byte_length: BYTES64_IDENTIFIER_BYTES,
            },
        ),
        (
            "expected_pq_identity_form",
            build_derive_principal_params(DerivePrincipalParamsOverrides {
                expected_identity_form: Some(ChainIdentityFormDescriptor::PqBytes64Native),
                input_forms: Some(ChainIdentityInputForms::EvmBytes20(
                    build_evm_identity_input_forms(EvmIdentityInputFormsOverrides::default()),
                )),
                plan_params: Some(build_chain_forms_plan_params(
                    ChainFormsPlanParamsOverrides {
                        expected_chain_forms: Some(ChainFormsIdentifier::Evm),
                        ..ChainFormsPlanParamsOverrides::default()
                    },
                )),
                ..DerivePrincipalParamsOverrides::default()
            }),
            default_evm_input.clone(),
            EvmChainFormsErrorDetail::PrincipalDerivation {
                slot: ChainFormsInputSlot::HandshakeKeyCommitment,
                expected_byte_length: EVM_PRINCIPAL_ID_BYTES,
                actual_byte_length: BYTES64_IDENTIFIER_BYTES,
            },
        ),
        (
            "handshake_descriptor_mismatch",
            default_params,
            DerivePrincipalInput::EvmAccount(build_evm_principal_binding_input(
                EvmPrincipalBindingInputOverrides {
                    handshake_key_commitment: Some(build_handshake_key_commitment(
                        HandshakeKeyCommitmentConstructorParamsOverrides {
                            form_descriptor: Some(
                                HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
                            ),
                            view: None,
                        },
                    )),
                    ..EvmPrincipalBindingInputOverrides::default()
                },
            )),
            EvmChainFormsErrorDetail::PrincipalDerivation {
                slot: ChainFormsInputSlot::HandshakeKeyCommitment,
                expected_byte_length: EVM_PRINCIPAL_ID_BYTES,
                actual_byte_length: 0,
            },
        ),
        (
            "acceptance_non_on_chain_did_anchor",
            build_derive_principal_params(DerivePrincipalParamsOverrides {
                input_forms: Some(ChainIdentityInputForms::EvmBytes20(
                    build_evm_identity_input_forms(EvmIdentityInputFormsOverrides {
                        did_anchor_form: Some(
                            DidDocumentAnchorFormDescriptor::W3cCidMultikeyDocument,
                        ),
                        ..EvmIdentityInputFormsOverrides::default()
                    }),
                )),
                ..DerivePrincipalParamsOverrides::default()
            }),
            DerivePrincipalInput::EvmAccount(build_evm_principal_binding_input(
                EvmPrincipalBindingInputOverrides {
                    did_document_anchor: Some(build_did_document_anchor(
                        DidDocumentAnchorConstructorParamsOverrides {
                            form_descriptor: Some(
                                DidDocumentAnchorFormDescriptor::W3cCidMultikeyDocument,
                            ),
                            view: None,
                        },
                    )),
                    ..EvmPrincipalBindingInputOverrides::default()
                },
            )),
            EvmChainFormsErrorDetail::ReceiptAcceptance {
                slot: ChainFormsAcceptanceSlot::DidDocumentAnchor,
                source: ChainFormsCompositionRefusal::UnsupportedDidAnchorForm {
                    identity_form: ChainIdentityFormDescriptor::EvmBytes20,
                    did_anchor_form: DidDocumentAnchorFormDescriptor::W3cCidMultikeyDocument,
                },
            },
        ),
        (
            "acceptance_pq_plan_params",
            build_derive_principal_params(DerivePrincipalParamsOverrides {
                plan_params: Some(build_chain_forms_plan_params(
                    ChainFormsPlanParamsOverrides {
                        expected_chain_forms: Some(ChainFormsIdentifier::Pq),
                        ..ChainFormsPlanParamsOverrides::default()
                    },
                )),
                input_forms: Some(ChainIdentityInputForms::EvmBytes20(
                    build_evm_identity_input_forms(EvmIdentityInputFormsOverrides::default()),
                )),
                expected_identity_form: Some(ChainIdentityFormDescriptor::EvmBytes20),
                ..DerivePrincipalParamsOverrides::default()
            }),
            default_evm_input,
            EvmChainFormsErrorDetail::ReceiptAcceptance {
                slot: ChainFormsAcceptanceSlot::MemberDeclaration,
                source: ChainFormsCompositionRefusal::SelectedMemberDisagreement {
                    declared_member: ChainFormsIdentifier::Evm,
                    expected_member: ChainFormsIdentifier::Pq,
                },
            },
        ),
        (
            "pq_input_forms_with_evm_input",
            build_derive_principal_params(DerivePrincipalParamsOverrides {
                input_forms: Some(ChainIdentityInputForms::PqBytes64Native(
                    build_pq_identity_input_forms(PqIdentityInputFormsOverrides::default()),
                )),
                expected_identity_form: Some(ChainIdentityFormDescriptor::EvmBytes20),
                ..DerivePrincipalParamsOverrides::default()
            }),
            DerivePrincipalInput::EvmAccount(build_evm_principal_binding_input(
                EvmPrincipalBindingInputOverrides::default(),
            )),
            EvmChainFormsErrorDetail::PrincipalDerivation {
                slot: ChainFormsInputSlot::HandshakeKeyCommitment,
                expected_byte_length: EVM_PRINCIPAL_ID_BYTES,
                actual_byte_length: BYTES64_IDENTIFIER_BYTES,
            },
        ),
    ];

    // Act & Assert
    for (case_label, params, input, expected_detail) in cases {
        let outcome = concrete.derive_principal(
            params,
            DerivePrincipalPayload {
                idempotency_key: stage_key,
                envelope: DerivePrincipalInvocationEnvelope::Fresh(input),
            },
        );
        assert_evm_value_refusal(
            case_label,
            ChainFormsOperationKind::DerivePrincipal,
            stage_key,
            outcome.err(),
            expected_detail,
            Vec::new(),
            Vec::new(),
        );
    }
} // derive_principal_refuses_slot_mismatches_and_acceptance_conflicts

/// Covers: CR-09@v2, LC-13, X33, BRANCH-DERIVE-PRINCIPAL-DECODE-OR-SUITE-REFUSED@v2
/// Contract: IChainFormsPort::derive_principal refuses malformed compatibility, handshake, PQ-anchor, or DID-anchor receipts and non-Evm suite chain_forms with ValueRefusal and downcastable EvmChainFormsError.
/// Arrange: five post-acceptance refusal cases covering ChainPq suite chain_forms and one malformed receipt for each of the four boundary products.
/// Act: invoke derive_principal on each case.
/// Assert: every case equals its whole expected ChainFormsError and downcasts to its whole expected EvmChainFormsError carrying PrincipalDerivation detail.
#[test]
fn derive_principal_refuses_malformed_receipts_and_cross_chain_suite()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let concrete =
        build_evm_chain_forms_concrete(EvmChainFormsConcreteConstructorParamsOverrides::default());
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let params = build_derive_principal_params(DerivePrincipalParamsOverrides::default());
    let pq_suite_compat =
        build_compatibility_statement_product(CompatibilityStatementConstructorParamsOverrides {
            form_descriptor: Some(CompatibilityStatementFormDescriptor::PurePostQuantumLattice),
            view: Some(CompatibilityStatementView::PurePostQuantumLattice(
                build_pure_post_quantum_compatibility_statement_view(
                    PurePostQuantumCompatibilityStatementViewOverrides {
                        common: Some(build_compatibility_statement_common_context(
                            CompatibilityStatementCommonContextOverrides {
                                chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
                                ..CompatibilityStatementCommonContextOverrides::default()
                            },
                        )),
                    },
                ),
            )),
        });
    let malformed_compat = sample_strategy_value(
        arb_malformed_compatibility_statement_product(
            CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
        ),
        [0x11; 32],
    )?;
    let malformed_hk = sample_strategy_value(
        arb_malformed_handshake_key_commitment(
            HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
        ),
        [0x22; 32],
    )?;
    let malformed_pq = sample_strategy_value(
        arb_malformed_pq_key_commitment(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
        [0x33; 32],
    )?;
    let malformed_did = sample_strategy_value(
        arb_malformed_did_document_anchor(DidDocumentAnchorFormDescriptor::OnChainJcsDigest),
        [0x44; 32],
    )?;
    let cases = [
        (
            "suite_chain_pq",
            build_evm_principal_binding_input(EvmPrincipalBindingInputOverrides {
                compatibility_statement: Some(pq_suite_compat),
                ..EvmPrincipalBindingInputOverrides::default()
            }),
            EvmChainFormsErrorDetail::PrincipalDerivation {
                slot: ChainFormsInputSlot::CompatibilitySuite,
                expected_byte_length: EVM_PRINCIPAL_ID_BYTES,
                actual_byte_length: BYTES64_IDENTIFIER_BYTES,
            },
        ),
        (
            "malformed_compat",
            build_evm_principal_binding_input(EvmPrincipalBindingInputOverrides {
                compatibility_statement: Some(malformed_compat),
                ..EvmPrincipalBindingInputOverrides::default()
            }),
            EvmChainFormsErrorDetail::PrincipalDerivation {
                slot: ChainFormsInputSlot::CompatibilitySuite,
                expected_byte_length: EVM_PRINCIPAL_ID_BYTES,
                actual_byte_length: 0,
            },
        ),
        (
            "malformed_handshake",
            build_evm_principal_binding_input(EvmPrincipalBindingInputOverrides {
                handshake_key_commitment: Some(malformed_hk),
                ..EvmPrincipalBindingInputOverrides::default()
            }),
            EvmChainFormsErrorDetail::PrincipalDerivation {
                slot: ChainFormsInputSlot::HandshakeKeyCommitment,
                expected_byte_length: EVM_PRINCIPAL_ID_BYTES,
                actual_byte_length: 0,
            },
        ),
        (
            "malformed_pq_anchor",
            build_evm_principal_binding_input(EvmPrincipalBindingInputOverrides {
                pq_key_commitment: Some(malformed_pq),
                ..EvmPrincipalBindingInputOverrides::default()
            }),
            EvmChainFormsErrorDetail::PrincipalDerivation {
                slot: ChainFormsInputSlot::PqKeyCommitment,
                expected_byte_length: EVM_PRINCIPAL_ID_BYTES,
                actual_byte_length: 0,
            },
        ),
        (
            "malformed_did_anchor",
            build_evm_principal_binding_input(EvmPrincipalBindingInputOverrides {
                did_document_anchor: Some(malformed_did),
                ..EvmPrincipalBindingInputOverrides::default()
            }),
            EvmChainFormsErrorDetail::PrincipalDerivation {
                slot: ChainFormsInputSlot::DidDocumentAnchor,
                expected_byte_length: EVM_PRINCIPAL_ID_BYTES,
                actual_byte_length: 0,
            },
        ),
    ];

    // Act & Assert
    for (case_label, binding, expected_detail) in cases {
        let outcome = concrete.derive_principal(
            params,
            DerivePrincipalPayload {
                idempotency_key: stage_key,
                envelope: DerivePrincipalInvocationEnvelope::Fresh(
                    DerivePrincipalInput::EvmAccount(binding),
                ),
            },
        );
        assert_evm_value_refusal(
            case_label,
            ChainFormsOperationKind::DerivePrincipal,
            stage_key,
            outcome.err(),
            expected_detail,
            Vec::new(),
            Vec::new(),
        );
    }
    Ok(())
} // derive_principal_refuses_malformed_receipts_and_cross_chain_suite

/// Covers: CR-09@v2, LC-13, BS33, X33, BRANCH-DERIVE-PRINCIPAL-EVM-BYTES20-SUCCESS@v2
/// Contract: IChainFormsPort::derive_principal deterministically derives a non-zero 20-byte EvmBytes20 PrincipalId from the canonical EVM ABI preimage under EVM_PRINCIPAL_DERIVATION_DOMAIN_TAG and changes output when any bound anchor mutates.
/// Arrange: baseline EvmPrincipalBindingInput and a mutated binding with a distinct InitialMlDsa87Anchor commitment.
/// Act: derive twice on the baseline binding and once on the mutated binding.
/// Assert: repeated baseline calls return bit-for-bit identical 20-byte EvmBytes20 outputs under EvmWords256, decoded bytes are non-zero, and the mutated PQ anchor yields a distinct derived principal.
#[test]
fn derive_principal_evm_bytes20_succeeds_deterministically_and_binds_anchors()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let concrete =
        build_evm_chain_forms_concrete(EvmChainFormsConcreteConstructorParamsOverrides::default());
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let params = build_derive_principal_params(DerivePrincipalParamsOverrides::default());
    let baseline = build_evm_principal_binding_input(EvmPrincipalBindingInputOverrides::default());
    let alt_pq = build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
        form_descriptor: Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
        view: Some(
            protocol_products::key_commitment::PqKeyCommitmentView::InitialAnchor(
                protocol_products::key_commitment::InitialPqKeyCommitmentView {
                    scheme_id: protocol_products::key_commitment::SignatureSchemeId::MlDsa87,
                    commitment: [0x9E_u8;
                        protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES],
                },
            ),
        ),
    });
    let mutated = build_evm_principal_binding_input(EvmPrincipalBindingInputOverrides {
        pq_key_commitment: Some(alt_pq),
        ..EvmPrincipalBindingInputOverrides::default()
    });

    // Act
    let first = concrete.derive_principal(
        params,
        DerivePrincipalPayload {
            idempotency_key: stage_key,
            envelope: DerivePrincipalInvocationEnvelope::Fresh(DerivePrincipalInput::EvmAccount(
                baseline.clone(),
            )),
        },
    )?;
    let second = concrete.derive_principal(
        params,
        DerivePrincipalPayload {
            idempotency_key: stage_key,
            envelope: DerivePrincipalInvocationEnvelope::Fresh(DerivePrincipalInput::EvmAccount(
                baseline.clone(),
            )),
        },
    )?;
    let third = concrete.derive_principal(
        params,
        DerivePrincipalPayload {
            idempotency_key: stage_key,
            envelope: DerivePrincipalInvocationEnvelope::Fresh(DerivePrincipalInput::EvmAccount(
                mutated,
            )),
        },
    )?;
    let decoded = first
        .derived_principal
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: PrincipalIdFormDescriptor::EvmBytes20,
        })?;

    // Assert
    assert_eq!(first, second);
    assert_eq!(first.identity_form, ChainIdentityFormDescriptor::EvmBytes20);
    assert_eq!(first.word_layout, ChainWordLayout::EvmWords256);
    assert_eq!(first.pq_key_commitment, baseline.pq_key_commitment);
    assert_eq!(first.did_document_anchor, baseline.did_document_anchor);
    assert_ne!(first.derived_principal, third.derived_principal);
    assert!(matches!(
        decoded,
        PrincipalIdView::EvmBytes20(view) if view.bytes != [0_u8; EVM_PRINCIPAL_ID_BYTES]
    ));
    Ok(())
} // derive_principal_evm_bytes20_succeeds_deterministically_and_binds_anchors
