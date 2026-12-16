//! Unit tests proving `EncodeUnsignedIntentTranscript`, `AssembleSignedIntent`, and `ExtractSignedIntentTranscript` acceptance (`BRANCH-ACCEPT-UNSIGNED-INTENT-*`, `BRANCH-ACCEPT-ASSEMBLE-INTENT-*`, `BRANCH-ACCEPT-EXTRACT-INTENT-*`).

use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::{
    MIN_SINGLE_USE_BYTE_LENGTH, PublicSingleUseMaterialKind, SingleUseFormDescriptor,
};
use protocol_products::compatibility_suite::DeploymentHashCardFormDescriptor;
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, DeploymentIdFormDescriptor, PaymentAssetIdFormDescriptor,
    PrincipalIdFormDescriptor, VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimVoucherFormDescriptor, IntentActionKind,
    MAX_BASE_DUAL_CLAIM_VOUCHER_ENCODED_BYTES, PQ_CLAIM_VOUCHER_ENCODED_BYTES,
};
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;

use crate::declaration::{
    ChainFormsOperationInputForms, ChainFormsOperationKind, ChainFormsOperationOutputForms,
    ChainFormsPlanParamsOverrides, ChainIntentTranscriptFormDescriptor,
    ChainUnsignedIntentInputFormsOverrides, ChainWordLayout, ContentTermsFormExpectation,
    DeploymentAllocationSlotExpectation, HashCardFormExpectation, PQ_CHAIN_FORMS_DECLARATION,
    PaymentAssetFormExpectation, build_chain_forms_plan_params,
    build_chain_unsigned_intent_input_forms,
};

use super::{
    ChainFormsAcceptanceDepsOverrides, ChainFormsAcceptanceParamsOverrides,
    ChainFormsAcceptancePayloadOverrides, ChainFormsAcceptanceSlot, ChainFormsCompositionRefusal,
    ChainFormsSingleUseInspection, accept_chain_forms, build_chain_forms_acceptance_deps,
    build_chain_forms_acceptance_params, build_chain_forms_acceptance_payload,
};

/// Covers: LC04, BS33, BRANCH-ACCEPT-UNSIGNED-INTENT-NAMESPACE-LAYOUT-OR-WIDTH-REFUSAL
/// Contract: EncodeUnsignedIntentTranscript refuses cross-chain CAIP-2 namespaces, mismatched 256-bit versus 512-bit word layouts, and 20-byte versus 64-byte target or acting principal widths.
/// Arrange: Evm and Pq params paired with ChainUnsignedIntentInputForms varying caip2_namespace, word_layout, target_contract_form, and acting_identity_form one slot at a time.
/// Act: invoke accept_chain_forms on each unsigned intent payload.
/// Assert: returns Caip2NamespaceConflict, WordLayoutConflict on WordLayout, and PrincipalWidthConflict on PrincipalAddress respectively.
#[test]
fn accept_chain_forms_refuses_unsigned_intent_namespace_layout_and_principal_width_conflicts() {
    // Arrange
    let deps = build_chain_forms_acceptance_deps(ChainFormsAcceptanceDepsOverrides);
    let evm_params =
        build_chain_forms_acceptance_params(ChainFormsAcceptanceParamsOverrides::default());
    let pq_params = build_chain_forms_acceptance_params(ChainFormsAcceptanceParamsOverrides {
        declaration: Some(PQ_CHAIN_FORMS_DECLARATION),
        ..ChainFormsAcceptanceParamsOverrides::default()
    });
    let wrong_ns =
        build_chain_unsigned_intent_input_forms(ChainUnsignedIntentInputFormsOverrides {
            caip2_namespace: Some(Caip2ChainNamespace::ChainPq),
            ..ChainUnsignedIntentInputFormsOverrides::default()
        });
    let wrong_layout =
        build_chain_unsigned_intent_input_forms(ChainUnsignedIntentInputFormsOverrides {
            caip2_namespace: Some(Caip2ChainNamespace::Eip155),
            word_layout: Some(ChainWordLayout::PqWords512),
            target_contract_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
            acting_identity_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
            claim_voucher_form: Some(ClaimVoucherFormDescriptor::BaseDualSigned),
            ..ChainUnsignedIntentInputFormsOverrides::default()
        });
    let wrong_target =
        build_chain_unsigned_intent_input_forms(ChainUnsignedIntentInputFormsOverrides {
            word_layout: Some(ChainWordLayout::PqWords512),
            target_contract_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
            ..ChainUnsignedIntentInputFormsOverrides::default()
        });
    let wrong_acting =
        build_chain_unsigned_intent_input_forms(ChainUnsignedIntentInputFormsOverrides {
            word_layout: Some(ChainWordLayout::PqWords512),
            acting_identity_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
            ..ChainUnsignedIntentInputFormsOverrides::default()
        });

    // Act
    let ns_err = accept_chain_forms(
        &deps,
        evm_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(
                ChainFormsOperationInputForms::EncodeUnsignedIntentTranscript(wrong_ns),
            ),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );
    let layout_err = accept_chain_forms(
        &deps,
        evm_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(
                ChainFormsOperationInputForms::EncodeUnsignedIntentTranscript(wrong_layout),
            ),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );
    let target_err = accept_chain_forms(
        &deps,
        pq_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(
                ChainFormsOperationInputForms::EncodeUnsignedIntentTranscript(wrong_target),
            ),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );
    let acting_err = accept_chain_forms(
        &deps,
        pq_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(
                ChainFormsOperationInputForms::EncodeUnsignedIntentTranscript(wrong_acting),
            ),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );

    // Assert
    assert_eq!(
        ns_err,
        Err(ChainFormsCompositionRefusal::Caip2NamespaceConflict {
            expected_namespace: Caip2ChainNamespace::Eip155,
            actual_namespace: Caip2ChainNamespace::ChainPq,
        })
    );
    assert_eq!(
        layout_err,
        Err(ChainFormsCompositionRefusal::WordLayoutConflict {
            slot: ChainFormsAcceptanceSlot::WordLayout,
            expected_layout: ChainWordLayout::EvmWords256,
            actual_layout: ChainWordLayout::PqWords512,
        })
    );
    assert_eq!(
        target_err,
        Err(ChainFormsCompositionRefusal::PrincipalWidthConflict {
            slot: ChainFormsAcceptanceSlot::PrincipalAddress,
            expected_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            actual_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        })
    );
    assert_eq!(
        acting_err,
        Err(ChainFormsCompositionRefusal::PrincipalWidthConflict {
            slot: ChainFormsAcceptanceSlot::PrincipalAddress,
            expected_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            actual_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        })
    );
} // accept_chain_forms_refuses_unsigned_intent_namespace_layout_and_principal_width_conflicts

/// Covers: IC-05, LC04, BRANCH-ACCEPT-UNSIGNED-INTENT-REPLAY-ALLOCATION-OR-EXPECTATION-REFUSAL
/// Contract: EncodeUnsignedIntentTranscript enforces explicit IntentCounter replay keying, single-use CanonicalBytes64 deployment allocation strictly on RegisterDeployment, and stage hash-card, content-terms, payment-asset, and claim-voucher plan expectations.
/// Arrange: constrained Evm params paired with ChainUnsignedIntentInputForms varying replay_mode, (action_kind, allocation_slot), hash_card_form, content_terms_form, payment_asset_form, and claim_voucher_form.
/// Act: invoke accept_chain_forms across each single-slot violation.
/// Assert: returns InadmissibleReplayKeyingMode, InvalidDeploymentAllocationSlot, and PlanExpectationViolated for DeploymentHashCard, ContentTerms, PaymentAsset, and ClaimVoucher.
#[test]
fn accept_chain_forms_refuses_unsigned_intent_replay_allocation_and_plan_expectation_violations() {
    // Arrange
    let deps = build_chain_forms_acceptance_deps(ChainFormsAcceptanceDepsOverrides);
    let evm_params =
        build_chain_forms_acceptance_params(ChainFormsAcceptanceParamsOverrides::default());
    let constrained_params =
        build_chain_forms_acceptance_params(ChainFormsAcceptanceParamsOverrides {
            plan_params: Some(build_chain_forms_plan_params(
                ChainFormsPlanParamsOverrides {
                    expected_hash_card_form: Some(HashCardFormExpectation::Required(
                        DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                    )),
                    expected_content_terms_form: Some(ContentTermsFormExpectation::Required(
                        ContentTermsFormDescriptor::RightsHolder,
                    )),
                    expected_payment_asset_form: Some(PaymentAssetFormExpectation::Required(
                        PaymentAssetIdFormDescriptor::Caip19Native,
                    )),
                    ..ChainFormsPlanParamsOverrides::default()
                },
            )),
            ..ChainFormsAcceptanceParamsOverrides::default()
        });

    // Act
    let replay_err = accept_chain_forms(
        &deps,
        evm_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(
                ChainFormsOperationInputForms::EncodeUnsignedIntentTranscript(
                    build_chain_unsigned_intent_input_forms(
                        ChainUnsignedIntentInputFormsOverrides {
                            replay_mode: Some(ReplayKeyingModeIdentifier::VoucherIdentifier),
                            ..ChainUnsignedIntentInputFormsOverrides::default()
                        },
                    ),
                ),
            ),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );
    let missing_alloc_err = accept_chain_forms(
        &deps,
        evm_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(
                ChainFormsOperationInputForms::EncodeUnsignedIntentTranscript(
                    build_chain_unsigned_intent_input_forms(
                        ChainUnsignedIntentInputFormsOverrides {
                            action_kind: Some(IntentActionKind::RegisterDeployment),
                            allocation_slot: Some(DeploymentAllocationSlotExpectation::Absent),
                            ..ChainUnsignedIntentInputFormsOverrides::default()
                        },
                    ),
                ),
            ),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );
    let unexpected_alloc_err = accept_chain_forms(
        &deps,
        evm_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(
                ChainFormsOperationInputForms::EncodeUnsignedIntentTranscript(
                    build_chain_unsigned_intent_input_forms(
                        ChainUnsignedIntentInputFormsOverrides {
                            action_kind: Some(IntentActionKind::Lock),
                            allocation_slot: Some(
                                DeploymentAllocationSlotExpectation::SingleUseAllocation(
                                    DeploymentIdFormDescriptor::CanonicalBytes64,
                                ),
                            ),
                            ..ChainUnsignedIntentInputFormsOverrides::default()
                        },
                    ),
                ),
            ),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );
    let hash_card_err = accept_chain_forms(
        &deps,
        constrained_params,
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
    let terms_err = accept_chain_forms(
        &deps,
        constrained_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(
                ChainFormsOperationInputForms::EncodeUnsignedIntentTranscript(
                    build_chain_unsigned_intent_input_forms(
                        ChainUnsignedIntentInputFormsOverrides {
                            hash_card_form: Some(HashCardFormExpectation::Required(
                                DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                            )),
                            content_terms_form: Some(ContentTermsFormExpectation::Required(
                                ContentTermsFormDescriptor::ProjectPackage,
                            )),
                            ..ChainUnsignedIntentInputFormsOverrides::default()
                        },
                    ),
                ),
            ),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );
    let payment_err = accept_chain_forms(
        &deps,
        constrained_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(
                ChainFormsOperationInputForms::EncodeUnsignedIntentTranscript(
                    build_chain_unsigned_intent_input_forms(
                        ChainUnsignedIntentInputFormsOverrides {
                            hash_card_form: Some(HashCardFormExpectation::Required(
                                DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                            )),
                            content_terms_form: Some(ContentTermsFormExpectation::Required(
                                ContentTermsFormDescriptor::RightsHolder,
                            )),
                            payment_asset_form: Some(PaymentAssetFormExpectation::Unconstrained),
                            ..ChainUnsignedIntentInputFormsOverrides::default()
                        },
                    ),
                ),
            ),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );
    let voucher_err = accept_chain_forms(
        &deps,
        evm_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(
                ChainFormsOperationInputForms::EncodeUnsignedIntentTranscript(
                    build_chain_unsigned_intent_input_forms(
                        ChainUnsignedIntentInputFormsOverrides {
                            claim_voucher_form: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
                            ..ChainUnsignedIntentInputFormsOverrides::default()
                        },
                    ),
                ),
            ),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );

    // Assert
    assert_eq!(
        replay_err,
        Err(ChainFormsCompositionRefusal::InadmissibleReplayKeyingMode {
            expected_mode: ReplayKeyingModeIdentifier::IntentCounter,
            actual_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
        })
    );
    assert_eq!(
        missing_alloc_err,
        Err(
            ChainFormsCompositionRefusal::InvalidDeploymentAllocationSlot {
                action_kind: IntentActionKind::RegisterDeployment,
                allocation_slot: DeploymentAllocationSlotExpectation::Absent,
            }
        )
    );
    assert_eq!(
        unexpected_alloc_err,
        Err(
            ChainFormsCompositionRefusal::InvalidDeploymentAllocationSlot {
                action_kind: IntentActionKind::Lock,
                allocation_slot: DeploymentAllocationSlotExpectation::SingleUseAllocation(
                    DeploymentIdFormDescriptor::CanonicalBytes64,
                ),
            }
        )
    );
    assert_eq!(
        hash_card_err,
        Err(ChainFormsCompositionRefusal::PlanExpectationViolated {
            slot: ChainFormsAcceptanceSlot::DeploymentHashCard,
        })
    );
    assert_eq!(
        terms_err,
        Err(ChainFormsCompositionRefusal::PlanExpectationViolated {
            slot: ChainFormsAcceptanceSlot::ContentTerms,
        })
    );
    assert_eq!(
        payment_err,
        Err(ChainFormsCompositionRefusal::PlanExpectationViolated {
            slot: ChainFormsAcceptanceSlot::PaymentAsset,
        })
    );
    assert_eq!(
        voucher_err,
        Err(ChainFormsCompositionRefusal::PlanExpectationViolated {
            slot: ChainFormsAcceptanceSlot::ClaimVoucher,
        })
    );
} // accept_chain_forms_refuses_unsigned_intent_replay_allocation_and_plan_expectation_violations

/// Covers: IC-05, LC04, BS33, BRANCH-ACCEPT-UNSIGNED-INTENT-SINGLE-USE-WRAPPER-REFUSAL, BRANCH-ACCEPT-UNSIGNED-INTENT-VALID
/// Contract: EncodeUnsignedIntentTranscript refuses secret-backed wrappers, unexpected wrappers on non-RegisterDeployment/non-ClaimEscrow actions, and out-of-bounds public DeploymentId or ClaimVoucher wrappers, while admitting valid FoldDeclarationOnly and ReceiptWrapper inputs across Evm and Pq.
/// Arrange: Evm and Pq params paired with RegisterDeployment, ClaimEscrow, and Lock unsigned intent inputs under secret, unexpected, out-of-bounds, and valid single_use_inspection wrappers.
/// Act: invoke accept_chain_forms across each single-use inspection case.
/// Assert: refuses secret, unexpected, and malformed public wrappers with exact refusal variants, and returns Ok(UnsignedIntentTranscript(EvmEip712 | PqMlDsa87)) on valid inputs.
#[test]
fn accept_chain_forms_validates_and_refuses_unsigned_intent_single_use_wrappers_and_fold_outputs() {
    // Arrange
    let deps = build_chain_forms_acceptance_deps(ChainFormsAcceptanceDepsOverrides);
    let evm_params =
        build_chain_forms_acceptance_params(ChainFormsAcceptanceParamsOverrides::default());
    let pq_params = build_chain_forms_acceptance_params(ChainFormsAcceptanceParamsOverrides {
        declaration: Some(PQ_CHAIN_FORMS_DECLARATION),
        ..ChainFormsAcceptanceParamsOverrides::default()
    });
    let evm_reg = build_chain_unsigned_intent_input_forms(ChainUnsignedIntentInputFormsOverrides {
        action_kind: Some(IntentActionKind::RegisterDeployment),
        allocation_slot: Some(DeploymentAllocationSlotExpectation::SingleUseAllocation(
            DeploymentIdFormDescriptor::CanonicalBytes64,
        )),
        ..ChainUnsignedIntentInputFormsOverrides::default()
    });
    let pq_claim =
        build_chain_unsigned_intent_input_forms(ChainUnsignedIntentInputFormsOverrides {
            word_layout: Some(ChainWordLayout::PqWords512),
            action_kind: Some(IntentActionKind::ClaimEscrow),
            ..ChainUnsignedIntentInputFormsOverrides::default()
        });
    let bad_dep_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::DeploymentId,
        declared_byte_length: 64,
    };
    let bad_pq_voucher_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
        declared_byte_length: PQ_CLAIM_VOUCHER_ENCODED_BYTES + 1,
    };

    // Act
    let secret_err = accept_chain_forms(
        &deps,
        evm_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(
                ChainFormsOperationInputForms::EncodeUnsignedIntentTranscript(evm_reg),
            ),
            single_use_inspection: Some(ChainFormsSingleUseInspection::ReceiptWrapper(
                SingleUseFormDescriptor::Unscoped {
                    secret_form: SecretFormDescriptor::IdentitySigningKey {
                        declared_byte_length: 32,
                    },
                },
            )),
        }),
    );
    let unexpected_err = accept_chain_forms(
        &deps,
        evm_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(
                ChainFormsOperationInputForms::EncodeUnsignedIntentTranscript(
                    build_chain_unsigned_intent_input_forms(
                        ChainUnsignedIntentInputFormsOverrides::default(),
                    ),
                ),
            ),
            single_use_inspection: Some(ChainFormsSingleUseInspection::ReceiptWrapper(
                SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::DeploymentId,
                    declared_byte_length: VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES,
                },
            )),
        }),
    );
    let dep_bounds_err = accept_chain_forms(
        &deps,
        evm_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(
                ChainFormsOperationInputForms::EncodeUnsignedIntentTranscript(evm_reg),
            ),
            single_use_inspection: Some(ChainFormsSingleUseInspection::ReceiptWrapper(
                bad_dep_form,
            )),
        }),
    );
    let pq_voucher_bounds_err = accept_chain_forms(
        &deps,
        pq_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(
                ChainFormsOperationInputForms::EncodeUnsignedIntentTranscript(pq_claim),
            ),
            single_use_inspection: Some(ChainFormsSingleUseInspection::ReceiptWrapper(
                bad_pq_voucher_form,
            )),
        }),
    );
    let valid_evm_reg = accept_chain_forms(
        &deps,
        evm_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(
                ChainFormsOperationInputForms::EncodeUnsignedIntentTranscript(evm_reg),
            ),
            single_use_inspection: Some(ChainFormsSingleUseInspection::ReceiptWrapper(
                DeploymentIdFormDescriptor::CanonicalBytes64.single_use_form_descriptor(),
            )),
        }),
    );
    let valid_evm_claim = accept_chain_forms(
        &deps,
        evm_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(
                ChainFormsOperationInputForms::EncodeUnsignedIntentTranscript(
                    build_chain_unsigned_intent_input_forms(
                        ChainUnsignedIntentInputFormsOverrides {
                            action_kind: Some(IntentActionKind::ClaimEscrow),
                            ..ChainUnsignedIntentInputFormsOverrides::default()
                        },
                    ),
                ),
            ),
            single_use_inspection: Some(ChainFormsSingleUseInspection::ReceiptWrapper(
                SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
                    declared_byte_length: MAX_BASE_DUAL_CLAIM_VOUCHER_ENCODED_BYTES,
                },
            )),
        }),
    );
    let valid_pq_claim = accept_chain_forms(
        &deps,
        pq_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(
                ChainFormsOperationInputForms::EncodeUnsignedIntentTranscript(pq_claim),
            ),
            single_use_inspection: Some(ChainFormsSingleUseInspection::ReceiptWrapper(
                SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
                    declared_byte_length: PQ_CLAIM_VOUCHER_ENCODED_BYTES,
                },
            )),
        }),
    );

    // Assert
    assert_eq!(
        secret_err,
        Err(
            ChainFormsCompositionRefusal::SecretMaterialOnPublicChainSlot {
                slot: ChainFormsAcceptanceSlot::DeploymentAllocation,
                material_kind: SecretMaterialKind::IdentitySigningKey,
                custody_class: SecretCustodyClass::CustodyProtected,
            }
        )
    );
    assert_eq!(
        unexpected_err,
        Err(ChainFormsCompositionRefusal::UnexpectedSingleUseWrapper {
            operation: ChainFormsOperationKind::EncodeUnsignedIntentTranscript,
            slot: ChainFormsAcceptanceSlot::SingleUseCustody,
        })
    );
    assert_eq!(
        dep_bounds_err,
        Err(
            ChainFormsCompositionRefusal::InadmissibleSingleUsePublicForm {
                slot: ChainFormsAcceptanceSlot::DeploymentAllocation,
                expected_material: PublicSingleUseMaterialKind::DeploymentId,
                actual_form: bad_dep_form,
                min_bytes: VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES,
                max_bytes: VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES,
            }
        )
    );
    assert_eq!(
        pq_voucher_bounds_err,
        Err(
            ChainFormsCompositionRefusal::InadmissibleSingleUsePublicForm {
                slot: ChainFormsAcceptanceSlot::ClaimVoucher,
                expected_material: PublicSingleUseMaterialKind::ClaimVoucher,
                actual_form: bad_pq_voucher_form,
                min_bytes: MIN_SINGLE_USE_BYTE_LENGTH,
                max_bytes: PQ_CLAIM_VOUCHER_ENCODED_BYTES,
            }
        )
    );
    assert_eq!(
        valid_evm_reg,
        Ok(ChainFormsOperationOutputForms::UnsignedIntentTranscript(
            ChainIntentTranscriptFormDescriptor::EvmEip712,
        ))
    );
    assert_eq!(
        valid_evm_claim,
        Ok(ChainFormsOperationOutputForms::UnsignedIntentTranscript(
            ChainIntentTranscriptFormDescriptor::EvmEip712,
        ))
    );
    assert_eq!(
        valid_pq_claim,
        Ok(ChainFormsOperationOutputForms::UnsignedIntentTranscript(
            ChainIntentTranscriptFormDescriptor::PqMlDsa87,
        ))
    );
} // accept_chain_forms_validates_and_refuses_unsigned_intent_single_use_wrappers_and_fold_outputs
