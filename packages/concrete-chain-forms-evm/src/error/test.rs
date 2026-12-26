//! Unit tests for Stage-1 `Base` EVM error closed enums, single-use recovery slot classification, and error context projection (`CR-09`, `LC-13`, `BS33`, `X33`).

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::build_stage_idempotency_key;
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
    build_single_use_wrapper,
};
use chain_forms_port::declaration::{ChainFormsIdentifier, ChainFormsOperationKind};
use chain_forms_port::error::{
    ChainFormsErrorContext, ChainFormsErrorContextOverrides, ChainFormsInputSlot,
    ChainFormsMemberContext, ChainFormsSingleUseInput, ChainFormsStageKeyContext,
    build_chain_forms_error_context,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherConstructorParamsOverrides, ClaimVoucherFormDescriptor,
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor,
    build_claim_voucher_product, build_signed_intent_product,
};

use super::{
    EvmCanonicalFramingDefect, EvmChainFormsErrorContextOverrides, EvmChainFormsErrorKind,
    EvmCodecStage, EvmIntentFieldDefect, EvmSingleUseRecoverySlot,
    build_evm_chain_forms_error_context,
};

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

/// Covers: CR-09@v2, LC-13, BS33, X33, BRANCH-CLOSED-SET-ORDER
/// Contract: every closed error enum ALL slice and EvmChainFormsErrorContext values strictly ascend under Ord with zero duplicates and reproduce identically when collected reversed into BTreeSet.
/// Arrange: ALL arrays for all five closed error enums and an ordered sequence of EvmChainFormsErrorContext values spanning operations and Absent/Bound stage keys.
/// Act: compare adjacent Ord rankings and collect reversed sequences into BTreeSet.
/// Assert: every ALL slice and context sequence strictly ascends and reproduces its exact original order from BTreeSet.
#[test]
fn closed_enums_and_error_context_strictly_ascend_and_roundtrip_in_btreeset() {
    // Arrange
    let bound_key = build_stage_idempotency_key(Default::default());
    let contexts = [
        build_evm_chain_forms_error_context(EvmChainFormsErrorContextOverrides {
            operation: Some(ChainFormsOperationKind::DerivePrincipal),
            stage_key: Some(ChainFormsStageKeyContext::Absent),
        }),
        build_evm_chain_forms_error_context(EvmChainFormsErrorContextOverrides {
            operation: Some(ChainFormsOperationKind::DerivePrincipal),
            stage_key: Some(ChainFormsStageKeyContext::Bound(bound_key)),
        }),
        build_evm_chain_forms_error_context(EvmChainFormsErrorContextOverrides {
            operation: Some(ChainFormsOperationKind::EncodeStatementTranscript),
            stage_key: Some(ChainFormsStageKeyContext::Absent),
        }),
        build_evm_chain_forms_error_context(EvmChainFormsErrorContextOverrides {
            operation: Some(ChainFormsOperationKind::ExtractSignedIntentTranscript),
            stage_key: Some(ChainFormsStageKeyContext::Bound(bound_key)),
        }),
    ];

    // Act
    let round_trip_kinds: Vec<EvmChainFormsErrorKind> = EvmChainFormsErrorKind::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(round_trip_kinds, EvmChainFormsErrorKind::ALL.to_vec());
    assert_strictly_ascending_and_btreeset_roundtrip(
        "EvmChainFormsErrorKind::ALL",
        &EvmChainFormsErrorKind::ALL,
    );
    assert_strictly_ascending_and_btreeset_roundtrip(
        "EvmCanonicalFramingDefect::ALL",
        &EvmCanonicalFramingDefect::ALL,
    );
    assert_strictly_ascending_and_btreeset_roundtrip("EvmCodecStage::ALL", &EvmCodecStage::ALL);
    assert_strictly_ascending_and_btreeset_roundtrip(
        "EvmIntentFieldDefect::ALL",
        &EvmIntentFieldDefect::ALL,
    );
    assert_strictly_ascending_and_btreeset_roundtrip(
        "EvmSingleUseRecoverySlot::ALL",
        &EvmSingleUseRecoverySlot::ALL,
    );
    assert_strictly_ascending_and_btreeset_roundtrip("EvmChainFormsErrorContext", &contexts);
} // closed_enums_and_error_context_strictly_ascend_and_roundtrip_in_btreeset

/// Covers: CR-09@v2, LC-13, BS33, X33, BRANCH-CLOSED-ENUM-NAME-AND-SLOT-PROJECTION
/// Contract: every closed error enum maps each variant to its distinct canonical lowercase snake-case spelling, and EvmSingleUseRecoverySlot bijectively maps to PublicSingleUseMaterialKind and ChainFormsInputSlot.
/// Arrange: ALL slices of all five closed enums.
/// Act: evaluate name() on all five enums and public_material_kind() and input_slot() on EvmSingleUseRecoverySlot.
/// Assert: all spellings match the exact declared snake-case tables with zero duplicates within each enum, and slot projections match the exact DeploymentId/SignedIntent/ClaimVoucher and DeploymentAllocation/SignedIntent/ClaimVoucher mappings.
#[test]
fn closed_enums_project_distinct_canonical_names_and_recovery_slot_mappings() {
    // Arrange
    let error_kinds = EvmChainFormsErrorKind::ALL;
    let framing_defects = EvmCanonicalFramingDefect::ALL;
    let codec_stages = EvmCodecStage::ALL;
    let intent_defects = EvmIntentFieldDefect::ALL;
    let recovery_slots = EvmSingleUseRecoverySlot::ALL;

    // Act
    let kind_names = error_kinds.map(EvmChainFormsErrorKind::name);
    let framing_names = framing_defects.map(EvmCanonicalFramingDefect::name);
    let stage_names = codec_stages.map(EvmCodecStage::name);
    let intent_names = intent_defects.map(EvmIntentFieldDefect::name);
    let slot_names = recovery_slots.map(EvmSingleUseRecoverySlot::name);
    let material_kinds = recovery_slots.map(EvmSingleUseRecoverySlot::public_material_kind);
    let input_slots = recovery_slots.map(EvmSingleUseRecoverySlot::input_slot);

    // Assert
    assert_eq!(
        kind_names,
        [
            "declaration_refusal",
            "port_declaration_failure",
            "receipt_acceptance_refusal",
            "single_use_custody_failure",
            "secret_digest_failure",
            "word_alignment_violation",
            "wire_length_violation",
            "principal_derivation_violation",
            "statement_transcript_violation",
            "eip712_intent_violation",
            "signer_authority_violation",
            "private_codec_refusal",
        ],
    );
    assert_eq!(
        kind_names.into_iter().collect::<BTreeSet<_>>().len(),
        kind_names.len(),
    );
    assert_eq!(
        framing_names,
        [
            "unaligned_word_boundary",
            "non_canonical_padding",
            "trailing_bytes_present",
            "malformed_dynamic_offset",
        ],
    );
    assert_eq!(
        stage_names,
        [
            "principal_address_encoding",
            "delivery_transcript_encoding",
            "pop_transcript_encoding",
            "eip712_struct_digest",
            "signed_intent_assembly",
        ],
    );
    assert_eq!(
        intent_names,
        [
            "invalid_caip2_chain_reference",
            "zero_or_invalid_intent_nonce",
            "invalid_expiry_timestamp",
            "signature_dependent_txid_attempt",
            "transcript_binding_mismatch",
            "unauthorized_rotation_signer",
        ],
    );
    assert_eq!(
        slot_names,
        ["deployment_allocation", "signed_intent", "claim_voucher"],
    );
    assert_eq!(
        material_kinds,
        [
            PublicSingleUseMaterialKind::DeploymentId,
            PublicSingleUseMaterialKind::SignedIntent,
            PublicSingleUseMaterialKind::ClaimVoucher,
        ],
    );
    assert_eq!(
        input_slots,
        [
            ChainFormsInputSlot::DeploymentAllocation,
            ChainFormsInputSlot::SignedIntent,
            ChainFormsInputSlot::ClaimVoucher,
        ],
    );
} // closed_enums_project_distinct_canonical_names_and_recovery_slot_mappings

/// Covers: CR-09@v2, LC-13, X33, BRANCH-RECOVERY-SLOT-ADMIT-BOUNDARY-PUBLIC-WRAPPER
/// Contract: EvmSingleUseRecoverySlot::from_single_use_input admits BoundaryWrapper inputs carrying PublicUnscoped DeploymentId, SignedIntent, and ClaimVoucher descriptors without consuming them.
/// Arrange: three PublicUnscoped BoundaryWrapper single-use inputs for DeploymentId, SignedIntent, and ClaimVoucher.
/// Act: classify each input by shared reference via EvmSingleUseRecoverySlot::from_single_use_input.
/// Assert: returns Some(DeploymentAllocation), Some(SignedIntent), and Some(ClaimVoucher) respectively.
#[test]
fn recovery_slot_admits_boundary_public_unscoped_evm_single_use_wrappers() {
    // Arrange
    let deployment_input = ChainFormsSingleUseInput::BoundaryWrapper(
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::DeploymentId,
                declared_byte_length: 32,
            }),
            material: None,
        }),
    );
    let signed_intent_input = ChainFormsSingleUseInput::BoundaryWrapper(
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                declared_byte_length: 64,
            }),
            material: None,
        }),
    );
    let claim_voucher_input = ChainFormsSingleUseInput::BoundaryWrapper(
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
                declared_byte_length: 64,
            }),
            material: None,
        }),
    );

    // Act
    let deployment_slot = EvmSingleUseRecoverySlot::from_single_use_input(&deployment_input);
    let signed_intent_slot = EvmSingleUseRecoverySlot::from_single_use_input(&signed_intent_input);
    let claim_voucher_slot = EvmSingleUseRecoverySlot::from_single_use_input(&claim_voucher_input);

    // Assert
    assert_eq!(
        deployment_slot,
        Some(EvmSingleUseRecoverySlot::DeploymentAllocation),
    );
    assert_eq!(
        signed_intent_slot,
        Some(EvmSingleUseRecoverySlot::SignedIntent),
    );
    assert_eq!(
        claim_voucher_slot,
        Some(EvmSingleUseRecoverySlot::ClaimVoucher),
    );
} // recovery_slot_admits_boundary_public_unscoped_evm_single_use_wrappers

/// Covers: LC-13, X33, BRANCH-RECOVERY-SLOT-ADMIT-SIGNED-INTENT-AND-VOUCHER
/// Contract: EvmSingleUseRecoverySlot::from_single_use_input maps ChainFormsSingleUseInput::SignedIntent and ClaimVoucher directly to SignedIntent and ClaimVoucher recovery slots.
/// Arrange: one EvmEip712 SignedIntentProduct input and one BaseDualSigned ClaimVoucherProduct input.
/// Act: classify both inputs via EvmSingleUseRecoverySlot::from_single_use_input.
/// Assert: SignedIntent maps to Some(EvmSingleUseRecoverySlot::SignedIntent) and ClaimVoucher maps to Some(EvmSingleUseRecoverySlot::ClaimVoucher).
#[test]
fn recovery_slot_admits_signed_intent_and_claim_voucher_products() {
    // Arrange
    let signed_intent_input = ChainFormsSingleUseInput::SignedIntent(build_signed_intent_product(
        SignedIntentConstructorParamsOverrides {
            form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
            view: None,
        },
    ));
    let claim_voucher_input = ChainFormsSingleUseInput::ClaimVoucher(build_claim_voucher_product(
        ClaimVoucherConstructorParamsOverrides {
            form_descriptor: Some(ClaimVoucherFormDescriptor::BaseDualSigned),
            view: None,
        },
    ));

    // Act
    let intent_slot = EvmSingleUseRecoverySlot::from_single_use_input(&signed_intent_input);
    let voucher_slot = EvmSingleUseRecoverySlot::from_single_use_input(&claim_voucher_input);

    // Assert
    assert_eq!(intent_slot, Some(EvmSingleUseRecoverySlot::SignedIntent));
    assert_eq!(voucher_slot, Some(EvmSingleUseRecoverySlot::ClaimVoucher));
} // recovery_slot_admits_signed_intent_and_claim_voucher_products

/// Covers: CR-09@v2, LC-13, BRANCH-RECOVERY-SLOT-REJECT-SECRET-OR-UNRELATED-WRAPPER
/// Contract: EvmSingleUseRecoverySlot::from_single_use_input rejects secret-backed (Unscoped, AssetScoped, EntitlementScoped) and unrelated public (PayloadCipherIv, PresenceConfirmationNonce) BoundaryWrapper inputs.
/// Arrange: five BoundaryWrapper inputs spanning all three secret-backed single-use scopes and both unrelated public material kinds.
/// Act: classify every input via EvmSingleUseRecoverySlot::from_single_use_input.
/// Assert: every secret-backed and unrelated public wrapper returns None.
#[test]
fn recovery_slot_rejects_secret_backed_and_unrelated_public_wrappers() {
    // Arrange
    let secret_form = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: 32,
    };
    let rejected_inputs = [
        ChainFormsSingleUseInput::BoundaryWrapper(build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
                material: None,
            },
        )),
        ChainFormsSingleUseInput::BoundaryWrapper(build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(SingleUseFormDescriptor::AssetScoped { secret_form }),
                material: None,
            },
        )),
        ChainFormsSingleUseInput::BoundaryWrapper(build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(SingleUseFormDescriptor::EntitlementScoped { secret_form }),
                material: None,
            },
        )),
        ChainFormsSingleUseInput::BoundaryWrapper(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::PayloadCipherIv,
                    declared_byte_length: 16,
                }),
                material: None,
            },
        )),
        ChainFormsSingleUseInput::BoundaryWrapper(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                    declared_byte_length: 32,
                }),
                material: None,
            },
        )),
    ];

    // Act
    let results: Vec<Option<EvmSingleUseRecoverySlot>> = rejected_inputs
        .iter()
        .map(EvmSingleUseRecoverySlot::from_single_use_input)
        .collect();

    // Assert
    assert_eq!(results, vec![None; 5]);
} // recovery_slot_rejects_secret_backed_and_unrelated_public_wrappers

/// Covers: CR-09@v2, LC-13, BRANCH-CONTEXT-TO-PORT-CONTEXT
/// Contract: EvmChainFormsErrorContext::to_port_context fixes ChainFormsMemberContext::Selected(ChainFormsIdentifier::Evm) while preserving every ChainFormsOperationKind and both Absent and Bound stage keys.
/// Arrange: contexts for every ChainFormsOperationKind paired with Absent and Bound(StageIdempotencyKey).
/// Act: project each context via to_port_context().
/// Assert: every projected ChainFormsErrorContext carries Selected(Evm) alongside the exact original operation and stage_key.
#[test]
fn error_context_projects_fixed_evm_member_to_port_context() {
    // Arrange
    let bound_key = build_stage_idempotency_key(Default::default());
    let cases = [
        (
            "derive_principal_absent",
            build_evm_chain_forms_error_context(EvmChainFormsErrorContextOverrides {
                operation: Some(ChainFormsOperationKind::DerivePrincipal),
                stage_key: Some(ChainFormsStageKeyContext::Absent),
            }),
            build_chain_forms_error_context(ChainFormsErrorContextOverrides {
                member: Some(ChainFormsMemberContext::Selected(ChainFormsIdentifier::Evm)),
                operation: Some(ChainFormsOperationKind::DerivePrincipal),
                stage_key: Some(ChainFormsStageKeyContext::Absent),
            }),
        ),
        (
            "derive_principal_bound",
            build_evm_chain_forms_error_context(EvmChainFormsErrorContextOverrides {
                operation: Some(ChainFormsOperationKind::DerivePrincipal),
                stage_key: Some(ChainFormsStageKeyContext::Bound(bound_key)),
            }),
            build_chain_forms_error_context(ChainFormsErrorContextOverrides {
                member: Some(ChainFormsMemberContext::Selected(ChainFormsIdentifier::Evm)),
                operation: Some(ChainFormsOperationKind::DerivePrincipal),
                stage_key: Some(ChainFormsStageKeyContext::Bound(bound_key)),
            }),
        ),
        (
            "encode_statement_transcript_absent",
            build_evm_chain_forms_error_context(EvmChainFormsErrorContextOverrides {
                operation: Some(ChainFormsOperationKind::EncodeStatementTranscript),
                stage_key: Some(ChainFormsStageKeyContext::Absent),
            }),
            build_chain_forms_error_context(ChainFormsErrorContextOverrides {
                member: Some(ChainFormsMemberContext::Selected(ChainFormsIdentifier::Evm)),
                operation: Some(ChainFormsOperationKind::EncodeStatementTranscript),
                stage_key: Some(ChainFormsStageKeyContext::Absent),
            }),
        ),
        (
            "encode_statement_transcript_bound",
            build_evm_chain_forms_error_context(EvmChainFormsErrorContextOverrides {
                operation: Some(ChainFormsOperationKind::EncodeStatementTranscript),
                stage_key: Some(ChainFormsStageKeyContext::Bound(bound_key)),
            }),
            build_chain_forms_error_context(ChainFormsErrorContextOverrides {
                member: Some(ChainFormsMemberContext::Selected(ChainFormsIdentifier::Evm)),
                operation: Some(ChainFormsOperationKind::EncodeStatementTranscript),
                stage_key: Some(ChainFormsStageKeyContext::Bound(bound_key)),
            }),
        ),
        (
            "encode_unsigned_intent_transcript_absent",
            build_evm_chain_forms_error_context(EvmChainFormsErrorContextOverrides {
                operation: Some(ChainFormsOperationKind::EncodeUnsignedIntentTranscript),
                stage_key: Some(ChainFormsStageKeyContext::Absent),
            }),
            build_chain_forms_error_context(ChainFormsErrorContextOverrides {
                member: Some(ChainFormsMemberContext::Selected(ChainFormsIdentifier::Evm)),
                operation: Some(ChainFormsOperationKind::EncodeUnsignedIntentTranscript),
                stage_key: Some(ChainFormsStageKeyContext::Absent),
            }),
        ),
        (
            "encode_unsigned_intent_transcript_bound",
            build_evm_chain_forms_error_context(EvmChainFormsErrorContextOverrides {
                operation: Some(ChainFormsOperationKind::EncodeUnsignedIntentTranscript),
                stage_key: Some(ChainFormsStageKeyContext::Bound(bound_key)),
            }),
            build_chain_forms_error_context(ChainFormsErrorContextOverrides {
                member: Some(ChainFormsMemberContext::Selected(ChainFormsIdentifier::Evm)),
                operation: Some(ChainFormsOperationKind::EncodeUnsignedIntentTranscript),
                stage_key: Some(ChainFormsStageKeyContext::Bound(bound_key)),
            }),
        ),
        (
            "assemble_signed_intent_absent",
            build_evm_chain_forms_error_context(EvmChainFormsErrorContextOverrides {
                operation: Some(ChainFormsOperationKind::AssembleSignedIntent),
                stage_key: Some(ChainFormsStageKeyContext::Absent),
            }),
            build_chain_forms_error_context(ChainFormsErrorContextOverrides {
                member: Some(ChainFormsMemberContext::Selected(ChainFormsIdentifier::Evm)),
                operation: Some(ChainFormsOperationKind::AssembleSignedIntent),
                stage_key: Some(ChainFormsStageKeyContext::Absent),
            }),
        ),
        (
            "assemble_signed_intent_bound",
            build_evm_chain_forms_error_context(EvmChainFormsErrorContextOverrides {
                operation: Some(ChainFormsOperationKind::AssembleSignedIntent),
                stage_key: Some(ChainFormsStageKeyContext::Bound(bound_key)),
            }),
            build_chain_forms_error_context(ChainFormsErrorContextOverrides {
                member: Some(ChainFormsMemberContext::Selected(ChainFormsIdentifier::Evm)),
                operation: Some(ChainFormsOperationKind::AssembleSignedIntent),
                stage_key: Some(ChainFormsStageKeyContext::Bound(bound_key)),
            }),
        ),
        (
            "extract_signed_intent_transcript_absent",
            build_evm_chain_forms_error_context(EvmChainFormsErrorContextOverrides {
                operation: Some(ChainFormsOperationKind::ExtractSignedIntentTranscript),
                stage_key: Some(ChainFormsStageKeyContext::Absent),
            }),
            build_chain_forms_error_context(ChainFormsErrorContextOverrides {
                member: Some(ChainFormsMemberContext::Selected(ChainFormsIdentifier::Evm)),
                operation: Some(ChainFormsOperationKind::ExtractSignedIntentTranscript),
                stage_key: Some(ChainFormsStageKeyContext::Absent),
            }),
        ),
        (
            "extract_signed_intent_transcript_bound",
            build_evm_chain_forms_error_context(EvmChainFormsErrorContextOverrides {
                operation: Some(ChainFormsOperationKind::ExtractSignedIntentTranscript),
                stage_key: Some(ChainFormsStageKeyContext::Bound(bound_key)),
            }),
            build_chain_forms_error_context(ChainFormsErrorContextOverrides {
                member: Some(ChainFormsMemberContext::Selected(ChainFormsIdentifier::Evm)),
                operation: Some(ChainFormsOperationKind::ExtractSignedIntentTranscript),
                stage_key: Some(ChainFormsStageKeyContext::Bound(bound_key)),
            }),
        ),
    ];

    // Act
    let results: Vec<(&str, ChainFormsErrorContext, ChainFormsErrorContext)> = cases
        .into_iter()
        .map(|(label, context, expected)| (label, context.to_port_context(), expected))
        .collect();

    // Assert
    assert_eq!(results.len(), ChainFormsOperationKind::ALL.len() * 2);
    for (label, actual, expected) in results {
        assert_eq!(actual, expected, "context projection case `{label}`");
    }
} // error_context_projects_fixed_evm_member_to_port_context
