//! Public `test-support` owned-object `<Type>Overrides` and `build_<type>` builders re-exported for [`super`] (zero `port_substitute` and zero enum builders on closed sums).

pub use super::mock_inputs::{
    AddSidecarInputConstructorParamsOverrides, ClaimEscrowHandoverInputOverrides,
    ClaimEscrowInputConstructorParamsOverrides, PublishSuccessorInputConstructorParamsOverrides,
    ReplaceCredentialInputConstructorParamsOverrides,
    RetireParameterSetInputConstructorParamsOverrides, build_add_sidecar_input,
    build_add_sidecar_input_constructor_params, build_claim_escrow_handover_input,
    build_claim_escrow_input, build_claim_escrow_input_constructor_params,
    build_publish_successor_input, build_publish_successor_input_constructor_params,
    build_replace_credential_input, build_replace_credential_input_constructor_params,
    build_retire_parameter_set_input, build_retire_parameter_set_input_constructor_params,
};
pub use super::mock_outputs::{
    AddedSidecarOutputConstructorParamsOverrides,
    ClaimAuthorityReceiptOutputConstructorParamsOverrides, ClaimEscrowOutputOverrides,
    ClaimHandoverAcceptanceOutputConstructorParamsOverrides, build_added_sidecar_output,
    build_added_sidecar_output_constructor_params, build_claim_authority_receipt_output,
    build_claim_authority_receipt_output_constructor_params, build_claim_escrow_output,
    build_claim_handover_acceptance_output,
    build_claim_handover_acceptance_output_constructor_params,
};
pub use super::mock_outputs_successor_migration_retirement::{
    MigratedCredentialOutputConstructorParamsOverrides,
    RetiredParameterSetOutputConstructorParamsOverrides,
    SuccessorHashCardOutputConstructorParamsOverrides, build_migrated_credential_output,
    build_migrated_credential_output_constructor_params, build_retired_parameter_set_output,
    build_retired_parameter_set_output_constructor_params, build_successor_hash_card_output,
    build_successor_hash_card_output_constructor_params,
};
pub use super::mock_values::{
    ClaimStageDeduplicationIdentityConstructorParamsOverrides,
    ClaimStageEscrowHashCardSlotConstructorParamsOverrides, ClaimStageObservationParamsOverrides,
    ClaimStageObservationPayloadOverrides, ClaimStagePayloadConstructorParamsOverrides,
    ClaimStagePayloadPartsOverrides, ClaimStagePortParamsOverrides,
    ClaimStageSidecarBundleConstructorParamsOverrides,
    ClaimVerifierKeyRecordConstructorParamsOverrides,
    ClaimVoucherSpendKeyConstructorParamsOverrides, build_claim_stage_deduplication_identity,
    build_claim_stage_deduplication_identity_constructor_params,
    build_claim_stage_escrow_hash_card_slot,
    build_claim_stage_escrow_hash_card_slot_constructor_params,
    build_claim_stage_observation_params, build_claim_stage_observation_payload,
    build_claim_stage_payload, build_claim_stage_payload_constructor_params,
    build_claim_stage_payload_parts, build_claim_stage_port_params,
    build_claim_stage_sidecar_bundle, build_claim_stage_sidecar_bundle_constructor_params,
    build_claim_verifier_key_record, build_claim_verifier_key_record_constructor_params,
    build_claim_voucher_spend_key, build_claim_voucher_spend_key_constructor_params,
};
