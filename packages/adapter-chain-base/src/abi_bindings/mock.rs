//! `#[cfg(any(test, feature = "test-support"))]` overrides, builders, persisted fuzz regression fixtures, and standalone function mocks for [`super`].

use chain_forms_port::declaration::{
    ChainIntentTranscriptConstructorParamsOverrides,
    ChainStatementTranscriptConstructorParamsOverrides, build_chain_intent_transcript_product,
    build_chain_statement_transcript_product,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementConstructorParamsOverrides, CompatibilityStatementProduct,
    build_compatibility_statement_product,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, ContentTermsProduct, ContentTermsProductConstructorParamsOverrides,
    DeploymentId, DeploymentIdConstructorParamsOverrides, EVM_UINT256_ENTITLEMENT_ID_BYTES,
    EntitlementId, EntitlementIdConstructorParamsOverrides, ParameterSetDigest,
    ParameterSetDigestConstructorParamsOverrides, PrincipalId,
    PrincipalIdConstructorParamsOverrides, build_content_terms_product, build_deployment_id,
    build_entitlement_id, build_parameter_set_digest, build_principal_id,
};
use protocol_products::key_commitment::{
    PqKeyCommitment, PqKeyCommitmentConstructorParamsOverrides, build_pq_key_commitment,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot, MerkleRootConstructorParams,
};
use protocol_products::piece_geometry::{
    PieceGeometryProduct, PieceGeometryProductOverrides, build_piece_geometry_product,
};
use protocol_products::swarm_locators::{
    SwarmLocatorProduct, SwarmLocatorProductConstructorParamsOverrides, build_swarm_locator_product,
};

use super::interface::{
    BaseAbiFunctionKind, BaseStageOnePricingCode, MAX_ABI_CALLDATA_BYTES, MAX_ABI_RETURN_BYTES,
};
use super::interface_codecs::{
    BaseAbiDecodeDeps, BaseAbiDecodeParams, BaseAbiDecodePayload, BaseAbiEncodeDeps,
    BaseAbiEncodeParams, BaseAbiEncodePayload, BaseAdapterBindingView, BaseAuthorizationBatchItem,
    BaseAuthorizationBatchPage, BaseBooleanAckView, BaseDeliverySettlementReceiptView,
    BaseDeploymentView, BaseEntitlementStateView, BaseIdentityBindingView,
    BaseP256AttestationResultView, BaseParameterSetStatusView, BaseVerifierKeyStatusView,
};
use super::mock_precompile::{
    Rip7212P256AttestationInputOverrides, build_rip7212_p256_attestation_input,
};

fn sample_merkle_root() -> MerkleRoot {
    match MerkleRoot::try_new(MerkleRootConstructorParams {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        bytes: [0x5A_u8; MERKLE_ROOT_BYTE_LENGTH],
    }) {
        Ok(root) => root,
        Err(_) => unreachable!(),
    }
}

/// Overrides for [`BaseAbiEncodeDeps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BaseAbiEncodeDepsOverrides {}

/// Builds [`BaseAbiEncodeDeps`].
#[must_use]
pub const fn build_base_abi_encode_deps(
    _overrides: BaseAbiEncodeDepsOverrides,
) -> BaseAbiEncodeDeps {
    BaseAbiEncodeDeps {}
}

/// Overrides for [`BaseAbiEncodeParams`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BaseAbiEncodeParamsOverrides {
    /// Optional function override.
    pub function: Option<BaseAbiFunctionKind>,
    /// Optional calldata byte ceiling override.
    pub max_calldata_bytes: Option<usize>,
}

/// Builds [`BaseAbiEncodeParams`] with valid defaults.
#[must_use]
pub fn build_base_abi_encode_params(
    overrides: BaseAbiEncodeParamsOverrides,
) -> BaseAbiEncodeParams {
    BaseAbiEncodeParams {
        function: overrides
            .function
            .unwrap_or(BaseAbiFunctionKind::ReadDeploymentView),
        max_calldata_bytes: overrides
            .max_calldata_bytes
            .unwrap_or(MAX_ABI_CALLDATA_BYTES),
    }
}

/// Overrides for [`BaseAbiDecodeDeps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BaseAbiDecodeDepsOverrides {}

/// Builds [`BaseAbiDecodeDeps`].
#[must_use]
pub const fn build_base_abi_decode_deps(
    _overrides: BaseAbiDecodeDepsOverrides,
) -> BaseAbiDecodeDeps {
    BaseAbiDecodeDeps {}
}

/// Overrides for [`BaseAbiDecodeParams`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BaseAbiDecodeParamsOverrides {
    /// Optional function override.
    pub function: Option<BaseAbiFunctionKind>,
    /// Optional return-data ceiling override.
    pub max_return_bytes: Option<usize>,
}

/// Builds [`BaseAbiDecodeParams`] with valid defaults.
#[must_use]
pub fn build_base_abi_decode_params(
    overrides: BaseAbiDecodeParamsOverrides,
) -> BaseAbiDecodeParams {
    BaseAbiDecodeParams {
        function: overrides
            .function
            .unwrap_or(BaseAbiFunctionKind::ReadDeploymentView),
        max_return_bytes: overrides.max_return_bytes.unwrap_or(MAX_ABI_RETURN_BYTES),
    }
}

/// Overrides for [`BaseAbiDecodePayload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaseAbiDecodePayloadOverrides {
    /// Optional raw return bytes override.
    pub raw_return_bytes: Option<Vec<u8>>,
}

/// Builds [`BaseAbiDecodePayload`].
#[must_use]
pub fn build_base_abi_decode_payload(
    overrides: BaseAbiDecodePayloadOverrides,
) -> BaseAbiDecodePayload {
    let mut canonical_true = vec![0_u8; 32];
    canonical_true[31] = 1_u8;
    BaseAbiDecodePayload {
        raw_return_bytes: overrides.raw_return_bytes.unwrap_or(canonical_true),
    }
}

/// Overrides for [`BaseDeploymentView`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaseDeploymentViewOverrides {
    /// Optional deployment ID override.
    pub deployment_id: Option<DeploymentId>,
    /// Optional pricing code override.
    pub pricing_code: Option<BaseStageOnePricingCode>,
    /// Optional content terms override.
    pub content_terms: Option<ContentTermsProduct>,
    /// Optional piece geometry override.
    pub piece_geometry: Option<PieceGeometryProduct>,
    /// Optional ciphertext root override.
    pub ciphertext_root: Option<MerkleRoot>,
    /// Optional swarm locators override.
    pub locators: Option<Vec<SwarmLocatorProduct>>,
    /// Optional compatibility statement override.
    pub compatibility_statement: Option<CompatibilityStatementProduct>,
}

/// Builds a valid [`BaseDeploymentView`].
#[must_use]
pub fn build_base_deployment_view(overrides: BaseDeploymentViewOverrides) -> BaseDeploymentView {
    BaseDeploymentView {
        deployment_id: overrides.deployment_id.unwrap_or_else(|| {
            build_deployment_id(DeploymentIdConstructorParamsOverrides::default())
        }),
        pricing_code: overrides
            .pricing_code
            .unwrap_or(BaseStageOnePricingCode::PlaintextZeroPrice),
        content_terms: overrides.content_terms.unwrap_or_else(|| {
            build_content_terms_product(ContentTermsProductConstructorParamsOverrides::default())
        }),
        piece_geometry: overrides.piece_geometry.unwrap_or_else(|| {
            build_piece_geometry_product(PieceGeometryProductOverrides::default())
        }),
        ciphertext_root: overrides.ciphertext_root.unwrap_or_else(sample_merkle_root),
        locators: overrides.locators.unwrap_or_else(|| {
            vec![build_swarm_locator_product(
                SwarmLocatorProductConstructorParamsOverrides::default(),
            )]
        }),
        compatibility_statement: overrides.compatibility_statement.unwrap_or_else(|| {
            build_compatibility_statement_product(
                CompatibilityStatementConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Overrides for [`BaseAuthorizationBatchItem`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaseAuthorizationBatchItemOverrides {
    /// Optional entitlement ID override.
    pub entitlement_id: Option<EntitlementId>,
    /// Optional authorized verdict override.
    pub authorized: Option<bool>,
}

/// Builds [`BaseAuthorizationBatchItem`].
#[must_use]
pub fn build_base_authorization_batch_item(
    overrides: BaseAuthorizationBatchItemOverrides,
) -> BaseAuthorizationBatchItem {
    BaseAuthorizationBatchItem {
        entitlement_id: overrides.entitlement_id.unwrap_or_else(|| {
            build_entitlement_id(EntitlementIdConstructorParamsOverrides::default())
        }),
        authorized: overrides.authorized.unwrap_or(true),
    }
}

/// Overrides for [`BaseAuthorizationBatchPage`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaseAuthorizationBatchPageOverrides {
    /// Optional items list override.
    pub items: Option<Vec<BaseAuthorizationBatchItem>>,
    /// Optional next cursor override.
    pub next_cursor: Option<Option<u64>>,
}

/// Builds [`BaseAuthorizationBatchPage`].
#[must_use]
pub fn build_base_authorization_batch_page(
    overrides: BaseAuthorizationBatchPageOverrides,
) -> BaseAuthorizationBatchPage {
    BaseAuthorizationBatchPage {
        items: overrides.items.unwrap_or_else(|| {
            vec![build_base_authorization_batch_item(
                BaseAuthorizationBatchItemOverrides::default(),
            )]
        }),
        next_cursor: overrides.next_cursor.unwrap_or(Some(1_u64)),
    }
}

/// Overrides for [`BaseEntitlementStateView`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaseEntitlementStateViewOverrides {
    /// Optional entitlement ID override.
    pub entitlement_id: Option<EntitlementId>,
    /// Optional holder override.
    pub holder: Option<PrincipalId>,
    /// Optional total minted supply override.
    pub total_minted_supply_be: Option<[u8; EVM_UINT256_ENTITLEMENT_ID_BYTES]>,
    /// Optional direct transfer disabled override.
    pub direct_transfer_disabled: Option<bool>,
    /// Optional envelope recorded override.
    pub envelope_recorded: Option<bool>,
}

/// Builds [`BaseEntitlementStateView`].
#[must_use]
pub fn build_base_entitlement_state_view(
    overrides: BaseEntitlementStateViewOverrides,
) -> BaseEntitlementStateView {
    let mut supply = [0_u8; EVM_UINT256_ENTITLEMENT_ID_BYTES];
    supply[31] = 42_u8;
    BaseEntitlementStateView {
        entitlement_id: overrides.entitlement_id.unwrap_or_else(|| {
            build_entitlement_id(EntitlementIdConstructorParamsOverrides::default())
        }),
        holder: overrides.holder.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        total_minted_supply_be: overrides.total_minted_supply_be.unwrap_or(supply),
        direct_transfer_disabled: overrides.direct_transfer_disabled.unwrap_or(true),
        envelope_recorded: overrides.envelope_recorded.unwrap_or(true),
    }
}

/// Overrides for [`BaseDeliverySettlementReceiptView`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaseDeliverySettlementReceiptViewOverrides {
    /// Optional entitlement ID override.
    pub entitlement_id: Option<EntitlementId>,
    /// Optional recipient override.
    pub recipient: Option<PrincipalId>,
    /// Optional settled block number override.
    pub settled_block_number: Option<u64>,
    /// Optional settled verdict override.
    pub settled: Option<bool>,
}

/// Builds [`BaseDeliverySettlementReceiptView`].
#[must_use]
pub fn build_base_delivery_settlement_receipt_view(
    overrides: BaseDeliverySettlementReceiptViewOverrides,
) -> BaseDeliverySettlementReceiptView {
    BaseDeliverySettlementReceiptView {
        entitlement_id: overrides.entitlement_id.unwrap_or_else(|| {
            build_entitlement_id(EntitlementIdConstructorParamsOverrides::default())
        }),
        recipient: overrides.recipient.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        settled_block_number: overrides.settled_block_number.unwrap_or(1_234_567_u64),
        settled: overrides.settled.unwrap_or(true),
    }
}

/// Overrides for [`BaseIdentityBindingView`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaseIdentityBindingViewOverrides {
    /// Optional account override.
    pub account: Option<PrincipalId>,
    /// Optional `pq_key_commitment` bytes override.
    pub pq_key_commitment_bytes: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
}

/// Builds [`BaseIdentityBindingView`].
#[must_use]
pub fn build_base_identity_binding_view(
    overrides: BaseIdentityBindingViewOverrides,
) -> BaseIdentityBindingView {
    BaseIdentityBindingView {
        account: overrides.account.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        pq_key_commitment_bytes: overrides
            .pq_key_commitment_bytes
            .unwrap_or([0x6D_u8; BYTES64_IDENTIFIER_BYTES]),
    }
}

/// Overrides for [`BaseAdapterBindingView`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaseAdapterBindingViewOverrides {
    /// Optional adapter principal override.
    pub adapter_principal: Option<PrincipalId>,
    /// Optional active flag override.
    pub active: Option<bool>,
}

/// Builds [`BaseAdapterBindingView`].
#[must_use]
pub fn build_base_adapter_binding_view(
    overrides: BaseAdapterBindingViewOverrides,
) -> BaseAdapterBindingView {
    BaseAdapterBindingView {
        adapter_principal: overrides.adapter_principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        active: overrides.active.unwrap_or(true),
    }
}

/// Overrides for [`BaseP256AttestationResultView`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BaseP256AttestationResultViewOverrides {
    /// Optional verdict override.
    pub valid: Option<bool>,
}

/// Builds [`BaseP256AttestationResultView`].
#[must_use]
pub fn build_base_p256_attestation_result_view(
    overrides: BaseP256AttestationResultViewOverrides,
) -> BaseP256AttestationResultView {
    BaseP256AttestationResultView {
        valid: overrides.valid.unwrap_or(true),
    }
}

/// Overrides for [`BaseVerifierKeyStatusView`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaseVerifierKeyStatusViewOverrides {
    /// Optional parameter-set digest override.
    pub parameter_set_digest: Option<ParameterSetDigest>,
    /// Optional active flag override.
    pub active: Option<bool>,
}

/// Builds [`BaseVerifierKeyStatusView`].
#[must_use]
pub fn build_base_verifier_key_status_view(
    overrides: BaseVerifierKeyStatusViewOverrides,
) -> BaseVerifierKeyStatusView {
    BaseVerifierKeyStatusView {
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        active: overrides.active.unwrap_or(true),
    }
}

/// Overrides for [`BaseParameterSetStatusView`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaseParameterSetStatusViewOverrides {
    /// Optional parameter-set digest override.
    pub parameter_set_digest: Option<ParameterSetDigest>,
    /// Optional live flag override.
    pub live: Option<bool>,
    /// Optional revision override.
    pub revision: Option<u64>,
}

/// Builds [`BaseParameterSetStatusView`].
#[must_use]
pub fn build_base_parameter_set_status_view(
    overrides: BaseParameterSetStatusViewOverrides,
) -> BaseParameterSetStatusView {
    BaseParameterSetStatusView {
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        live: overrides.live.unwrap_or(true),
        revision: overrides.revision.unwrap_or(1_u64),
    }
}

/// Overrides for [`BaseBooleanAckView`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BaseBooleanAckViewOverrides {
    /// Optional accepted flag override.
    pub accepted: Option<bool>,
}

/// Builds [`BaseBooleanAckView`].
#[must_use]
pub fn build_base_boolean_ack_view(overrides: BaseBooleanAckViewOverrides) -> BaseBooleanAckView {
    BaseBooleanAckView {
        accepted: overrides.accepted.unwrap_or(true),
    }
}

/// Builds a valid [`BaseAbiEncodePayload`] matching `function`.
#[must_use]
pub fn build_base_abi_encode_payload_for_function(
    function: BaseAbiFunctionKind,
) -> BaseAbiEncodePayload {
    let principal = || build_principal_id(PrincipalIdConstructorParamsOverrides::default());
    let deployment_id = || build_deployment_id(DeploymentIdConstructorParamsOverrides::default());
    let entitlement_id =
        || build_entitlement_id(EntitlementIdConstructorParamsOverrides::default());
    let param_digest =
        || build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default());
    let pq_commit =
        || build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides::default());
    match function {
        BaseAbiFunctionKind::BindIdentityAccount => BaseAbiEncodePayload::BindIdentityAccount {
            account: principal(),
            pq_key_commitment: pq_commit(),
        },
        BaseAbiFunctionKind::RotatePqKeyCommitment => {
            let rotated: PqKeyCommitment = pq_commit();
            BaseAbiEncodePayload::RotatePqKeyCommitment {
                account: principal(),
                rotated_commitment: rotated,
            }
        }
        BaseAbiFunctionKind::ExecuteSignedIntent => BaseAbiEncodePayload::ExecuteSignedIntent {
            intent_transcript: build_chain_intent_transcript_product(
                ChainIntentTranscriptConstructorParamsOverrides::default(),
            ),
            signature_bytes: vec![0xAB_u8; 65],
        },
        BaseAbiFunctionKind::RegisterEnvelopeKey => BaseAbiEncodePayload::RegisterEnvelopeKey {
            pop_transcript: build_chain_statement_transcript_product(
                ChainStatementTranscriptConstructorParamsOverrides::default(),
            ),
        },
        BaseAbiFunctionKind::RegisterDeployment => {
            let view = build_base_deployment_view(BaseDeploymentViewOverrides::default());
            BaseAbiEncodePayload::RegisterDeployment {
                deployment_id: view.deployment_id,
                publisher: principal(),
                pricing_code: view.pricing_code,
                content_terms: view.content_terms,
                piece_geometry: view.piece_geometry,
                ciphertext_root: view.ciphertext_root,
                locators: view.locators,
                compatibility_statement: view.compatibility_statement,
            }
        }
        BaseAbiFunctionKind::ReadDeploymentView => BaseAbiEncodePayload::ReadDeploymentView {
            deployment_id: deployment_id(),
        },
        BaseAbiFunctionKind::VerifyAndSettleDelivery => {
            BaseAbiEncodePayload::VerifyAndSettleDelivery {
                delivery_transcript: build_chain_statement_transcript_product(
                    ChainStatementTranscriptConstructorParamsOverrides::default(),
                ),
                proof_bytes: vec![0xCD_u8; 64],
            }
        }
        BaseAbiFunctionKind::EvaluateAuthorizationBatch => {
            BaseAbiEncodePayload::EvaluateAuthorizationBatch {
                holder: principal(),
                start_cursor: 0_u64,
                page_size: 16_u16,
            }
        }
        BaseAbiFunctionKind::ReadEntitlementState => BaseAbiEncodePayload::ReadEntitlementState {
            entitlement_id: entitlement_id(),
            direct_transfer_requested: false,
        },
        BaseAbiFunctionKind::CreateOrWithdrawLock => BaseAbiEncodePayload::CreateOrWithdrawLock {
            locker: principal(),
            entitlement_id: entitlement_id(),
            is_create: true,
            direct_transfer_requested: false,
        },
        BaseAbiFunctionKind::RegisterEscrowDeployment => {
            let view = build_base_deployment_view(BaseDeploymentViewOverrides::default());
            BaseAbiEncodePayload::RegisterEscrowDeployment {
                deployment_id: view.deployment_id,
                content_terms: view.content_terms,
                locators: view.locators,
            }
        }
        BaseAbiFunctionKind::RedeemClaimVoucher => BaseAbiEncodePayload::RedeemClaimVoucher {
            deployment_id: deployment_id(),
            claimant: principal(),
            voucher_bytes: vec![0xEF_u8; 64],
        },
        BaseAbiFunctionKind::ReadVerifierKeyState => BaseAbiEncodePayload::ReadVerifierKeyState {
            parameter_set_digest: param_digest(),
        },
        BaseAbiFunctionKind::VerifyP256Attestation => BaseAbiEncodePayload::VerifyP256Attestation {
            attestation: build_rip7212_p256_attestation_input(
                Rip7212P256AttestationInputOverrides::default(),
            ),
        },
        BaseAbiFunctionKind::ResolveAdapterBinding => BaseAbiEncodePayload::ResolveAdapterBinding {
            adapter_registry: principal(),
            deployment_id: deployment_id(),
        },
        BaseAbiFunctionKind::ReadParameterSetStatus => {
            BaseAbiEncodePayload::ReadParameterSetStatus {
                parameter_set_digest: param_digest(),
            }
        }
    }
}
