//! Reusable `test-support` owned-object `<Type>Overrides` and `build_<type>` builders for [`ClaimAuthorityReceiptOutput`], [`ClaimHandoverAcceptanceOutput`], [`ClaimEscrowOutput`], and [`AddedSidecarOutput`] in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, FencingToken, OutputSlotCustodyMode,
    SettlementOutcomeRecordVersion, build_fencing_token,
};
use protocol_products::capsule_and_key_forms::SidecarEntryFormDescriptor;
use protocol_products::credential_forms::{
    IssuanceSecretFormDescriptor, ParameterSetFormDescriptor,
};
use protocol_products::delivery_statements::{
    DeliveryProofConstructorParamsOverrides, DeliveryProofFormDescriptor, DeliveryProofProduct,
    DeliveryStatementConstructorParamsOverrides, DeliveryStatementFormDescriptor,
    DeliveryStatementProduct, build_delivery_proof_product, build_delivery_statement_product,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, DeploymentId, ParameterSetDigest, PrincipalId,
    PrincipalIdConstructorParamsOverrides, build_compatibility_suite_id, build_deployment_id,
    build_parameter_set_digest, build_principal_id,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProduct, EnvelopeProductConstructorParamsOverrides,
    EnvelopeProductFormDescriptor, build_envelope_product,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, VoucherNonce, build_voucher_nonce,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleRootForm, MerkleRootProduct,
    MerkleRootProductConstructorParamsOverrides, build_merkle_root_product,
};
use protocol_products::swarm_locators::{
    SwarmCodecKind, SwarmLocatorForm, SwarmLocatorProduct,
    SwarmLocatorProductConstructorParamsOverrides, build_swarm_locator_product,
};

use crate::declaration::{
    IssuanceHandoverPolicy, MIN_LIVE_PARAMETER_SETS_AT_CLAIM, SidecarMutationPolicy,
};

use super::interface::{
    AddedSidecarOutput, AddedSidecarOutputConstructorParams, ClaimAuthorityReceiptOutput,
    ClaimAuthorityReceiptOutputConstructorParams, ClaimEscrowOutput, ClaimHandoverAcceptanceOutput,
    ClaimHandoverAcceptanceOutputConstructorParams,
};

const DEFAULT_SETTLED_AT_UNIX_MILLIS: u64 = 1_900_000_000_000;
const DEFAULT_VERIFIER_KEY_ID_BYTE: u8 = 0x11;

/// Optional field overrides for [`build_claim_authority_receipt_output_constructor_params`] and [`build_claim_authority_receipt_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClaimAuthorityReceiptOutputConstructorParamsOverrides {
    /// Optional replacement [`ClaimVoucherFormDescriptor`].
    pub voucher_form: Option<ClaimVoucherFormDescriptor>,
    /// Optional replacement spent [`VoucherNonce`].
    pub spent_voucher_nonce: Option<VoucherNonce>,
    /// Optional replacement `64`-byte `verifier_key_id`.
    pub verifier_key_id: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement claimant [`PrincipalId`].
    pub claimant_principal: Option<PrincipalId>,
    /// Optional replacement claimant [`ParameterSetFormDescriptor`].
    pub claimant_parameter_set_form: Option<ParameterSetFormDescriptor>,
    /// Optional replacement claimant [`ParameterSetDigest`].
    pub claimant_parameter_set_digest: Option<ParameterSetDigest>,
    /// Optional replacement [`CompatibilitySuiteId`].
    pub compatibility_suite_id: Option<CompatibilitySuiteId>,
    /// Optional replacement claimed [`DeploymentId`] list.
    pub claimed_deployment_ids: Option<Vec<DeploymentId>>,
    /// Optional replacement `ClaimSet` [`MerkleRootProduct`].
    pub claim_set_root: Option<MerkleRootProduct>,
    /// Optional replacement `live_parameter_set_count`.
    pub live_parameter_set_count: Option<u16>,
    /// Optional replacement [`ExecutionIdempotencyScopeKind`].
    pub execution_scope: Option<ExecutionIdempotencyScopeKind>,
    /// Optional replacement [`OutputSlotCustodyMode`].
    pub custody_mode: Option<OutputSlotCustodyMode>,
    /// Optional replacement [`SettlementOutcomeRecordVersion`].
    pub outcome_record_version: Option<SettlementOutcomeRecordVersion>,
    /// Optional replacement [`FencingToken`].
    pub fencing_token: Option<FencingToken>,
    /// Optional replacement `settled_at_unix_millis`.
    pub settled_at_unix_millis: Option<u64>,
}

/// Builds valid [`ClaimAuthorityReceiptOutputConstructorParams`], aligning unspecified `claimant_principal` with `voucher_form.principal_form()`.
#[must_use]
pub fn build_claim_authority_receipt_output_constructor_params(
    overrides: ClaimAuthorityReceiptOutputConstructorParamsOverrides,
) -> ClaimAuthorityReceiptOutputConstructorParams {
    let voucher_form = overrides
        .voucher_form
        .unwrap_or(ClaimVoucherFormDescriptor::PqPureMlDsa87);
    let claimant_principal = overrides.claimant_principal.unwrap_or_else(|| {
        build_principal_id(PrincipalIdConstructorParamsOverrides {
            form_descriptor: Some(voucher_form.principal_form()),
            view: None,
        })
    });
    ClaimAuthorityReceiptOutputConstructorParams {
        voucher_form,
        spent_voucher_nonce: overrides
            .spent_voucher_nonce
            .unwrap_or_else(|| build_voucher_nonce(Default::default())),
        verifier_key_id: overrides
            .verifier_key_id
            .unwrap_or([DEFAULT_VERIFIER_KEY_ID_BYTE; BYTES64_IDENTIFIER_BYTES]),
        claimant_principal,
        claimant_parameter_set_form: overrides
            .claimant_parameter_set_form
            .unwrap_or(ParameterSetFormDescriptor::C12MpCat5Asset),
        claimant_parameter_set_digest: overrides
            .claimant_parameter_set_digest
            .unwrap_or_else(|| build_parameter_set_digest(Default::default())),
        compatibility_suite_id: overrides
            .compatibility_suite_id
            .unwrap_or_else(|| build_compatibility_suite_id(Default::default())),
        claimed_deployment_ids: overrides
            .claimed_deployment_ids
            .unwrap_or_else(|| vec![build_deployment_id(Default::default())]),
        claim_set_root: overrides.claim_set_root.unwrap_or_else(|| {
            build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
                form: Some(MerkleRootForm::ClaimSet {
                    codec_kind: MerkleCodecKind::EvmAbi,
                }),
                view: None,
            })
        }),
        live_parameter_set_count: overrides
            .live_parameter_set_count
            .unwrap_or(MIN_LIVE_PARAMETER_SETS_AT_CLAIM),
        execution_scope: overrides
            .execution_scope
            .unwrap_or(ExecutionIdempotencyScopeKind::StageExecution),
        custody_mode: overrides
            .custody_mode
            .unwrap_or(OutputSlotCustodyMode::PublicMultiUse),
        outcome_record_version: overrides
            .outcome_record_version
            .unwrap_or(SettlementOutcomeRecordVersion::V1),
        fencing_token: overrides
            .fencing_token
            .unwrap_or_else(|| build_fencing_token(Default::default())),
        settled_at_unix_millis: overrides
            .settled_at_unix_millis
            .unwrap_or(DEFAULT_SETTLED_AT_UNIX_MILLIS),
    }
}

/// Builds a real validated [`ClaimAuthorityReceiptOutput`] via [`ClaimAuthorityReceiptOutput::try_new`].
#[must_use]
pub fn build_claim_authority_receipt_output(
    overrides: ClaimAuthorityReceiptOutputConstructorParamsOverrides,
) -> ClaimAuthorityReceiptOutput {
    ClaimAuthorityReceiptOutput::try_new(
        build_claim_authority_receipt_output_constructor_params(overrides),
    )
    .expect("built ClaimAuthorityReceiptOutputConstructorParams satisfy ClaimAuthorityReceiptOutput::try_new")
}

/// Optional field overrides for [`build_claim_handover_acceptance_output_constructor_params`] and [`build_claim_handover_acceptance_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClaimHandoverAcceptanceOutputConstructorParamsOverrides {
    /// Optional replacement [`IssuanceSecretFormDescriptor`].
    pub issuance_secret_form: Option<IssuanceSecretFormDescriptor>,
    /// Optional replacement [`IssuanceHandoverPolicy`].
    pub handover_policy: Option<IssuanceHandoverPolicy>,
    /// Optional replacement [`EnvelopeAlgebraIdentifier`].
    pub envelope_algebra: Option<EnvelopeAlgebraIdentifier>,
    /// Optional replacement [`OutputSlotCustodyMode`].
    pub custody_mode: Option<OutputSlotCustodyMode>,
    /// Optional replacement [`ParameterSetDigest`].
    pub parameter_set_digest: Option<ParameterSetDigest>,
    /// Optional replacement [`EnvelopeProduct`].
    pub encrypted_handover_envelope: Option<EnvelopeProduct>,
    /// Optional replacement [`DeliveryStatementProduct`].
    pub verified_compatibility_statement: Option<DeliveryStatementProduct>,
    /// Optional replacement [`DeliveryProofProduct`].
    pub verified_compatibility_proof: Option<DeliveryProofProduct>,
}

/// Builds valid [`ClaimHandoverAcceptanceOutputConstructorParams`].
#[must_use]
pub fn build_claim_handover_acceptance_output_constructor_params(
    overrides: ClaimHandoverAcceptanceOutputConstructorParamsOverrides,
) -> ClaimHandoverAcceptanceOutputConstructorParams {
    ClaimHandoverAcceptanceOutputConstructorParams {
        issuance_secret_form: overrides
            .issuance_secret_form
            .unwrap_or(IssuanceSecretFormDescriptor::C12MpCat5Asset),
        handover_policy: overrides
            .handover_policy
            .unwrap_or(IssuanceHandoverPolicy::EncryptedWithCompatibilityProof),
        envelope_algebra: overrides
            .envelope_algebra
            .unwrap_or(EnvelopeAlgebraIdentifier::ModuleLweCat5),
        custody_mode: overrides
            .custody_mode
            .unwrap_or(OutputSlotCustodyMode::EncryptedSingleUseClaimOnce),
        parameter_set_digest: overrides
            .parameter_set_digest
            .unwrap_or_else(|| build_parameter_set_digest(Default::default())),
        encrypted_handover_envelope: overrides.encrypted_handover_envelope.unwrap_or_else(|| {
            build_envelope_product(EnvelopeProductConstructorParamsOverrides {
                form_descriptor: Some(EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe),
                view: None,
            })
        }),
        verified_compatibility_statement: overrides
            .verified_compatibility_statement
            .unwrap_or_else(|| {
                build_delivery_statement_product(DeliveryStatementConstructorParamsOverrides {
                    form_descriptor: Some(
                        DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
                    ),
                    view: None,
                })
            }),
        verified_compatibility_proof: overrides.verified_compatibility_proof.unwrap_or_else(|| {
            build_delivery_proof_product(DeliveryProofConstructorParamsOverrides {
                form_descriptor: Some(DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB),
                view: None,
            })
        }),
    }
}

/// Builds a real validated move-only [`ClaimHandoverAcceptanceOutput`] via [`ClaimHandoverAcceptanceOutput::try_new`].
#[must_use]
pub fn build_claim_handover_acceptance_output(
    overrides: ClaimHandoverAcceptanceOutputConstructorParamsOverrides,
) -> ClaimHandoverAcceptanceOutput {
    ClaimHandoverAcceptanceOutput::try_new(
        build_claim_handover_acceptance_output_constructor_params(overrides),
    )
    .expect("built ClaimHandoverAcceptanceOutputConstructorParams satisfy ClaimHandoverAcceptanceOutput::try_new")
}

/// Optional field overrides for [`build_claim_escrow_output`].
#[derive(Default)]
pub struct ClaimEscrowOutputOverrides {
    /// Optional replacement [`ClaimAuthorityReceiptOutput`].
    pub authority_receipt: Option<ClaimAuthorityReceiptOutput>,
    /// Optional replacement `Option<ClaimHandoverAcceptanceOutput>`.
    pub handover_acceptance: Option<Option<ClaimHandoverAcceptanceOutput>>,
}

/// Builds a valid move-only [`ClaimEscrowOutput`].
#[must_use]
pub fn build_claim_escrow_output(overrides: ClaimEscrowOutputOverrides) -> ClaimEscrowOutput {
    ClaimEscrowOutput {
        authority_receipt: overrides
            .authority_receipt
            .unwrap_or_else(|| build_claim_authority_receipt_output(Default::default())),
        handover_acceptance: overrides.handover_acceptance.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_added_sidecar_output_constructor_params`] and [`build_added_sidecar_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AddedSidecarOutputConstructorParamsOverrides {
    /// Optional replacement [`DeploymentId`].
    pub deployment_id: Option<DeploymentId>,
    /// Optional replacement [`ParameterSetDigest`].
    pub parameter_set_digest: Option<ParameterSetDigest>,
    /// Optional replacement [`SidecarEntryFormDescriptor`].
    pub sidecar_entry_form: Option<SidecarEntryFormDescriptor>,
    /// Optional replacement `Sidecar` [`MerkleRootProduct`].
    pub sidecar_root: Option<MerkleRootProduct>,
    /// Optional replacement `DeploymentSidecar` [`SwarmLocatorProduct`] list.
    pub sidecar_locators: Option<Vec<SwarmLocatorProduct>>,
    /// Optional replacement `Ciphertext` [`MerkleRootProduct`].
    pub unchanged_ciphertext_root: Option<MerkleRootProduct>,
    /// Optional replacement [`SidecarMutationPolicy`].
    pub mutation_policy: Option<SidecarMutationPolicy>,
    /// Optional replacement [`FencingToken`].
    pub fencing_token: Option<FencingToken>,
    /// Optional replacement `settled_at_unix_millis`.
    pub settled_at_unix_millis: Option<u64>,
}

/// Builds valid [`AddedSidecarOutputConstructorParams`].
#[must_use]
pub fn build_added_sidecar_output_constructor_params(
    overrides: AddedSidecarOutputConstructorParamsOverrides,
) -> AddedSidecarOutputConstructorParams {
    AddedSidecarOutputConstructorParams {
        deployment_id: overrides
            .deployment_id
            .unwrap_or_else(|| build_deployment_id(Default::default())),
        parameter_set_digest: overrides
            .parameter_set_digest
            .unwrap_or_else(|| build_parameter_set_digest(Default::default())),
        sidecar_entry_form: overrides
            .sidecar_entry_form
            .unwrap_or(SidecarEntryFormDescriptor::C12MpCat5AssetKmac256),
        sidecar_root: overrides.sidecar_root.unwrap_or_else(|| {
            build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
                form: Some(MerkleRootForm::Sidecar {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: MerkleCodecKind::EvmAbi,
                }),
                view: None,
            })
        }),
        sidecar_locators: overrides.sidecar_locators.unwrap_or_else(|| {
            vec![build_swarm_locator_product(
                SwarmLocatorProductConstructorParamsOverrides {
                    form: Some(SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: SwarmCodecKind::EvmAbi,
                    }),
                    view: None,
                },
            )]
        }),
        unchanged_ciphertext_root: overrides.unchanged_ciphertext_root.unwrap_or_else(|| {
            build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
                form: Some(MerkleRootForm::Ciphertext {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: MerkleCodecKind::EvmAbi,
                }),
                view: None,
            })
        }),
        mutation_policy: overrides
            .mutation_policy
            .unwrap_or(SidecarMutationPolicy::AppendForNewlyLiveSet),
        fencing_token: overrides
            .fencing_token
            .unwrap_or_else(|| build_fencing_token(Default::default())),
        settled_at_unix_millis: overrides
            .settled_at_unix_millis
            .unwrap_or(DEFAULT_SETTLED_AT_UNIX_MILLIS),
    }
}

/// Builds a real validated [`AddedSidecarOutput`] via [`AddedSidecarOutput::try_new`].
#[must_use]
pub fn build_added_sidecar_output(
    overrides: AddedSidecarOutputConstructorParamsOverrides,
) -> AddedSidecarOutput {
    AddedSidecarOutput::try_new(build_added_sidecar_output_constructor_params(overrides))
        .expect("built AddedSidecarOutputConstructorParams satisfy AddedSidecarOutput::try_new")
}
