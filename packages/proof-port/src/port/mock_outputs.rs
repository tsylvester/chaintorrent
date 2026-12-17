//! Reusable `test-support` owned-object `Overrides` structs and `build_*` builders for [`super`] verified-binding and operation-output types.

use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitReceipt, SingleUseCommitReceiptOverrides,
    build_single_use_commit_receipt,
};
use protocol_products::credential_forms::{CredentialForm, IdentityScope};
use protocol_products::delivery_statements::{
    DeliveryProofConstructorParamsOverrides, DeliveryProofFormDescriptor, DeliveryProofProduct,
    DeliveryProofView, DeliveryPurpose, DeliveryStatementFormDescriptor, DeliveryStatementVersion,
    Lnp22VeProofViewOverrides, VerifierForm, build_delivery_proof_product,
    build_lnp22_ve_proof_view,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParamsOverrides,
    EntitlementId, EntitlementIdConstructorParamsOverrides, EntitlementIdFormDescriptor,
    EntitlementIdView, IntervalIndex, IntervalIndexConstructorParamsOverrides,
    IntervalIndexFormDescriptor, ParameterSetDigest, ParameterSetDigestConstructorParamsOverrides,
    PrincipalId, PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    ProtocolBytes64EntitlementViewOverrides, ProtocolBytes64PrincipalViewOverrides,
    build_compatibility_suite_id, build_entitlement_id, build_interval_index,
    build_parameter_set_digest, build_principal_id, build_protocol_bytes64_entitlement_view,
    build_protocol_bytes64_principal_view,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProduct, EnvelopeProductConstructorParamsOverrides, EnvelopeProductFormDescriptor,
    EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProduct,
    EnvelopePublicKeyProductConstructorParamsOverrides, EnvelopeSecretKeyFormDescriptor,
    build_envelope_product, build_envelope_public_key_product,
};
use protocol_products::key_commitment::{
    PqKeyCommitment, PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor,
    build_pq_key_commitment,
};
use protocol_products::merkle_commitment::{
    MerkleRoot, MerkleRootConstructorParamsOverrides, build_merkle_root,
};

use super::interface::{
    ProveMintOutput, ProveTransferOutput, VerifiedDeliveryBinding, VerifyDeliveryOutput,
};
use super::mock::{
    DEFAULT_MINT_WITNESS_SINGLE_USE_DESCRIPTOR, DEFAULT_TRANSFER_WITNESS_SINGLE_USE_DESCRIPTOR,
    DEFAULT_WRAP_COINS_SINGLE_USE_DESCRIPTOR,
};

const DEFAULT_BINDING_CHAIN_ID: u64 = 8_453;
const DEFAULT_BINDING_EXPIRY_UNIX_SECONDS: u64 = 1_900_000_000;
const DEFAULT_CONTRACT_PRINCIPAL_BYTE: u8 = 0x31;
const DEFAULT_AUTHOR_PRINCIPAL_BYTE: u8 = 0x32;
const DEFAULT_RECIPIENT_PRINCIPAL_BYTE: u8 = 0x33;
const DEFAULT_ENTITLEMENT_BYTE: u8 = 0x41;

fn build_protocol_principal_with_byte(byte: u8) -> PrincipalId {
    build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: Some(PrincipalIdView::ProtocolBytes64(
            build_protocol_bytes64_principal_view(ProtocolBytes64PrincipalViewOverrides {
                bytes: Some([byte; BYTES64_IDENTIFIER_BYTES]),
            }),
        )),
    })
}

fn build_protocol_entitlement_with_byte(byte: u8) -> EntitlementId {
    build_entitlement_id(EntitlementIdConstructorParamsOverrides {
        form_descriptor: Some(EntitlementIdFormDescriptor::ProtocolBytes64),
        view: Some(EntitlementIdView::ProtocolBytes64(
            build_protocol_bytes64_entitlement_view(ProtocolBytes64EntitlementViewOverrides {
                bytes: Some([byte; BYTES64_IDENTIFIER_BYTES]),
            }),
        )),
    })
}

/// Optional field overrides for [`build_verified_delivery_binding`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifiedDeliveryBindingOverrides {
    /// Optional replacement [`DeliveryPurpose`].
    pub purpose: Option<DeliveryPurpose>,
    /// Optional replacement [`DeliveryStatementVersion`].
    pub statement_version: Option<DeliveryStatementVersion>,
    /// Optional replacement [`VerifierForm`].
    pub verifier_form: Option<VerifierForm>,
    /// Optional replacement [`CredentialForm`].
    pub credential_form: Option<CredentialForm>,
    /// Optional replacement [`IdentityScope`].
    pub identity_scope: Option<IdentityScope>,
    /// Optional replacement [`CompatibilitySuiteId`].
    pub suite_id: Option<CompatibilitySuiteId>,
    /// Optional replacement `chain_id`.
    pub chain_id: Option<u64>,
    /// Optional replacement entitlement contract [`PrincipalId`].
    pub entitlement_contract: Option<PrincipalId>,
    /// Optional replacement [`MerkleRoot`].
    pub asset_root: Option<MerkleRoot>,
    /// Optional replacement [`ParameterSetDigest`].
    pub parameter_set_digest: Option<ParameterSetDigest>,
    /// Optional replacement source [`EntitlementId`].
    pub source_entitlement: Option<EntitlementId>,
    /// Optional replacement target [`EntitlementId`].
    pub target_entitlement: Option<EntitlementId>,
    /// Optional replacement prior [`IntervalIndex`].
    pub old_interval: Option<IntervalIndex>,
    /// Optional replacement new [`IntervalIndex`].
    pub new_interval: Option<IntervalIndex>,
    /// Optional replacement author [`PrincipalId`].
    pub author_principal: Option<PrincipalId>,
    /// Optional replacement recipient [`PrincipalId`].
    pub recipient_principal: Option<PrincipalId>,
    /// Optional replacement initial `ML-DSA-87` recipient [`PqKeyCommitment`].
    pub recipient_pq_key_commitment: Option<PqKeyCommitment>,
    /// Optional replacement `expiry_unix_seconds`.
    pub expiry_unix_seconds: Option<u64>,
    /// Optional replacement recipient [`EnvelopePublicKeyProduct`].
    pub recipient_envelope_public_key: Option<EnvelopePublicKeyProduct>,
    /// Optional replacement new [`EnvelopeProduct`].
    pub new_envelope: Option<EnvelopeProduct>,
    /// Optional replacement `author_envelope_public_key` (`Some(None)` overrides to `None`).
    pub author_envelope_public_key: Option<Option<EnvelopePublicKeyProduct>>,
    /// Optional replacement `previous_envelope_digest` (`Some(None)` overrides to `None`).
    pub previous_envelope_digest: Option<Option<[u8; BYTES64_IDENTIFIER_BYTES]>>,
    /// Optional replacement `previous_envelope` (`Some(None)` overrides to `None`).
    pub previous_envelope: Option<Option<EnvelopeProduct>>,
    /// Optional replacement `shared_t3_context_digest` (`Some(None)` overrides to `None`).
    pub shared_t3_context_digest: Option<Option<[u8; BYTES64_IDENTIFIER_BYTES]>>,
}

/// Builds a valid [`VerifiedDeliveryBinding`] defaulting to an unchained `Lnp22VeCat5RegimeB` `Mint` binding on `ChainPq`.
#[must_use]
pub fn build_verified_delivery_binding(
    overrides: VerifiedDeliveryBindingOverrides,
) -> VerifiedDeliveryBinding {
    let source_entitlement = overrides
        .source_entitlement
        .unwrap_or_else(|| build_protocol_entitlement_with_byte(DEFAULT_ENTITLEMENT_BYTE));
    let target_entitlement = overrides
        .target_entitlement
        .unwrap_or_else(|| source_entitlement.clone());
    VerifiedDeliveryBinding {
        purpose: overrides.purpose.unwrap_or(DeliveryPurpose::Mint),
        statement_version: overrides
            .statement_version
            .unwrap_or(DeliveryStatementVersion::UnchainedLnp22),
        verifier_form: overrides
            .verifier_form
            .unwrap_or(VerifierForm::Lnp22VeCat5RegimeB),
        credential_form: overrides
            .credential_form
            .unwrap_or(CredentialForm::C12MpCat5Asset),
        identity_scope: overrides.identity_scope.unwrap_or(IdentityScope::Asset),
        suite_id: overrides.suite_id.unwrap_or_else(|| {
            build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides::default())
        }),
        chain_id: overrides.chain_id.unwrap_or(DEFAULT_BINDING_CHAIN_ID),
        entitlement_contract: overrides
            .entitlement_contract
            .unwrap_or_else(|| build_protocol_principal_with_byte(DEFAULT_CONTRACT_PRINCIPAL_BYTE)),
        asset_root: overrides
            .asset_root
            .unwrap_or_else(|| build_merkle_root(MerkleRootConstructorParamsOverrides::default())),
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        source_entitlement,
        target_entitlement,
        old_interval: overrides.old_interval.unwrap_or_else(|| {
            build_interval_index(IntervalIndexConstructorParamsOverrides {
                form_descriptor: Some(IntervalIndexFormDescriptor::GenesisZero),
                view: None,
            })
        }),
        new_interval: overrides.new_interval.unwrap_or_else(|| {
            build_interval_index(IntervalIndexConstructorParamsOverrides {
                form_descriptor: Some(IntervalIndexFormDescriptor::GenesisZero),
                view: None,
            })
        }),
        author_principal: overrides
            .author_principal
            .unwrap_or_else(|| build_protocol_principal_with_byte(DEFAULT_AUTHOR_PRINCIPAL_BYTE)),
        recipient_principal: overrides.recipient_principal.unwrap_or_else(|| {
            build_protocol_principal_with_byte(DEFAULT_RECIPIENT_PRINCIPAL_BYTE)
        }),
        recipient_pq_key_commitment: overrides.recipient_pq_key_commitment.unwrap_or_else(|| {
            build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
                form_descriptor: Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
                view: None,
            })
        }),
        expiry_unix_seconds: overrides
            .expiry_unix_seconds
            .unwrap_or(DEFAULT_BINDING_EXPIRY_UNIX_SECONDS),
        recipient_envelope_public_key: overrides.recipient_envelope_public_key.unwrap_or_else(
            || {
                build_envelope_public_key_product(
                    EnvelopePublicKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(
                            EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                        ),
                        view: None,
                    },
                )
            },
        ),
        new_envelope: overrides.new_envelope.unwrap_or_else(|| {
            build_envelope_product(EnvelopeProductConstructorParamsOverrides {
                form_descriptor: Some(EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe),
                view: None,
            })
        }),
        author_envelope_public_key: overrides.author_envelope_public_key.unwrap_or(None),
        previous_envelope_digest: overrides.previous_envelope_digest.unwrap_or(None),
        previous_envelope: overrides.previous_envelope.unwrap_or(None),
        shared_t3_context_digest: overrides.shared_t3_context_digest.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_prove_mint_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ProveMintOutputOverrides {
    /// Optional replacement [`DeliveryProofProduct`].
    pub proof: Option<DeliveryProofProduct>,
    /// Optional replacement [`DeliveryStatementFormDescriptor`].
    pub statement_form: Option<DeliveryStatementFormDescriptor>,
    /// Optional replacement [`CredentialForm`].
    pub credential_form: Option<CredentialForm>,
    /// Optional replacement witness [`SingleUseCommitReceipt`].
    pub witness_commit_receipt: Option<SingleUseCommitReceipt>,
    /// Optional replacement wrap-coins [`SingleUseCommitReceipt`].
    pub wrap_coins_commit_receipt: Option<SingleUseCommitReceipt>,
}

/// Builds a valid [`ProveMintOutput`] defaulting to an `Lnp22VeCat5RegimeB` `Mint` proof with `OutputEmission` consumption receipts.
#[must_use]
pub fn build_prove_mint_output(overrides: ProveMintOutputOverrides) -> ProveMintOutput {
    ProveMintOutput {
        proof: overrides.proof.unwrap_or_else(|| {
            build_delivery_proof_product(DeliveryProofConstructorParamsOverrides {
                form_descriptor: Some(DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB),
                view: None,
            })
        }),
        statement_form: overrides
            .statement_form
            .unwrap_or(DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset),
        credential_form: overrides
            .credential_form
            .unwrap_or(CredentialForm::C12MpCat5Asset),
        witness_commit_receipt: overrides.witness_commit_receipt.unwrap_or_else(|| {
            build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
                form_descriptor: Some(DEFAULT_MINT_WITNESS_SINGLE_USE_DESCRIPTOR),
                commit_mode: Some(SingleUseCommitMode::OutputEmission),
            })
        }),
        wrap_coins_commit_receipt: overrides.wrap_coins_commit_receipt.unwrap_or_else(|| {
            build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
                form_descriptor: Some(DEFAULT_WRAP_COINS_SINGLE_USE_DESCRIPTOR),
                commit_mode: Some(SingleUseCommitMode::OutputEmission),
            })
        }),
    }
}

/// Optional field overrides for [`build_prove_transfer_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ProveTransferOutputOverrides {
    /// Optional replacement [`DeliveryProofProduct`].
    pub proof: Option<DeliveryProofProduct>,
    /// Optional replacement [`DeliveryStatementFormDescriptor`].
    pub statement_form: Option<DeliveryStatementFormDescriptor>,
    /// Optional replacement [`CredentialForm`].
    pub credential_form: Option<CredentialForm>,
    /// Optional replacement witness [`SingleUseCommitReceipt`].
    pub witness_commit_receipt: Option<SingleUseCommitReceipt>,
    /// Optional replacement wrap-coins [`SingleUseCommitReceipt`].
    pub wrap_coins_commit_receipt: Option<SingleUseCommitReceipt>,
    /// Optional replacement `used_author_envelope_secret_key` (`Some(None)` overrides to `None`).
    pub used_author_envelope_secret_key: Option<Option<EnvelopeSecretKeyFormDescriptor>>,
}

/// Builds a valid [`ProveTransferOutput`] defaulting to an unchained `Lnp22VeCat5RegimeB` `Resale` proof with `OutputEmission` consumption receipts.
#[must_use]
pub fn build_prove_transfer_output(overrides: ProveTransferOutputOverrides) -> ProveTransferOutput {
    ProveTransferOutput {
        proof: overrides.proof.unwrap_or_else(|| {
            let resale_view = DeliveryProofView::Lnp22VeCat5RegimeB(build_lnp22_ve_proof_view(
                Lnp22VeProofViewOverrides {
                    verifier_form: Some(VerifierForm::Lnp22VeCat5RegimeB),
                    purpose: Some(DeliveryPurpose::Resale),
                    ..Lnp22VeProofViewOverrides::default()
                },
            ));
            build_delivery_proof_product(DeliveryProofConstructorParamsOverrides {
                form_descriptor: Some(DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB),
                view: Some(resale_view),
            })
        }),
        statement_form: overrides
            .statement_form
            .unwrap_or(DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset),
        credential_form: overrides
            .credential_form
            .unwrap_or(CredentialForm::C12MpCat5Asset),
        witness_commit_receipt: overrides.witness_commit_receipt.unwrap_or_else(|| {
            build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
                form_descriptor: Some(DEFAULT_TRANSFER_WITNESS_SINGLE_USE_DESCRIPTOR),
                commit_mode: Some(SingleUseCommitMode::OutputEmission),
            })
        }),
        wrap_coins_commit_receipt: overrides.wrap_coins_commit_receipt.unwrap_or_else(|| {
            build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
                form_descriptor: Some(DEFAULT_WRAP_COINS_SINGLE_USE_DESCRIPTOR),
                commit_mode: Some(SingleUseCommitMode::OutputEmission),
            })
        }),
        used_author_envelope_secret_key: overrides.used_author_envelope_secret_key.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_verify_delivery_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifyDeliveryOutputOverrides {
    /// Optional replacement [`DeliveryStatementFormDescriptor`].
    pub statement_form: Option<DeliveryStatementFormDescriptor>,
    /// Optional replacement [`DeliveryProofFormDescriptor`].
    pub proof_form: Option<DeliveryProofFormDescriptor>,
    /// Optional replacement boxed [`VerifiedDeliveryBinding`].
    pub binding: Option<Box<VerifiedDeliveryBinding>>,
}

/// Builds a valid [`VerifyDeliveryOutput`] defaulting to an unchained `Lnp22VeCat5RegimeB` `Mint` verification output.
#[must_use]
pub fn build_verify_delivery_output(
    overrides: VerifyDeliveryOutputOverrides,
) -> VerifyDeliveryOutput {
    let statement_form = overrides
        .statement_form
        .unwrap_or(DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset);
    let proof_form = overrides
        .proof_form
        .unwrap_or_else(|| statement_form.expected_proof_form());
    let binding = overrides.binding.unwrap_or_else(|| {
        Box::new(build_verified_delivery_binding(
            VerifiedDeliveryBindingOverrides {
                statement_version: Some(statement_form.statement_version()),
                verifier_form: Some(statement_form.verifier_form()),
                credential_form: Some(statement_form.credential_form()),
                identity_scope: Some(statement_form.identity_scope()),
                ..VerifiedDeliveryBindingOverrides::default()
            },
        ))
    });
    VerifyDeliveryOutput {
        statement_form,
        proof_form,
        binding,
    }
}
