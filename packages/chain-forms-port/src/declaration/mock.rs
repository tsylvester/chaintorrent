//! Reusable `test-support` `Option`-override builders for [`super`] statement-transcript and intent-transcript views, constructor/receipt parameter structs, and boundary product wrappers.

#![allow(clippy::expect_used)]

use super::interface::{
    ChainDeliveryTranscriptFormDescriptor, ChainFormsIdentifier, ChainPopTranscriptFormDescriptor,
    ChainStatementTranscriptFormDescriptor, EVM_TRANSCRIPT_DIGEST_BYTES, EVM_WORD_BYTES,
    PQ_QRVM_WORD_BYTES, PQ_TRANSCRIPT_DIGEST_BYTES,
};
use super::interface_products::{
    ChainStatementTranscriptConstructorParams, ChainStatementTranscriptProduct,
    ChainStatementTranscriptReceiptParams, ChainStatementTranscriptView,
    DeliveryTranscriptMetadataView, EvmConjunctiveDeliveryTranscriptView,
    EvmStandardDeliveryTranscriptView, PqConjunctiveDeliveryTranscriptView,
    PqUnchainedDeliveryTranscriptView,
};
use super::mock_intent::{
    EvmRecipientPopTranscriptViewOverrides, PqRecipientPopTranscriptViewOverrides,
    build_evm_recipient_pop_transcript_view, build_pq_recipient_pop_transcript_view,
};
use protocol_products::credential_forms::{CredentialForm, IdentityScope};
use protocol_products::delivery_statements::{
    DeliveryPurpose, DeliveryStatementFormDescriptor, VerifierForm,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParamsOverrides,
    EVM_PRINCIPAL_ID_BYTES, EVM_UINT256_ENTITLEMENT_ID_BYTES, EntitlementId,
    EntitlementIdConstructorParamsOverrides, EntitlementIdFormDescriptor, EntitlementIdView,
    EvmBytes20PrincipalViewOverrides, EvmUint256EntitlementViewOverrides, IntervalIndex,
    IntervalIndexConstructorParamsOverrides, IntervalIndexFormDescriptor, ParameterSetDigest,
    ParameterSetDigestConstructorParamsOverrides, PrincipalId,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    ProtocolBytes64EntitlementViewOverrides, ProtocolBytes64PrincipalViewOverrides,
    build_compatibility_suite_id, build_entitlement_id, build_evm_bytes20_principal_view,
    build_evm_uint256_entitlement_view, build_interval_index, build_parameter_set_digest,
    build_principal_id, build_protocol_bytes64_entitlement_view,
    build_protocol_bytes64_principal_view,
};
use protocol_products::key_commitment::{
    PqKeyCommitment, PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor,
    build_pq_key_commitment,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRoot, MerkleRootConstructorParamsOverrides, build_merkle_root,
};

pub(super) const DEFAULT_EVM_CHAIN_ID: u64 = 8_453;
pub(super) const DEFAULT_PQ_CHAIN_ID: u64 = 512_001;
pub(super) const DEFAULT_EXPIRY_UNIX_SECONDS: u64 = 1_900_000_000;

pub(super) fn default_principal_for_chain(
    chain_forms: ChainFormsIdentifier,
    fill_byte: u8,
) -> PrincipalId {
    match chain_forms {
        ChainFormsIdentifier::Evm => build_principal_id(PrincipalIdConstructorParamsOverrides {
            form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
            view: Some(PrincipalIdView::EvmBytes20(
                build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                    bytes: Some([fill_byte; EVM_PRINCIPAL_ID_BYTES]),
                }),
            )),
        }),
        ChainFormsIdentifier::Pq => build_principal_id(PrincipalIdConstructorParamsOverrides {
            form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
            view: Some(PrincipalIdView::ProtocolBytes64(
                build_protocol_bytes64_principal_view(ProtocolBytes64PrincipalViewOverrides {
                    bytes: Some([fill_byte; BYTES64_IDENTIFIER_BYTES]),
                }),
            )),
        }),
    }
}

pub(super) fn default_entitlement_for_chain(
    chain_forms: ChainFormsIdentifier,
    fill_byte: u8,
) -> EntitlementId {
    match chain_forms {
        ChainFormsIdentifier::Evm => {
            build_entitlement_id(EntitlementIdConstructorParamsOverrides {
                form_descriptor: Some(EntitlementIdFormDescriptor::EvmUint256),
                view: Some(EntitlementIdView::EvmUint256(
                    build_evm_uint256_entitlement_view(EvmUint256EntitlementViewOverrides {
                        bytes: Some([fill_byte; EVM_UINT256_ENTITLEMENT_ID_BYTES]),
                    }),
                )),
            })
        }
        ChainFormsIdentifier::Pq => build_entitlement_id(EntitlementIdConstructorParamsOverrides {
            form_descriptor: Some(EntitlementIdFormDescriptor::ProtocolBytes64),
            view: Some(EntitlementIdView::ProtocolBytes64(
                build_protocol_bytes64_entitlement_view(ProtocolBytes64EntitlementViewOverrides {
                    bytes: Some([fill_byte; BYTES64_IDENTIFIER_BYTES]),
                }),
            )),
        }),
    }
}

pub(super) fn default_metadata_for_delivery_form(
    delivery_form: ChainDeliveryTranscriptFormDescriptor,
) -> DeliveryTranscriptMetadataView {
    let chain_forms = delivery_form.chain_forms_identifier();
    let statement_form = match delivery_form {
        ChainDeliveryTranscriptFormDescriptor::EvmChainedSchnorr => {
            DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint
        }
        ChainDeliveryTranscriptFormDescriptor::EvmUnchainedLnp22
        | ChainDeliveryTranscriptFormDescriptor::PqUnchainedLnp22 => {
            DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset
        }
        ChainDeliveryTranscriptFormDescriptor::EvmAlternativeDConjunctive
        | ChainDeliveryTranscriptFormDescriptor::PqAlternativeDConjunctive => {
            DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBMint
        }
    };
    let chain_id = match chain_forms {
        ChainFormsIdentifier::Evm => DEFAULT_EVM_CHAIN_ID,
        ChainFormsIdentifier::Pq => DEFAULT_PQ_CHAIN_ID,
    };
    let entitlement = default_entitlement_for_chain(chain_forms, 0x61);
    DeliveryTranscriptMetadataView {
        chain_id,
        suite_id: build_compatibility_suite_id(
            CompatibilitySuiteIdConstructorParamsOverrides::default(),
        ),
        statement_form,
        verifier_form: statement_form.verifier_form(),
        credential_form: statement_form.credential_form(),
        identity_scope: statement_form.identity_scope(),
        purpose: DeliveryPurpose::Mint,
        entitlement_contract: default_principal_for_chain(chain_forms, 0x41),
        asset_root_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        asset_root: build_merkle_root(MerkleRootConstructorParamsOverrides {
            scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
            bytes: None,
        }),
        parameter_set_digest: build_parameter_set_digest(
            ParameterSetDigestConstructorParamsOverrides::default(),
        ),
        source_entitlement: entitlement.clone(),
        target_entitlement: entitlement,
        old_interval: build_interval_index(IntervalIndexConstructorParamsOverrides {
            form_descriptor: Some(IntervalIndexFormDescriptor::GenesisZero),
            view: None,
        }),
        new_interval: build_interval_index(IntervalIndexConstructorParamsOverrides {
            form_descriptor: Some(IntervalIndexFormDescriptor::GenesisZero),
            view: None,
        }),
        author_principal: default_principal_for_chain(chain_forms, 0x42),
        recipient_principal: default_principal_for_chain(chain_forms, 0x43),
        recipient_pq_key_commitment: build_pq_key_commitment(
            PqKeyCommitmentConstructorParamsOverrides {
                form_descriptor: Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
                view: None,
            },
        ),
        expiry_unix_seconds: DEFAULT_EXPIRY_UNIX_SECONDS,
    }
}

/// Optional field overrides for [`build_delivery_transcript_metadata_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeliveryTranscriptMetadataViewOverrides {
    pub chain_id: Option<u64>,
    pub suite_id: Option<CompatibilitySuiteId>,
    pub statement_form: Option<DeliveryStatementFormDescriptor>,
    pub verifier_form: Option<VerifierForm>,
    pub credential_form: Option<CredentialForm>,
    pub identity_scope: Option<IdentityScope>,
    pub purpose: Option<DeliveryPurpose>,
    pub entitlement_contract: Option<PrincipalId>,
    pub asset_root_scheme: Option<CommitmentSchemeId>,
    pub asset_root: Option<MerkleRoot>,
    pub parameter_set_digest: Option<ParameterSetDigest>,
    pub source_entitlement: Option<EntitlementId>,
    pub target_entitlement: Option<EntitlementId>,
    pub old_interval: Option<IntervalIndex>,
    pub new_interval: Option<IntervalIndex>,
    pub author_principal: Option<PrincipalId>,
    pub recipient_principal: Option<PrincipalId>,
    pub recipient_pq_key_commitment: Option<PqKeyCommitment>,
    pub expiry_unix_seconds: Option<u64>,
}

/// Builds a valid [`DeliveryTranscriptMetadataView`] (`EvmChainedSchnorr` `Mint` defaults unless overridden).
pub fn build_delivery_transcript_metadata_view(
    overrides: DeliveryTranscriptMetadataViewOverrides,
) -> DeliveryTranscriptMetadataView {
    let base = default_metadata_for_delivery_form(
        ChainDeliveryTranscriptFormDescriptor::EvmChainedSchnorr,
    );
    let statement_form = overrides.statement_form.unwrap_or(base.statement_form);
    DeliveryTranscriptMetadataView {
        chain_id: overrides.chain_id.unwrap_or(base.chain_id),
        suite_id: overrides.suite_id.unwrap_or(base.suite_id),
        statement_form,
        verifier_form: overrides
            .verifier_form
            .unwrap_or_else(|| statement_form.verifier_form()),
        credential_form: overrides
            .credential_form
            .unwrap_or_else(|| statement_form.credential_form()),
        identity_scope: overrides
            .identity_scope
            .unwrap_or_else(|| statement_form.identity_scope()),
        purpose: overrides.purpose.unwrap_or(base.purpose),
        entitlement_contract: overrides
            .entitlement_contract
            .unwrap_or(base.entitlement_contract),
        asset_root_scheme: overrides
            .asset_root_scheme
            .unwrap_or(base.asset_root_scheme),
        asset_root: overrides.asset_root.unwrap_or(base.asset_root),
        parameter_set_digest: overrides
            .parameter_set_digest
            .unwrap_or(base.parameter_set_digest),
        source_entitlement: overrides
            .source_entitlement
            .unwrap_or(base.source_entitlement),
        target_entitlement: overrides
            .target_entitlement
            .unwrap_or(base.target_entitlement),
        old_interval: overrides.old_interval.unwrap_or(base.old_interval),
        new_interval: overrides.new_interval.unwrap_or(base.new_interval),
        author_principal: overrides.author_principal.unwrap_or(base.author_principal),
        recipient_principal: overrides
            .recipient_principal
            .unwrap_or(base.recipient_principal),
        recipient_pq_key_commitment: overrides
            .recipient_pq_key_commitment
            .unwrap_or(base.recipient_pq_key_commitment),
        expiry_unix_seconds: overrides
            .expiry_unix_seconds
            .unwrap_or(base.expiry_unix_seconds),
    }
}

/// Optional field overrides for [`build_evm_standard_delivery_transcript_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EvmStandardDeliveryTranscriptViewOverrides {
    pub metadata: Option<DeliveryTranscriptMetadataView>,
    pub transcript_digest: Option<[u8; EVM_TRANSCRIPT_DIGEST_BYTES]>,
    pub canonical_transcript_bytes: Option<Vec<u8>>,
}

/// Builds a valid [`EvmStandardDeliveryTranscriptView`].
pub fn build_evm_standard_delivery_transcript_view(
    overrides: EvmStandardDeliveryTranscriptViewOverrides,
) -> EvmStandardDeliveryTranscriptView {
    EvmStandardDeliveryTranscriptView {
        metadata: overrides.metadata.unwrap_or_else(|| {
            default_metadata_for_delivery_form(
                ChainDeliveryTranscriptFormDescriptor::EvmChainedSchnorr,
            )
        }),
        transcript_digest: overrides
            .transcript_digest
            .unwrap_or([0xA1_u8; EVM_TRANSCRIPT_DIGEST_BYTES]),
        canonical_transcript_bytes: overrides
            .canonical_transcript_bytes
            .unwrap_or_else(|| vec![0xB1_u8; EVM_WORD_BYTES * 2]),
    }
}

/// Optional field overrides for [`build_evm_conjunctive_delivery_transcript_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EvmConjunctiveDeliveryTranscriptViewOverrides {
    pub metadata: Option<DeliveryTranscriptMetadataView>,
    pub shared_t3_context_digest: Option<[u8; PQ_TRANSCRIPT_DIGEST_BYTES]>,
    pub transcript_digest: Option<[u8; EVM_TRANSCRIPT_DIGEST_BYTES]>,
    pub canonical_transcript_bytes: Option<Vec<u8>>,
}

/// Builds a valid [`EvmConjunctiveDeliveryTranscriptView`].
pub fn build_evm_conjunctive_delivery_transcript_view(
    overrides: EvmConjunctiveDeliveryTranscriptViewOverrides,
) -> EvmConjunctiveDeliveryTranscriptView {
    EvmConjunctiveDeliveryTranscriptView {
        metadata: overrides.metadata.unwrap_or_else(|| {
            default_metadata_for_delivery_form(
                ChainDeliveryTranscriptFormDescriptor::EvmAlternativeDConjunctive,
            )
        }),
        shared_t3_context_digest: overrides
            .shared_t3_context_digest
            .unwrap_or([0xC1_u8; PQ_TRANSCRIPT_DIGEST_BYTES]),
        transcript_digest: overrides
            .transcript_digest
            .unwrap_or([0xA2_u8; EVM_TRANSCRIPT_DIGEST_BYTES]),
        canonical_transcript_bytes: overrides
            .canonical_transcript_bytes
            .unwrap_or_else(|| vec![0xB2_u8; EVM_WORD_BYTES * 2]),
    }
}

/// Optional field overrides for [`build_pq_unchained_delivery_transcript_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PqUnchainedDeliveryTranscriptViewOverrides {
    pub metadata: Option<DeliveryTranscriptMetadataView>,
    pub transcript_digest: Option<[u8; PQ_TRANSCRIPT_DIGEST_BYTES]>,
    pub canonical_transcript_bytes: Option<Vec<u8>>,
}

/// Builds a valid [`PqUnchainedDeliveryTranscriptView`].
pub fn build_pq_unchained_delivery_transcript_view(
    overrides: PqUnchainedDeliveryTranscriptViewOverrides,
) -> PqUnchainedDeliveryTranscriptView {
    PqUnchainedDeliveryTranscriptView {
        metadata: overrides.metadata.unwrap_or_else(|| {
            default_metadata_for_delivery_form(
                ChainDeliveryTranscriptFormDescriptor::PqUnchainedLnp22,
            )
        }),
        transcript_digest: overrides
            .transcript_digest
            .unwrap_or([0xA3_u8; PQ_TRANSCRIPT_DIGEST_BYTES]),
        canonical_transcript_bytes: overrides
            .canonical_transcript_bytes
            .unwrap_or_else(|| vec![0xB3_u8; PQ_QRVM_WORD_BYTES]),
    }
}

/// Optional field overrides for [`build_pq_conjunctive_delivery_transcript_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PqConjunctiveDeliveryTranscriptViewOverrides {
    pub metadata: Option<DeliveryTranscriptMetadataView>,
    pub shared_t3_context_digest: Option<[u8; PQ_TRANSCRIPT_DIGEST_BYTES]>,
    pub transcript_digest: Option<[u8; PQ_TRANSCRIPT_DIGEST_BYTES]>,
    pub canonical_transcript_bytes: Option<Vec<u8>>,
}

/// Builds a valid [`PqConjunctiveDeliveryTranscriptView`].
pub fn build_pq_conjunctive_delivery_transcript_view(
    overrides: PqConjunctiveDeliveryTranscriptViewOverrides,
) -> PqConjunctiveDeliveryTranscriptView {
    PqConjunctiveDeliveryTranscriptView {
        metadata: overrides.metadata.unwrap_or_else(|| {
            default_metadata_for_delivery_form(
                ChainDeliveryTranscriptFormDescriptor::PqAlternativeDConjunctive,
            )
        }),
        shared_t3_context_digest: overrides
            .shared_t3_context_digest
            .unwrap_or([0xC2_u8; PQ_TRANSCRIPT_DIGEST_BYTES]),
        transcript_digest: overrides
            .transcript_digest
            .unwrap_or([0xA4_u8; PQ_TRANSCRIPT_DIGEST_BYTES]),
        canonical_transcript_bytes: overrides
            .canonical_transcript_bytes
            .unwrap_or_else(|| vec![0xB4_u8; PQ_QRVM_WORD_BYTES]),
    }
}

fn default_statement_view_for_form(
    form: ChainStatementTranscriptFormDescriptor,
) -> ChainStatementTranscriptView {
    match form {
        ChainStatementTranscriptFormDescriptor::Delivery(
            ChainDeliveryTranscriptFormDescriptor::EvmChainedSchnorr,
        ) => ChainStatementTranscriptView::EvmChainedSchnorr(
            build_evm_standard_delivery_transcript_view(
                EvmStandardDeliveryTranscriptViewOverrides::default(),
            ),
        ),
        ChainStatementTranscriptFormDescriptor::Delivery(
            ChainDeliveryTranscriptFormDescriptor::EvmUnchainedLnp22,
        ) => ChainStatementTranscriptView::EvmUnchainedLnp22(
            build_evm_standard_delivery_transcript_view(
                EvmStandardDeliveryTranscriptViewOverrides {
                    metadata: Some(default_metadata_for_delivery_form(
                        ChainDeliveryTranscriptFormDescriptor::EvmUnchainedLnp22,
                    )),
                    transcript_digest: None,
                    canonical_transcript_bytes: None,
                },
            ),
        ),
        ChainStatementTranscriptFormDescriptor::Delivery(
            ChainDeliveryTranscriptFormDescriptor::EvmAlternativeDConjunctive,
        ) => ChainStatementTranscriptView::EvmAlternativeDConjunctive(
            build_evm_conjunctive_delivery_transcript_view(
                EvmConjunctiveDeliveryTranscriptViewOverrides::default(),
            ),
        ),
        ChainStatementTranscriptFormDescriptor::Delivery(
            ChainDeliveryTranscriptFormDescriptor::PqUnchainedLnp22,
        ) => ChainStatementTranscriptView::PqUnchainedLnp22(
            build_pq_unchained_delivery_transcript_view(
                PqUnchainedDeliveryTranscriptViewOverrides::default(),
            ),
        ),
        ChainStatementTranscriptFormDescriptor::Delivery(
            ChainDeliveryTranscriptFormDescriptor::PqAlternativeDConjunctive,
        ) => ChainStatementTranscriptView::PqAlternativeDConjunctive(
            build_pq_conjunctive_delivery_transcript_view(
                PqConjunctiveDeliveryTranscriptViewOverrides::default(),
            ),
        ),
        ChainStatementTranscriptFormDescriptor::RecipientPop(
            pop_form @ (ChainPopTranscriptFormDescriptor::EvmClassicalSchnorr
            | ChainPopTranscriptFormDescriptor::EvmMlweT1ShortKey
            | ChainPopTranscriptFormDescriptor::EvmAlternativeDDual),
        ) => ChainStatementTranscriptView::EvmRecipientPop(
            build_evm_recipient_pop_transcript_view(EvmRecipientPopTranscriptViewOverrides {
                pop_form: Some(pop_form),
                ..EvmRecipientPopTranscriptViewOverrides::default()
            }),
        ),
        ChainStatementTranscriptFormDescriptor::RecipientPop(
            pop_form @ (ChainPopTranscriptFormDescriptor::PqMlweT1ShortKey
            | ChainPopTranscriptFormDescriptor::PqAlternativeDDual),
        ) => ChainStatementTranscriptView::PqRecipientPop(build_pq_recipient_pop_transcript_view(
            PqRecipientPopTranscriptViewOverrides {
                pop_form: Some(pop_form),
                ..PqRecipientPopTranscriptViewOverrides::default()
            },
        )),
    }
}

/// Optional field overrides for [`build_chain_statement_transcript_constructor_params`] and [`build_chain_statement_transcript_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChainStatementTranscriptConstructorParamsOverrides {
    pub form_descriptor: Option<ChainStatementTranscriptFormDescriptor>,
    pub view: Option<ChainStatementTranscriptView>,
}

/// Builds valid [`ChainStatementTranscriptConstructorParams`], aligning unspecified `form_descriptor` or `view` when only one is overridden.
pub fn build_chain_statement_transcript_constructor_params(
    overrides: ChainStatementTranscriptConstructorParamsOverrides,
) -> ChainStatementTranscriptConstructorParams {
    let (form_descriptor, view) = match (overrides.form_descriptor, overrides.view) {
        (Some(form), Some(explicit_view)) => (form, explicit_view),
        (None, Some(explicit_view)) => (explicit_view.form_descriptor(), explicit_view),
        (Some(form), None) => (form, default_statement_view_for_form(form)),
        (None, None) => {
            let default_form = ChainStatementTranscriptFormDescriptor::Delivery(
                ChainDeliveryTranscriptFormDescriptor::EvmChainedSchnorr,
            );
            (default_form, default_statement_view_for_form(default_form))
        }
    };
    ChainStatementTranscriptConstructorParams {
        form_descriptor,
        view,
    }
}

/// Builds a real [`ChainStatementTranscriptProduct`] via [`ChainStatementTranscriptProduct::try_new`].
pub fn build_chain_statement_transcript_product(
    overrides: ChainStatementTranscriptConstructorParamsOverrides,
) -> ChainStatementTranscriptProduct {
    ChainStatementTranscriptProduct::try_new(build_chain_statement_transcript_constructor_params(
        overrides,
    ))
    .expect(
        "built ChainStatementTranscriptConstructorParams satisfy statement transcript invariants",
    )
}

/// Optional field overrides for [`build_chain_statement_transcript_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ChainStatementTranscriptReceiptParamsOverrides {
    pub accepted_form: Option<ChainStatementTranscriptFormDescriptor>,
}

/// Builds [`ChainStatementTranscriptReceiptParams`].
pub fn build_chain_statement_transcript_receipt_params(
    overrides: ChainStatementTranscriptReceiptParamsOverrides,
) -> ChainStatementTranscriptReceiptParams {
    ChainStatementTranscriptReceiptParams {
        accepted_form: overrides.accepted_form.unwrap_or(
            ChainStatementTranscriptFormDescriptor::Delivery(
                ChainDeliveryTranscriptFormDescriptor::EvmChainedSchnorr,
            ),
        ),
    }
}
