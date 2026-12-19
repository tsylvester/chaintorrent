//! Reusable `test-support` `Option`-override builders for [`super`] principal-derivation boundary parameter, input, payload, and output structs, plus shared chain-aligned builder defaults.

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementCommonContextOverrides, CompatibilityStatementConstructorParamsOverrides,
    CompatibilityStatementFormDescriptor, CompatibilityStatementProduct,
    CompatibilityStatementView, PurePostQuantumCompatibilityStatementViewOverrides,
    ReleaseCompatibilitySetFormDescriptor, build_compatibility_statement_common_context,
    build_compatibility_statement_product, build_pure_post_quantum_compatibility_statement_view,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EVM_UINT256_ENTITLEMENT_ID_BYTES,
    EntitlementId, EntitlementIdConstructorParamsOverrides, EntitlementIdFormDescriptor,
    EntitlementIdView, EvmBytes20PrincipalViewOverrides, EvmUint256EntitlementViewOverrides,
    PrincipalId, PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    ProtocolBytes64EntitlementViewOverrides, ProtocolBytes64PrincipalViewOverrides,
    build_entitlement_id, build_evm_bytes20_principal_view, build_evm_uint256_entitlement_view,
    build_principal_id, build_protocol_bytes64_entitlement_view,
    build_protocol_bytes64_principal_view,
};
use protocol_products::key_commitment::{
    DidDocumentAnchor, DidDocumentAnchorConstructorParamsOverrides,
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitment,
    HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitment, PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor,
    build_did_document_anchor, build_handshake_key_commitment, build_pq_key_commitment,
};

use crate::declaration::{
    ChainFormsIdentifier, ChainFormsPlanParams, ChainFormsPlanParamsOverrides,
    ChainIdentityFormDescriptor, ChainIdentityInputForms, ChainWordLayout,
    EvmIdentityInputFormsOverrides, PqIdentityInputFormsOverrides, build_chain_forms_plan_params,
    build_evm_identity_input_forms, build_pq_identity_input_forms,
};

use super::interface::{
    DerivePrincipalInput, DerivePrincipalInvocationEnvelope, DerivePrincipalOutput,
    DerivePrincipalParams, DerivePrincipalPayload, EvmPrincipalBindingInput,
    PqPrincipalBindingInput,
};

pub(super) const DEFAULT_EVM_CHAIN_ID: u64 = 8_453;
pub(super) const DEFAULT_PQ_CHAIN_ID: u64 = 512_001;

pub(super) fn default_plan_for_chain(chain_forms: ChainFormsIdentifier) -> ChainFormsPlanParams {
    let release_form = match chain_forms {
        ChainFormsIdentifier::Evm => ReleaseCompatibilitySetFormDescriptor::DualStage,
        ChainFormsIdentifier::Pq => ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
    };
    build_chain_forms_plan_params(ChainFormsPlanParamsOverrides {
        expected_chain_forms: Some(chain_forms),
        release_compatibility_form: Some(release_form),
        ..ChainFormsPlanParamsOverrides::default()
    })
}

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

fn default_pq_compatibility_statement_for_chain(
    chain_forms: ChainFormsIdentifier,
) -> CompatibilityStatementProduct {
    build_compatibility_statement_product(CompatibilityStatementConstructorParamsOverrides {
        form_descriptor: Some(CompatibilityStatementFormDescriptor::PurePostQuantumLattice),
        view: Some(CompatibilityStatementView::PurePostQuantumLattice(
            build_pure_post_quantum_compatibility_statement_view(
                PurePostQuantumCompatibilityStatementViewOverrides {
                    common: Some(build_compatibility_statement_common_context(
                        CompatibilityStatementCommonContextOverrides {
                            chain_forms: Some(chain_forms.to_suite_chain_forms()),
                            ..CompatibilityStatementCommonContextOverrides::default()
                        },
                    )),
                },
            ),
        )),
    })
}

/// Optional field overrides for [`build_derive_principal_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DerivePrincipalParamsOverrides {
    /// Optional replacement [`ChainFormsPlanParams`].
    pub plan_params: Option<ChainFormsPlanParams>,
    /// Optional replacement [`ChainIdentityInputForms`].
    pub input_forms: Option<ChainIdentityInputForms>,
    /// Optional replacement [`ChainIdentityFormDescriptor`].
    pub expected_identity_form: Option<ChainIdentityFormDescriptor>,
    /// Optional replacement [`CompatibilityStatementFormDescriptor`].
    pub expected_compatibility_form: Option<CompatibilityStatementFormDescriptor>,
}

/// Builds valid [`DerivePrincipalParams`], aligning unspecified fields with `expected_identity_form` or `plan_params` (`EvmBytes20` by default).
#[must_use]
pub fn build_derive_principal_params(
    overrides: DerivePrincipalParamsOverrides,
) -> DerivePrincipalParams {
    let chain_forms = overrides
        .expected_identity_form
        .map(ChainIdentityFormDescriptor::chain_forms_identifier)
        .or_else(|| overrides.plan_params.map(|p| p.expected_chain_forms))
        .unwrap_or(ChainFormsIdentifier::Evm);
    let expected_identity_form = overrides
        .expected_identity_form
        .unwrap_or_else(|| chain_forms.identity_form());
    let default_input_forms = match expected_identity_form {
        ChainIdentityFormDescriptor::EvmBytes20 => ChainIdentityInputForms::EvmBytes20(
            build_evm_identity_input_forms(EvmIdentityInputFormsOverrides::default()),
        ),
        ChainIdentityFormDescriptor::PqBytes64Native => ChainIdentityInputForms::PqBytes64Native(
            build_pq_identity_input_forms(PqIdentityInputFormsOverrides::default()),
        ),
    };
    DerivePrincipalParams {
        plan_params: overrides
            .plan_params
            .unwrap_or_else(|| default_plan_for_chain(chain_forms)),
        input_forms: overrides.input_forms.unwrap_or(default_input_forms),
        expected_identity_form,
        expected_compatibility_form: overrides
            .expected_compatibility_form
            .unwrap_or(CompatibilityStatementFormDescriptor::PurePostQuantumLattice),
    }
}

/// Optional field overrides for [`build_evm_principal_binding_input`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EvmPrincipalBindingInputOverrides {
    /// Optional replacement [`CompatibilityStatementProduct`].
    pub compatibility_statement: Option<CompatibilityStatementProduct>,
    /// Optional replacement [`HandshakeKeyCommitment`].
    pub handshake_key_commitment: Option<HandshakeKeyCommitment>,
    /// Optional replacement [`PqKeyCommitment`].
    pub pq_key_commitment: Option<PqKeyCommitment>,
    /// Optional replacement [`DidDocumentAnchor`].
    pub did_document_anchor: Option<DidDocumentAnchor>,
}

/// Builds a valid Stage-1 `Base` `evm` [`EvmPrincipalBindingInput`].
#[must_use]
pub fn build_evm_principal_binding_input(
    overrides: EvmPrincipalBindingInputOverrides,
) -> EvmPrincipalBindingInput {
    EvmPrincipalBindingInput {
        compatibility_statement: overrides.compatibility_statement.unwrap_or_else(|| {
            default_pq_compatibility_statement_for_chain(ChainFormsIdentifier::Evm)
        }),
        handshake_key_commitment: overrides.handshake_key_commitment.unwrap_or_else(|| {
            build_handshake_key_commitment(HandshakeKeyCommitmentConstructorParamsOverrides {
                form_descriptor: Some(
                    HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                ),
                view: None,
            })
        }),
        pq_key_commitment: overrides.pq_key_commitment.unwrap_or_else(|| {
            build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
                form_descriptor: Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
                view: None,
            })
        }),
        did_document_anchor: overrides.did_document_anchor.unwrap_or_else(|| {
            build_did_document_anchor(DidDocumentAnchorConstructorParamsOverrides {
                form_descriptor: Some(DidDocumentAnchorFormDescriptor::OnChainJcsDigest),
                view: None,
            })
        }),
    }
}

/// Optional field overrides for [`build_pq_principal_binding_input`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PqPrincipalBindingInputOverrides {
    /// Optional replacement [`CompatibilityStatementProduct`].
    pub compatibility_statement: Option<CompatibilityStatementProduct>,
    /// Optional replacement [`PqKeyCommitment`].
    pub pq_key_commitment: Option<PqKeyCommitment>,
    /// Optional replacement [`DidDocumentAnchor`].
    pub did_document_anchor: Option<DidDocumentAnchor>,
}

/// Builds a valid Stage-2 `Chain_PQ` `pq` [`PqPrincipalBindingInput`].
#[must_use]
pub fn build_pq_principal_binding_input(
    overrides: PqPrincipalBindingInputOverrides,
) -> PqPrincipalBindingInput {
    PqPrincipalBindingInput {
        compatibility_statement: overrides.compatibility_statement.unwrap_or_else(|| {
            default_pq_compatibility_statement_for_chain(ChainFormsIdentifier::Pq)
        }),
        pq_key_commitment: overrides.pq_key_commitment.unwrap_or_else(|| {
            build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
                form_descriptor: Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
                view: None,
            })
        }),
        did_document_anchor: overrides.did_document_anchor.unwrap_or_else(|| {
            build_did_document_anchor(DidDocumentAnchorConstructorParamsOverrides {
                form_descriptor: Some(DidDocumentAnchorFormDescriptor::OnChainJcsDigest),
                view: None,
            })
        }),
    }
}

/// Optional field overrides for [`build_derive_principal_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DerivePrincipalPayloadOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement [`DerivePrincipalInvocationEnvelope`].
    pub envelope: Option<DerivePrincipalInvocationEnvelope>,
}

/// Builds a valid [`DerivePrincipalPayload`] defaulting to `Fresh(EvmAccount(...))`.
#[must_use]
pub fn build_derive_principal_payload(
    overrides: DerivePrincipalPayloadOverrides,
) -> DerivePrincipalPayload {
    DerivePrincipalPayload {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        envelope: overrides.envelope.unwrap_or_else(|| {
            DerivePrincipalInvocationEnvelope::Fresh(DerivePrincipalInput::EvmAccount(
                build_evm_principal_binding_input(EvmPrincipalBindingInputOverrides::default()),
            ))
        }),
    }
}

/// Optional field overrides for [`build_derive_principal_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DerivePrincipalOutputOverrides {
    /// Optional replacement [`ChainIdentityFormDescriptor`].
    pub identity_form: Option<ChainIdentityFormDescriptor>,
    /// Optional replacement [`ChainWordLayout`].
    pub word_layout: Option<ChainWordLayout>,
    /// Optional replacement derived [`PrincipalId`].
    pub derived_principal: Option<PrincipalId>,
    /// Optional replacement [`PqKeyCommitment`].
    pub pq_key_commitment: Option<PqKeyCommitment>,
    /// Optional replacement [`DidDocumentAnchor`].
    pub did_document_anchor: Option<DidDocumentAnchor>,
}

/// Builds a valid [`DerivePrincipalOutput`], aligning unspecified `word_layout` and `derived_principal` with `identity_form` (`EvmBytes20` by default).
#[must_use]
pub fn build_derive_principal_output(
    overrides: DerivePrincipalOutputOverrides,
) -> DerivePrincipalOutput {
    let identity_form = overrides
        .identity_form
        .or_else(|| {
            overrides
                .word_layout
                .map(|layout| layout.chain_forms_identifier().identity_form())
        })
        .unwrap_or(ChainIdentityFormDescriptor::EvmBytes20);
    let chain_forms = identity_form.chain_forms_identifier();
    DerivePrincipalOutput {
        identity_form,
        word_layout: overrides
            .word_layout
            .unwrap_or_else(|| identity_form.word_layout()),
        derived_principal: overrides
            .derived_principal
            .unwrap_or_else(|| default_principal_for_chain(chain_forms, 0x31)),
        pq_key_commitment: overrides.pq_key_commitment.unwrap_or_else(|| {
            build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
                form_descriptor: Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
                view: None,
            })
        }),
        did_document_anchor: overrides.did_document_anchor.unwrap_or_else(|| {
            build_did_document_anchor(DidDocumentAnchorConstructorParamsOverrides {
                form_descriptor: Some(DidDocumentAnchorFormDescriptor::OnChainJcsDigest),
                view: None,
            })
        }),
    }
}
