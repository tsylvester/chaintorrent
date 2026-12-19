//! Reusable `test-support` builders for service-declaration, settlement-reference, authorization, and deployment `*InputForms` / `*OutputForms` bundles.

use chain_forms_port::declaration::{
    ChainFormsIdentifier, ChainIdentityFormDescriptor, ChainWordLayout,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
};
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, DeploymentIdFormDescriptor, EntitlementIdFormDescriptor,
    IntervalIndexFormDescriptor, PrincipalIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, TlsProfileDescriptorFormDescriptor,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::piece_geometry::{CounterLayout, ExtentWireWidth, PieceGeometryForm};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm};

use crate::ledger_views::ChainIdentifier;

use super::interface_forms_and_tables::{
    CurrentSettlementReferenceInputForms, CurrentSettlementReferenceOutputForms,
    EvaluateAuthorizationBatchInputForms, EvaluateAuthorizationBatchOutputForms,
    EvaluateAuthorizationInputForms, EvaluateAuthorizationOutputForms,
    InspectReferenceTierInputForms, InspectReferenceTierOutputForms,
    ReadDeploymentAndLocatorsInputForms, ReadDeploymentAndLocatorsOutputForms,
    ReadServiceDeclarationInputForms, ReadServiceDeclarationOutputForms,
};

pub(super) const fn default_identity_form(chain: ChainIdentifier) -> ChainIdentityFormDescriptor {
    match chain {
        ChainIdentifier::Base => ChainIdentityFormDescriptor::EvmBytes20,
        ChainIdentifier::ChainPq => ChainIdentityFormDescriptor::PqBytes64Native,
    }
}

/// Optional field overrides for [`build_read_service_declaration_input_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReadServiceDeclarationInputFormsOverrides {
    pub chain_identifier: Option<ChainIdentifier>,
    pub expected_chain_forms: Option<ChainFormsIdentifier>,
    pub tls_profile_form: Option<TlsProfileDescriptorFormDescriptor>,
}

/// Builds valid [`ReadServiceDeclarationInputForms`].
#[must_use]
pub fn build_read_service_declaration_input_forms(
    overrides: ReadServiceDeclarationInputFormsOverrides,
) -> ReadServiceDeclarationInputForms {
    let chain_identifier = overrides.chain_identifier.unwrap_or(ChainIdentifier::Base);
    ReadServiceDeclarationInputForms {
        chain_identifier,
        expected_chain_forms: overrides
            .expected_chain_forms
            .unwrap_or_else(|| chain_identifier.chain_forms_identifier()),
        tls_profile_form: overrides
            .tls_profile_form
            .unwrap_or(TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel),
    }
}

/// Optional field overrides for [`build_read_service_declaration_output_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReadServiceDeclarationOutputFormsOverrides {
    pub chain_identifier: Option<ChainIdentifier>,
    pub chain_forms: Option<ChainFormsIdentifier>,
    pub word_layout: Option<ChainWordLayout>,
    pub identity_form: Option<ChainIdentityFormDescriptor>,
    pub principal_form: Option<PrincipalIdFormDescriptor>,
    pub entitlement_form: Option<EntitlementIdFormDescriptor>,
    pub tls_profile_form: Option<TlsProfileDescriptorFormDescriptor>,
}

/// Builds valid [`ReadServiceDeclarationOutputForms`].
#[must_use]
pub fn build_read_service_declaration_output_forms(
    overrides: ReadServiceDeclarationOutputFormsOverrides,
) -> ReadServiceDeclarationOutputForms {
    let chain_identifier = overrides.chain_identifier.unwrap_or(ChainIdentifier::Base);
    ReadServiceDeclarationOutputForms {
        chain_identifier,
        chain_forms: overrides
            .chain_forms
            .unwrap_or_else(|| chain_identifier.chain_forms_identifier()),
        word_layout: overrides
            .word_layout
            .unwrap_or_else(|| chain_identifier.word_layout()),
        identity_form: overrides
            .identity_form
            .unwrap_or_else(|| default_identity_form(chain_identifier)),
        principal_form: overrides
            .principal_form
            .unwrap_or_else(|| chain_identifier.principal_form()),
        entitlement_form: overrides
            .entitlement_form
            .unwrap_or_else(|| chain_identifier.entitlement_form()),
        tls_profile_form: overrides
            .tls_profile_form
            .unwrap_or(TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel),
    }
}

/// Optional field overrides for [`build_current_settlement_reference_input_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CurrentSettlementReferenceInputFormsOverrides {
    pub chain_identifier: Option<ChainIdentifier>,
    pub word_layout: Option<ChainWordLayout>,
    pub target_settlement_tier: Option<SettlementTierIdentifier>,
}

/// Builds valid [`CurrentSettlementReferenceInputForms`].
#[must_use]
pub fn build_current_settlement_reference_input_forms(
    overrides: CurrentSettlementReferenceInputFormsOverrides,
) -> CurrentSettlementReferenceInputForms {
    let chain_identifier = overrides.chain_identifier.unwrap_or(ChainIdentifier::Base);
    CurrentSettlementReferenceInputForms {
        chain_identifier,
        word_layout: overrides
            .word_layout
            .unwrap_or_else(|| chain_identifier.word_layout()),
        target_settlement_tier: overrides
            .target_settlement_tier
            .unwrap_or(SettlementTierIdentifier::Soft),
    }
}

/// Optional field overrides for [`build_current_settlement_reference_output_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CurrentSettlementReferenceOutputFormsOverrides {
    pub chain_identifier: Option<ChainIdentifier>,
    pub word_layout: Option<ChainWordLayout>,
    pub settlement_tier: Option<SettlementTierIdentifier>,
}

/// Builds valid [`CurrentSettlementReferenceOutputForms`].
#[must_use]
pub fn build_current_settlement_reference_output_forms(
    overrides: CurrentSettlementReferenceOutputFormsOverrides,
) -> CurrentSettlementReferenceOutputForms {
    let chain_identifier = overrides.chain_identifier.unwrap_or(ChainIdentifier::Base);
    CurrentSettlementReferenceOutputForms {
        chain_identifier,
        word_layout: overrides
            .word_layout
            .unwrap_or_else(|| chain_identifier.word_layout()),
        settlement_tier: overrides
            .settlement_tier
            .unwrap_or(SettlementTierIdentifier::Soft),
    }
}

/// Optional field overrides for [`build_inspect_reference_tier_input_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InspectReferenceTierInputFormsOverrides {
    pub chain_identifier: Option<ChainIdentifier>,
    pub word_layout: Option<ChainWordLayout>,
    pub required_minimum_tier: Option<SettlementTierIdentifier>,
    pub is_priced_deployment: Option<bool>,
    pub requires_ct_jmt_and_receipt_proofs: Option<bool>,
}

/// Builds valid [`InspectReferenceTierInputForms`].
#[must_use]
pub fn build_inspect_reference_tier_input_forms(
    overrides: InspectReferenceTierInputFormsOverrides,
) -> InspectReferenceTierInputForms {
    let chain_identifier = overrides.chain_identifier.unwrap_or(ChainIdentifier::Base);
    InspectReferenceTierInputForms {
        chain_identifier,
        word_layout: overrides
            .word_layout
            .unwrap_or_else(|| chain_identifier.word_layout()),
        required_minimum_tier: overrides
            .required_minimum_tier
            .unwrap_or(SettlementTierIdentifier::Soft),
        is_priced_deployment: overrides.is_priced_deployment.unwrap_or(false),
        requires_ct_jmt_and_receipt_proofs: overrides
            .requires_ct_jmt_and_receipt_proofs
            .unwrap_or_else(|| chain_identifier.requires_ct_jmt_and_receipt_proofs()),
    }
}

/// Optional field overrides for [`build_inspect_reference_tier_output_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InspectReferenceTierOutputFormsOverrides {
    pub chain_identifier: Option<ChainIdentifier>,
    pub word_layout: Option<ChainWordLayout>,
    pub effective_minimum_tier: Option<SettlementTierIdentifier>,
    pub is_priced_deployment: Option<bool>,
    pub requires_ct_jmt_and_receipt_proofs: Option<bool>,
}

/// Builds valid [`InspectReferenceTierOutputForms`].
#[must_use]
pub fn build_inspect_reference_tier_output_forms(
    overrides: InspectReferenceTierOutputFormsOverrides,
) -> InspectReferenceTierOutputForms {
    let chain_identifier = overrides.chain_identifier.unwrap_or(ChainIdentifier::Base);
    InspectReferenceTierOutputForms {
        chain_identifier,
        word_layout: overrides
            .word_layout
            .unwrap_or_else(|| chain_identifier.word_layout()),
        effective_minimum_tier: overrides
            .effective_minimum_tier
            .unwrap_or(SettlementTierIdentifier::Soft),
        is_priced_deployment: overrides.is_priced_deployment.unwrap_or(false),
        requires_ct_jmt_and_receipt_proofs: overrides
            .requires_ct_jmt_and_receipt_proofs
            .unwrap_or_else(|| chain_identifier.requires_ct_jmt_and_receipt_proofs()),
    }
}

/// Optional field overrides for [`build_evaluate_authorization_input_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvaluateAuthorizationInputFormsOverrides {
    pub chain_identifier: Option<ChainIdentifier>,
    pub asset_root_scheme: Option<CommitmentSchemeId>,
    pub deployment_id_form: Option<DeploymentIdFormDescriptor>,
    pub principal_form: Option<PrincipalIdFormDescriptor>,
    pub entitlement_form: Option<EntitlementIdFormDescriptor>,
    pub handshake_key_form: Option<HandshakeKeyCommitmentFormDescriptor>,
    pub interval_form: Option<IntervalIndexFormDescriptor>,
}

/// Builds valid [`EvaluateAuthorizationInputForms`].
#[must_use]
pub fn build_evaluate_authorization_input_forms(
    overrides: EvaluateAuthorizationInputFormsOverrides,
) -> EvaluateAuthorizationInputForms {
    let chain_identifier = overrides.chain_identifier.unwrap_or(ChainIdentifier::Base);
    EvaluateAuthorizationInputForms {
        chain_identifier,
        asset_root_scheme: overrides
            .asset_root_scheme
            .unwrap_or(CommitmentSchemeId::CtMerkle512_4kV1),
        deployment_id_form: overrides
            .deployment_id_form
            .unwrap_or(DeploymentIdFormDescriptor::CanonicalBytes64),
        principal_form: overrides
            .principal_form
            .unwrap_or_else(|| chain_identifier.principal_form()),
        entitlement_form: overrides
            .entitlement_form
            .unwrap_or_else(|| chain_identifier.entitlement_form()),
        handshake_key_form: overrides
            .handshake_key_form
            .unwrap_or(HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake),
        interval_form: overrides
            .interval_form
            .unwrap_or(IntervalIndexFormDescriptor::UnconstrainedU64),
    }
}

/// Optional field overrides for [`build_evaluate_authorization_output_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvaluateAuthorizationOutputFormsOverrides {
    pub chain_identifier: Option<ChainIdentifier>,
    pub asset_root_scheme: Option<CommitmentSchemeId>,
    pub deployment_id_form: Option<DeploymentIdFormDescriptor>,
    pub principal_form: Option<PrincipalIdFormDescriptor>,
    pub entitlement_form: Option<EntitlementIdFormDescriptor>,
    pub handshake_key_form: Option<HandshakeKeyCommitmentFormDescriptor>,
    pub interval_form: Option<IntervalIndexFormDescriptor>,
    pub carries_ct_jmt_state_proof: Option<bool>,
}

/// Builds valid [`EvaluateAuthorizationOutputForms`].
#[must_use]
pub fn build_evaluate_authorization_output_forms(
    overrides: EvaluateAuthorizationOutputFormsOverrides,
) -> EvaluateAuthorizationOutputForms {
    let chain_identifier = overrides.chain_identifier.unwrap_or(ChainIdentifier::Base);
    EvaluateAuthorizationOutputForms {
        chain_identifier,
        asset_root_scheme: overrides
            .asset_root_scheme
            .unwrap_or(CommitmentSchemeId::CtMerkle512_4kV1),
        deployment_id_form: overrides
            .deployment_id_form
            .unwrap_or(DeploymentIdFormDescriptor::CanonicalBytes64),
        principal_form: overrides
            .principal_form
            .unwrap_or_else(|| chain_identifier.principal_form()),
        entitlement_form: overrides
            .entitlement_form
            .unwrap_or_else(|| chain_identifier.entitlement_form()),
        handshake_key_form: overrides
            .handshake_key_form
            .unwrap_or(HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake),
        interval_form: overrides
            .interval_form
            .unwrap_or(IntervalIndexFormDescriptor::UnconstrainedU64),
        carries_ct_jmt_state_proof: overrides
            .carries_ct_jmt_state_proof
            .unwrap_or_else(|| chain_identifier.requires_ct_jmt_and_receipt_proofs()),
    }
}

/// Optional field overrides for [`build_evaluate_authorization_batch_input_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvaluateAuthorizationBatchInputFormsOverrides {
    pub chain_identifier: Option<ChainIdentifier>,
    pub asset_root_scheme: Option<CommitmentSchemeId>,
    pub deployment_id_form: Option<DeploymentIdFormDescriptor>,
    pub principal_form: Option<PrincipalIdFormDescriptor>,
    pub entitlement_form: Option<EntitlementIdFormDescriptor>,
    pub handshake_key_form: Option<HandshakeKeyCommitmentFormDescriptor>,
    pub interval_form: Option<IntervalIndexFormDescriptor>,
}

/// Builds valid [`EvaluateAuthorizationBatchInputForms`].
#[must_use]
pub fn build_evaluate_authorization_batch_input_forms(
    overrides: EvaluateAuthorizationBatchInputFormsOverrides,
) -> EvaluateAuthorizationBatchInputForms {
    let single =
        build_evaluate_authorization_input_forms(EvaluateAuthorizationInputFormsOverrides {
            chain_identifier: overrides.chain_identifier,
            asset_root_scheme: overrides.asset_root_scheme,
            deployment_id_form: overrides.deployment_id_form,
            principal_form: overrides.principal_form,
            entitlement_form: overrides.entitlement_form,
            handshake_key_form: overrides.handshake_key_form,
            interval_form: overrides.interval_form,
        });
    EvaluateAuthorizationBatchInputForms {
        chain_identifier: single.chain_identifier,
        asset_root_scheme: single.asset_root_scheme,
        deployment_id_form: single.deployment_id_form,
        principal_form: single.principal_form,
        entitlement_form: single.entitlement_form,
        handshake_key_form: single.handshake_key_form,
        interval_form: single.interval_form,
    }
}

/// Optional field overrides for [`build_evaluate_authorization_batch_output_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvaluateAuthorizationBatchOutputFormsOverrides {
    pub chain_identifier: Option<ChainIdentifier>,
    pub asset_root_scheme: Option<CommitmentSchemeId>,
    pub deployment_id_form: Option<DeploymentIdFormDescriptor>,
    pub principal_form: Option<PrincipalIdFormDescriptor>,
    pub entitlement_form: Option<EntitlementIdFormDescriptor>,
    pub handshake_key_form: Option<HandshakeKeyCommitmentFormDescriptor>,
    pub interval_form: Option<IntervalIndexFormDescriptor>,
    pub carries_ct_jmt_state_proof: Option<bool>,
}

/// Builds valid [`EvaluateAuthorizationBatchOutputForms`].
#[must_use]
pub fn build_evaluate_authorization_batch_output_forms(
    overrides: EvaluateAuthorizationBatchOutputFormsOverrides,
) -> EvaluateAuthorizationBatchOutputForms {
    let single =
        build_evaluate_authorization_output_forms(EvaluateAuthorizationOutputFormsOverrides {
            chain_identifier: overrides.chain_identifier,
            asset_root_scheme: overrides.asset_root_scheme,
            deployment_id_form: overrides.deployment_id_form,
            principal_form: overrides.principal_form,
            entitlement_form: overrides.entitlement_form,
            handshake_key_form: overrides.handshake_key_form,
            interval_form: overrides.interval_form,
            carries_ct_jmt_state_proof: overrides.carries_ct_jmt_state_proof,
        });
    EvaluateAuthorizationBatchOutputForms {
        chain_identifier: single.chain_identifier,
        asset_root_scheme: single.asset_root_scheme,
        deployment_id_form: single.deployment_id_form,
        principal_form: single.principal_form,
        entitlement_form: single.entitlement_form,
        handshake_key_form: single.handshake_key_form,
        interval_form: single.interval_form,
        carries_ct_jmt_state_proof: single.carries_ct_jmt_state_proof,
    }
}

/// Optional field overrides for [`build_read_deployment_and_locators_input_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReadDeploymentAndLocatorsInputFormsOverrides {
    pub chain_identifier: Option<ChainIdentifier>,
    pub deployment_id_form: Option<DeploymentIdFormDescriptor>,
    pub compatibility_statement_form: Option<CompatibilityStatementFormDescriptor>,
    pub hash_card_form: Option<DeploymentHashCardFormDescriptor>,
    pub piece_geometry_form: Option<PieceGeometryForm>,
    pub content_terms_form: Option<ContentTermsFormDescriptor>,
    pub ciphertext_locator_form: Option<SwarmLocatorForm>,
    pub sidecar_locator_form: Option<SwarmLocatorForm>,
}

/// Builds valid [`ReadDeploymentAndLocatorsInputForms`].
#[must_use]
pub fn build_read_deployment_and_locators_input_forms(
    overrides: ReadDeploymentAndLocatorsInputFormsOverrides,
) -> ReadDeploymentAndLocatorsInputForms {
    let chain_identifier = overrides.chain_identifier.unwrap_or(ChainIdentifier::Base);
    ReadDeploymentAndLocatorsInputForms {
        chain_identifier,
        deployment_id_form: overrides
            .deployment_id_form
            .unwrap_or(DeploymentIdFormDescriptor::CanonicalBytes64),
        compatibility_statement_form: overrides
            .compatibility_statement_form
            .unwrap_or(CompatibilityStatementFormDescriptor::PurePostQuantumLattice),
        hash_card_form: overrides
            .hash_card_form
            .unwrap_or(DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder),
        piece_geometry_form: overrides
            .piece_geometry_form
            .unwrap_or(PieceGeometryForm::EvmAbi {
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                extent_width: ExtentWireWidth::SixtyFour,
            }),
        content_terms_form: overrides
            .content_terms_form
            .unwrap_or(ContentTermsFormDescriptor::RightsHolder),
        ciphertext_locator_form: overrides.ciphertext_locator_form.unwrap_or(
            SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::EvmAbi,
            },
        ),
        sidecar_locator_form: overrides.sidecar_locator_form.unwrap_or(
            SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::EvmAbi,
            },
        ),
    }
}

/// Optional field overrides for [`build_read_deployment_and_locators_output_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReadDeploymentAndLocatorsOutputFormsOverrides {
    pub chain_identifier: Option<ChainIdentifier>,
    pub deployment_id_form: Option<DeploymentIdFormDescriptor>,
    pub compatibility_statement_form: Option<CompatibilityStatementFormDescriptor>,
    pub hash_card_form: Option<DeploymentHashCardFormDescriptor>,
    pub piece_geometry_form: Option<PieceGeometryForm>,
    pub content_terms_form: Option<ContentTermsFormDescriptor>,
    pub ciphertext_locator_form: Option<SwarmLocatorForm>,
    pub sidecar_locator_form: Option<SwarmLocatorForm>,
}

/// Builds valid [`ReadDeploymentAndLocatorsOutputForms`].
#[must_use]
pub fn build_read_deployment_and_locators_output_forms(
    overrides: ReadDeploymentAndLocatorsOutputFormsOverrides,
) -> ReadDeploymentAndLocatorsOutputForms {
    let input = build_read_deployment_and_locators_input_forms(
        ReadDeploymentAndLocatorsInputFormsOverrides {
            chain_identifier: overrides.chain_identifier,
            deployment_id_form: overrides.deployment_id_form,
            compatibility_statement_form: overrides.compatibility_statement_form,
            hash_card_form: overrides.hash_card_form,
            piece_geometry_form: overrides.piece_geometry_form,
            content_terms_form: overrides.content_terms_form,
            ciphertext_locator_form: overrides.ciphertext_locator_form,
            sidecar_locator_form: overrides.sidecar_locator_form,
        },
    );
    ReadDeploymentAndLocatorsOutputForms {
        chain_identifier: input.chain_identifier,
        deployment_id_form: input.deployment_id_form,
        compatibility_statement_form: input.compatibility_statement_form,
        hash_card_form: input.hash_card_form,
        piece_geometry_form: input.piece_geometry_form,
        content_terms_form: input.content_terms_form,
        ciphertext_locator_form: input.ciphertext_locator_form,
        sidecar_locator_form: input.sidecar_locator_form,
    }
}
