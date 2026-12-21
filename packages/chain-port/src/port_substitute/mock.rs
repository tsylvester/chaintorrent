//! Reusable `test-support` builders for witnesses, `EC-08` lifecycle records, pre-`Hard` reorg entries, monotonic tier timelines, and re-exports of state, control, and port-contract builders for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, PrincipalId,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    ProtocolBytes64PrincipalView, SettlementTierIdentifier, build_principal_id,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, build_caip2_chain_id,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;

use crate::declaration::{
    ChainAccessScopeOverrides, ChainContractTargetScope, ChainMemberDeclaration,
    ChainMemberDeclarationOverrides, ChainNamespaceTargetScope, ChainOperation,
    build_chain_access_scope, build_chain_member_declaration,
};
use crate::ledger_views::{
    AttemptContextOverrides, AuthorizationEvaluationOutcome, AuthorizationItemEvaluation,
    AuthorizationItemEvaluationOverrides, ChainIdentifier, ReferenceTierInspectionView,
    ReferenceTierInspectionViewOverrides, SettlementReference, SettlementReferenceOverrides,
    build_attempt_context, build_authorization_item_evaluation,
    build_reference_tier_inspection_view, build_settlement_reference,
};

use super::interface::ChainSubstituteChainAgnosticPosture;
use super::interface_state::{
    ChainSubstituteActivePosture, ValidChainAgnosticPostureBindingParams,
    VerifiedAuthorizedEvaluation, VerifiedAuthorizedEvaluationConstructorParams,
    VerifiedChainDeclarationAndHead, VerifiedChainDeclarationAndHeadConstructorParams,
    VerifiedSubstitutePostureBinding, VerifiedSubstitutePostureBindingConstructorParams,
};

pub use super::mock_contract::run_chain_port_contract;
pub use super::mock_contract_builders::{
    ChainPortContractDepsOverrides, ChainPortContractParamsOverrides,
    ChainPortContractPayloadOverrides, ChainPortContractSummaryOverrides,
    build_chain_port_contract_deps, build_chain_port_contract_params,
    build_chain_port_contract_payload, build_chain_port_contract_summary,
    mock_run_chain_port_contract,
};
pub use super::mock_controls::{
    AdvanceTierOrReorgParamsOverrides, AdvanceTierOrReorgPayloadOverrides,
    AdvanceTierOrReorgSuccessReturnOverrides, ApplyLifecycleTransitionParamsOverrides,
    ApplyLifecycleTransitionPayloadOverrides, ApplyLifecycleTransitionSuccessReturnOverrides,
    ConfigureEndpointPostureParamsOverrides, ConfigureEndpointPosturePayloadOverrides,
    ConfigureEndpointPostureSuccessReturnOverrides, UpsertLedgerRecordsParamsOverrides,
    UpsertLedgerRecordsPayloadOverrides, UpsertLedgerRecordsSuccessReturnOverrides,
    build_advance_tier_or_reorg_params, build_advance_tier_or_reorg_payload,
    build_advance_tier_or_reorg_success_return, build_apply_lifecycle_transition_params,
    build_apply_lifecycle_transition_payload, build_apply_lifecycle_transition_success_return,
    build_configure_endpoint_posture_params, build_configure_endpoint_posture_payload,
    build_configure_endpoint_posture_success_return, build_upsert_ledger_records_params,
    build_upsert_ledger_records_payload, build_upsert_ledger_records_success_return,
};
pub use super::mock_state::{
    ChainPortSubstituteConstructorParamsOverrides, ChainPortSubstituteOverrides,
    ChainSubstituteAliasKeyOverrides, ChainSubstituteAssetEntryOverrides,
    ChainSubstituteBatchPageEntryOverrides, ChainSubstituteDivergentOverlayOverrides,
    ChainSubstituteEntitlementViewsEntryOverrides, ChainSubstituteGrantPageEntryOverrides,
    ChainSubstituteInitialStateConstructorParamsOverrides, ChainSubstituteInitialStateOverrides,
    ValidChainSubstituteInitialStateParamsOverrides, build_chain_port_substitute,
    build_chain_port_substitute_constructor_params, build_chain_substitute_alias_key,
    build_chain_substitute_asset_entry, build_chain_substitute_batch_page_entry,
    build_chain_substitute_divergent_overlay, build_chain_substitute_entitlement_views_entry,
    build_chain_substitute_grant_page_entry, build_chain_substitute_initial_state,
    build_chain_substitute_initial_state_constructor_params,
    build_valid_chain_substitute_initial_state_params,
};

pub use super::mock_timeline::{
    ChainSubstituteEntitlementLifecycleRecordConstructorParamsOverrides,
    ChainSubstituteEntitlementLifecycleRecordOverrides,
    ChainSubstituteSupersededReorgEntryConstructorParamsOverrides,
    ChainSubstituteSupersededReorgEntryOverrides,
    ChainSubstituteTierTimelineConstructorParamsOverrides, ChainSubstituteTierTimelineOverrides,
    ValidAuthorizedLifecycleRecordParamsOverrides, ValidChainSubstituteTierTimelineParamsOverrides,
    build_chain_substitute_entitlement_lifecycle_record,
    build_chain_substitute_entitlement_lifecycle_record_constructor_params,
    build_chain_substitute_superseded_reorg_entry,
    build_chain_substitute_superseded_reorg_entry_constructor_params,
    build_chain_substitute_tier_timeline, build_chain_substitute_tier_timeline_constructor_params,
    build_valid_authorized_lifecycle_record_params,
    build_valid_chain_substitute_tier_timeline_params,
};

pub(super) const DEFAULT_ALIAS_NAMESPACE: &str = "crates.io";
pub(super) const DEFAULT_HEAD_HEIGHT: u64 = 1_024;
pub(super) const DEFAULT_HEAD_TIMESTAMP: u64 = 1_700_000_000;
pub(super) const DEFAULT_OBSERVED_NOW: u64 = 1_700_000_060;
pub(super) const DEFAULT_TAU_SOFT_SECONDS: u32 = 300;

pub(super) fn default_chain_id_for(chain: ChainIdentifier) -> u64 {
    match chain {
        ChainIdentifier::Base => 8_453,
        ChainIdentifier::ChainPq => 512_001,
    }
}

pub(super) fn default_caip2_for(chain: ChainIdentifier) -> Caip2ChainId {
    let namespace = match chain {
        ChainIdentifier::Base => Caip2ChainNamespace::Eip155,
        ChainIdentifier::ChainPq => Caip2ChainNamespace::ChainPq,
    };
    build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(namespace),
        chain_id: Some(default_chain_id_for(chain)),
    })
}

pub(super) fn default_principal_for(chain: ChainIdentifier, fill: u8) -> PrincipalId {
    let byte = if fill == 0 { 0x41_u8 } else { fill };
    match chain {
        ChainIdentifier::Base => build_principal_id(PrincipalIdConstructorParamsOverrides {
            form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
            view: Some(PrincipalIdView::EvmBytes20(
                protocol_products::deployment_identity::EvmBytes20PrincipalView {
                    bytes: [byte; EVM_PRINCIPAL_ID_BYTES],
                },
            )),
        }),
        ChainIdentifier::ChainPq => build_principal_id(PrincipalIdConstructorParamsOverrides {
            form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
            view: Some(PrincipalIdView::ProtocolBytes64(
                ProtocolBytes64PrincipalView {
                    bytes: [byte; BYTES64_IDENTIFIER_BYTES],
                },
            )),
        }),
    }
}

pub(super) fn default_full_declaration_for_chain(chain: ChainIdentifier) -> ChainMemberDeclaration {
    let all_ops: BTreeSet<ChainOperation> = ChainOperation::ALL.into_iter().collect();
    let scope = build_chain_access_scope(ChainAccessScopeOverrides {
        chain_identifier: Some(chain),
        caip2_chain_id: Some(default_caip2_for(chain)),
        allowed_operations: Some(all_ops),
        contract_scope: Some(ChainContractTargetScope::RegistryBoundDefaultsOnly),
        namespace_scope: Some(ChainNamespaceTargetScope::AllowlistedNamespaces(
            BTreeSet::from([DEFAULT_ALIAS_NAMESPACE.to_owned()]),
        )),
        permits_archive_history_reads: Some(true),
    });
    build_chain_member_declaration(ChainMemberDeclarationOverrides {
        identifier: Some(chain),
        access_scope: Some(scope),
        ..ChainMemberDeclarationOverrides::default()
    })
}

pub(super) fn default_tls_form_for(
    decl: &ChainMemberDeclaration,
) -> TlsProfileDescriptorFormDescriptor {
    decl.service_capabilities().tls_profile_form()
}

pub(super) fn default_reference_for_decl(
    decl: &ChainMemberDeclaration,
    block_height: u64,
    tier: SettlementTierIdentifier,
    timestamp: u64,
) -> SettlementReference {
    let chain = decl.identifier();
    let chain_id_number = decl.service_capabilities().caip2_chain_id().chain_id();
    build_settlement_reference(SettlementReferenceOverrides {
        chain_identifier: Some(chain),
        chain_id_number: Some(chain_id_number),
        block_height: Some(block_height),
        settlement_tier: Some(tier),
        block_timestamp_unix_seconds: Some(timestamp),
        ..SettlementReferenceOverrides::default()
    })
}

pub(super) fn default_inspection_for_reference(
    reference: SettlementReference,
    observed_at_unix_seconds: u64,
    hard_destruction_reference: Option<SettlementReference>,
) -> ReferenceTierInspectionView {
    let declared_minimum_tier = match reference.settlement_tier() {
        SettlementTierIdentifier::Included => SettlementTierIdentifier::Included,
        SettlementTierIdentifier::Soft
        | SettlementTierIdentifier::Hard
        | SettlementTierIdentifier::Settled => SettlementTierIdentifier::Soft,
    };
    build_reference_tier_inspection_view(ReferenceTierInspectionViewOverrides {
        is_priced: Some(false),
        declared_minimum_tier: Some(declared_minimum_tier),
        stricter_local_tier_floor: Some(None),
        read_reference: Some(reference),
        hard_destruction_reference: Some(hard_destruction_reference),
        tau_soft_seconds: Some(DEFAULT_TAU_SOFT_SECONDS),
        observed_at_unix_seconds: Some(observed_at_unix_seconds),
    })
}

pub(super) fn default_authorized_eval_for_decl(
    decl: &ChainMemberDeclaration,
    reference: SettlementReference,
) -> AuthorizationItemEvaluation {
    let contract = decl.service_capabilities().registry_contract().clone();
    let attempt = build_attempt_context(AttemptContextOverrides {
        entitlement_contract: Some(contract),
        settlement_reference: Some(reference),
        ..AttemptContextOverrides::default()
    });
    build_authorization_item_evaluation(AuthorizationItemEvaluationOverrides {
        attempt_context: Some(attempt.clone()),
        declared_tau_soft_seconds: Some(DEFAULT_TAU_SOFT_SECONDS),
        valid_until_unix_seconds: Some(None),
        outcome: Some(AuthorizationEvaluationOutcome::Authorized {
            active_interval: attempt.credential_interval().clone(),
            recorded_envelope_digest: [0xA5_u8; BYTES64_IDENTIFIER_BYTES],
        }),
    })
}

/// Optional field overrides for [`build_verified_chain_declaration_and_head_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VerifiedChainDeclarationAndHeadConstructorParamsOverrides {
    /// Optional target chain helper selecting aligned defaults when individual fields are omitted.
    pub chain_identifier: Option<ChainIdentifier>,
    /// Optional replacement `member_declaration`.
    pub member_declaration: Option<ChainMemberDeclaration>,
    /// Optional replacement `canonical_head`.
    pub canonical_head: Option<SettlementReference>,
    /// Optional replacement `canonical_inspection`.
    pub canonical_inspection: Option<ReferenceTierInspectionView>,
}

/// Builds valid [`VerifiedChainDeclarationAndHeadConstructorParams`].
#[must_use]
pub fn build_verified_chain_declaration_and_head_constructor_params(
    overrides: VerifiedChainDeclarationAndHeadConstructorParamsOverrides,
) -> VerifiedChainDeclarationAndHeadConstructorParams {
    let chain = overrides
        .member_declaration
        .as_ref()
        .map(ChainMemberDeclaration::identifier)
        .or(overrides.chain_identifier)
        .unwrap_or(ChainIdentifier::Base);
    let member_declaration = overrides
        .member_declaration
        .unwrap_or_else(|| default_full_declaration_for_chain(chain));
    let canonical_head = overrides.canonical_head.unwrap_or_else(|| {
        default_reference_for_decl(
            &member_declaration,
            DEFAULT_HEAD_HEIGHT,
            SettlementTierIdentifier::Soft,
            DEFAULT_HEAD_TIMESTAMP,
        )
    });
    let canonical_inspection = overrides.canonical_inspection.unwrap_or_else(|| {
        default_inspection_for_reference(canonical_head, DEFAULT_OBSERVED_NOW, None)
    });
    VerifiedChainDeclarationAndHeadConstructorParams {
        member_declaration,
        canonical_head,
        canonical_inspection,
    }
}

/// Optional field overrides for [`build_verified_chain_declaration_and_head`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VerifiedChainDeclarationAndHeadOverrides {
    /// Optional target chain helper selecting aligned defaults when individual fields are omitted.
    pub chain_identifier: Option<ChainIdentifier>,
    /// Optional replacement `member_declaration`.
    pub member_declaration: Option<ChainMemberDeclaration>,
    /// Optional replacement `canonical_head`.
    pub canonical_head: Option<SettlementReference>,
    /// Optional replacement `canonical_inspection`.
    pub canonical_inspection: Option<ReferenceTierInspectionView>,
}

/// Builds a validated [`VerifiedChainDeclarationAndHead`].
#[must_use]
pub fn build_verified_chain_declaration_and_head(
    overrides: VerifiedChainDeclarationAndHeadOverrides,
) -> VerifiedChainDeclarationAndHead {
    VerifiedChainDeclarationAndHead::try_new(
        build_verified_chain_declaration_and_head_constructor_params(
            VerifiedChainDeclarationAndHeadConstructorParamsOverrides {
                chain_identifier: overrides.chain_identifier,
                member_declaration: overrides.member_declaration,
                canonical_head: overrides.canonical_head,
                canonical_inspection: overrides.canonical_inspection,
            },
        ),
    )
    .expect(
        "built VerifiedChainDeclarationAndHeadConstructorParams align chain, chain_id, and head",
    )
}

/// Optional field overrides for [`build_verified_substitute_posture_binding_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VerifiedSubstitutePostureBindingConstructorParamsOverrides {
    /// Optional replacement `verified_head`.
    pub verified_head: Option<VerifiedChainDeclarationAndHead>,
    /// Optional replacement `active_posture`.
    pub active_posture: Option<ChainSubstituteActivePosture>,
}

/// Builds valid [`VerifiedSubstitutePostureBindingConstructorParams`].
#[must_use]
pub fn build_verified_substitute_posture_binding_constructor_params(
    overrides: VerifiedSubstitutePostureBindingConstructorParamsOverrides,
) -> VerifiedSubstitutePostureBindingConstructorParams {
    VerifiedSubstitutePostureBindingConstructorParams {
        verified_head: overrides.verified_head.unwrap_or_else(|| {
            build_verified_chain_declaration_and_head(
                VerifiedChainDeclarationAndHeadOverrides::default(),
            )
        }),
        active_posture: overrides
            .active_posture
            .unwrap_or(ChainSubstituteActivePosture::HealthyCanonical),
    }
}

/// Optional field overrides for [`build_valid_chain_agnostic_posture_binding_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidChainAgnosticPostureBindingParamsOverrides {
    /// Optional replacement `verified_head`.
    pub verified_head: Option<VerifiedChainDeclarationAndHead>,
    /// Optional replacement `posture`.
    pub posture: Option<ChainSubstituteChainAgnosticPosture>,
}

/// Builds valid [`ValidChainAgnosticPostureBindingParams`].
#[must_use]
pub fn build_valid_chain_agnostic_posture_binding_params(
    overrides: ValidChainAgnosticPostureBindingParamsOverrides,
) -> ValidChainAgnosticPostureBindingParams {
    ValidChainAgnosticPostureBindingParams {
        verified_head: overrides.verified_head.unwrap_or_else(|| {
            build_verified_chain_declaration_and_head(
                VerifiedChainDeclarationAndHeadOverrides::default(),
            )
        }),
        posture: overrides
            .posture
            .unwrap_or(ChainSubstituteChainAgnosticPosture::HealthyCanonical),
    }
}

/// Optional field overrides for [`build_verified_substitute_posture_binding`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VerifiedSubstitutePostureBindingOverrides {
    /// Optional replacement `verified_head`.
    pub verified_head: Option<VerifiedChainDeclarationAndHead>,
    /// Optional replacement `active_posture`.
    pub active_posture: Option<ChainSubstituteActivePosture>,
}

/// Builds a validated [`VerifiedSubstitutePostureBinding`].
#[must_use]
pub fn build_verified_substitute_posture_binding(
    overrides: VerifiedSubstitutePostureBindingOverrides,
) -> VerifiedSubstitutePostureBinding {
    VerifiedSubstitutePostureBinding::try_new(
        build_verified_substitute_posture_binding_constructor_params(
            VerifiedSubstitutePostureBindingConstructorParamsOverrides {
                verified_head: overrides.verified_head,
                active_posture: overrides.active_posture,
            },
        ),
    )
    .expect("built VerifiedSubstitutePostureBindingConstructorParams satisfy posture invariants")
}

/// Optional field overrides for [`build_verified_authorized_evaluation_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VerifiedAuthorizedEvaluationConstructorParamsOverrides {
    /// Optional replacement `evaluation`.
    pub evaluation: Option<AuthorizationItemEvaluation>,
}

/// Builds valid [`VerifiedAuthorizedEvaluationConstructorParams`].
#[must_use]
pub fn build_verified_authorized_evaluation_constructor_params(
    overrides: VerifiedAuthorizedEvaluationConstructorParamsOverrides,
) -> VerifiedAuthorizedEvaluationConstructorParams {
    let evaluation = overrides.evaluation.unwrap_or_else(|| {
        let decl = default_full_declaration_for_chain(ChainIdentifier::Base);
        let head = default_reference_for_decl(
            &decl,
            DEFAULT_HEAD_HEIGHT,
            SettlementTierIdentifier::Soft,
            DEFAULT_HEAD_TIMESTAMP,
        );
        default_authorized_eval_for_decl(&decl, head)
    });
    VerifiedAuthorizedEvaluationConstructorParams { evaluation }
}

/// Optional field overrides for [`build_verified_authorized_evaluation`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VerifiedAuthorizedEvaluationOverrides {
    /// Optional replacement `evaluation`.
    pub evaluation: Option<AuthorizationItemEvaluation>,
}

/// Builds a validated [`VerifiedAuthorizedEvaluation`].
#[must_use]
pub fn build_verified_authorized_evaluation(
    overrides: VerifiedAuthorizedEvaluationOverrides,
) -> VerifiedAuthorizedEvaluation {
    VerifiedAuthorizedEvaluation::try_new(build_verified_authorized_evaluation_constructor_params(
        VerifiedAuthorizedEvaluationConstructorParamsOverrides {
            evaluation: overrides.evaluation,
        },
    ))
    .expect("built VerifiedAuthorizedEvaluationConstructorParams carry Authorized outcome")
}
