//! Unit tests for `AliasBindingRecordView`, `AssetParameterSetRecordView`, `EscrowAndClaimStateView`, `EntitlementSupplyStateView`, and `AssetLedgerStateView` (`FF-04`, `LI-01`, `LC-01`, `LC-03`, `LC-07`–`LC-10`, `R10`, `R11`, `R13`, `LC04`, `LC09`, `BS29`, `BS36`, `S23`, `S43`, `X33`).

use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, UpstreamAttestationPresence,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope,
};
use protocol_products::deployment_identity::{
    DeploymentIdConstructorParamsOverrides, DeploymentIdViewOverrides,
    EVM_UINT256_ENTITLEMENT_ID_BYTES, PaymentAssetKindIdentifier, PrincipalIdFormDescriptor,
    build_deployment_id, build_deployment_id_view,
};

use super::mock::build_principal_for_chain;
use super::{
    AliasBindingRecordView, AliasBindingRecordViewConstructorParamsOverrides,
    AliasBindingRecordViewOverrides, AssetLedgerStateView,
    AssetLedgerStateViewConstructorParamsOverrides, AssetParameterSetRecordView,
    AssetParameterSetRecordViewConstructorParamsOverrides, AssetParameterSetRecordViewOverrides,
    ChainIdentifier, ChainLedgerViewError, EntitlementSupplyStateView,
    EntitlementSupplyStateViewConstructorParamsOverrides, EntitlementSupplyStateViewOverrides,
    EscrowAndClaimStateView, EscrowAndClaimStateViewConstructorParamsOverrides,
    MAX_ALIAS_OPAQUE_KEY_BYTES, ParameterSetLifecycleState, SettlementReferenceOverrides,
    build_alias_binding_record_view, build_alias_binding_record_view_constructor_params,
    build_asset_ledger_state_view_constructor_params, build_asset_parameter_set_record_view,
    build_asset_parameter_set_record_view_constructor_params, build_entitlement_supply_state_view,
    build_entitlement_supply_state_view_constructor_params,
    build_escrow_and_claim_state_view_constructor_params, build_settlement_reference,
};

/// Covers: LC-01, LC-08, LC-09, BRANCH-ALIAS-AND-PARAMETER-SET-REFUSE-ATTESTATION-OR-RETIREMENT-VIOLATION, BRANCH-ALIAS-AND-PARAMETER-SET-VALID
/// Contract: AliasBindingRecordView::try_new enforces non-zero namespace_id, 1..=256 opaque_key, and UpstreamAttestationPresence field parity, while AssetParameterSetRecordView::try_new decodes ParameterSetProduct, checks digest/form/scope parity, and requires zero live entitlements on RetiredZeroLiveEntitlements.
/// Arrange: valid SignedSourceStatement and RecordedAbsence aliases, valid Live and RetiredZeroLiveEntitlements parameter sets, plus zero-namespace, empty-key, non-empty RecordedAbsence statement, mismatched IdentityScope, and nonzero-live retired parameter set.
/// Act: invoke AliasBindingRecordView::try_new and AssetParameterSetRecordView::try_new across valid and invalid inputs.
/// Assert: valid alias and parameter-set records succeed while invalid variants fail with exact ChainLedgerViewError variants.
#[test]
fn alias_and_parameter_set_records_enforce_attestation_bounds_and_zero_live_retirement() {
    // Arrange
    let valid_signed_alias = build_alias_binding_record_view_constructor_params(
        AliasBindingRecordViewConstructorParamsOverrides::default(),
    );
    let valid_absent_alias = build_alias_binding_record_view_constructor_params(
        AliasBindingRecordViewConstructorParamsOverrides {
            attestation_presence: Some(UpstreamAttestationPresence::RecordedAbsence),
            ..AliasBindingRecordViewConstructorParamsOverrides::default()
        },
    );
    let zero_ns_alias = build_alias_binding_record_view_constructor_params(
        AliasBindingRecordViewConstructorParamsOverrides {
            namespace_id: Some([0_u8; EVM_UINT256_ENTITLEMENT_ID_BYTES]),
            ..AliasBindingRecordViewConstructorParamsOverrides::default()
        },
    );
    let empty_key_alias = build_alias_binding_record_view_constructor_params(
        AliasBindingRecordViewConstructorParamsOverrides {
            opaque_key: Some(Vec::new()),
            ..AliasBindingRecordViewConstructorParamsOverrides::default()
        },
    );
    let bad_absent_alias = build_alias_binding_record_view_constructor_params(
        AliasBindingRecordViewConstructorParamsOverrides {
            attestation_presence: Some(UpstreamAttestationPresence::RecordedAbsence),
            signed_statement_bytes: Some(vec![0xAA_u8; 4]),
            ..AliasBindingRecordViewConstructorParamsOverrides::default()
        },
    );
    let valid_retired_pset = build_asset_parameter_set_record_view_constructor_params(
        AssetParameterSetRecordViewConstructorParamsOverrides {
            lifecycle_state: Some(ParameterSetLifecycleState::RetiredZeroLiveEntitlements),
            live_entitlement_count: Some(0),
            ..AssetParameterSetRecordViewConstructorParamsOverrides::default()
        },
    );
    let bad_scope_pset = build_asset_parameter_set_record_view_constructor_params(
        AssetParameterSetRecordViewConstructorParamsOverrides {
            identity_scope: Some(IdentityScope::Entitlement),
            ..AssetParameterSetRecordViewConstructorParamsOverrides::default()
        },
    );
    let nonzero_retired_pset = build_asset_parameter_set_record_view_constructor_params(
        AssetParameterSetRecordViewConstructorParamsOverrides {
            lifecycle_state: Some(ParameterSetLifecycleState::RetiredZeroLiveEntitlements),
            live_entitlement_count: Some(3),
            ..AssetParameterSetRecordViewConstructorParamsOverrides::default()
        },
    );

    // Act
    let signed_res = AliasBindingRecordView::try_new(valid_signed_alias);
    let absent_res = AliasBindingRecordView::try_new(valid_absent_alias);
    let retired_res = AssetParameterSetRecordView::try_new(valid_retired_pset);

    // Assert
    assert_eq!(
        signed_res
            .as_ref()
            .map(AliasBindingRecordView::attestation_presence),
        Ok(UpstreamAttestationPresence::SignedSourceStatement)
    );
    assert_eq!(
        absent_res
            .as_ref()
            .map(AliasBindingRecordView::attestation_presence),
        Ok(UpstreamAttestationPresence::RecordedAbsence)
    );
    assert_eq!(
        retired_res
            .as_ref()
            .map(AssetParameterSetRecordView::live_entitlement_count),
        Ok(0)
    );
    assert_eq!(
        AliasBindingRecordView::try_new(zero_ns_alias),
        Err(ChainLedgerViewError::InvalidAliasBindingRecord)
    );
    assert_eq!(
        AliasBindingRecordView::try_new(empty_key_alias),
        Err(ChainLedgerViewError::CollectionCountOutOfBounds {
            min_items: 1,
            max_items: MAX_ALIAS_OPAQUE_KEY_BYTES,
            actual_items: 0,
        })
    );
    assert_eq!(
        AliasBindingRecordView::try_new(bad_absent_alias),
        Err(ChainLedgerViewError::InvalidAliasBindingRecord)
    );
    assert_eq!(
        AssetParameterSetRecordView::try_new(bad_scope_pset),
        Err(ChainLedgerViewError::RecordFieldMismatch)
    );
    assert_eq!(
        AssetParameterSetRecordView::try_new(nonzero_retired_pset),
        Err(
            ChainLedgerViewError::RetiredParameterSetHasLiveEntitlements {
                live_entitlement_count: 3,
            }
        )
    );
} // alias_and_parameter_set_records_enforce_attestation_bounds_and_zero_live_retirement

/// Covers: LC-01, LC-03, LC-07, LC-10, R10, BS36, X33, BRANCH-ESCROW-AND-SUPPLY-REFUSE-CAP-PRICING-OR-CLAIM-VIOLATION, BRANCH-ESCROW-AND-SUPPLY-VALID
/// Contract: EscrowAndClaimStateView::try_new enforces $0.00 FirstFinderEscrow and explicit VoucherNonce + ML-DSA-87 anchor on claimed escrow, while EntitlementSupplyStateView::try_new refuses has_protocol_supply_cap == true, active_live_count > minted_count, and mismatched (unit_price_atomic, payment_asset_kind).
/// Arrange: valid unclaimed FirstFinderEscrow and claimed ExplicitPublisher escrow params, valid free and priced unbounded supply params, plus nonzero-escrow, missing-voucher-nonce claim, protocol-capped supply, live > minted supply, and priced-without-asset-kind supply.
/// Act: invoke EscrowAndClaimStateView::try_new and EntitlementSupplyStateView::try_new across valid and invalid inputs.
/// Assert: valid escrow/claim and unbounded supply views succeed while each violation fails with its exact ChainLedgerViewError.
#[test]
fn escrow_claim_and_unbounded_supply_enforce_zero_price_escrow_pq_anchor_and_no_protocol_cap() {
    // Arrange
    let valid_escrow = build_escrow_and_claim_state_view_constructor_params(
        EscrowAndClaimStateViewConstructorParamsOverrides::default(),
    );
    let valid_claimed = build_escrow_and_claim_state_view_constructor_params(
        EscrowAndClaimStateViewConstructorParamsOverrides {
            claimed_from_escrow: Some(true),
            ..EscrowAndClaimStateViewConstructorParamsOverrides::default()
        },
    );
    let nonzero_escrow = build_escrow_and_claim_state_view_constructor_params(
        EscrowAndClaimStateViewConstructorParamsOverrides {
            authority_posture: Some(DeploymentAuthorityPosture::FirstFinderEscrow),
            escrowed_at_zero_price: Some(false),
            ..EscrowAndClaimStateViewConstructorParamsOverrides::default()
        },
    );
    let claim_missing_nonce = build_escrow_and_claim_state_view_constructor_params(
        EscrowAndClaimStateViewConstructorParamsOverrides {
            claimed_from_escrow: Some(true),
            settled_claim_voucher_nonce: Some(None),
            ..EscrowAndClaimStateViewConstructorParamsOverrides::default()
        },
    );
    let valid_priced_supply = build_entitlement_supply_state_view_constructor_params(
        EntitlementSupplyStateViewConstructorParamsOverrides {
            minted_count: Some(50),
            active_live_count: Some(40),
            unit_price_atomic: Some(1_000),
            payment_asset_kind: Some(Some(PaymentAssetKindIdentifier::Native)),
            ..EntitlementSupplyStateViewConstructorParamsOverrides::default()
        },
    );
    let capped_supply = build_entitlement_supply_state_view_constructor_params(
        EntitlementSupplyStateViewConstructorParamsOverrides {
            has_protocol_supply_cap: Some(true),
            ..EntitlementSupplyStateViewConstructorParamsOverrides::default()
        },
    );
    let live_gt_minted = build_entitlement_supply_state_view_constructor_params(
        EntitlementSupplyStateViewConstructorParamsOverrides {
            minted_count: Some(5),
            active_live_count: Some(6),
            ..EntitlementSupplyStateViewConstructorParamsOverrides::default()
        },
    );
    let priced_no_kind = build_entitlement_supply_state_view_constructor_params(
        EntitlementSupplyStateViewConstructorParamsOverrides {
            unit_price_atomic: Some(500),
            payment_asset_kind: Some(None),
            ..EntitlementSupplyStateViewConstructorParamsOverrides::default()
        },
    );

    // Act
    let escrow_res = EscrowAndClaimStateView::try_new(valid_escrow);
    let claimed_res = EscrowAndClaimStateView::try_new(valid_claimed);
    let supply_res = EntitlementSupplyStateView::try_new(valid_priced_supply);

    // Assert
    assert_eq!(
        escrow_res
            .as_ref()
            .map(EscrowAndClaimStateView::claimed_from_escrow),
        Ok(false)
    );
    assert_eq!(
        claimed_res
            .as_ref()
            .map(EscrowAndClaimStateView::claimed_from_escrow),
        Ok(true)
    );
    assert_eq!(
        supply_res
            .as_ref()
            .map(EntitlementSupplyStateView::active_live_count),
        Ok(40)
    );
    assert_eq!(
        EscrowAndClaimStateView::try_new(nonzero_escrow),
        Err(ChainLedgerViewError::InvalidEscrowOrClaimState)
    );
    assert_eq!(
        EscrowAndClaimStateView::try_new(claim_missing_nonce),
        Err(ChainLedgerViewError::InvalidEscrowOrClaimState)
    );
    assert_eq!(
        EntitlementSupplyStateView::try_new(capped_supply),
        Err(ChainLedgerViewError::ProtocolSupplyCapForbidden)
    );
    assert_eq!(
        EntitlementSupplyStateView::try_new(live_gt_minted),
        Err(ChainLedgerViewError::SupplyCountInconsistent)
    );
    assert_eq!(
        EntitlementSupplyStateView::try_new(priced_no_kind),
        Err(ChainLedgerViewError::SupplyCountInconsistent)
    );
} // escrow_claim_and_unbounded_supply_enforce_zero_price_escrow_pq_anchor_and_no_protocol_cap

/// Covers: FF-04, LI-01, LC-01, LC-03, LC-07, LC-08, LC-09, R10, R11, R13, LC04, LC09, BS29, S23, S43, X33, BRANCH-ASSET-LEDGER-STATE-REFUSE-WIDTH-ANCHOR-OR-SET-INCONSISTENCY, BRANCH-ASSET-LEDGER-STATE-VALID
/// Contract: AssetLedgerStateView::try_new validates chain principal widths, ML-DSA-87 PqKeyCommitment, LI-01 ContentTermsProduct, Base/Chain_PQ pricing policy, non-classical parameter sets on Chain_PQ, >= 1 Live parameter set when deployed, checked u64 live-count sum parity, duplicate-free sets/deployments, and strictly ascending append-only aliases.
/// Arrange: valid Chain_PQ AssetLedgerStateViewConstructorParams plus wrong-width authority principal, standalone classical parameter set on Chain_PQ, deployed asset with only retired parameter sets, mismatched supply active_live_count sum, duplicate deployment_ids, and non-ascending alias append_sequence.
/// Act: invoke AssetLedgerStateView::try_new across valid and invalid inputs.
/// Assert: valid Chain_PQ asset view succeeds while every violated invariant fails closed with its exact ChainLedgerViewError.
#[test]
fn asset_ledger_state_enforces_principal_widths_pq_anchor_live_sets_supply_sum_and_ascending_aliases()
 {
    // Arrange
    let pq_ref = build_settlement_reference(SettlementReferenceOverrides {
        chain_identifier: Some(ChainIdentifier::ChainPq),
        ..SettlementReferenceOverrides::default()
    });
    let valid_pq = build_asset_ledger_state_view_constructor_params(
        AssetLedgerStateViewConstructorParamsOverrides {
            settlement_reference: Some(pq_ref),
            ..AssetLedgerStateViewConstructorParamsOverrides::default()
        },
    );
    let wrong_principal = build_asset_ledger_state_view_constructor_params(
        AssetLedgerStateViewConstructorParamsOverrides {
            settlement_reference: Some(pq_ref),
            authority_principal: Some(build_principal_for_chain(ChainIdentifier::Base, 0x31)),
            ..AssetLedgerStateViewConstructorParamsOverrides::default()
        },
    );
    let classical_pset =
        build_asset_parameter_set_record_view(AssetParameterSetRecordViewOverrides {
            asset_root: Some(valid_pq.asset_root),
            credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
            ..AssetParameterSetRecordViewOverrides::default()
        });
    let classical_on_pq = build_asset_ledger_state_view_constructor_params(
        AssetLedgerStateViewConstructorParamsOverrides {
            settlement_reference: Some(pq_ref),
            asset_root: Some(valid_pq.asset_root),
            parameter_sets: Some(vec![classical_pset]),
            ..AssetLedgerStateViewConstructorParamsOverrides::default()
        },
    );
    let retired_only =
        build_asset_parameter_set_record_view(AssetParameterSetRecordViewOverrides {
            asset_root: Some(valid_pq.asset_root),
            lifecycle_state: Some(ParameterSetLifecycleState::RetiredZeroLiveEntitlements),
            live_entitlement_count: Some(0),
            ..AssetParameterSetRecordViewOverrides::default()
        });
    let no_live_for_deployed = build_asset_ledger_state_view_constructor_params(
        AssetLedgerStateViewConstructorParamsOverrides {
            settlement_reference: Some(pq_ref),
            asset_root: Some(valid_pq.asset_root),
            parameter_sets: Some(vec![retired_only]),
            ..AssetLedgerStateViewConstructorParamsOverrides::default()
        },
    );
    let mismatched_supply = build_asset_ledger_state_view_constructor_params(
        AssetLedgerStateViewConstructorParamsOverrides {
            settlement_reference: Some(pq_ref),
            supply_state: Some(build_entitlement_supply_state_view(
                EntitlementSupplyStateViewOverrides {
                    minted_count: Some(99),
                    active_live_count: Some(99),
                    ..EntitlementSupplyStateViewOverrides::default()
                },
            )),
            ..AssetLedgerStateViewConstructorParamsOverrides::default()
        },
    );
    let dep = build_deployment_id(DeploymentIdConstructorParamsOverrides {
        form_descriptor: None,
        view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
            bytes: Some([0x7E_u8; 64]),
        })),
    });
    let dup_deployments = build_asset_ledger_state_view_constructor_params(
        AssetLedgerStateViewConstructorParamsOverrides {
            settlement_reference: Some(pq_ref),
            deployment_ids: Some(vec![dep.clone(), dep]),
            ..AssetLedgerStateViewConstructorParamsOverrides::default()
        },
    );
    let alias_two = build_alias_binding_record_view(AliasBindingRecordViewOverrides {
        bound_asset_root: Some(valid_pq.asset_root),
        append_sequence: Some(2),
        ..AliasBindingRecordViewOverrides::default()
    });
    let alias_one = build_alias_binding_record_view(AliasBindingRecordViewOverrides {
        bound_asset_root: Some(valid_pq.asset_root),
        append_sequence: Some(1),
        ..AliasBindingRecordViewOverrides::default()
    });
    let non_ascending_aliases = build_asset_ledger_state_view_constructor_params(
        AssetLedgerStateViewConstructorParamsOverrides {
            settlement_reference: Some(pq_ref),
            asset_root: Some(valid_pq.asset_root),
            alias_bindings: Some(vec![alias_two, alias_one]),
            ..AssetLedgerStateViewConstructorParamsOverrides::default()
        },
    );

    // Act
    let valid_res = AssetLedgerStateView::try_new(valid_pq);

    // Assert
    assert_eq!(
        valid_res
            .as_ref()
            .map(AssetLedgerStateView::settlement_reference),
        Ok(&pq_ref)
    );
    assert_eq!(
        AssetLedgerStateView::try_new(wrong_principal),
        Err(ChainLedgerViewError::PrincipalFormMismatch {
            chain: ChainIdentifier::ChainPq,
            actual_form: PrincipalIdFormDescriptor::EvmBytes20,
        })
    );
    assert_eq!(
        AssetLedgerStateView::try_new(classical_on_pq),
        Err(
            ChainLedgerViewError::StandaloneClassicalCapabilityRefusedOnChainPq {
                capability: AlgebraicCapabilityChoice::Bls12_381,
            }
        )
    );
    assert_eq!(
        AssetLedgerStateView::try_new(no_live_for_deployed),
        Err(ChainLedgerViewError::NoLiveParameterSetForDeployedAsset)
    );
    assert_eq!(
        AssetLedgerStateView::try_new(mismatched_supply),
        Err(ChainLedgerViewError::SupplyCountInconsistent)
    );
    assert_eq!(
        AssetLedgerStateView::try_new(dup_deployments),
        Err(ChainLedgerViewError::DuplicateCollectionKey)
    );
    assert_eq!(
        AssetLedgerStateView::try_new(non_ascending_aliases),
        Err(ChainLedgerViewError::NonAscendingSequenceOrder)
    );
} // asset_ledger_state_enforces_principal_widths_pq_anchor_live_sets_supply_sum_and_ascending_aliases
