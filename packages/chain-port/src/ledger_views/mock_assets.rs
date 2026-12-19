//! Reusable `test-support` builders for `AliasBindingRecordView`, `AssetParameterSetRecordView`, `EscrowAndClaimStateView`, `EntitlementSupplyStateView`, and `AssetLedgerStateView`.

#![allow(clippy::expect_used)]

use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, UpstreamAttestationPresence,
};
use protocol_products::credential_forms::{
    C12MpParameterSetMaterialViewOverrides, CredentialForm, IdentityScope,
    ParameterSetFormDescriptor, ParameterSetProduct, ParameterSetProductConstructorParamsOverrides,
    ParameterSetProductReceiptParams, ParameterSetView, build_c12_mp_parameter_set_material_view,
    build_parameter_set_product,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParamsOverrides,
    ContentTermsProduct, ContentTermsProductConstructorParamsOverrides, DeploymentId,
    DeploymentIdConstructorParamsOverrides, EVM_UINT256_ENTITLEMENT_ID_BYTES, ParameterSetDigest,
    ParameterSetDigestConstructorParamsOverrides, PaymentAssetKindIdentifier, PrincipalId,
    build_compatibility_suite_id, build_content_terms_product, build_deployment_id,
    build_parameter_set_digest,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimProofClassIdentifier, VoucherNonce, VoucherNonceConstructorParamsOverrides,
    build_voucher_nonce,
};
use protocol_products::key_commitment::{
    PqKeyCommitment, PqKeyCommitmentConstructorParamsOverrides, SignatureSchemeId,
    build_pq_key_commitment,
};
use protocol_products::merkle_commitment::{
    MerkleRoot, MerkleRootConstructorParamsOverrides, build_merkle_root,
};

use super::interface::{
    BFreezeContinuityPosture, BaseCatalogPricingPolicy, ChainIdentifier, ParameterSetLifecycleState,
};
use super::interface_assets::{
    AliasBindingRecordView, AliasBindingRecordViewConstructorParams, AssetLedgerStateView,
    AssetLedgerStateViewConstructorParams, AssetParameterSetRecordView,
    AssetParameterSetRecordViewConstructorParams, EntitlementSupplyStateView,
    EntitlementSupplyStateViewConstructorParams, EscrowAndClaimStateView,
    EscrowAndClaimStateViewConstructorParams,
};
use super::interface_references_and_auth::SettlementReference;
use super::mock::{
    SettlementReferenceOverrides, build_principal_for_chain, build_settlement_reference,
    declare_copy_view_builder_from_params, declare_view_builder_from_params,
};

/// Builds valid [`AliasBindingRecordViewConstructorParams`].
#[must_use]
pub fn build_alias_binding_record_view_constructor_params(
    overrides: AliasBindingRecordViewConstructorParamsOverrides,
) -> AliasBindingRecordViewConstructorParams {
    let attestation_presence = overrides
        .attestation_presence
        .unwrap_or(UpstreamAttestationPresence::SignedSourceStatement);
    let (default_scheme, default_commit, default_stmt) = match attestation_presence {
        UpstreamAttestationPresence::SignedSourceStatement => (
            Some(SignatureSchemeId::MlDsa87),
            Some([0x51_u8; BYTES64_IDENTIFIER_BYTES]),
            b"chaintorrent-alias-attestation-v1".to_vec(),
        ),
        UpstreamAttestationPresence::RecordedAbsence => (None, None, Vec::new()),
    };
    AliasBindingRecordViewConstructorParams {
        namespace_id: overrides
            .namespace_id
            .unwrap_or([0x41_u8; EVM_UINT256_ENTITLEMENT_ID_BYTES]),
        opaque_key: overrides
            .opaque_key
            .unwrap_or_else(|| b"pkg:cargo/chaintorrent@0.1.0".to_vec()),
        append_sequence: overrides.append_sequence.unwrap_or(1),
        bound_asset_root: overrides
            .bound_asset_root
            .unwrap_or_else(|| build_merkle_root(MerkleRootConstructorParamsOverrides::default())),
        attestation_presence,
        source_signer_scheme: overrides.source_signer_scheme.unwrap_or(default_scheme),
        source_key_commitment: overrides.source_key_commitment.unwrap_or(default_commit),
        signed_statement_bytes: overrides.signed_statement_bytes.unwrap_or(default_stmt),
        recorded_at_block_height: overrides.recorded_at_block_height.unwrap_or(100),
    }
}

declare_view_builder_from_params!(
    with_params_overrides
    AliasBindingRecordView,
    AliasBindingRecordViewOverrides,
    build_alias_binding_record_view,
    AliasBindingRecordViewConstructorParamsOverrides,
    build_alias_binding_record_view_constructor_params,
    "built AliasBindingRecordViewConstructorParams satisfy alias invariants",
    {
        /// Optional replacement `namespace_id`.
        namespace_id: [u8; EVM_UINT256_ENTITLEMENT_ID_BYTES],
        /// Optional replacement `opaque_key`.
        opaque_key: Vec<u8>,
        /// Optional replacement `append_sequence`.
        append_sequence: u64,
        /// Optional replacement `bound_asset_root`.
        bound_asset_root: MerkleRoot,
        /// Optional replacement `attestation_presence`.
        attestation_presence: UpstreamAttestationPresence,
        /// Optional replacement `source_signer_scheme`.
        source_signer_scheme: Option<SignatureSchemeId>,
        /// Optional replacement `source_key_commitment`.
        source_key_commitment: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
        /// Optional replacement `signed_statement_bytes`.
        signed_statement_bytes: Vec<u8>,
        /// Optional replacement `recorded_at_block_height`.
        recorded_at_block_height: u64,
    }
);

/// Builds valid [`AssetParameterSetRecordViewConstructorParams`], defaulting to post-quantum `C12MpCat5Asset` so the set is admissible on both `Base` and `ChainPq`.
#[must_use]
pub fn build_asset_parameter_set_record_view_constructor_params(
    overrides: AssetParameterSetRecordViewConstructorParamsOverrides,
) -> AssetParameterSetRecordViewConstructorParams {
    let parameter_set = match (
        overrides.parameter_set,
        overrides.parameter_set_digest.as_ref(),
        overrides.credential_form,
    ) {
        (Some(explicit_ps), _, _) => explicit_ps,
        (None, maybe_digest, maybe_form) => {
            let cred_form = maybe_form.unwrap_or(CredentialForm::C12MpCat5Asset);
            let ps_form = ParameterSetFormDescriptor::from_credential_form(cred_form);
            match maybe_digest {
                Some(digest) if ps_form == ParameterSetFormDescriptor::C12MpCat5Asset => {
                    build_parameter_set_product(ParameterSetProductConstructorParamsOverrides {
                        form_descriptor: Some(ps_form),
                        view: Some(ParameterSetView::C12MpCat5Asset(
                            build_c12_mp_parameter_set_material_view(
                                C12MpParameterSetMaterialViewOverrides {
                                    parameter_set_digest: Some(digest.clone()),
                                    ..C12MpParameterSetMaterialViewOverrides::default()
                                },
                            ),
                        )),
                    })
                }
                Some(_) | None => {
                    build_parameter_set_product(ParameterSetProductConstructorParamsOverrides {
                        form_descriptor: Some(ps_form),
                        view: None,
                    })
                }
            }
        }
    };
    let decoded = parameter_set
        .decode_receipt(ParameterSetProductReceiptParams {
            accepted_form: parameter_set.form_descriptor(),
        })
        .ok();
    let parameter_set_digest = overrides.parameter_set_digest.unwrap_or_else(|| {
        decoded
            .as_ref()
            .map(|v| v.parameter_set_digest().clone())
            .unwrap_or_else(|| {
                build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
            })
    });
    let credential_form = overrides.credential_form.unwrap_or_else(|| {
        decoded
            .as_ref()
            .map(ParameterSetView::credential_form)
            .unwrap_or(CredentialForm::C12MpCat5Asset)
    });
    let identity_scope = overrides
        .identity_scope
        .unwrap_or_else(|| credential_form.identity_scope());
    let lifecycle_state = overrides
        .lifecycle_state
        .unwrap_or(ParameterSetLifecycleState::Live);
    let default_live_count = match lifecycle_state {
        ParameterSetLifecycleState::Live => 4,
        ParameterSetLifecycleState::RetiredZeroLiveEntitlements => 0,
    };
    AssetParameterSetRecordViewConstructorParams {
        asset_root: overrides
            .asset_root
            .unwrap_or_else(|| build_merkle_root(MerkleRootConstructorParamsOverrides::default())),
        parameter_set_digest,
        compatibility_suite_id: overrides.compatibility_suite_id.unwrap_or_else(|| {
            build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides::default())
        }),
        parameter_set,
        credential_form,
        identity_scope,
        lifecycle_state,
        live_entitlement_count: overrides
            .live_entitlement_count
            .unwrap_or(default_live_count),
        registered_at_block_height: overrides.registered_at_block_height.unwrap_or(50),
    }
}

declare_view_builder_from_params!(
    with_params_overrides
    AssetParameterSetRecordView,
    AssetParameterSetRecordViewOverrides,
    build_asset_parameter_set_record_view,
    AssetParameterSetRecordViewConstructorParamsOverrides,
    build_asset_parameter_set_record_view_constructor_params,
    "built AssetParameterSetRecordViewConstructorParams satisfy parameter-set invariants",
    {
        /// Optional replacement `asset_root`.
        asset_root: MerkleRoot,
        /// Optional replacement `parameter_set_digest`.
        parameter_set_digest: ParameterSetDigest,
        /// Optional replacement `compatibility_suite_id`.
        compatibility_suite_id: CompatibilitySuiteId,
        /// Optional replacement `parameter_set`.
        parameter_set: ParameterSetProduct,
        /// Optional replacement `credential_form`.
        credential_form: CredentialForm,
        /// Optional replacement `identity_scope`.
        identity_scope: IdentityScope,
        /// Optional replacement `lifecycle_state`.
        lifecycle_state: ParameterSetLifecycleState,
        /// Optional replacement `live_entitlement_count`.
        live_entitlement_count: u64,
        /// Optional replacement `registered_at_block_height`.
        registered_at_block_height: u64,
    }
);

/// Builds valid [`EscrowAndClaimStateViewConstructorParams`].
#[must_use]
pub fn build_escrow_and_claim_state_view_constructor_params(
    overrides: EscrowAndClaimStateViewConstructorParamsOverrides,
) -> EscrowAndClaimStateViewConstructorParams {
    let claimed_from_escrow = overrides.claimed_from_escrow.unwrap_or(false);
    let authority_posture = overrides.authority_posture.unwrap_or({
        if claimed_from_escrow {
            DeploymentAuthorityPosture::ExplicitPublisher
        } else {
            DeploymentAuthorityPosture::FirstFinderEscrow
        }
    });
    let needs_bootstrap =
        authority_posture == DeploymentAuthorityPosture::FirstFinderEscrow || claimed_from_escrow;
    let default_dep = if needs_bootstrap {
        Some(build_deployment_id(
            DeploymentIdConstructorParamsOverrides::default(),
        ))
    } else {
        None
    };
    let default_pset = if needs_bootstrap {
        Some(build_parameter_set_digest(
            ParameterSetDigestConstructorParamsOverrides::default(),
        ))
    } else {
        None
    };
    let (def_vk, def_nonce, def_class, def_princ, def_pq) = if claimed_from_escrow {
        (
            Some([0x61_u8; BYTES64_IDENTIFIER_BYTES]),
            Some(build_voucher_nonce(
                VoucherNonceConstructorParamsOverrides::default(),
            )),
            Some(ClaimProofClassIdentifier::Provenance),
            Some(build_principal_for_chain(ChainIdentifier::Base, 0x62)),
            Some(build_pq_key_commitment(
                PqKeyCommitmentConstructorParamsOverrides::default(),
            )),
        )
    } else {
        (None, None, None, None, None)
    };
    EscrowAndClaimStateViewConstructorParams {
        authority_posture,
        claimed_from_escrow,
        escrowed_at_zero_price: overrides.escrowed_at_zero_price.unwrap_or(true),
        bootstrap_deployment_id: overrides.bootstrap_deployment_id.unwrap_or(default_dep),
        bootstrap_parameter_set_digest: overrides
            .bootstrap_parameter_set_digest
            .unwrap_or(default_pset),
        claim_verifier_key_id: overrides.claim_verifier_key_id.unwrap_or(def_vk),
        settled_claim_voucher_nonce: overrides.settled_claim_voucher_nonce.unwrap_or(def_nonce),
        claim_proof_class: overrides.claim_proof_class.unwrap_or(def_class),
        claimed_authority_principal: overrides.claimed_authority_principal.unwrap_or(def_princ),
        claimed_authority_pq_commitment: overrides
            .claimed_authority_pq_commitment
            .unwrap_or(def_pq),
    }
}

declare_view_builder_from_params!(
    with_params_overrides
    EscrowAndClaimStateView,
    EscrowAndClaimStateViewOverrides,
    build_escrow_and_claim_state_view,
    EscrowAndClaimStateViewConstructorParamsOverrides,
    build_escrow_and_claim_state_view_constructor_params,
    "built EscrowAndClaimStateViewConstructorParams satisfy escrow/claim invariants",
    {
        /// Optional replacement `authority_posture`.
        authority_posture: DeploymentAuthorityPosture,
        /// Optional replacement `claimed_from_escrow`.
        claimed_from_escrow: bool,
        /// Optional replacement `escrowed_at_zero_price`.
        escrowed_at_zero_price: bool,
        /// Optional replacement `bootstrap_deployment_id`.
        bootstrap_deployment_id: Option<DeploymentId>,
        /// Optional replacement `bootstrap_parameter_set_digest`.
        bootstrap_parameter_set_digest: Option<ParameterSetDigest>,
        /// Optional replacement `claim_verifier_key_id`.
        claim_verifier_key_id: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
        /// Optional replacement `settled_claim_voucher_nonce`.
        settled_claim_voucher_nonce: Option<VoucherNonce>,
        /// Optional replacement `claim_proof_class`.
        claim_proof_class: Option<ClaimProofClassIdentifier>,
        /// Optional replacement `claimed_authority_principal`.
        claimed_authority_principal: Option<PrincipalId>,
        /// Optional replacement `claimed_authority_pq_commitment`.
        claimed_authority_pq_commitment: Option<PqKeyCommitment>,
    }
);

/// Builds valid [`EntitlementSupplyStateViewConstructorParams`].
#[must_use]
pub fn build_entitlement_supply_state_view_constructor_params(
    overrides: EntitlementSupplyStateViewConstructorParamsOverrides,
) -> EntitlementSupplyStateViewConstructorParams {
    let active_live_count = overrides.active_live_count.unwrap_or(4);
    let minted_count = overrides
        .minted_count
        .unwrap_or_else(|| active_live_count.max(4));
    let unit_price_atomic = overrides.unit_price_atomic.unwrap_or(0);
    let default_kind = if unit_price_atomic > 0 {
        Some(PaymentAssetKindIdentifier::ContractAsset)
    } else {
        None
    };
    EntitlementSupplyStateViewConstructorParams {
        minting_enabled: overrides.minting_enabled.unwrap_or(true),
        minted_count,
        active_live_count,
        has_protocol_supply_cap: overrides.has_protocol_supply_cap.unwrap_or(false),
        unit_price_atomic,
        payment_asset_kind: overrides.payment_asset_kind.unwrap_or(default_kind),
    }
}

declare_copy_view_builder_from_params!(
    with_params_overrides
    EntitlementSupplyStateView,
    EntitlementSupplyStateViewOverrides,
    build_entitlement_supply_state_view,
    EntitlementSupplyStateViewConstructorParamsOverrides,
    build_entitlement_supply_state_view_constructor_params,
    "built EntitlementSupplyStateViewConstructorParams satisfy R10 unbounded supply bounds",
    {
        /// Optional replacement `minting_enabled`.
        minting_enabled: bool,
        /// Optional replacement `minted_count`.
        minted_count: u64,
        /// Optional replacement `active_live_count`.
        active_live_count: u64,
        /// Optional replacement `has_protocol_supply_cap`.
        has_protocol_supply_cap: bool,
        /// Optional replacement `unit_price_atomic`.
        unit_price_atomic: u128,
        /// Optional replacement `payment_asset_kind`.
        payment_asset_kind: Option<PaymentAssetKindIdentifier>,
    }
);

/// Builds valid [`AssetLedgerStateViewConstructorParams`].
#[must_use]
pub fn build_asset_ledger_state_view_constructor_params(
    overrides: AssetLedgerStateViewConstructorParamsOverrides,
) -> AssetLedgerStateViewConstructorParams {
    let settlement_reference = overrides
        .settlement_reference
        .unwrap_or_else(|| build_settlement_reference(SettlementReferenceOverrides::default()));
    let chain = settlement_reference.chain_identifier();
    let asset_root = overrides
        .asset_root
        .unwrap_or_else(|| build_merkle_root(MerkleRootConstructorParamsOverrides::default()));
    let parameter_sets = overrides.parameter_sets.unwrap_or_else(|| {
        vec![build_asset_parameter_set_record_view(
            AssetParameterSetRecordViewOverrides {
                asset_root: Some(asset_root),
                ..AssetParameterSetRecordViewOverrides::default()
            },
        )]
    });
    let live_sum: u64 = parameter_sets
        .iter()
        .map(AssetParameterSetRecordView::live_entitlement_count)
        .fold(0_u64, u64::saturating_add);
    let supply_state = overrides.supply_state.unwrap_or_else(|| {
        build_entitlement_supply_state_view(EntitlementSupplyStateViewOverrides {
            minted_count: Some(live_sum.max(4)),
            active_live_count: Some(live_sum),
            ..EntitlementSupplyStateViewOverrides::default()
        })
    });
    let is_priced = supply_state.unit_price_atomic() > 0;
    let default_base_policy = match chain {
        ChainIdentifier::Base => {
            if is_priced {
                Some(BaseCatalogPricingPolicy::ProjectDogfoodFlowProof)
            } else {
                Some(BaseCatalogPricingPolicy::PublicPlaintextZeroPrice)
            }
        }
        ChainIdentifier::ChainPq => None,
    };
    let default_continuity = match chain {
        ChainIdentifier::Base => BFreezeContinuityPosture::PreCutoverBaseLive,
        ChainIdentifier::ChainPq => BFreezeContinuityPosture::ImportedHardBFreezeSnapshot,
    };
    let default_posture = if is_priced {
        DeploymentAuthorityPosture::ExplicitPublisher
    } else {
        DeploymentAuthorityPosture::FirstFinderEscrow
    };
    AssetLedgerStateViewConstructorParams {
        settlement_reference,
        asset_root,
        authority_principal: overrides
            .authority_principal
            .unwrap_or_else(|| build_principal_for_chain(chain, 0x71)),
        authority_pq_commitment: overrides.authority_pq_commitment.unwrap_or_else(|| {
            build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides::default())
        }),
        entitlement_contract: overrides
            .entitlement_contract
            .unwrap_or_else(|| build_principal_for_chain(chain, 0x72)),
        issuance_authority: overrides
            .issuance_authority
            .unwrap_or_else(|| build_principal_for_chain(chain, 0x73)),
        content_terms: overrides.content_terms.unwrap_or_else(|| {
            build_content_terms_product(ContentTermsProductConstructorParamsOverrides::default())
        }),
        base_pricing_policy: overrides.base_pricing_policy.unwrap_or(default_base_policy),
        b_freeze_continuity: overrides.b_freeze_continuity.unwrap_or(default_continuity),
        escrow_and_claim: overrides.escrow_and_claim.unwrap_or_else(|| {
            build_escrow_and_claim_state_view(EscrowAndClaimStateViewOverrides {
                authority_posture: Some(default_posture),
                ..EscrowAndClaimStateViewOverrides::default()
            })
        }),
        supply_state,
        parameter_sets,
        deployment_ids: overrides.deployment_ids.unwrap_or_else(|| {
            vec![build_deployment_id(
                DeploymentIdConstructorParamsOverrides::default(),
            )]
        }),
        alias_bindings: overrides.alias_bindings.unwrap_or_else(|| {
            vec![build_alias_binding_record_view(
                AliasBindingRecordViewOverrides {
                    bound_asset_root: Some(asset_root),
                    ..AliasBindingRecordViewOverrides::default()
                },
            )]
        }),
    }
}

declare_view_builder_from_params!(
    with_params_overrides
    AssetLedgerStateView,
    AssetLedgerStateViewOverrides,
    build_asset_ledger_state_view,
    AssetLedgerStateViewConstructorParamsOverrides,
    build_asset_ledger_state_view_constructor_params,
    "built AssetLedgerStateViewConstructorParams satisfy Asset invariants",
    {
        /// Optional replacement `settlement_reference`.
        settlement_reference: SettlementReference,
        /// Optional replacement `asset_root`.
        asset_root: MerkleRoot,
        /// Optional replacement `authority_principal`.
        authority_principal: PrincipalId,
        /// Optional replacement `authority_pq_commitment`.
        authority_pq_commitment: PqKeyCommitment,
        /// Optional replacement `entitlement_contract`.
        entitlement_contract: PrincipalId,
        /// Optional replacement `issuance_authority`.
        issuance_authority: PrincipalId,
        /// Optional replacement `content_terms`.
        content_terms: ContentTermsProduct,
        /// Optional replacement `base_pricing_policy`.
        base_pricing_policy: Option<BaseCatalogPricingPolicy>,
        /// Optional replacement `b_freeze_continuity`.
        b_freeze_continuity: BFreezeContinuityPosture,
        /// Optional replacement `escrow_and_claim`.
        escrow_and_claim: EscrowAndClaimStateView,
        /// Optional replacement `supply_state`.
        supply_state: EntitlementSupplyStateView,
        /// Optional replacement `parameter_sets`.
        parameter_sets: Vec<AssetParameterSetRecordView>,
        /// Optional replacement `deployment_ids`.
        deployment_ids: Vec<DeploymentId>,
        /// Optional replacement `alias_bindings`.
        alias_bindings: Vec<AliasBindingRecordView>,
    }
);
