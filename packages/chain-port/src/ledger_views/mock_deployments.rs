//! Reusable `test-support` builders for `DeploymentSidecarLocatorEntry`, `DeploymentLocatorsView`, and `DeploymentLedgerRecordView`.

#![allow(clippy::expect_used)]

use protocol_products::compatibility_suite::{
    AdvisoryBacklinkPresence, CompatibilityStatementCommonContextOverrides,
    CompatibilityStatementConstructorParamsOverrides, CompatibilityStatementFormDescriptor,
    CompatibilityStatementProduct, CompatibilityStatementReceiptParams, CompatibilityStatementView,
    DeploymentAuthorityPosture, DeploymentHashCardConstructorParamsOverrides,
    DeploymentHashCardFormDescriptor, DeploymentHashCardProduct, DeploymentHashCardReceiptParams,
    DeploymentHashCardViewOverrides, HashCardAdvisoryBacklinkView, HashCardSidecarBindingView,
    PayloadCipherIv, PayloadCipherIvOverrides, PurePostQuantumCompatibilityStatementViewOverrides,
    SuiteChainFormsIdentifier, build_compatibility_statement_common_context,
    build_compatibility_statement_product, build_deployment_hash_card_product,
    build_deployment_hash_card_view, build_payload_cipher_iv,
    build_pure_post_quantum_compatibility_statement_view,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    CompatibilitySuiteId, ContentTermsFormDescriptor, ContentTermsProduct,
    ContentTermsProductConstructorParamsOverrides, DeploymentId,
    DeploymentIdConstructorParamsOverrides, ParameterSetDigest,
    ParameterSetDigestConstructorParamsOverrides, SettlementTierIdentifier,
    build_content_terms_product, build_deployment_id, build_parameter_set_digest,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRoot, MerkleRootConstructorParamsOverrides, PlaintextRootCommitment,
    PlaintextRootCommitmentConstructorParamsOverrides, PlaintextRootDisclosureMode,
    build_merkle_root, build_plaintext_root_commitment,
};
use protocol_products::piece_geometry::{
    AddressableExtentConstructorParamsOverrides, CounterLayout, ExtentWireWidth,
    MIN_PIECE_SIZE_BYTES, PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
    PieceGeometryConstructorParamsOverrides, PieceGeometryForm, PieceGeometryProduct,
    PieceGeometryProductOverrides, PieceGeometryViewOverrides,
    PieceGroupSizeConstructorParamsOverrides, PieceSizeConstructorParamsOverrides,
    build_addressable_extent, build_piece_geometry, build_piece_geometry_product,
    build_piece_geometry_view, build_piece_group_size, build_piece_size,
};
use protocol_products::swarm_locators::{
    MerkleStreamLocatorView, SwarmCodecKind, SwarmLocatorForm, SwarmLocatorPayloadView,
    SwarmLocatorProduct, SwarmLocatorProductConstructorParamsOverrides, SwarmLocatorTargetView,
    SwarmLocatorView, build_swarm_locator_product,
};

use super::interface::{BaseCatalogPricingPolicy, ChainIdentifier};
use super::interface_deployments_and_assets::{
    DeploymentLedgerRecordView, DeploymentLedgerRecordViewConstructorParams,
    DeploymentLocatorsView, DeploymentLocatorsViewConstructorParams, DeploymentSidecarLocatorEntry,
    DeploymentSidecarLocatorEntryConstructorParams,
};
use super::interface_references_and_auth::SettlementReference;
use super::mock::{
    DEFAULT_TAU_SOFT_SECONDS, DEFAULT_TAU_WALLET_SECONDS, SettlementReferenceOverrides,
    build_principal_for_chain, build_settlement_reference, declare_view_builder_from_params,
};

pub(super) fn build_ciphertext_locator_for(
    deployment_id: &DeploymentId,
    ciphertext_root: MerkleRoot,
) -> SwarmLocatorProduct {
    build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
        form: Some(SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
            scheme_id: ciphertext_root.scheme_id(),
            codec_kind: SwarmCodecKind::EvmAbi,
        }),
        view: Some(SwarmLocatorView {
            target: SwarmLocatorTargetView::DeploymentCiphertext {
                deployment_id: deployment_id.clone(),
                object_root: ciphertext_root,
            },
            addressing: SwarmLocatorPayloadView::MerkleStreamNative(MerkleStreamLocatorView {
                relay_hint_uri: None,
            }),
        }),
    })
}

pub(super) fn build_sidecar_locator_for(
    deployment_id: &DeploymentId,
    parameter_set_digest: &ParameterSetDigest,
    sidecar_root: MerkleRoot,
) -> SwarmLocatorProduct {
    build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
        form: Some(SwarmLocatorForm::MerkleStreamDeploymentSidecar {
            scheme_id: sidecar_root.scheme_id(),
            codec_kind: SwarmCodecKind::EvmAbi,
        }),
        view: Some(SwarmLocatorView {
            target: SwarmLocatorTargetView::DeploymentSidecar {
                deployment_id: deployment_id.clone(),
                parameter_set_digest: parameter_set_digest.clone(),
                object_root: sidecar_root,
            },
            addressing: SwarmLocatorPayloadView::MerkleStreamNative(MerkleStreamLocatorView {
                relay_hint_uri: None,
            }),
        }),
    })
}

/// Builds valid [`DeploymentSidecarLocatorEntryConstructorParams`].
#[must_use]
pub fn build_deployment_sidecar_locator_entry_constructor_params(
    overrides: DeploymentSidecarLocatorEntryConstructorParamsOverrides,
) -> DeploymentSidecarLocatorEntryConstructorParams {
    let deployment_id = overrides
        .deployment_id
        .unwrap_or_else(|| build_deployment_id(DeploymentIdConstructorParamsOverrides::default()));
    let parameter_set_digest = overrides.parameter_set_digest.unwrap_or_else(|| {
        build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
    });
    let sidecar_root = overrides
        .sidecar_root
        .unwrap_or_else(|| build_merkle_root(MerkleRootConstructorParamsOverrides::default()));
    let locators = overrides.locators.unwrap_or_else(|| {
        vec![build_sidecar_locator_for(
            &deployment_id,
            &parameter_set_digest,
            sidecar_root,
        )]
    });
    DeploymentSidecarLocatorEntryConstructorParams {
        deployment_id,
        parameter_set_digest,
        sidecar_root,
        locators,
    }
}

declare_view_builder_from_params!(
    with_params_overrides
    DeploymentSidecarLocatorEntry,
    DeploymentSidecarLocatorEntryOverrides,
    build_deployment_sidecar_locator_entry,
    DeploymentSidecarLocatorEntryConstructorParamsOverrides,
    build_deployment_sidecar_locator_entry_constructor_params,
    "built DeploymentSidecarLocatorEntryConstructorParams satisfy sidecar locator bounds",
    {
        /// Optional replacement `deployment_id`.
        deployment_id: DeploymentId,
        /// Optional replacement `parameter_set_digest`.
        parameter_set_digest: ParameterSetDigest,
        /// Optional replacement `sidecar_root`.
        sidecar_root: MerkleRoot,
        /// Optional replacement `locators`.
        locators: Vec<SwarmLocatorProduct>,
    }
);

/// Builds valid [`DeploymentLocatorsViewConstructorParams`].
#[must_use]
pub fn build_deployment_locators_view_constructor_params(
    overrides: DeploymentLocatorsViewConstructorParamsOverrides,
) -> DeploymentLocatorsViewConstructorParams {
    let settlement_reference = overrides
        .settlement_reference
        .unwrap_or_else(|| build_settlement_reference(SettlementReferenceOverrides::default()));
    let commitment_scheme_id = overrides
        .commitment_scheme_id
        .or_else(|| overrides.ciphertext_root.map(|r| r.scheme_id()))
        .unwrap_or(CommitmentSchemeId::CtMerkle512_4kV1);
    let asset_root = overrides
        .asset_root
        .unwrap_or_else(|| build_merkle_root(MerkleRootConstructorParamsOverrides::default()));
    let deployment_id = overrides
        .deployment_id
        .unwrap_or_else(|| build_deployment_id(DeploymentIdConstructorParamsOverrides::default()));
    let ciphertext_root = overrides.ciphertext_root.unwrap_or_else(|| {
        build_merkle_root(MerkleRootConstructorParamsOverrides {
            scheme_id: Some(commitment_scheme_id),
            bytes: None,
        })
    });
    let ciphertext_locators = overrides.ciphertext_locators.unwrap_or_else(|| {
        vec![build_ciphertext_locator_for(
            &deployment_id,
            ciphertext_root,
        )]
    });
    let sidecar_locators = overrides.sidecar_locators.unwrap_or_else(|| {
        let sc_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
            scheme_id: Some(commitment_scheme_id),
            bytes: None,
        });
        vec![build_deployment_sidecar_locator_entry(
            DeploymentSidecarLocatorEntryOverrides {
                deployment_id: Some(deployment_id.clone()),
                sidecar_root: Some(sc_root),
                ..DeploymentSidecarLocatorEntryOverrides::default()
            },
        )]
    });
    DeploymentLocatorsViewConstructorParams {
        settlement_reference,
        asset_root,
        deployment_id,
        commitment_scheme_id,
        ciphertext_root,
        ciphertext_locators,
        sidecar_locators,
    }
}

declare_view_builder_from_params!(
    with_params_overrides
    DeploymentLocatorsView,
    DeploymentLocatorsViewOverrides,
    build_deployment_locators_view,
    DeploymentLocatorsViewConstructorParamsOverrides,
    build_deployment_locators_view_constructor_params,
    "built DeploymentLocatorsViewConstructorParams satisfy Deployment.locators bounds",
    {
        /// Optional replacement `settlement_reference`.
        settlement_reference: SettlementReference,
        /// Optional replacement `asset_root`.
        asset_root: MerkleRoot,
        /// Optional replacement `deployment_id`.
        deployment_id: DeploymentId,
        /// Optional replacement `commitment_scheme_id`.
        commitment_scheme_id: CommitmentSchemeId,
        /// Optional replacement `ciphertext_root`.
        ciphertext_root: MerkleRoot,
        /// Optional replacement `ciphertext_locators`.
        ciphertext_locators: Vec<SwarmLocatorProduct>,
        /// Optional replacement `sidecar_locators`.
        sidecar_locators: Vec<DeploymentSidecarLocatorEntry>,
    }
);

pub(super) fn build_default_statement_for_chain(
    chain: ChainIdentifier,
) -> CompatibilityStatementProduct {
    let suite_chain_forms: SuiteChainFormsIdentifier = chain.suite_chain_forms();
    let common = build_compatibility_statement_common_context(
        CompatibilityStatementCommonContextOverrides {
            credential_form: Some(CredentialForm::C12MpCat5Asset),
            chain_forms: Some(suite_chain_forms),
            ..CompatibilityStatementCommonContextOverrides::default()
        },
    );
    build_compatibility_statement_product(CompatibilityStatementConstructorParamsOverrides {
        form_descriptor: Some(CompatibilityStatementFormDescriptor::PurePostQuantumLattice),
        view: Some(CompatibilityStatementView::PurePostQuantumLattice(
            build_pure_post_quantum_compatibility_statement_view(
                PurePostQuantumCompatibilityStatementViewOverrides {
                    common: Some(common),
                },
            ),
        )),
    })
}

/// Builds valid [`DeploymentLedgerRecordViewConstructorParams`] with aligned hash card, statement, geometry, terms, and locators.
#[must_use]
pub fn build_deployment_ledger_record_view_constructor_params(
    overrides: DeploymentLedgerRecordViewConstructorParamsOverrides,
) -> DeploymentLedgerRecordViewConstructorParams {
    let settlement_reference = overrides.settlement_reference.unwrap_or_else(|| {
        build_settlement_reference(SettlementReferenceOverrides {
            chain_identifier: Some(ChainIdentifier::ChainPq),
            ..SettlementReferenceOverrides::default()
        })
    });
    let chain = settlement_reference.chain_identifier();
    let compatibility_statement = overrides
        .compatibility_statement
        .unwrap_or_else(|| build_default_statement_for_chain(chain));
    let decoded_stmt = compatibility_statement
        .decode_receipt(CompatibilityStatementReceiptParams {
            accepted_form: compatibility_statement.form_descriptor(),
        })
        .expect("default or supplied compatibility_statement decodes cleanly");
    let compatibility_suite_id = overrides
        .compatibility_suite_id
        .unwrap_or_else(|| decoded_stmt.suite_id().clone());
    let commitment_scheme_id = overrides
        .commitment_scheme_id
        .unwrap_or_else(|| decoded_stmt.common().commitment_scheme);
    let asset_root = overrides.asset_root.unwrap_or_else(|| {
        build_merkle_root(MerkleRootConstructorParamsOverrides {
            scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
            bytes: None,
        })
    });
    let deployment_id = overrides
        .deployment_id
        .unwrap_or_else(|| build_deployment_id(DeploymentIdConstructorParamsOverrides::default()));
    let authority_posture = overrides
        .authority_posture
        .unwrap_or(DeploymentAuthorityPosture::FirstFinderEscrow);
    let is_priced = overrides.is_priced.unwrap_or(false);
    let min_settlement_tier = overrides
        .min_settlement_tier
        .unwrap_or(SettlementTierIdentifier::Soft);
    let tau_soft_seconds = overrides
        .tau_soft_seconds
        .unwrap_or(DEFAULT_TAU_SOFT_SECONDS);
    let tau_wallet_seconds = overrides
        .tau_wallet_seconds
        .unwrap_or(DEFAULT_TAU_WALLET_SECONDS);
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
    let base_pricing_policy = overrides.base_pricing_policy.unwrap_or(default_base_policy);
    let piece_geometry = overrides.piece_geometry.unwrap_or_else(|| {
        let geom = build_piece_geometry(PieceGeometryConstructorParamsOverrides {
            piece_size: Some(build_piece_size(PieceSizeConstructorParamsOverrides {
                bytes: Some(MIN_PIECE_SIZE_BYTES),
            })),
            piece_group_size: Some(build_piece_group_size(
                PieceGroupSizeConstructorParamsOverrides {
                    bytes: Some(PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES),
                },
            )),
            addressable_extent: Some(build_addressable_extent(
                AddressableExtentConstructorParamsOverrides {
                    counter_layout: Some(CounterLayout::SixtyFourIvSixtyFour),
                    total_bytes: Some(u128::from(PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES)),
                },
            )),
        });
        build_piece_geometry_product(PieceGeometryProductOverrides {
            form: Some(PieceGeometryForm::EvmAbi {
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                extent_width: ExtentWireWidth::SixtyFour,
            }),
            view: Some(build_piece_geometry_view(PieceGeometryViewOverrides {
                geometry: Some(geom),
            })),
        })
    });
    let payload_cipher_iv = overrides.payload_cipher_iv.unwrap_or_else(|| {
        build_payload_cipher_iv(PayloadCipherIvOverrides {
            counter_layout: Some(piece_geometry.form().counter_layout()),
            bytes: None,
        })
    });
    let ciphertext_root = overrides.ciphertext_root.unwrap_or_else(|| {
        build_merkle_root(MerkleRootConstructorParamsOverrides {
            scheme_id: Some(commitment_scheme_id),
            bytes: Some([0x71_u8; 64]),
        })
    });
    let plaintext_root_commitment = overrides.plaintext_root_commitment.unwrap_or_else(|| {
        build_plaintext_root_commitment(PlaintextRootCommitmentConstructorParamsOverrides {
            disclosure_mode: Some(PlaintextRootDisclosureMode::Public),
            deployment_scheme_id: Some(commitment_scheme_id),
            root_bytes: Some(asset_root.to_bytes()),
        })
    });
    let content_terms = overrides.content_terms.unwrap_or_else(|| {
        build_content_terms_product(ContentTermsProductConstructorParamsOverrides {
            form_descriptor: Some(ContentTermsFormDescriptor::RightsHolder),
            view: None,
        })
    });
    let advisory_presence = overrides
        .advisory_presence
        .unwrap_or(AdvisoryBacklinkPresence::Unanchored);
    let advisory_root = overrides
        .advisory_root
        .unwrap_or_else(|| match advisory_presence {
            AdvisoryBacklinkPresence::Unanchored => None,
            AdvisoryBacklinkPresence::Anchored => Some(build_merkle_root(
                MerkleRootConstructorParamsOverrides::default(),
            )),
        });
    let locators_view = overrides.locators_view.unwrap_or_else(|| {
        build_deployment_locators_view(DeploymentLocatorsViewOverrides {
            settlement_reference: Some(settlement_reference),
            asset_root: Some(asset_root),
            deployment_id: Some(deployment_id.clone()),
            commitment_scheme_id: Some(commitment_scheme_id),
            ciphertext_root: Some(ciphertext_root),
            ..DeploymentLocatorsViewOverrides::default()
        })
    });
    let hash_card = overrides.hash_card.unwrap_or_else(|| {
        let hc_form = DeploymentHashCardFormDescriptor::resolve(
            authority_posture,
            plaintext_root_commitment.disclosure_mode(),
            content_terms.form_descriptor(),
        )
        .unwrap_or(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic);
        let backlink = match (advisory_presence, advisory_root) {
            (AdvisoryBacklinkPresence::Anchored, Some(root)) => {
                HashCardAdvisoryBacklinkView::Anchored {
                    advisory_root: root.to_bytes(),
                }
            }
            (AdvisoryBacklinkPresence::Unanchored | AdvisoryBacklinkPresence::Anchored, _) => {
                HashCardAdvisoryBacklinkView::Unanchored
            }
        };
        let live_sidecars: Vec<HashCardSidecarBindingView> = locators_view
            .sidecar_locators()
            .iter()
            .map(|entry| HashCardSidecarBindingView {
                parameter_set_digest: entry.parameter_set_digest().clone(),
                sidecar_root: *entry.sidecar_root(),
                sidecar_locators: entry.locators().to_vec(),
            })
            .collect();
        let hc_view = build_deployment_hash_card_view(DeploymentHashCardViewOverrides {
            hash_card_form: Some(hc_form),
            authority_posture: Some(authority_posture),
            deployment_id: Some(deployment_id.clone()),
            compatibility_statement: Some(compatibility_statement.clone()),
            counter_layout: Some(piece_geometry.form().counter_layout()),
            initialization_vector: Some(payload_cipher_iv),
            piece_geometry: Some(piece_geometry.clone()),
            deployment_commitment_scheme: Some(commitment_scheme_id),
            ciphertext_root: Some(ciphertext_root),
            plaintext_commitment: Some(plaintext_root_commitment),
            tau_soft_seconds: Some(tau_soft_seconds),
            tau_wallet_seconds: Some(tau_wallet_seconds),
            is_priced: Some(is_priced),
            min_settlement_tier: Some(min_settlement_tier),
            registry_contract: Some(build_principal_for_chain(chain, 0x81)),
            entitlement_contract: Some(build_principal_for_chain(chain, 0x82)),
            authority_principal: Some(build_principal_for_chain(chain, 0x83)),
            content_terms: Some(content_terms.clone()),
            advisory_backlink: Some(backlink),
            ciphertext_locators: Some(locators_view.ciphertext_locators().to_vec()),
            live_sidecars: Some(live_sidecars),
            ..DeploymentHashCardViewOverrides::default()
        });
        build_deployment_hash_card_product(DeploymentHashCardConstructorParamsOverrides {
            form_descriptor: Some(hc_form),
            view: Some(hc_view),
        })
    });
    let _ = DeploymentHashCardReceiptParams {
        accepted_form: hash_card.form_descriptor(),
        admitted_release_set: None,
    };
    DeploymentLedgerRecordViewConstructorParams {
        settlement_reference,
        asset_root,
        deployment_id,
        compatibility_suite_id,
        compatibility_statement,
        hash_card,
        authority_posture,
        piece_geometry,
        payload_cipher_iv,
        commitment_scheme_id,
        ciphertext_root,
        plaintext_root_commitment,
        content_terms,
        is_priced,
        base_pricing_policy,
        min_settlement_tier,
        tau_soft_seconds,
        tau_wallet_seconds,
        locators_view,
        advisory_presence,
        advisory_root,
    }
}

declare_view_builder_from_params!(
    with_params_overrides #[derive(Clone, Debug, Default, PartialEq, Eq)]
    DeploymentLedgerRecordView,
    DeploymentLedgerRecordViewOverrides,
    build_deployment_ledger_record_view,
    DeploymentLedgerRecordViewConstructorParamsOverrides,
    build_deployment_ledger_record_view_constructor_params,
    "built DeploymentLedgerRecordViewConstructorParams satisfy deployment invariants",
    {
        /// Optional replacement `settlement_reference`.
        settlement_reference: SettlementReference,
        /// Optional replacement `asset_root`.
        asset_root: MerkleRoot,
        /// Optional replacement `deployment_id`.
        deployment_id: DeploymentId,
        /// Optional replacement `compatibility_suite_id`.
        compatibility_suite_id: CompatibilitySuiteId,
        /// Optional replacement `compatibility_statement`.
        compatibility_statement: CompatibilityStatementProduct,
        /// Optional replacement `hash_card`.
        hash_card: DeploymentHashCardProduct,
        /// Optional replacement `authority_posture`.
        authority_posture: DeploymentAuthorityPosture,
        /// Optional replacement `piece_geometry`.
        piece_geometry: PieceGeometryProduct,
        /// Optional replacement `payload_cipher_iv`.
        payload_cipher_iv: PayloadCipherIv,
        /// Optional replacement `commitment_scheme_id`.
        commitment_scheme_id: CommitmentSchemeId,
        /// Optional replacement `ciphertext_root`.
        ciphertext_root: MerkleRoot,
        /// Optional replacement `plaintext_root_commitment`.
        plaintext_root_commitment: PlaintextRootCommitment,
        /// Optional replacement `content_terms`.
        content_terms: ContentTermsProduct,
        /// Optional replacement `is_priced`.
        is_priced: bool,
        /// Optional replacement `base_pricing_policy`.
        base_pricing_policy: Option<BaseCatalogPricingPolicy>,
        /// Optional replacement `min_settlement_tier`.
        min_settlement_tier: SettlementTierIdentifier,
        /// Optional replacement `tau_soft_seconds`.
        tau_soft_seconds: u32,
        /// Optional replacement `tau_wallet_seconds`.
        tau_wallet_seconds: u32,
        /// Optional replacement `locators_view`.
        locators_view: DeploymentLocatorsView,
        /// Optional replacement `advisory_presence`.
        advisory_presence: AdvisoryBacklinkPresence,
        /// Optional replacement `advisory_root`.
        advisory_root: Option<MerkleRoot>,
    }
);
