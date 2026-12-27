//! Thin `#[cfg(any(test, feature = "test-support"))]` [`IChainPort`] delegation wrapper
//! supporting one-shot deployment overrides for [`super::mock_fixture`] without modifying
//! `chain-port` or `discovery-port`.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, PoisonError};

use chain_port::ledger_views::{
    DeploymentLedgerRecordView, DeploymentLedgerRecordViewOverrides,
    DeploymentLocatorsViewOverrides, DeploymentSidecarLocatorEntryOverrides, SettlementReference,
    build_deployment_ledger_record_view, build_deployment_locators_view,
    build_deployment_sidecar_locator_entry,
};
use chain_port::port::{
    CurrentSettlementReferenceFuture, CurrentSettlementReferenceParams,
    CurrentSettlementReferencePayload, EstimateFeeAndResourcesFuture,
    EstimateFeeAndResourcesParams, EstimateFeeAndResourcesPayload,
    EvaluateAuthorizationBatchFuture, EvaluateAuthorizationBatchParams,
    EvaluateAuthorizationBatchPayload, EvaluateAuthorizationFuture, EvaluateAuthorizationParams,
    EvaluateAuthorizationPayload, IChainPort, InspectReferenceTierFuture,
    InspectReferenceTierParams, InspectReferenceTierPayload, ReadAccountAndEnvelopeKeysFuture,
    ReadAccountAndEnvelopeKeysParams, ReadAccountAndEnvelopeKeysPayload,
    ReadAssetSupplyAndParameterSetsFuture, ReadAssetSupplyAndParameterSetsParams,
    ReadAssetSupplyAndParameterSetsPayload, ReadDeploymentAndLocatorsFuture,
    ReadDeploymentAndLocatorsOutput, ReadDeploymentAndLocatorsParams,
    ReadDeploymentAndLocatorsPayload, ReadEntitlementTransitionsAndLocksFuture,
    ReadEntitlementTransitionsAndLocksParams, ReadEntitlementTransitionsAndLocksPayload,
    ReadGrantRequestsBatchFuture, ReadGrantRequestsBatchParams, ReadGrantRequestsBatchPayload,
    ReadServiceDeclarationFuture, ReadServiceDeclarationParams, ReadServiceDeclarationPayload,
    RecoverArchiveEnvelopeFuture, RecoverArchiveEnvelopeParams, RecoverArchiveEnvelopePayload,
    VerifyStateAndEventProofsFuture, VerifyStateAndEventProofsParams,
    VerifyStateAndEventProofsPayload,
};
use chain_port::port_substitute::ChainPortSubstitute;
use discovery_port::call::DiscoveryContractSeedQuery;
use protocol_products::compatibility_suite::{
    CompatibilityStatementCommonContextOverrides, CompatibilityStatementConstructorParamsOverrides,
    CompatibilityStatementFormDescriptor, CompatibilityStatementProduct,
    CompatibilityStatementView, PairingCompatibilityStatementViewOverrides,
    SuiteCanonicalCodecIdentifier, SuiteChainFormsIdentifier,
    build_compatibility_statement_common_context, build_compatibility_statement_product,
    build_pairing_compatibility_statement_view,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    DeploymentId, DeploymentIdConstructorParamsOverrides, ParameterSetDigest,
    ParameterSetDigestConstructorParamsOverrides, SettlementTierIdentifier, build_deployment_id,
    build_parameter_set_digest,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRoot, MerkleRootConstructorParamsOverrides, build_merkle_root,
};
use protocol_products::swarm_locators::{
    MerkleStreamLocatorView, SwarmCodecKind, SwarmLocatorForm, SwarmLocatorPayloadView,
    SwarmLocatorProduct, SwarmLocatorProductConstructorParamsOverrides, SwarmLocatorTargetView,
    SwarmLocatorView, build_swarm_locator_product,
};

pub(super) struct FixtureChainPort {
    inner: Arc<ChainPortSubstitute>,
    one_shot_deployments: Mutex<VecDeque<DeploymentLedgerRecordView>>,
}

impl FixtureChainPort {
    pub(super) fn new(inner: Arc<ChainPortSubstitute>) -> Self {
        Self {
            inner,
            one_shot_deployments: Mutex::new(VecDeque::new()),
        }
    }

    pub(super) fn enqueue_one_shot_deployment(&self, record: DeploymentLedgerRecordView) {
        let mut guard = self
            .one_shot_deployments
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.push_back(record);
    }

    pub(super) fn clear_one_shot_deployments(&self) {
        let mut guard = self
            .one_shot_deployments
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.clear();
    }
}

impl IChainPort for FixtureChainPort {
    fn read_service_declaration<'a>(
        &'a self,
        params: ReadServiceDeclarationParams,
        payload: ReadServiceDeclarationPayload,
    ) -> ReadServiceDeclarationFuture<'a> {
        self.inner.read_service_declaration(params, payload)
    }

    fn current_settlement_reference<'a>(
        &'a self,
        params: CurrentSettlementReferenceParams,
        payload: CurrentSettlementReferencePayload,
    ) -> CurrentSettlementReferenceFuture<'a> {
        self.inner.current_settlement_reference(params, payload)
    }

    fn inspect_reference_tier<'a>(
        &'a self,
        params: InspectReferenceTierParams,
        payload: InspectReferenceTierPayload,
    ) -> InspectReferenceTierFuture<'a> {
        self.inner.inspect_reference_tier(params, payload)
    }

    fn evaluate_authorization<'a>(
        &'a self,
        params: EvaluateAuthorizationParams,
        payload: EvaluateAuthorizationPayload,
    ) -> EvaluateAuthorizationFuture<'a> {
        self.inner.evaluate_authorization(params, payload)
    }

    fn evaluate_authorization_batch<'a>(
        &'a self,
        params: EvaluateAuthorizationBatchParams,
        payload: EvaluateAuthorizationBatchPayload,
    ) -> EvaluateAuthorizationBatchFuture<'a> {
        self.inner.evaluate_authorization_batch(params, payload)
    }

    fn read_deployment_and_locators<'a>(
        &'a self,
        params: ReadDeploymentAndLocatorsParams,
        payload: ReadDeploymentAndLocatorsPayload,
    ) -> ReadDeploymentAndLocatorsFuture<'a> {
        let one_shot = {
            let mut guard = self
                .one_shot_deployments
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard.pop_front()
        };
        if let Some(deployment) = one_shot {
            return Box::pin(std::future::ready(Ok(ReadDeploymentAndLocatorsOutput {
                deployment,
            })));
        }
        self.inner.read_deployment_and_locators(params, payload)
    }

    fn read_asset_supply_and_parameter_sets<'a>(
        &'a self,
        params: ReadAssetSupplyAndParameterSetsParams,
        payload: ReadAssetSupplyAndParameterSetsPayload,
    ) -> ReadAssetSupplyAndParameterSetsFuture<'a> {
        self.inner
            .read_asset_supply_and_parameter_sets(params, payload)
    }

    fn read_entitlement_transitions_and_locks<'a>(
        &'a self,
        params: ReadEntitlementTransitionsAndLocksParams,
        payload: ReadEntitlementTransitionsAndLocksPayload,
    ) -> ReadEntitlementTransitionsAndLocksFuture<'a> {
        self.inner
            .read_entitlement_transitions_and_locks(params, payload)
    }

    fn read_grant_requests_batch<'a>(
        &'a self,
        params: ReadGrantRequestsBatchParams,
        payload: ReadGrantRequestsBatchPayload,
    ) -> ReadGrantRequestsBatchFuture<'a> {
        self.inner.read_grant_requests_batch(params, payload)
    }

    fn read_account_and_envelope_keys<'a>(
        &'a self,
        params: ReadAccountAndEnvelopeKeysParams,
        payload: ReadAccountAndEnvelopeKeysPayload,
    ) -> ReadAccountAndEnvelopeKeysFuture<'a> {
        self.inner.read_account_and_envelope_keys(params, payload)
    }

    fn verify_state_and_event_proofs<'a>(
        &'a self,
        params: VerifyStateAndEventProofsParams,
        payload: VerifyStateAndEventProofsPayload,
    ) -> VerifyStateAndEventProofsFuture<'a> {
        self.inner.verify_state_and_event_proofs(params, payload)
    }

    fn recover_archive_envelope<'a>(
        &'a self,
        params: RecoverArchiveEnvelopeParams,
        payload: RecoverArchiveEnvelopePayload,
    ) -> RecoverArchiveEnvelopeFuture<'a> {
        self.inner.recover_archive_envelope(params, payload)
    }

    fn estimate_fee_and_resources<'a>(
        &'a self,
        params: EstimateFeeAndResourcesParams,
        payload: EstimateFeeAndResourcesPayload<'a>,
    ) -> EstimateFeeAndResourcesFuture<'a> {
        self.inner.estimate_fee_and_resources(params, payload)
    }
}

pub(super) fn build_classical_base_statement(
    commitment_scheme: CommitmentSchemeId,
) -> CompatibilityStatementProduct {
    let common = build_compatibility_statement_common_context(
        CompatibilityStatementCommonContextOverrides {
            credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
            chain_forms: Some(SuiteChainFormsIdentifier::Evm),
            commitment_scheme: Some(commitment_scheme),
            canonical_codec: Some(SuiteCanonicalCodecIdentifier::EvmAbi),
            ..CompatibilityStatementCommonContextOverrides::default()
        },
    );
    build_compatibility_statement_product(CompatibilityStatementConstructorParamsOverrides {
        form_descriptor: Some(CompatibilityStatementFormDescriptor::ClassicalPairingLaunch),
        view: Some(CompatibilityStatementView::ClassicalPairingLaunch(
            build_pairing_compatibility_statement_view(
                PairingCompatibilityStatementViewOverrides {
                    common: Some(common),
                    ..PairingCompatibilityStatementViewOverrides::default()
                },
            ),
        )),
    })
}

pub(super) fn build_chain_ciphertext_locator(
    deployment_id: &DeploymentId,
    object_root: MerkleRoot,
) -> SwarmLocatorProduct {
    build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
        form: Some(SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
            scheme_id: object_root.scheme_id(),
            codec_kind: SwarmCodecKind::EvmAbi,
        }),
        view: Some(SwarmLocatorView {
            target: SwarmLocatorTargetView::DeploymentCiphertext {
                deployment_id: deployment_id.clone(),
                object_root,
            },
            addressing: SwarmLocatorPayloadView::MerkleStreamNative(MerkleStreamLocatorView {
                relay_hint_uri: None,
            }),
        }),
    })
}

pub(super) fn build_chain_sidecar_locator(
    deployment_id: &DeploymentId,
    parameter_set_digest: &ParameterSetDigest,
    object_root: MerkleRoot,
) -> SwarmLocatorProduct {
    build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
        form: Some(SwarmLocatorForm::MerkleStreamDeploymentSidecar {
            scheme_id: object_root.scheme_id(),
            codec_kind: SwarmCodecKind::EvmAbi,
        }),
        view: Some(SwarmLocatorView {
            target: SwarmLocatorTargetView::DeploymentSidecar {
                deployment_id: deployment_id.clone(),
                parameter_set_digest: parameter_set_digest.clone(),
                object_root,
            },
            addressing: SwarmLocatorPayloadView::MerkleStreamNative(MerkleStreamLocatorView {
                relay_hint_uri: None,
            }),
        }),
    })
}

pub(super) fn build_deployment_record_for_seed(
    settlement_reference: SettlementReference,
    seed_query: &DiscoveryContractSeedQuery,
) -> DeploymentLedgerRecordView {
    let scheme_id = seed_query.expected_object_root.scheme_id();
    let statement = build_classical_base_statement(scheme_id);
    let (deployment_id, ciphertext_root, sidecar_entry) = match &seed_query
        .primary_locator_view
        .target
    {
        SwarmLocatorTargetView::DeploymentCiphertext {
            deployment_id,
            object_root,
        } => {
            let dummy_digest =
                build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default());
            let dummy_sidecar_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
                scheme_id: Some(scheme_id),
                bytes: None,
            });
            let sidecar_loc =
                build_chain_sidecar_locator(deployment_id, &dummy_digest, dummy_sidecar_root);
            let entry =
                build_deployment_sidecar_locator_entry(DeploymentSidecarLocatorEntryOverrides {
                    deployment_id: Some(deployment_id.clone()),
                    parameter_set_digest: Some(dummy_digest),
                    sidecar_root: Some(dummy_sidecar_root),
                    locators: Some(vec![sidecar_loc]),
                });
            (deployment_id.clone(), *object_root, entry)
        }
        SwarmLocatorTargetView::DeploymentSidecar {
            deployment_id,
            parameter_set_digest,
            object_root,
        } => {
            let dummy_cipher_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
                scheme_id: Some(scheme_id),
                bytes: None,
            });
            let sidecar_loc =
                build_chain_sidecar_locator(deployment_id, parameter_set_digest, *object_root);
            let entry =
                build_deployment_sidecar_locator_entry(DeploymentSidecarLocatorEntryOverrides {
                    deployment_id: Some(deployment_id.clone()),
                    parameter_set_digest: Some(parameter_set_digest.clone()),
                    sidecar_root: Some(*object_root),
                    locators: Some(vec![sidecar_loc]),
                });
            (deployment_id.clone(), dummy_cipher_root, entry)
        }
        SwarmLocatorTargetView::RootOnly { .. } => {
            unreachable!("SeederMap contract fixture only seeds deployment-scoped queries")
        }
    };
    let cipher_loc = build_chain_ciphertext_locator(&deployment_id, ciphertext_root);
    let locators_view = build_deployment_locators_view(DeploymentLocatorsViewOverrides {
        settlement_reference: Some(settlement_reference),
        deployment_id: Some(deployment_id.clone()),
        commitment_scheme_id: Some(scheme_id),
        ciphertext_root: Some(ciphertext_root),
        ciphertext_locators: Some(vec![cipher_loc]),
        sidecar_locators: Some(vec![sidecar_entry]),
        ..DeploymentLocatorsViewOverrides::default()
    });
    build_deployment_ledger_record_view(DeploymentLedgerRecordViewOverrides {
        settlement_reference: Some(settlement_reference),
        deployment_id: Some(deployment_id),
        compatibility_statement: Some(statement),
        commitment_scheme_id: Some(scheme_id),
        ciphertext_root: Some(ciphertext_root),
        locators_view: Some(locators_view),
        min_settlement_tier: Some(SettlementTierIdentifier::Soft),
        ..DeploymentLedgerRecordViewOverrides::default()
    })
}

pub(super) fn build_deployment_record_for_root(
    reference: SettlementReference,
    object_root: MerkleRoot,
) -> DeploymentLedgerRecordView {
    let deployment_id = build_deployment_id(DeploymentIdConstructorParamsOverrides::default());
    let scheme_id = object_root.scheme_id();
    let statement = build_classical_base_statement(scheme_id);
    let dummy_digest =
        build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default());
    let sidecar_loc = build_chain_sidecar_locator(&deployment_id, &dummy_digest, object_root);
    let sidecar_entry =
        build_deployment_sidecar_locator_entry(DeploymentSidecarLocatorEntryOverrides {
            deployment_id: Some(deployment_id.clone()),
            parameter_set_digest: Some(dummy_digest),
            sidecar_root: Some(object_root),
            locators: Some(vec![sidecar_loc]),
        });
    let cipher_loc = build_chain_ciphertext_locator(&deployment_id, object_root);
    let locators_view = build_deployment_locators_view(DeploymentLocatorsViewOverrides {
        settlement_reference: Some(reference),
        deployment_id: Some(deployment_id.clone()),
        commitment_scheme_id: Some(scheme_id),
        ciphertext_root: Some(object_root),
        ciphertext_locators: Some(vec![cipher_loc]),
        sidecar_locators: Some(vec![sidecar_entry]),
        ..DeploymentLocatorsViewOverrides::default()
    });
    build_deployment_ledger_record_view(DeploymentLedgerRecordViewOverrides {
        settlement_reference: Some(reference),
        deployment_id: Some(deployment_id),
        compatibility_statement: Some(statement),
        commitment_scheme_id: Some(scheme_id),
        ciphertext_root: Some(object_root),
        locators_view: Some(locators_view),
        min_settlement_tier: Some(SettlementTierIdentifier::Soft),
        ..DeploymentLedgerRecordViewOverrides::default()
    })
}
