//! Pure deployment-locator validation helper [`validate_chain_deployment_locators`] for [`super`].

use chain_port::declaration::ChainOperation;
use protocol_products::swarm_locators::{
    DecodeSwarmLocatorParams, SwarmLocatorProduct, SwarmLocatorTargetView,
};

use crate::error::{
    DeploymentLocatorQueryRefusalParams, MalformedLocatorHintParams, SeederMapDiscoveryError,
    SeederMapLocatorHintRejectReason,
};

use super::interface::{
    ValidateChainDeploymentLocatorsDeps, ValidateChainDeploymentLocatorsParams,
    ValidateChainDeploymentLocatorsPayload, ValidateChainDeploymentLocatorsReturn,
    ValidatedChainDeploymentLocators,
};

/// Pure deployment-locator verification validating chain-returned `Deployment.locators` against
/// the queried `(DeploymentId, MerkleRoot, Option<ParameterSetDigest>)` target (`BS20@v2`, `BX09`, `BX12`).
///
/// # Examples
///
/// ```
/// // Covers: BS20@v2, BRANCH-CHAIN-LOCATORS-VALIDATED
/// // Contract: validate_chain_deployment_locators validates deployment-scoped ciphertext locators from a chain-returned DeploymentLedgerRecordView.
/// // Arrange: a valid DeploymentLedgerRecordView and matching ValidateChainDeploymentLocatorsParams.
/// // Act: invoke validate_chain_deployment_locators.
/// // Assert: returns Ok(ValidatedChainDeploymentLocators) with non-empty locators and truncated == false.
/// use adapter_discovery_seeder_map::adapter::{
///     ValidateChainDeploymentLocatorsDeps, ValidateChainDeploymentLocatorsParams,
///     ValidateChainDeploymentLocatorsPayload, validate_chain_deployment_locators,
/// };
/// use chain_port::ledger_views::{
///     DeploymentLedgerRecordViewOverrides, build_deployment_ledger_record_view,
/// };
///
/// // Arrange
/// let record = build_deployment_ledger_record_view(DeploymentLedgerRecordViewOverrides::default());
/// let deps = ValidateChainDeploymentLocatorsDeps {};
/// let params = ValidateChainDeploymentLocatorsParams {
///     expected_deployment_id: record.deployment_id().clone(),
///     expected_object_root: *record.ciphertext_root(),
///     expected_parameter_set_digest: None,
///     max_deployment_locators_per_query: 8,
/// };
///
/// // Act
/// let validated = validate_chain_deployment_locators(
///     &deps,
///     params,
///     ValidateChainDeploymentLocatorsPayload {
///         deployment: &record,
///     },
/// )
/// .expect("valid DeploymentLedgerRecordView locators must validate");
///
/// // Assert
/// assert!(!validated.locators.is_empty());
/// assert!(!validated.truncated);
/// ```
pub fn validate_chain_deployment_locators(
    deps: &ValidateChainDeploymentLocatorsDeps,
    params: ValidateChainDeploymentLocatorsParams,
    payload: ValidateChainDeploymentLocatorsPayload<'_>,
) -> ValidateChainDeploymentLocatorsReturn {
    let ValidateChainDeploymentLocatorsDeps {} = *deps;

    let locators_view = payload.deployment.locators_view();
    if *payload.deployment.deployment_id() != params.expected_deployment_id
        || *locators_view.deployment_id() != params.expected_deployment_id
    {
        return Err(SeederMapDiscoveryError::deployment_locator_query_refusal(
            DeploymentLocatorQueryRefusalParams {
                chain_operation: ChainOperation::ReadDeploymentAndLocators,
            },
        ));
    }

    let source_locators: &[SwarmLocatorProduct] = match &params.expected_parameter_set_digest {
        None => locators_view.ciphertext_locators(),
        Some(expected_digest) => {
            let matching_entry = locators_view
                .sidecar_locators()
                .iter()
                .find(|entry| entry.parameter_set_digest() == expected_digest);
            match matching_entry {
                Some(entry) => entry.locators(),
                None => {
                    return Err(SeederMapDiscoveryError::deployment_locator_query_refusal(
                        DeploymentLocatorQueryRefusalParams {
                            chain_operation: ChainOperation::ReadDeploymentAndLocators,
                        },
                    ));
                }
            }
        }
    };

    let cap = usize::from(params.max_deployment_locators_per_query);
    if source_locators.is_empty() || cap == 0 {
        return Err(SeederMapDiscoveryError::malformed_locator_hint(
            MalformedLocatorHintParams {
                reason: SeederMapLocatorHintRejectReason::InvalidLocatorEncoding,
            },
        ));
    }

    let truncated = source_locators.len() > cap;
    let selected_count = source_locators.len().min(cap);
    let mut validated = Vec::with_capacity(selected_count);

    for locator in source_locators.iter().take(cap) {
        let decoded = locator
            .decode_receipt(DecodeSwarmLocatorParams {
                accepted_form: locator.form(),
            })
            .map_err(|_| {
                SeederMapDiscoveryError::malformed_locator_hint(MalformedLocatorHintParams {
                    reason: SeederMapLocatorHintRejectReason::InvalidLocatorEncoding,
                })
            })?;

        let target_matches = match (&decoded.view.target, &params.expected_parameter_set_digest) {
            (SwarmLocatorTargetView::RootOnly { .. }, _) => false,
            (
                SwarmLocatorTargetView::DeploymentCiphertext {
                    deployment_id,
                    object_root,
                },
                None,
            ) => {
                *deployment_id == params.expected_deployment_id
                    && *object_root == params.expected_object_root
            }
            (
                SwarmLocatorTargetView::DeploymentSidecar {
                    deployment_id,
                    parameter_set_digest,
                    object_root,
                },
                Some(expected_digest),
            ) => {
                *deployment_id == params.expected_deployment_id
                    && *parameter_set_digest == *expected_digest
                    && *object_root == params.expected_object_root
            }
            (SwarmLocatorTargetView::DeploymentCiphertext { .. }, Some(_))
            | (SwarmLocatorTargetView::DeploymentSidecar { .. }, None) => false,
        };

        if !target_matches {
            return Err(SeederMapDiscoveryError::malformed_locator_hint(
                MalformedLocatorHintParams {
                    reason: SeederMapLocatorHintRejectReason::NonDeploymentScopedLocator,
                },
            ));
        }

        validated.push(locator.clone());
    }

    Ok(ValidatedChainDeploymentLocators {
        locators: validated,
        truncated,
    })
}
