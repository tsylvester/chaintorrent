//! Operation-admitting scope witnesses ([`VerifiedBaseOperationScope`] and [`VerifiedChainPqOperationScope`]) and [`ChainStagePlanParams`] validation and infallible construction for [`super`].

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use chain_forms_port::declaration::ChainFormsIdentifier;
use protocol_products::compatibility_suite::{
    DeploymentHashCardFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::delivery_statements::VerifierForm;
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, PaymentAssetIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::EnvelopeProductFormDescriptor;

use crate::ledger_views::ChainIdentifier;

use super::interface::ChainOperation;
use super::interface_error::{ChainDeclarationError, InternalUnitReturn};
use super::interface_scope::{
    BaseChainAccessScope, ChainAccessScope, ChainPqChainAccessScope,
    ValidatedChainAccessScopeParams, ValidatedChainContractBinding,
    ValidatedOperationsAndNamespaces,
};
use super::interface_stage_plan::{
    ChainStagePlanParams, ChainStagePlanParamsConstructorParams, ChainStagePlanParamsTryNewReturn,
    SplitOperationIncludedScope, ValidatedBaseOperationScopeParams,
    ValidatedBaseStagePricingAndHashCard, ValidatedChainPqOperationScopeParams,
    ValidatedChainPqStagePricingAndHashCard, ValidatedChainStagePlanBinding,
    ValidatedChainStagePlanParams, ValidatedOperationIncludedScope, VerifiedBaseOperationScope,
    VerifiedBaseOperationScopeConstructorParams, VerifiedBaseOperationScopeTryNewReturn,
    VerifiedChainPqOperationScope, VerifiedChainPqOperationScopeConstructorParams,
    VerifiedChainPqOperationScopeTryNewReturn,
};
use super::member_and_plan::validate_recipient_archive_envelope_form;

fn split_operation_included_scope(
    scope: ValidatedOperationIncludedScope,
) -> SplitOperationIncludedScope {
    match scope {
        ValidatedOperationIncludedScope::NoNamespacesArchiveDisallowed {
            target_operation,
            additional_operations,
        } => SplitOperationIncludedScope {
            operation: target_operation.into_chain_operation(),
            operations_and_namespaces:
                ValidatedOperationsAndNamespaces::NoNamespacesArchiveDisallowed {
                    primary_operation: target_operation,
                    additional_operations,
                },
        },
        ValidatedOperationIncludedScope::NoNamespacesArchivePermitted {
            target_operation,
            additional_operations,
        } => SplitOperationIncludedScope {
            operation: target_operation,
            operations_and_namespaces:
                ValidatedOperationsAndNamespaces::NoNamespacesArchivePermitted {
                    primary_operation: target_operation,
                    additional_operations,
                },
        },
        ValidatedOperationIncludedScope::AllowlistedNamespacesArchiveDisallowed {
            target_operation,
            allowlisted_namespaces,
            mut additional_operations,
        } => {
            additional_operations.insert(target_operation);
            SplitOperationIncludedScope {
                operation: target_operation.into_chain_operation(),
                operations_and_namespaces:
                    ValidatedOperationsAndNamespaces::AllowlistedNamespacesArchiveDisallowed {
                        allowlisted_namespaces,
                        additional_operations,
                    },
            }
        }
        ValidatedOperationIncludedScope::AllowlistedNamespacesArchivePermitted {
            target_operation,
            allowlisted_namespaces,
            mut additional_operations,
        } => {
            additional_operations.insert(target_operation);
            SplitOperationIncludedScope {
                operation: target_operation,
                operations_and_namespaces:
                    ValidatedOperationsAndNamespaces::AllowlistedNamespacesArchivePermitted {
                        allowlisted_namespaces,
                        additional_operations,
                    },
            }
        }
    }
}

fn validate_stage_hash_card_policy(
    chain: ChainIdentifier,
    hash_card_form: DeploymentHashCardFormDescriptor,
    is_priced: bool,
) -> InternalUnitReturn {
    let allowed = match chain {
        ChainIdentifier::Base => match hash_card_form {
            DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic
            | DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder => !is_priced,
            DeploymentHashCardFormDescriptor::ExplicitPublisherPublicProjectPackage => true,
            DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential => false,
        },
        ChainIdentifier::ChainPq => match hash_card_form {
            DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic => !is_priced,
            DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder
            | DeploymentHashCardFormDescriptor::ExplicitPublisherPublicProjectPackage
            | DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential => true,
        },
    };
    if !allowed {
        return Err(ChainDeclarationError::DisallowedStageHashCardPolicy {
            chain,
            hash_card_form,
            is_priced,
        });
    }
    Ok(())
}

impl VerifiedBaseOperationScope {
    /// Checks `params.required_access_scope.as_access_scope().admits_operation(params.operation)`.
    pub fn try_new(
        params: VerifiedBaseOperationScopeConstructorParams,
    ) -> VerifiedBaseOperationScopeTryNewReturn {
        if !params
            .required_access_scope
            .as_access_scope()
            .admits_operation(params.operation)
        {
            return Err(ChainDeclarationError::StageOperationOutsideAccessScope {
                operation: params.operation,
            });
        }
        Ok(Self {
            operation: params.operation,
            required_access_scope: params.required_access_scope,
        })
    }

    /// Infallibly constructs [`VerifiedBaseOperationScope`] inserting `target_operation` directly into `allowed_operations`.
    #[must_use]
    pub fn from_validated(params: ValidatedBaseOperationScopeParams) -> Self {
        let split = split_operation_included_scope(params.operation_and_scope);
        let scope = ChainAccessScope::from_validated(ValidatedChainAccessScopeParams {
            contract_binding: ValidatedChainContractBinding::Base {
                caip2_chain_id: params.caip2_chain_id,
                allowlisted_contracts: params.allowlisted_contracts,
            },
            operations_and_namespaces: split.operations_and_namespaces,
        });
        Self {
            operation: split.operation,
            required_access_scope: BaseChainAccessScope { inner: scope },
        }
    }

    /// Permitted stage [`ChainOperation`].
    #[must_use]
    pub const fn operation(&self) -> ChainOperation {
        self.operation
    }

    /// Borrows the narrowed [`BaseChainAccessScope`].
    #[must_use]
    pub const fn required_access_scope(&self) -> &BaseChainAccessScope {
        &self.required_access_scope
    }

    /// Consumes `self`, returning the narrowed [`BaseChainAccessScope`].
    #[must_use]
    pub fn into_required_access_scope(self) -> BaseChainAccessScope {
        self.required_access_scope
    }
}

impl VerifiedChainPqOperationScope {
    /// Checks `params.required_access_scope.as_access_scope().admits_operation(params.operation)`.
    pub fn try_new(
        params: VerifiedChainPqOperationScopeConstructorParams,
    ) -> VerifiedChainPqOperationScopeTryNewReturn {
        if !params
            .required_access_scope
            .as_access_scope()
            .admits_operation(params.operation)
        {
            return Err(ChainDeclarationError::StageOperationOutsideAccessScope {
                operation: params.operation,
            });
        }
        Ok(Self {
            operation: params.operation,
            required_access_scope: params.required_access_scope,
        })
    }

    /// Infallibly constructs [`VerifiedChainPqOperationScope`] inserting `target_operation` directly into `allowed_operations`.
    #[must_use]
    pub fn from_validated(params: ValidatedChainPqOperationScopeParams) -> Self {
        let split = split_operation_included_scope(params.operation_and_scope);
        let scope = ChainAccessScope::from_validated(ValidatedChainAccessScopeParams {
            contract_binding: ValidatedChainContractBinding::ChainPq {
                caip2_chain_id: params.caip2_chain_id,
                allowlisted_contracts: params.allowlisted_contracts,
            },
            operations_and_namespaces: split.operations_and_namespaces,
        });
        Self {
            operation: split.operation,
            required_access_scope: ChainPqChainAccessScope { inner: scope },
        }
    }

    /// Permitted stage [`ChainOperation`].
    #[must_use]
    pub const fn operation(&self) -> ChainOperation {
        self.operation
    }

    /// Borrows the narrowed [`ChainPqChainAccessScope`].
    #[must_use]
    pub const fn required_access_scope(&self) -> &ChainPqChainAccessScope {
        &self.required_access_scope
    }

    /// Consumes `self`, returning the narrowed [`ChainPqChainAccessScope`].
    #[must_use]
    pub fn into_required_access_scope(self) -> ChainPqChainAccessScope {
        self.required_access_scope
    }
}

impl ChainStagePlanParams {
    /// Validates `chain-port` stage plan parameters ahead of DAG fold and receipt acceptance.
    pub fn try_new(
        params: ChainStagePlanParamsConstructorParams,
    ) -> ChainStagePlanParamsTryNewReturn {
        let expected_forms = params.expected_chain.chain_forms_identifier();
        if params.expected_chain_forms != expected_forms {
            return Err(ChainDeclarationError::ChainFormsMismatch {
                expected_forms,
                actual_forms: params.expected_chain_forms,
            });
        }
        if params.required_access_scope.chain_identifier() != params.expected_chain {
            return Err(ChainDeclarationError::MemberChainMismatch {
                declared_chain: params.expected_chain,
                actual_chain: params.required_access_scope.chain_identifier(),
            });
        }
        if !params
            .required_access_scope
            .admits_operation(params.operation)
        {
            return Err(ChainDeclarationError::StageOperationOutsideAccessScope {
                operation: params.operation,
            });
        }
        if params.expected_chain == ChainIdentifier::Base
            && params.release_compatibility_form
                == ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly
        {
            return Err(ChainDeclarationError::PostQuantumOnlyReleaseSetOnBase);
        }
        params
            .minimum_settlement_tier
            .validate_for_deployment_pricing(params.is_priced_deployment)
            .map_err(ChainDeclarationError::DeploymentIdentity)?;
        if let Some(hash_card_form) = params.expected_hash_card_form {
            validate_stage_hash_card_policy(
                params.expected_chain,
                hash_card_form,
                params.is_priced_deployment,
            )?;
        }
        if let Some(verifier_form) = params.expected_verifier_form
            && !params
                .expected_chain
                .admits_capability_choice(verifier_form.capability_choice())
        {
            return Err(ChainDeclarationError::DisallowedStageVerifierForm {
                chain: params.expected_chain,
                verifier_form,
            });
        }
        if let Some(envelope_form) = params.expected_archive_envelope_form {
            validate_recipient_archive_envelope_form(params.expected_chain, envelope_form)?;
        }
        Ok(Self {
            operation: params.operation,
            expected_chain: params.expected_chain,
            expected_chain_forms: params.expected_chain_forms,
            required_access_scope: params.required_access_scope,
            release_compatibility_form: params.release_compatibility_form,
            minimum_settlement_tier: params.minimum_settlement_tier,
            is_priced_deployment: params.is_priced_deployment,
            observation_correlation_scope: params.observation_correlation_scope,
            expected_hash_card_form: params.expected_hash_card_form,
            expected_content_terms_form: params.expected_content_terms_form,
            expected_verifier_form: params.expected_verifier_form,
            expected_payment_asset_form: params.expected_payment_asset_form,
            expected_archive_envelope_form: params.expected_archive_envelope_form,
        })
    }

    /// Infallibly constructs [`ChainStagePlanParams`] from pre-validated typed state with zero runtime checks.
    #[must_use]
    pub fn from_validated(params: ValidatedChainStagePlanParams) -> Self {
        match params.chain_binding {
            ValidatedChainStagePlanBinding::Base {
                operation_scope,
                pricing_and_hash_card,
                expected_verifier_form,
                expected_archive_envelope_form,
            } => {
                let (minimum_settlement_tier, is_priced_deployment, expected_hash_card_form) =
                    match pricing_and_hash_card {
                        ValidatedBaseStagePricingAndHashCard::Unpriced {
                            minimum_tier,
                            expected_hash_card_form,
                        } => (
                            minimum_tier,
                            false,
                            expected_hash_card_form.map(|f| f.into_hash_card_form()),
                        ),
                        ValidatedBaseStagePricingAndHashCard::PricedProjectDogfood {
                            minimum_tier,
                            constrain_to_project_package_hash_card,
                        } => (
                            minimum_tier.into_settlement_tier(),
                            true,
                            if constrain_to_project_package_hash_card {
                                Some(
                                    DeploymentHashCardFormDescriptor::ExplicitPublisherPublicProjectPackage,
                                )
                            } else {
                                None
                            },
                        ),
                    };
                Self {
                    operation: operation_scope.operation(),
                    expected_chain: ChainIdentifier::Base,
                    expected_chain_forms: ChainFormsIdentifier::Evm,
                    required_access_scope: operation_scope
                        .into_required_access_scope()
                        .into_access_scope(),
                    release_compatibility_form: ReleaseCompatibilitySetFormDescriptor::DualStage,
                    minimum_settlement_tier,
                    is_priced_deployment,
                    observation_correlation_scope: params.observation_correlation_scope,
                    expected_hash_card_form,
                    expected_content_terms_form: params.expected_content_terms_form,
                    expected_verifier_form,
                    expected_payment_asset_form: params.expected_payment_asset_form,
                    expected_archive_envelope_form: expected_archive_envelope_form
                        .map(|f| f.into_envelope_form()),
                }
            }
            ValidatedChainStagePlanBinding::ChainPq {
                operation_scope,
                release_compatibility_form,
                pricing_and_hash_card,
                expected_verifier_form,
                expected_archive_envelope_form,
            } => {
                let (minimum_settlement_tier, is_priced_deployment, expected_hash_card_form) =
                    match pricing_and_hash_card {
                        ValidatedChainPqStagePricingAndHashCard::UnpricedCatalog {
                            minimum_tier,
                            expected_hash_card_form,
                        } => (minimum_tier, false, expected_hash_card_form),
                        ValidatedChainPqStagePricingAndHashCard::PricedSoftOrHigher {
                            minimum_tier,
                            expected_hash_card_form,
                        } => (
                            minimum_tier.into_settlement_tier(),
                            true,
                            expected_hash_card_form.map(|f| f.into_hash_card_form()),
                        ),
                    };
                Self {
                    operation: operation_scope.operation(),
                    expected_chain: ChainIdentifier::ChainPq,
                    expected_chain_forms: ChainFormsIdentifier::Pq,
                    required_access_scope: operation_scope
                        .into_required_access_scope()
                        .into_access_scope(),
                    release_compatibility_form,
                    minimum_settlement_tier,
                    is_priced_deployment,
                    observation_correlation_scope: params.observation_correlation_scope,
                    expected_hash_card_form,
                    expected_content_terms_form: params.expected_content_terms_form,
                    expected_verifier_form: expected_verifier_form.map(|v| v.into_verifier_form()),
                    expected_payment_asset_form: params.expected_payment_asset_form,
                    expected_archive_envelope_form: expected_archive_envelope_form
                        .map(|f| f.into_envelope_form()),
                }
            }
        }
    }

    /// Selected `IChainPort` operation.
    #[must_use]
    pub const fn operation(&self) -> ChainOperation {
        self.operation
    }

    /// Expected chain member (`Base` or `ChainPq`).
    #[must_use]
    pub const fn expected_chain(&self) -> ChainIdentifier {
        self.expected_chain
    }

    /// Expected `chain-forms-port` member (`Evm` vs `Pq`).
    #[must_use]
    pub const fn expected_chain_forms(&self) -> ChainFormsIdentifier {
        self.expected_chain_forms
    }

    /// Required least-authority access scope.
    #[must_use]
    pub const fn required_access_scope(&self) -> &ChainAccessScope {
        &self.required_access_scope
    }

    /// Release compatibility-set form descriptor.
    #[must_use]
    pub const fn release_compatibility_form(&self) -> ReleaseCompatibilitySetFormDescriptor {
        self.release_compatibility_form
    }

    /// Required minimum settlement finality tier.
    #[must_use]
    pub const fn minimum_settlement_tier(&self) -> SettlementTierIdentifier {
        self.minimum_settlement_tier
    }

    /// Whether the stage plan targets a priced deployment (`LC-04`).
    #[must_use]
    pub const fn is_priced_deployment(&self) -> bool {
        self.is_priced_deployment
    }

    /// Optional read-observation idempotency correlation scope.
    #[must_use]
    pub const fn observation_correlation_scope(&self) -> Option<ExecutionIdempotencyScopeKind> {
        self.observation_correlation_scope
    }

    /// Optional expected deployment hash-card form filter.
    #[must_use]
    pub const fn expected_hash_card_form(&self) -> Option<DeploymentHashCardFormDescriptor> {
        self.expected_hash_card_form
    }

    /// Optional expected `LI-01` content-terms form filter.
    #[must_use]
    pub const fn expected_content_terms_form(&self) -> Option<ContentTermsFormDescriptor> {
        self.expected_content_terms_form
    }

    /// Optional expected delivery-proof verifier form filter.
    #[must_use]
    pub const fn expected_verifier_form(&self) -> Option<VerifierForm> {
        self.expected_verifier_form
    }

    /// Optional expected payment-asset form filter.
    #[must_use]
    pub const fn expected_payment_asset_form(&self) -> Option<PaymentAssetIdFormDescriptor> {
        self.expected_payment_asset_form
    }

    /// Optional expected recipient-delivery archive `E_n` envelope form filter.
    #[must_use]
    pub const fn expected_archive_envelope_form(&self) -> Option<EnvelopeProductFormDescriptor> {
        self.expected_archive_envelope_form
    }
}
