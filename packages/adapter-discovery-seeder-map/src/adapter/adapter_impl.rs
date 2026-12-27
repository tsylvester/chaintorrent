//! [`SeederMapDiscoveryAdapter::try_new`], read-only metadata accessors, secret-free `Debug`,
//! and exhaustive [`DiscoveryCompositionRefusal`] mapping for [`super`].

use std::fmt::{Debug, Formatter};

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, OutputSlotCustodyMode, StageIdempotencyKey,
};
use chain_port::acceptance::{
    ChainAcceptanceDeps, ChainAcceptanceParams, ChainAcceptancePayload, ChainSingleUseInspection,
    accept_chain,
};
use chain_port::call::ChainEndpointOrdinal;
use chain_port::declaration::{
    ChainInputForms, ChainOperation, CurrentSettlementReferenceInputForms,
};
use chain_port::ledger_views::ChainIdentifier;
use clock_port::acceptance::{
    AcceptClockFormsDeps, AcceptClockFormsParams, AcceptClockFormsPayload, accept_clock_forms,
};
use clock_port::declaration::{
    ClockAuthorityScope, ClockOperationKind, ClockRequestForm, ClockStagePlanParams,
    RetryBackoffBounds, RetryBackoffBoundsParams,
};
use clock_port::error::{
    ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParams, ClockProductSlot,
    ClockRefusalDetail,
};
use discovery_port::acceptance::DiscoveryCompositionRefusal;
use discovery_port::declaration::{
    DiscoveryDeclaration, DiscoveryDeclarationError, DiscoveryIdentifier, DiscoveryInputSlot,
    DiscoveryLocatorQueryForm, DiscoveryOutputSlot,
};
use discovery_port::error::{
    DiscoveryDisposition, DiscoveryError, DiscoveryReceiptSlotFormMismatch, DiscoveryRefusalDetail,
    DiscoveryRefusalDetailErrorParams,
};

use crate::declaration::{
    SEEDER_MAP_DISCOVERY_IDENTIFIER, SEEDER_MAP_INNER_CHAIN_OPERATION,
    SeederMapDiscoveryDeclarationDeps, SeederMapDiscoveryDeclarationParams,
    SeederMapDiscoveryDeclarationPayload, build_seeder_map_discovery_declaration,
};
use crate::error::{
    DeploymentLocatorQueryRefusalParams, InnerClockErrorParams, SeederMapDiscoveryError,
    SettlementTierFloorRefusalParams,
};
use crate::settings::SeederMapDiscoverySettings;

use super::interface::{
    SeederMapDiscoveryAdapter, SeederMapDiscoveryAdapterConstructReturn,
    SeederMapDiscoveryAdapterConstructorParams,
};

fn clock_request_form_refusal() -> SeederMapDiscoveryError {
    SeederMapDiscoveryError::from_clock_error(InnerClockErrorParams {
        clock_operation: ClockOperationKind::MonotonicSample,
        source: ClockError::new(ClockErrorConstructorParams {
            disposition: ClockDisposition::ValueRefusal,
            cause: ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal {
                expected_slot: ClockProductSlot::RequestInput,
            }),
        }),
    })
}

fn deployment_query_refusal() -> SeederMapDiscoveryError {
    SeederMapDiscoveryError::deployment_locator_query_refusal(DeploymentLocatorQueryRefusalParams {
        chain_operation: ChainOperation::ReadDeploymentAndLocators,
    })
}

impl SeederMapDiscoveryAdapter {
    /// Validates least-authority clock capabilities, pre-wired read-only `chain-port` capability
    /// and form alignment, and settlement-tier floors with zero RPC, network, or clock I/O (`BS16@v2`, `BS20@v2`, `XA-10@v3`).
    pub fn try_new(
        params: SeederMapDiscoveryAdapterConstructorParams,
    ) -> SeederMapDiscoveryAdapterConstructReturn {
        let Some(wired_clock) = params.clock_deps.members.get(&params.clock_identifier) else {
            return Err(SeederMapDiscoveryError::from_clock_error(
                InnerClockErrorParams {
                    clock_operation: ClockOperationKind::MonotonicSample,
                    source: ClockError::new(ClockErrorConstructorParams {
                        disposition: ClockDisposition::ValueRefusal,
                        cause: ClockErrorCause::RefusalDetail(
                            ClockRefusalDetail::UnselectedIdentifier {
                                identifier: params.clock_identifier,
                            },
                        ),
                    }),
                },
            ));
        };

        let (retry_backoff_bounds, required_clock_scope) =
            if params.settings.max_retry_attempts() == 0 {
                (None, ClockAuthorityScope::MonotonicReadOnly)
            } else {
                let bounds = RetryBackoffBounds::try_new(RetryBackoffBoundsParams {
                    base_delay_millis: params.settings.retry_initial_backoff_millis(),
                    max_ceiling_millis: params.settings.retry_backoff_ceiling_millis(),
                    max_attempts: u32::from(params.settings.max_retry_attempts()),
                })
                .map_err(|_| clock_request_form_refusal())?;
                (Some(bounds), ClockAuthorityScope::MonotonicReadAndWait)
            };

        let clock_deps_slot = AcceptClockFormsDeps {};
        accept_clock_forms(
            &clock_deps_slot,
            AcceptClockFormsParams {
                declaration: wired_clock.declaration.clone(),
                plan_params: ClockStagePlanParams {
                    required_authority_scope: required_clock_scope,
                    requested_form: ClockRequestForm::MonotonicSample,
                },
            },
            AcceptClockFormsPayload {
                request_form: ClockRequestForm::MonotonicSample,
            },
        )
        .map_err(|_| clock_request_form_refusal())?;

        if let Some(bounds) = retry_backoff_bounds {
            let wait_form = ClockRequestForm::RetryBackoffWait(bounds);
            accept_clock_forms(
                &clock_deps_slot,
                AcceptClockFormsParams {
                    declaration: wired_clock.declaration.clone(),
                    plan_params: ClockStagePlanParams {
                        required_authority_scope: ClockAuthorityScope::MonotonicReadAndWait,
                        requested_form: wait_form,
                    },
                },
                AcceptClockFormsPayload {
                    request_form: wait_form,
                },
            )
            .map_err(|_| clock_request_form_refusal())?;
        }

        let Some(chain_decl) = params
            .chain_deps
            .endpoint_declaration(params.chain_identifier, params.chain_endpoint_ordinal)
        else {
            return Err(deployment_query_refusal());
        };

        if params.current_reference_plan_params.operation()
            != ChainOperation::CurrentSettlementReference
            || params.deployment_locators_plan_params.operation()
                != SEEDER_MAP_INNER_CHAIN_OPERATION
        {
            return Err(deployment_query_refusal());
        }

        let current_ref_forms = CurrentSettlementReferenceInputForms {
            chain_identifier: params.chain_identifier,
            word_layout: params.chain_identifier.word_layout(),
            target_settlement_tier: params
                .current_reference_plan_params
                .minimum_settlement_tier(),
        };
        accept_chain(
            &ChainAcceptanceDeps,
            ChainAcceptanceParams {
                declaration: chain_decl.clone(),
                plan_params: params.current_reference_plan_params.clone(),
            },
            ChainAcceptancePayload {
                input_forms: ChainInputForms::CurrentSettlementReference(current_ref_forms),
                execution_scope: IdempotencyScopeKind::StageExecution,
                output_custody_mode: OutputSlotCustodyMode::PublicMultiUse,
                single_use_inspection: ChainSingleUseInspection::FoldDeclarationOnly,
            },
        )
        .map_err(|_| deployment_query_refusal())?;

        accept_chain(
            &ChainAcceptanceDeps,
            ChainAcceptanceParams {
                declaration: chain_decl.clone(),
                plan_params: params.deployment_locators_plan_params.clone(),
            },
            ChainAcceptancePayload {
                input_forms: ChainInputForms::ReadDeploymentAndLocators(
                    params.deployment_locators_input_forms,
                ),
                execution_scope: IdempotencyScopeKind::StageExecution,
                output_custody_mode: OutputSlotCustodyMode::PublicMultiUse,
                single_use_inspection: ChainSingleUseInspection::FoldDeclarationOnly,
            },
        )
        .map_err(|_| deployment_query_refusal())?;

        let settings_min_tier = params.settings.minimum_settlement_tier();
        if !params
            .current_reference_plan_params
            .minimum_settlement_tier()
            .satisfies_minimum(settings_min_tier)
            || !params
                .deployment_locators_plan_params
                .minimum_settlement_tier()
                .satisfies_minimum(settings_min_tier)
        {
            return Err(SeederMapDiscoveryError::settlement_tier_floor_refusal(
                SettlementTierFloorRefusalParams {
                    chain_operation: ChainOperation::ReadDeploymentAndLocators,
                },
            ));
        }

        let declaration = build_seeder_map_discovery_declaration(
            &SeederMapDiscoveryDeclarationDeps {},
            SeederMapDiscoveryDeclarationParams {},
            SeederMapDiscoveryDeclarationPayload {
                settings: params.settings,
            },
        );

        Ok(Self {
            settings: params.settings,
            declaration,
            chain_identifier: params.chain_identifier,
            chain_endpoint_ordinal: params.chain_endpoint_ordinal,
            current_reference_plan_params: params.current_reference_plan_params,
            deployment_locators_plan_params: params.deployment_locators_plan_params,
            deployment_locators_input_forms: params.deployment_locators_input_forms,
            chain_deps: params.chain_deps,
            clock_identifier: params.clock_identifier,
            clock_deps: params.clock_deps,
            retry_backoff_bounds,
            required_clock_scope,
            overlay_resolver: params.overlay_resolver,
        })
    }

    /// Returns the admitted [`SeederMapDiscoverySettings`] governing this adapter.
    #[must_use]
    pub const fn settings(&self) -> SeederMapDiscoverySettings {
        self.settings
    }

    /// Returns the derived static [`DiscoveryDeclaration`] for [`DiscoveryIdentifier::SeederMap`].
    #[must_use]
    pub const fn declaration(&self) -> &DiscoveryDeclaration {
        &self.declaration
    }

    /// Returns the target settlement [`ChainIdentifier`].
    #[must_use]
    pub const fn chain_identifier(&self) -> ChainIdentifier {
        self.chain_identifier
    }

    /// Returns the target registered [`ChainEndpointOrdinal`].
    #[must_use]
    pub const fn chain_endpoint_ordinal(&self) -> ChainEndpointOrdinal {
        self.chain_endpoint_ordinal
    }

    /// Returns the active [`RetryBackoffBounds`] (`None` when `max_retry_attempts == 0`).
    #[must_use]
    pub const fn retry_backoff_bounds(&self) -> Option<RetryBackoffBounds> {
        self.retry_backoff_bounds
    }

    /// Returns the least-authority [`ClockAuthorityScope`] required by this adapter.
    #[must_use]
    pub const fn required_clock_scope(&self) -> ClockAuthorityScope {
        self.required_clock_scope
    }
}

impl Debug for SeederMapDiscoveryAdapter {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SeederMapDiscoveryAdapter")
            .field("settings", &self.settings)
            .field("declaration", &self.declaration)
            .field("chain_identifier", &self.chain_identifier)
            .field("chain_endpoint_ordinal", &self.chain_endpoint_ordinal)
            .field("clock_identifier", &self.clock_identifier)
            .field("retry_backoff_bounds", &self.retry_backoff_bounds)
            .field("required_clock_scope", &self.required_clock_scope)
            .finish_non_exhaustive()
    }
}

pub(super) fn map_composition_refusal(
    refusal: DiscoveryCompositionRefusal,
    query_form: DiscoveryLocatorQueryForm,
    idempotency_key: StageIdempotencyKey,
) -> DiscoveryError {
    let detail = match refusal {
        DiscoveryCompositionRefusal::UnconfiguredMemberDeclaration { member }
        | DiscoveryCompositionRefusal::MissingConfiguredMemberDeclaration { member } => {
            DiscoveryRefusalDetail::UnselectedIdentifier { identifier: member }
        }
        DiscoveryCompositionRefusal::DeclarationKeyIdentifierMismatch {
            declared_identifier,
            ..
        } => DiscoveryRefusalDetail::UnselectedIdentifier {
            identifier: declared_identifier,
        },
        DiscoveryCompositionRefusal::UnexpectedSeederMapChainServiceWithoutSeederMapSource => {
            DiscoveryRefusalDetail::UnselectedIdentifier {
                identifier: DiscoveryIdentifier::SeederMap,
            }
        }
        DiscoveryCompositionRefusal::RootOnlyLocatorInChainServiceForms { offending_form } => {
            DiscoveryRefusalDetail::Declaration(
                DiscoveryDeclarationError::RootOnlyLocatorInChainDeploymentExpectation {
                    offending_form,
                },
            )
        }
        DiscoveryCompositionRefusal::MissingSeederMapChainServiceForms
        | DiscoveryCompositionRefusal::EmptyChainServiceSettlementTiers
        | DiscoveryCompositionRefusal::EmptyChainServiceLocatorForms
        | DiscoveryCompositionRefusal::SeederMapSettlementTierBelowMemberMinimum { .. }
        | DiscoveryCompositionRefusal::SeederMapSettlementTierUnsupportedByChainService {
            ..
        }
        | DiscoveryCompositionRefusal::SeederMapChainLocatorFormUnaccepted { .. }
        | DiscoveryCompositionRefusal::UnsupportedMemberOutputCodec { .. }
        | DiscoveryCompositionRefusal::InvalidReceiptIdempotencyScope { .. } => {
            DiscoveryRefusalDetail::ReceiptFormRefusal {
                mismatch: DiscoveryReceiptSlotFormMismatch::InputLocatorQuery {
                    slot: DiscoveryInputSlot::LocatorQuery,
                    received_form: query_form,
                },
            }
        }
        DiscoveryCompositionRefusal::SeederMapRequiresDeploymentScopedQuery {
            query_form: rejected_form,
        }
        | DiscoveryCompositionRefusal::SeederMapExpectationIncompatibleWithQuery {
            query_form: rejected_form,
        }
        | DiscoveryCompositionRefusal::SeederMapChainServiceLacksMatchingQueryLocatorForm {
            query_form: rejected_form,
        }
        | DiscoveryCompositionRefusal::ReceiptQueryFormMismatch {
            received_query_form: rejected_form,
            ..
        } => DiscoveryRefusalDetail::ReceiptFormRefusal {
            mismatch: DiscoveryReceiptSlotFormMismatch::InputLocatorQuery {
                slot: DiscoveryInputSlot::LocatorQuery,
                received_form: rejected_form,
            },
        },
        DiscoveryCompositionRefusal::UnacceptedLocatorQueryForm {
            slot,
            rejected_form,
            ..
        } => DiscoveryRefusalDetail::ReceiptFormRefusal {
            mismatch: DiscoveryReceiptSlotFormMismatch::InputLocatorQuery {
                slot,
                received_form: rejected_form,
            },
        },
        DiscoveryCompositionRefusal::UnsupportedResumeByKeyOnReadOnlyFamily { effect_posture } => {
            DiscoveryRefusalDetail::UnsupportedResumeEnvelope {
                idempotency_key,
                effect_posture,
            }
        }
        DiscoveryCompositionRefusal::ReceiptLocatorCountOutOfBounds {
            actual_count,
            max_count,
            ..
        } => {
            let decl_err = if actual_count == 0 {
                DiscoveryDeclarationError::EmptyQueryLocators
            } else {
                DiscoveryDeclarationError::TooManyQueryLocators {
                    actual_count,
                    max_count,
                }
            };
            DiscoveryRefusalDetail::Declaration(decl_err)
        }
        DiscoveryCompositionRefusal::ReceiptPrimaryLocatorFormMismatch {
            expected_locator_form,
            actual_locator_form,
        } => DiscoveryRefusalDetail::Declaration(
            DiscoveryDeclarationError::PrimaryQueryLocatorFormMismatch {
                expected_form: expected_locator_form,
                actual_form: actual_locator_form,
            },
        ),
        DiscoveryCompositionRefusal::ReceiptSecondaryLocatorScopeOrSchemeMismatch {
            expected_scope,
            expected_scheme_id,
            offending_locator_form,
        } => DiscoveryRefusalDetail::Declaration(
            DiscoveryDeclarationError::SecondaryQueryLocatorScopeOrSchemeMismatch {
                expected_scope,
                expected_scheme_id,
                actual_form: offending_locator_form,
            },
        ),
        DiscoveryCompositionRefusal::UnexpectedBatchSourceMember { received_member } => {
            DiscoveryRefusalDetail::UnselectedIdentifier {
                identifier: received_member,
            }
        }
        DiscoveryCompositionRefusal::MemberBatchOutputFormMismatch {
            expected_output_form,
            received_output_form,
            ..
        } => DiscoveryRefusalDetail::ReceiptFormRefusal {
            mismatch: DiscoveryReceiptSlotFormMismatch::MemberCandidateBatch {
                slot: DiscoveryOutputSlot::CandidatePeerSet,
                expected_form: expected_output_form,
                received_form: received_output_form,
            },
        },
        DiscoveryCompositionRefusal::MemberBatchExceedsEffectiveLimit {
            actual_count,
            effective_limit,
            ..
        } => DiscoveryRefusalDetail::Declaration(
            DiscoveryDeclarationError::MemberBatchExceedsSourceLimit {
                actual_count,
                max_count: effective_limit,
            },
        ),
        DiscoveryCompositionRefusal::MemberBatchCandidateFormMismatch {
            expected_candidate_form,
            offending_candidate_form,
            ..
        } => DiscoveryRefusalDetail::Declaration(
            DiscoveryDeclarationError::MemberCandidateFormMismatch {
                expected_form: expected_candidate_form,
                actual_form: offending_candidate_form,
            },
        ),
    };
    DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
        disposition: DiscoveryDisposition::ValueRefusal,
        member: Some(SEEDER_MAP_DISCOVERY_IDENTIFIER),
        detail,
    })
}
