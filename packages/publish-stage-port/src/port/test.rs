//! Unit tests for pricing specification, operation projections, settlement observation, and `dyn`-compatible `Send`-future [`super::IPublishStagePort`] dispatch.

use std::collections::BTreeMap;
use std::future::Future;
use std::num::NonZeroU128;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcomeConstructorParamsOverrides, build_observed_settlement_outcome,
};
use protocol_products::deployment_identity::{
    PaymentAssetIdConstructorParamsOverrides, PaymentAssetIdFormDescriptor,
    SettlementTierIdentifier, build_payment_asset_id,
};

use crate::declaration::{PublishStageIdentifier, PublishStageOperationKind};
use crate::error::{
    PreEffectRefusalErrorParams, PublishStageError, PublishStageFailedCapability,
    PublishStagePreEffectDisposition, PublishStagePreEffectRefusalDetail,
    PublishStageRecoveryAction,
};

use super::interface::{
    BoxedPublishStagePort, DynPublishStagePortRef, IPublishStagePort, PublishPricingSpecification,
    PublishStageCallFuture, PublishStagePortParams, PublishStageSettlementQueryFuture,
    PublishStageSettlementQueryPayload,
};
use super::interface_inputs::{PublishInvocationEnvelope, PublishStageInput, PublishStagePayload};
use super::interface_outputs::{PublishStageOutput, PublishStageSettlementObservation};
use super::mock::{
    BootstrapDependencyClosureInputOverrides, BootstrapDependencyClosureOutputOverrides,
    DerivePublisherKeysInputOverrides, DerivePublisherKeysOutputOverrides,
    PublishDeploymentInputOverrides, PublishDeploymentOutputOverrides,
    PublishStagePayloadOverrides, PublishStagePortParamsOverrides,
    PublishStageSettlementQueryPayloadOverrides, SetDynamicPricingAndMintInputOverrides,
    SetDynamicPricingAndMintOutputOverrides, build_bootstrap_dependency_closure_input,
    build_bootstrap_dependency_closure_output, build_derive_publisher_keys_input,
    build_derive_publisher_keys_output, build_publish_deployment_input,
    build_publish_deployment_output, build_publish_stage_payload, build_publish_stage_port_params,
    build_publish_stage_settlement_query_payload, build_set_dynamic_pricing_and_mint_input,
    build_set_dynamic_pricing_and_mint_output,
};

const SAMPLE_UNIT_PRICE: NonZeroU128 = match NonZeroU128::new(42_000) {
    Some(value) => value,
    None => NonZeroU128::MIN,
};

fn assert_send_future<F: Future + Send>(future: F) -> F {
    future
}

fn poll_ready_once<F: Future + Unpin>(mut future: F) -> Poll<F::Output> {
    let waker = Waker::noop();
    let mut context = Context::from_waker(waker);
    std::pin::Pin::new(&mut future).poll(&mut context)
}

struct RecordingPublishStagePort {
    observe_settled: bool,
}

impl IPublishStagePort for RecordingPublishStagePort {
    fn invoke<'a>(
        &'a self,
        _params: PublishStagePortParams,
        payload: PublishStagePayload,
    ) -> PublishStageCallFuture<'a> {
        Box::pin(async move {
            match payload.envelope {
                PublishInvocationEnvelope::Fresh(input) => match input {
                    PublishStageInput::DerivePublisherKeys(_) => {
                        Ok(PublishStageOutput::DerivePublisherKeys(Box::new(
                            build_derive_publisher_keys_output(
                                DerivePublisherKeysOutputOverrides::default(),
                            ),
                        )))
                    }
                    PublishStageInput::PublishDeployment(_) => {
                        Ok(PublishStageOutput::PublishDeployment(Box::new(
                            build_publish_deployment_output(
                                PublishDeploymentOutputOverrides::default(),
                            ),
                        )))
                    }
                    PublishStageInput::BootstrapDependencyClosure(_) => {
                        Ok(PublishStageOutput::BootstrapDependencyClosure(Box::new(
                            build_bootstrap_dependency_closure_output(
                                BootstrapDependencyClosureOutputOverrides::default(),
                            ),
                        )))
                    }
                    PublishStageInput::SetDynamicPricingAndMint(_) => {
                        Ok(PublishStageOutput::SetDynamicPricingAndMint(Box::new(
                            build_set_dynamic_pricing_and_mint_output(
                                SetDynamicPricingAndMintOutputOverrides::default(),
                            ),
                        )))
                    }
                },
                PublishInvocationEnvelope::ResumeByKey => Err(
                    PublishStageError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
                        disposition: PublishStagePreEffectDisposition::ValueRefusal,
                        operation: PublishStageOperationKind::PublishDeployment,
                        failed_capability: PublishStageFailedCapability::IdempotencyCustody,
                        recovery_action:
                            PublishStageRecoveryAction::ReconcileInFlightPublicationLease,
                        detail: PublishStagePreEffectRefusalDetail::KeyPayloadMismatch,
                        unconsumed_single_use_inputs: Vec::new(),
                    }),
                ),
            }
        })
    }

    fn observe_settlement<'a>(
        &'a self,
        _params: PublishStagePortParams,
        _payload: PublishStageSettlementQueryPayload,
    ) -> PublishStageSettlementQueryFuture<'a> {
        let observe_settled = self.observe_settled;
        Box::pin(async move {
            if observe_settled {
                Ok(PublishStageSettlementObservation::Settled(
                    PublishStageOutput::PublishDeployment(Box::new(
                        build_publish_deployment_output(PublishDeploymentOutputOverrides::default()),
                    )),
                ))
            } else {
                Ok(PublishStageSettlementObservation::IndeterminateUnqueryable)
            }
        })
    }
}

/// Covers: LC-03, R10, BRANCH-PRICING-SPEC-ZERO-PRICE
/// Contract: PublishPricingSpecification::ZeroPrice classifies as unpriced (is_priced == false) with minimum settlement tier Included.
/// Arrange: construct PublishPricingSpecification::ZeroPrice.
/// Act: query is_priced() and minimum_settlement_tier().
/// Assert: is_priced() returns false and minimum_settlement_tier() returns SettlementTierIdentifier::Included.
#[test]
fn pricing_specification_zero_price_reports_unpriced_and_included_tier() {
    // Arrange
    let pricing = PublishPricingSpecification::ZeroPrice;

    // Act
    let is_priced = pricing.is_priced();
    let min_tier = pricing.minimum_settlement_tier();

    // Assert
    assert!(!is_priced);
    assert_eq!(min_tier, SettlementTierIdentifier::Included);
} // pricing_specification_zero_price_reports_unpriced_and_included_tier

/// Covers: LC-03, R10, BRANCH-PRICING-SPEC-PRICED-CATALOG
/// Contract: PublishPricingSpecification::PricedCatalog classifies as priced (is_priced == true) with minimum settlement tier Soft.
/// Arrange: construct PublishPricingSpecification::PricedCatalog with a validated PaymentAssetId and positive NonZeroU128 unit price.
/// Act: query is_priced() and minimum_settlement_tier().
/// Assert: is_priced() returns true and minimum_settlement_tier() returns SettlementTierIdentifier::Soft.
#[test]
fn pricing_specification_priced_catalog_reports_priced_and_soft_tier() {
    // Arrange
    let payment_asset = build_payment_asset_id(PaymentAssetIdConstructorParamsOverrides {
        form_descriptor: Some(PaymentAssetIdFormDescriptor::Caip19Native),
        view: None,
    });
    let pricing = PublishPricingSpecification::PricedCatalog {
        payment_asset,
        unit_price: SAMPLE_UNIT_PRICE,
    };

    // Act
    let is_priced = pricing.is_priced();
    let min_tier = pricing.minimum_settlement_tier();

    // Assert
    assert!(is_priced);
    assert_eq!(min_tier, SettlementTierIdentifier::Soft);
} // pricing_specification_priced_catalog_reports_priced_and_soft_tier

/// Covers: PC-01, PC-02, CR-05, FF-09, R10, BRANCH-INPUT-OPERATION-MAPPING
/// Contract: PublishStageInput::operation exhaustively maps every input variant onto its matching PublishStageOperationKind variant.
/// Arrange: construct one PublishStageInput instance for each of the four closed operation variants.
/// Act: invoke operation() on each variant.
/// Assert: each variant returns its exact corresponding PublishStageOperationKind variant.
#[test]
fn stage_input_operation_maps_all_four_variants_bijectively() {
    // Arrange
    let derive = PublishStageInput::DerivePublisherKeys(Box::new(
        build_derive_publisher_keys_input(DerivePublisherKeysInputOverrides::default()),
    ));
    let publish = PublishStageInput::PublishDeployment(Box::new(build_publish_deployment_input(
        PublishDeploymentInputOverrides::default(),
    )));
    let bootstrap = PublishStageInput::BootstrapDependencyClosure(Box::new(
        build_bootstrap_dependency_closure_input(
            BootstrapDependencyClosureInputOverrides::default(),
        ),
    ));
    let mint = PublishStageInput::SetDynamicPricingAndMint(Box::new(
        build_set_dynamic_pricing_and_mint_input(SetDynamicPricingAndMintInputOverrides::default()),
    ));

    // Act
    let mapped = [
        derive.operation(),
        publish.operation(),
        bootstrap.operation(),
        mint.operation(),
    ];

    // Assert
    assert_eq!(
        mapped,
        [
            PublishStageOperationKind::DerivePublisherKeys,
            PublishStageOperationKind::PublishDeployment,
            PublishStageOperationKind::BootstrapDependencyClosure,
            PublishStageOperationKind::SetDynamicPricingAndMint,
        ]
    );
} // stage_input_operation_maps_all_four_variants_bijectively

/// Covers: PC-01, PC-02, CR-05, FF-09, R10, BRANCH-OUTPUT-OPERATION-MAPPING
/// Contract: PublishStageOutput::operation exhaustively maps every output variant onto its matching PublishStageOperationKind variant.
/// Arrange: construct one PublishStageOutput instance for each of the four closed operation variants.
/// Act: invoke operation() on each variant.
/// Assert: each variant returns its exact corresponding PublishStageOperationKind variant.
#[test]
fn stage_output_operation_maps_all_four_variants_bijectively() {
    // Arrange
    let derive = PublishStageOutput::DerivePublisherKeys(Box::new(
        build_derive_publisher_keys_output(DerivePublisherKeysOutputOverrides::default()),
    ));
    let publish = PublishStageOutput::PublishDeployment(Box::new(build_publish_deployment_output(
        PublishDeploymentOutputOverrides::default(),
    )));
    let bootstrap = PublishStageOutput::BootstrapDependencyClosure(Box::new(
        build_bootstrap_dependency_closure_output(
            BootstrapDependencyClosureOutputOverrides::default(),
        ),
    ));
    let mint = PublishStageOutput::SetDynamicPricingAndMint(Box::new(
        build_set_dynamic_pricing_and_mint_output(
            SetDynamicPricingAndMintOutputOverrides::default(),
        ),
    ));

    // Act
    let mapped = [
        derive.operation(),
        publish.operation(),
        bootstrap.operation(),
        mint.operation(),
    ];

    // Assert
    assert_eq!(
        mapped,
        [
            PublishStageOperationKind::DerivePublisherKeys,
            PublishStageOperationKind::PublishDeployment,
            PublishStageOperationKind::BootstrapDependencyClosure,
            PublishStageOperationKind::SetDynamicPricingAndMint,
        ]
    );
} // stage_output_operation_maps_all_four_variants_bijectively

/// Covers: PC-01, FF-09, BRANCH-SETTLEMENT-OBSERVATION-SETTLED
/// Contract: PublishStageSettlementObservation::is_settled returns true for both Settled(output) and DefinitiveRefusal(outcome).
/// Arrange: construct one Settled observation wrapping PublishDeploymentOutput and one DefinitiveRefusal wrapping ObservedSettlementOutcome.
/// Act: query is_settled() on both observations.
/// Assert: both return true.
#[test]
fn settlement_observation_settled_and_definitive_refusal_report_settled() {
    // Arrange
    let settled = PublishStageSettlementObservation::Settled(
        PublishStageOutput::PublishDeployment(Box::new(build_publish_deployment_output(
            PublishDeploymentOutputOverrides::default(),
        ))),
    );
    let definitive_refusal =
        PublishStageSettlementObservation::DefinitiveRefusal(build_observed_settlement_outcome(
            ObservedSettlementOutcomeConstructorParamsOverrides::default(),
        ));

    // Act
    let settled_flag = settled.is_settled();
    let refusal_flag = definitive_refusal.is_settled();

    // Assert
    assert!(settled_flag);
    assert!(refusal_flag);
} // settlement_observation_settled_and_definitive_refusal_report_settled

/// Covers: PC-01, FF-09, BRANCH-SETTLEMENT-OBSERVATION-UNSETTLED
/// Contract: PublishStageSettlementObservation::is_settled returns false for both NoEffectRecorded and IndeterminateUnqueryable.
/// Arrange: construct NoEffectRecorded and IndeterminateUnqueryable observations.
/// Act: query is_settled() on both observations.
/// Assert: both return false.
#[test]
fn settlement_observation_no_effect_and_indeterminate_report_unsettled() {
    // Arrange
    let no_effect = PublishStageSettlementObservation::NoEffectRecorded;
    let indeterminate = PublishStageSettlementObservation::IndeterminateUnqueryable;

    // Act
    let no_effect_flag = no_effect.is_settled();
    let indeterminate_flag = indeterminate.is_settled();

    // Assert
    assert!(!no_effect_flag);
    assert!(!indeterminate_flag);
} // settlement_observation_no_effect_and_indeterminate_report_unsettled

/// Covers: CR-05, FF-09, LC-03, LI-01, PC-01, PC-02, PC-03, R10
/// Contract: BoxedPublishStagePort composes in a BTreeMap keyed by PublishStageIdentifier, borrows as DynPublishStagePortRef, and dispatches Send futures from invoke and observe_settlement.
/// Arrange: insert RecordingPublishStagePort into a BTreeMap<PublishStageIdentifier, BoxedPublishStagePort>, build port params, a Fresh PublishDeployment payload, a ResumeByKey payload, and a settlement query payload.
/// Act: borrow DynPublishStagePortRef, construct Send futures for invoke (Fresh and ResumeByKey) and observe_settlement, and poll each to completion.
/// Assert: Fresh invoke resolves Ready(Ok(PublishDeployment)), ResumeByKey invoke resolves Ready(Err(expected_refusal)) with whole-error equality, and observe_settlement resolves Ready(Ok(Settled)) with is_settled() == true.
#[test]
fn dyn_publish_stage_port_dispatches_send_futures_via_boxed_and_ref_handles() {
    // Arrange
    let mut members: BTreeMap<PublishStageIdentifier, BoxedPublishStagePort> = BTreeMap::new();
    members.insert(
        PublishStageIdentifier::ExplicitPublisher,
        Box::new(RecordingPublishStagePort {
            observe_settled: true,
        }),
    );
    let port_ref: Option<DynPublishStagePortRef<'_>> = members
        .get(&PublishStageIdentifier::ExplicitPublisher)
        .map(Box::as_ref);
    let params = build_publish_stage_port_params(PublishStagePortParamsOverrides::default());
    let fresh_payload = build_publish_stage_payload(PublishStagePayloadOverrides::default());
    let resume_payload = build_publish_stage_payload(PublishStagePayloadOverrides {
        envelope: Some(PublishInvocationEnvelope::ResumeByKey),
        ..Default::default()
    });
    let query_payload = build_publish_stage_settlement_query_payload(
        PublishStageSettlementQueryPayloadOverrides::default(),
    );
    let expected_resume_err =
        PublishStageError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
            disposition: PublishStagePreEffectDisposition::ValueRefusal,
            operation: PublishStageOperationKind::PublishDeployment,
            failed_capability: PublishStageFailedCapability::IdempotencyCustody,
            recovery_action: PublishStageRecoveryAction::ReconcileInFlightPublicationLease,
            detail: PublishStagePreEffectRefusalDetail::KeyPayloadMismatch,
            unconsumed_single_use_inputs: Vec::new(),
        });

    // Act
    let Some(port) = port_ref else {
        assert!(port_ref.is_some());
        return;
    };
    let fresh_outcome = poll_ready_once(assert_send_future(port.invoke(params, fresh_payload)));
    let resume_outcome = poll_ready_once(assert_send_future(port.invoke(params, resume_payload)));
    let observe_outcome = poll_ready_once(assert_send_future(
        port.observe_settlement(params, query_payload),
    ));

    // Assert
    assert_eq!(
        fresh_outcome,
        Poll::Ready(Ok(PublishStageOutput::PublishDeployment(Box::new(
            build_publish_deployment_output(PublishDeploymentOutputOverrides::default()),
        ))))
    );
    assert_eq!(resume_outcome, Poll::Ready(Err(expected_resume_err)));
    assert!(matches!(
        observe_outcome,
        Poll::Ready(Ok(ref obs)) if obs.is_settled()
    ));
    assert_eq!(
        observe_outcome,
        Poll::Ready(Ok(PublishStageSettlementObservation::Settled(
            PublishStageOutput::PublishDeployment(Box::new(build_publish_deployment_output(
                PublishDeploymentOutputOverrides::default(),
            ))),
        )))
    );
} // dyn_publish_stage_port_dispatches_send_futures_via_boxed_and_ref_handles
