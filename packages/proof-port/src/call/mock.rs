//! Reusable `test-support` closed-set spellings, contract-error diagnostics, secret-free `Debug` / `Display` / `PartialEq`, owned-object `Overrides` and `build_*` builders, and standalone function mocks for [`super`].

use std::collections::BTreeMap;
use std::fmt::{Debug, Display, Formatter};
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};

use crate::declaration::{
    DeliveryProofIdentifier, DeliveryProofInputSlot, DeliveryProofMemberDeclaration,
    DeliveryProofMemberDeclarationOverrides, DeliveryProofStagePlanParams,
    build_delivery_proof_member_declaration,
};
use crate::port::{
    DeliveryProofExecutionContext, DeliveryProofExecutionContextOverrides,
    DeliveryProofInvocationEnvelope, DeliveryProofOperationOutput, DeliveryProofPortBox,
    ProveMintOutputOverrides, build_delivery_proof_execution_context, build_prove_mint_output,
};

use super::interface::{
    BuildValidEnvelopeParams, BuildValidEnvelopePayload, DeliveryProofCallCase,
    DeliveryProofCallDeps, DeliveryProofCallFuture, DeliveryProofCallParams,
    DeliveryProofCallPayload, DeliveryProofConsumerContractDeps,
    DeliveryProofContractRegressionCase, DeliveryProofMemberRegistry,
    DeliveryProofProducerContractDeps, DeliveryProofReferenceFaultMode, DeliveryProofReferencePort,
    DeliveryProofReferencePortConstructorParams, DeliveryProofRegisteredMember,
    IDeliveryProofValidSampleSource, InternalSendFuture, ProtocolProductsValidSampleSource,
};
use super::mock_sample_source::{
    canonical_declaration_for_member, default_admitted_stage_for_member,
};

struct ThreadUnparker(Thread);

impl Wake for ThreadUnparker {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

pub(super) fn block_on_future<T>(mut future: InternalSendFuture<'_, T>) -> T {
    let waker = Waker::from(Arc::new(ThreadUnparker(thread::current())));
    let mut cx = Context::from_waker(&waker);
    loop {
        match future.as_mut().poll(&mut cx) {
            Poll::Ready(output) => return output,
            Poll::Pending => thread::park(),
        }
    }
}

impl Debug for DeliveryProofProducerContractDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeliveryProofProducerContractDeps")
            .field("call_deps", &self.call_deps)
            .field("sample_source", &"<dyn IDeliveryProofValidSampleSource>")
            .finish()
    }
}

impl Debug for DeliveryProofConsumerContractDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeliveryProofConsumerContractDeps")
            .field("call_deps", &self.call_deps)
            .field("sample_source", &"<dyn IDeliveryProofValidSampleSource>")
            .finish()
    }
}

impl Debug for DeliveryProofCallCase {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeliveryProofCallCase")
            .field("params", &self.params)
            .field("payload", &self.payload)
            .finish()
    }
}

impl Display for DeliveryProofCallCase {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "DeliveryProofCallCase(member={}, operation={}, purpose={}, verifier_form={}, credential_form={}, chain_forms={}, payload={})",
            self.params.identifier.name(),
            self.params.plan_params.operation.name(),
            self.params.plan_params.purpose.name(),
            self.params.plan_params.verifier_form.name(),
            self.params.plan_params.credential_form.name(),
            self.params.plan_params.chain_forms.name(),
            self.payload,
        )
    }
}

impl PartialEq for DeliveryProofCallCase {
    fn eq(&self, other: &Self) -> bool {
        self.params == other.params && self.payload == other.payload
    }
}

impl Eq for DeliveryProofCallCase {}

/// Optional field overrides for [`build_delivery_proof_registered_member`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofRegisteredMemberOverrides {
    /// Optional replacement [`DeliveryProofMemberDeclaration`].
    pub declaration: Option<DeliveryProofMemberDeclaration>,
}

/// Builds a [`DeliveryProofRegisteredMember`] pairing handed `port` ahead of `overrides`.
#[must_use]
pub fn build_delivery_proof_registered_member(
    port: DeliveryProofPortBox,
    overrides: DeliveryProofRegisteredMemberOverrides,
) -> DeliveryProofRegisteredMember {
    DeliveryProofRegisteredMember {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_delivery_proof_member_declaration(
                DeliveryProofMemberDeclarationOverrides::default(),
            )
        }),
        port,
    }
}

/// Optional field overrides for [`build_delivery_proof_reference_port_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofReferencePortConstructorParamsOverrides {
    /// Optional replacement [`DeliveryProofMemberDeclaration`].
    pub declaration: Option<DeliveryProofMemberDeclaration>,
    /// Optional replacement [`DeliveryProofReferenceFaultMode`].
    pub fault_mode: Option<DeliveryProofReferenceFaultMode>,
}

/// Builds [`DeliveryProofReferencePortConstructorParams`] defaulting to canonical `Lnp22VeCat5` under [`DeliveryProofReferenceFaultMode::Canonical`].
#[must_use]
pub fn build_delivery_proof_reference_port_constructor_params(
    overrides: DeliveryProofReferencePortConstructorParamsOverrides,
) -> DeliveryProofReferencePortConstructorParams {
    DeliveryProofReferencePortConstructorParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_delivery_proof_member_declaration(
                DeliveryProofMemberDeclarationOverrides::default(),
            )
        }),
        fault_mode: overrides
            .fault_mode
            .unwrap_or(DeliveryProofReferenceFaultMode::Canonical),
    }
}

/// Builds a real [`DeliveryProofReferencePort`] via [`DeliveryProofReferencePort::new`].
#[must_use]
pub fn build_delivery_proof_reference_port(
    overrides: DeliveryProofReferencePortConstructorParamsOverrides,
) -> DeliveryProofReferencePort {
    DeliveryProofReferencePort::new(build_delivery_proof_reference_port_constructor_params(
        overrides,
    ))
}

/// Optional field overrides for [`build_delivery_proof_call_deps`].
#[derive(Default)]
pub struct DeliveryProofCallDepsOverrides {
    /// Optional replacement [`DeliveryProofMemberRegistry`].
    pub members: Option<DeliveryProofMemberRegistry>,
}

/// Builds [`DeliveryProofCallDeps`] defaulting across all seven [`DeliveryProofIdentifier::ALL`] variants wired to canonical [`DeliveryProofReferencePort`] instances.
#[must_use]
pub fn build_delivery_proof_call_deps(
    overrides: DeliveryProofCallDepsOverrides,
) -> DeliveryProofCallDeps {
    let members = overrides.members.unwrap_or_else(|| {
        let mut registry = BTreeMap::new();
        for identifier in DeliveryProofIdentifier::ALL {
            let declaration = canonical_declaration_for_member(identifier);
            let port =
                DeliveryProofReferencePort::new(DeliveryProofReferencePortConstructorParams {
                    declaration: declaration.clone(),
                    fault_mode: DeliveryProofReferenceFaultMode::Canonical,
                });
            registry.insert(
                identifier,
                DeliveryProofRegisteredMember {
                    declaration,
                    port: Box::new(port),
                },
            );
        }
        registry
    });
    DeliveryProofCallDeps { members }
}

/// Optional field overrides for [`build_delivery_proof_call_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofCallParamsOverrides {
    /// Optional replacement [`DeliveryProofIdentifier`].
    pub identifier: Option<DeliveryProofIdentifier>,
    /// Optional replacement [`DeliveryProofStagePlanParams`].
    pub plan_params: Option<DeliveryProofStagePlanParams>,
}

/// Builds valid [`DeliveryProofCallParams`] defaulting to `Lnp22VeCat5` and an admitted stage plan for `identifier`.
#[must_use]
pub fn build_delivery_proof_call_params(
    overrides: DeliveryProofCallParamsOverrides,
) -> DeliveryProofCallParams {
    let identifier = overrides
        .identifier
        .unwrap_or(DeliveryProofIdentifier::Lnp22VeCat5);
    let plan_params = overrides
        .plan_params
        .unwrap_or_else(|| default_admitted_stage_for_member(identifier));
    DeliveryProofCallParams {
        identifier,
        plan_params,
    }
}

/// Fieldless overrides struct for [`build_protocol_products_valid_sample_source`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProtocolProductsValidSampleSourceOverrides;

/// Builds [`ProtocolProductsValidSampleSource`].
#[must_use]
pub fn build_protocol_products_valid_sample_source(
    _overrides: ProtocolProductsValidSampleSourceOverrides,
) -> ProtocolProductsValidSampleSource {
    ProtocolProductsValidSampleSource
}

/// Optional field overrides for [`build_build_valid_envelope_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BuildValidEnvelopeParamsOverrides {
    /// Optional replacement [`DeliveryProofIdentifier`].
    pub identifier: Option<DeliveryProofIdentifier>,
    /// Optional replacement [`DeliveryProofStagePlanParams`].
    pub plan_params: Option<DeliveryProofStagePlanParams>,
}

/// Builds valid [`BuildValidEnvelopeParams`] defaulting to `Lnp22VeCat5` and an admitted stage plan for `identifier`.
#[must_use]
pub fn build_build_valid_envelope_params(
    overrides: BuildValidEnvelopeParamsOverrides,
) -> BuildValidEnvelopeParams {
    let identifier = overrides
        .identifier
        .unwrap_or(DeliveryProofIdentifier::Lnp22VeCat5);
    let plan_params = overrides
        .plan_params
        .unwrap_or_else(|| default_admitted_stage_for_member(identifier));
    BuildValidEnvelopeParams {
        identifier,
        plan_params,
    }
}

/// Optional field overrides for [`build_build_valid_envelope_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BuildValidEnvelopePayloadOverrides {
    /// Optional replacement `sample_seed`.
    pub sample_seed: Option<u64>,
}

/// Builds a valid [`BuildValidEnvelopePayload`] defaulting `sample_seed` to `0`.
#[must_use]
pub fn build_build_valid_envelope_payload(
    overrides: BuildValidEnvelopePayloadOverrides,
) -> BuildValidEnvelopePayload {
    BuildValidEnvelopePayload {
        sample_seed: overrides.sample_seed.unwrap_or(0_u64),
    }
}

/// Optional field overrides for [`build_delivery_proof_call_payload`].
#[derive(Default)]
pub struct DeliveryProofCallPayloadOverrides {
    /// Optional replacement [`DeliveryProofExecutionContext`].
    pub context: Option<DeliveryProofExecutionContext>,
    /// Optional replacement [`DeliveryProofInvocationEnvelope`].
    pub envelope: Option<DeliveryProofInvocationEnvelope>,
}

/// Builds a coherent valid [`DeliveryProofCallPayload`] defaulting to `Lnp22VeCat5` `ProveMint` on `ChainPq`.
#[must_use]
pub fn build_delivery_proof_call_payload(
    overrides: DeliveryProofCallPayloadOverrides,
) -> DeliveryProofCallPayload {
    let context = overrides.context.unwrap_or_else(|| {
        build_delivery_proof_execution_context(DeliveryProofExecutionContextOverrides::default())
    });
    let envelope = overrides.envelope.unwrap_or_else(|| {
        ProtocolProductsValidSampleSource.build_valid_envelope(
            build_build_valid_envelope_params(BuildValidEnvelopeParamsOverrides::default()),
            build_build_valid_envelope_payload(BuildValidEnvelopePayloadOverrides::default()),
        )
    });
    DeliveryProofCallPayload { context, envelope }
}

/// Optional field overrides for [`build_delivery_proof_call_case`].
#[derive(Default)]
pub struct DeliveryProofCallCaseOverrides {
    /// Optional replacement [`DeliveryProofCallParams`].
    pub params: Option<DeliveryProofCallParams>,
    /// Optional replacement [`DeliveryProofCallPayload`].
    pub payload: Option<DeliveryProofCallPayload>,
}

/// Builds a coherent [`DeliveryProofCallCase`] aligning `payload` to `params` when `payload` is omitted.
#[must_use]
pub fn build_delivery_proof_call_case(
    overrides: DeliveryProofCallCaseOverrides,
) -> DeliveryProofCallCase {
    let params = overrides.params.unwrap_or_else(|| {
        build_delivery_proof_call_params(DeliveryProofCallParamsOverrides::default())
    });
    let payload = overrides.payload.unwrap_or_else(|| {
        let envelope = ProtocolProductsValidSampleSource.build_valid_envelope(
            BuildValidEnvelopeParams {
                identifier: params.identifier,
                plan_params: params.plan_params,
            },
            BuildValidEnvelopePayload { sample_seed: 0_u64 },
        );
        build_delivery_proof_call_payload(DeliveryProofCallPayloadOverrides {
            context: None,
            envelope: Some(envelope),
        })
    });
    DeliveryProofCallCase { params, payload }
}

/// Optional field overrides for [`build_delivery_proof_contract_regression_case`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofContractRegressionCaseOverrides {
    /// Optional replacement [`DeliveryProofIdentifier`].
    pub identifier: Option<DeliveryProofIdentifier>,
    /// Optional replacement [`DeliveryProofStagePlanParams`].
    pub plan_params: Option<DeliveryProofStagePlanParams>,
    /// Optional replacement `sample_seed`.
    pub sample_seed: Option<u64>,
    /// Optional replacement `corrupted_slot` (`Some(None)` overrides to `None`).
    pub corrupted_slot: Option<Option<DeliveryProofInputSlot>>,
}

/// Builds a [`DeliveryProofContractRegressionCase`] defaulting to `Lnp22VeCat5` seed `0` with `corrupted_slot: None`.
#[must_use]
pub fn build_delivery_proof_contract_regression_case(
    overrides: DeliveryProofContractRegressionCaseOverrides,
) -> DeliveryProofContractRegressionCase {
    let identifier = overrides
        .identifier
        .unwrap_or(DeliveryProofIdentifier::Lnp22VeCat5);
    let plan_params = overrides
        .plan_params
        .unwrap_or_else(|| default_admitted_stage_for_member(identifier));
    DeliveryProofContractRegressionCase {
        identifier,
        plan_params,
        sample_seed: overrides.sample_seed.unwrap_or(0_u64),
        corrupted_slot: overrides.corrupted_slot.unwrap_or(None),
    }
}

/// Standalone function mock matching [`super::DeliveryProofCallFn`] and returning built `MintProof` defaults.
pub fn mock_call_delivery_proof<'a>(
    _deps: &'a DeliveryProofCallDeps,
    _params: DeliveryProofCallParams,
    _payload: DeliveryProofCallPayload,
) -> DeliveryProofCallFuture<'a> {
    Box::pin(async {
        Ok(DeliveryProofOperationOutput::MintProof(
            build_prove_mint_output(ProveMintOutputOverrides::default()),
        ))
    })
}
