//! Reusable `test-support` builders and standalone function mocks for asynchronous archive recovery and `ML-DSA-87` rotation verification in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::future::ready;

use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use envelope_port::acceptance::EnvelopeAcceptanceDeps;
use envelope_port::call::{EnvelopeCallDeps, EnvelopeCallPayload};
use envelope_port::declaration::{EnvelopeMemberDeclaration, EnvelopeStagePlanParams};
use protocol_products::delivery_statements::DeliveryStatementFormDescriptor;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::EnvelopeProductFormDescriptor;
use protocol_products::key_commitment::{
    ML_DSA_87_PUBLIC_KEY_BYTES, ML_DSA_87_SIGNATURE_BYTES, SignatureSchemeId,
};
use signature_port::acceptance::SignatureAcceptanceDeps;
use signature_port::call::{
    SignatureCallDeps, SignatureCallPayload, SignatureCallPayloadOverrides,
    build_signature_call_payload,
};
use signature_port::declaration::{
    DeclaredComponentExclusions, DigitalSignatureFormDescriptor,
    EmptyDeclaredComponentExclusionsParams, SignatureCollaboratorSet, SignatureEffectProfile,
    SignatureIdentifier, SignatureKeyUsageIsolation, SignatureMemberDeclaration,
    SignatureMemberDeclarationParams, SignatureMessageFormDescriptor,
    SignatureVerificationFormDescriptor, SigningKeyFormDescriptor, VerifyingKeyFormDescriptor,
};

use crate::error::{BaseArchiveRecoveryReason, BaseChainErrorDetail};
use crate::rpc_transport::{
    BaseJsonRpcMethod, BaseJsonRpcRequestConstructorParamsOverrides, BaseRpcTransportDeps,
    BaseRpcTransportParams, BaseRpcTransportParamsOverrides, BaseRpcTransportPayload,
    BaseRpcTransportPayloadOverrides, build_base_json_rpc_request, build_base_rpc_transport_params,
    build_base_rpc_transport_payload,
};
use crate::settings::BaseEndpointRole;

use super::interface::{
    BaseArchiveEnvelopeSourceKind, BaseArchiveRawTransactionFrame, MAX_ARCHIVE_CALLDATA_BYTES,
    MAX_ARCHIVE_EVENT_DATA_BYTES,
};
use super::interface_async::{
    BaseArchiveEnvelopeRecoveryDeps, BaseArchiveEnvelopeRecoveryParams,
    BaseArchiveEnvelopeRecoveryPayload, BasePqRotationVerifyDeps, BasePqRotationVerifyParams,
    BasePqRotationVerifyPayload, RecoverArchiveEnvelopeFuture, VerifyPqRotationFuture,
};
use super::mock::{
    BaseArchiveRawTransactionFrameOverrides, DEFAULT_TEST_BINDING_CONTRACT_ADDRESS,
    DEFAULT_TEST_DELIVERY_VERIFIER_ADDRESS, build_base_archive_raw_transaction_frame,
    build_valid_pq_rotation_calldata_bytes,
};

/// Builds a valid `ML-DSA-87` [`SignatureMemberDeclaration`] admitting `PqAnchorRotationAndMigration`.
#[must_use]
pub fn build_mldsa87_rotation_member_declaration() -> SignatureMemberDeclaration {
    SignatureMemberDeclaration::try_new(SignatureMemberDeclarationParams {
        member_identifier: SignatureIdentifier::MlDsa87,
        scheme_id: SignatureSchemeId::MlDsa87,
        collaborator_set: SignatureCollaboratorSet::RandomSource,
        key_usage_isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
        has_pq_rotation_and_migration_authority: true,
        exposes_address_derivation: false,
        exposes_public_key_recovery: false,
        effect_profile: SignatureEffectProfile::PureInProcessTransform,
        accepted_signing_key_forms: BTreeSet::from([SigningKeyFormDescriptor::MlDsa87PqAnchorSeed]),
        accepted_verifying_key_forms: BTreeSet::from([VerifyingKeyFormDescriptor::MlDsa87]),
        accepted_message_forms: BTreeSet::from([
            SignatureMessageFormDescriptor::PqAnchorRotationNonEmptyContext,
        ]),
        accepted_signature_forms: BTreeSet::from([DigitalSignatureFormDescriptor::MlDsa87]),
        emitted_signature_form: DigitalSignatureFormDescriptor::MlDsa87,
        emitted_verification_form: SignatureVerificationFormDescriptor::MlDsa87,
    })
    .expect("valid ML-DSA-87 rotation SignatureMemberDeclaration")
}

/// Optional field overrides for [`build_base_archive_envelope_recovery_deps`].
#[derive(Clone, Debug, Default)]
pub struct BaseArchiveEnvelopeRecoveryDepsOverrides {
    /// Optional replacement `envelope_acceptance_deps`.
    pub envelope_acceptance_deps: Option<EnvelopeAcceptanceDeps>,
    /// Optional replacement `envelope_call_deps`.
    pub envelope_call_deps: Option<Option<EnvelopeCallDeps>>,
}

/// Builds a [`BaseArchiveEnvelopeRecoveryDeps`] taking handed `rpc_deps` ahead of overrides.
#[must_use]
pub fn build_base_archive_envelope_recovery_deps(
    rpc_deps: BaseRpcTransportDeps,
    overrides: BaseArchiveEnvelopeRecoveryDepsOverrides,
) -> BaseArchiveEnvelopeRecoveryDeps {
    BaseArchiveEnvelopeRecoveryDeps {
        rpc_deps,
        envelope_acceptance_deps: overrides
            .envelope_acceptance_deps
            .unwrap_or(EnvelopeAcceptanceDeps),
        envelope_call_deps: overrides.envelope_call_deps.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_base_archive_envelope_recovery_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaseArchiveEnvelopeRecoveryParamsOverrides {
    /// Optional replacement `source_kind`.
    pub source_kind: Option<BaseArchiveEnvelopeSourceKind>,
    /// Optional replacement `rpc_params`.
    pub rpc_params: Option<BaseRpcTransportParams>,
    /// Optional replacement `expected_contract_address`.
    pub expected_contract_address: Option<[u8; EVM_PRINCIPAL_ID_BYTES]>,
    /// Optional replacement `expected_envelope_form`.
    pub expected_envelope_form: Option<EnvelopeProductFormDescriptor>,
    /// Optional replacement `expected_statement_form`.
    pub expected_statement_form: Option<Option<DeliveryStatementFormDescriptor>>,
    /// Optional replacement `settlement_tier`.
    pub settlement_tier: Option<SettlementTierIdentifier>,
    /// Optional replacement `envelope_member_declaration`.
    pub envelope_member_declaration: Option<Option<EnvelopeMemberDeclaration>>,
    /// Optional replacement `envelope_plan_params`.
    pub envelope_plan_params: Option<Option<EnvelopeStagePlanParams>>,
    /// Optional replacement `max_payload_bytes`.
    pub max_payload_bytes: Option<usize>,
}

/// Builds a valid [`BaseArchiveEnvelopeRecoveryParams`].
#[must_use]
pub fn build_base_archive_envelope_recovery_params(
    overrides: BaseArchiveEnvelopeRecoveryParamsOverrides,
) -> BaseArchiveEnvelopeRecoveryParams {
    let source_kind = overrides
        .source_kind
        .unwrap_or(BaseArchiveEnvelopeSourceKind::TransactionCalldata);
    let default_max_payload = match source_kind {
        BaseArchiveEnvelopeSourceKind::TransactionCalldata => MAX_ARCHIVE_CALLDATA_BYTES,
        BaseArchiveEnvelopeSourceKind::EventLog => MAX_ARCHIVE_EVENT_DATA_BYTES,
    };
    BaseArchiveEnvelopeRecoveryParams {
        source_kind,
        rpc_params: overrides.rpc_params.unwrap_or_else(|| {
            build_base_rpc_transport_params(BaseRpcTransportParamsOverrides::default())
        }),
        expected_contract_address: overrides
            .expected_contract_address
            .unwrap_or(DEFAULT_TEST_DELIVERY_VERIFIER_ADDRESS),
        expected_envelope_form: overrides
            .expected_envelope_form
            .unwrap_or(EnvelopeProductFormDescriptor::BonehBoyenBn254AssetElGamal),
        expected_statement_form: overrides.expected_statement_form.unwrap_or(None),
        settlement_tier: overrides
            .settlement_tier
            .unwrap_or(SettlementTierIdentifier::Hard),
        envelope_member_declaration: overrides.envelope_member_declaration.unwrap_or(None),
        envelope_plan_params: overrides.envelope_plan_params.unwrap_or(None),
        max_payload_bytes: overrides.max_payload_bytes.unwrap_or(default_max_payload),
    }
}

/// Optional field overrides for [`build_base_archive_envelope_recovery_payload`].
#[derive(Debug, Default)]
pub struct BaseArchiveEnvelopeRecoveryPayloadOverrides {
    /// Optional replacement `rpc_payload`.
    pub rpc_payload: Option<BaseRpcTransportPayload>,
    /// Optional replacement `envelope_call_template`.
    pub envelope_call_template: Option<Option<EnvelopeCallPayload>>,
    /// Optional replacement `single_use_custody_guard`.
    pub single_use_custody_guard: Option<Option<SingleUseWrapper>>,
}

/// Builds a valid [`BaseArchiveEnvelopeRecoveryPayload`].
#[must_use]
pub fn build_base_archive_envelope_recovery_payload(
    overrides: BaseArchiveEnvelopeRecoveryPayloadOverrides,
) -> BaseArchiveEnvelopeRecoveryPayload {
    BaseArchiveEnvelopeRecoveryPayload {
        rpc_payload: overrides.rpc_payload.unwrap_or_else(|| {
            build_base_rpc_transport_payload(BaseRpcTransportPayloadOverrides {
                request: Some(build_base_json_rpc_request(
                    BaseJsonRpcRequestConstructorParamsOverrides {
                        method: Some(BaseJsonRpcMethod::GetTransactionByHash),
                        endpoint_role: Some(BaseEndpointRole::ArchiveHistory),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            })
        }),
        envelope_call_template: overrides.envelope_call_template.unwrap_or(None),
        single_use_custody_guard: overrides.single_use_custody_guard.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_base_pq_rotation_verify_deps`].
#[derive(Debug, Default)]
pub struct BasePqRotationVerifyDepsOverrides {
    /// Optional replacement `rpc_deps`.
    pub rpc_deps: Option<Option<BaseRpcTransportDeps>>,
    /// Optional replacement `signature_acceptance_deps`.
    pub signature_acceptance_deps: Option<SignatureAcceptanceDeps>,
}

/// Builds a [`BasePqRotationVerifyDeps`] taking handed `signature_call_deps` ahead of overrides.
#[must_use]
pub fn build_base_pq_rotation_verify_deps(
    signature_call_deps: SignatureCallDeps,
    overrides: BasePqRotationVerifyDepsOverrides,
) -> BasePqRotationVerifyDeps {
    BasePqRotationVerifyDeps {
        rpc_deps: overrides.rpc_deps.unwrap_or(None),
        signature_acceptance_deps: overrides
            .signature_acceptance_deps
            .unwrap_or(SignatureAcceptanceDeps {}),
        signature_call_deps,
    }
}

/// Optional field overrides for [`build_base_pq_rotation_verify_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BasePqRotationVerifyParamsOverrides {
    /// Optional replacement `expected_binding_contract_address`.
    pub expected_binding_contract_address: Option<[u8; EVM_PRINCIPAL_ID_BYTES]>,
    /// Optional replacement `max_calldata_bytes`.
    pub max_calldata_bytes: Option<usize>,
    /// Optional replacement `rpc_params`.
    pub rpc_params: Option<Option<BaseRpcTransportParams>>,
    /// Optional replacement `signature_member_declaration`.
    pub signature_member_declaration: Option<SignatureMemberDeclaration>,
    /// Optional replacement `disallowed_component_exclusions`.
    pub disallowed_component_exclusions: Option<DeclaredComponentExclusions>,
}

/// Builds a valid [`BasePqRotationVerifyParams`].
#[must_use]
pub fn build_base_pq_rotation_verify_params(
    overrides: BasePqRotationVerifyParamsOverrides,
) -> BasePqRotationVerifyParams {
    BasePqRotationVerifyParams {
        expected_binding_contract_address: overrides
            .expected_binding_contract_address
            .unwrap_or(DEFAULT_TEST_BINDING_CONTRACT_ADDRESS),
        max_calldata_bytes: overrides
            .max_calldata_bytes
            .unwrap_or(MAX_ARCHIVE_CALLDATA_BYTES),
        rpc_params: overrides.rpc_params.unwrap_or(None),
        signature_member_declaration: overrides
            .signature_member_declaration
            .unwrap_or_else(build_mldsa87_rotation_member_declaration),
        disallowed_component_exclusions: overrides.disallowed_component_exclusions.unwrap_or_else(
            || DeclaredComponentExclusions::empty(EmptyDeclaredComponentExclusionsParams {}),
        ),
    }
}

/// Optional field overrides for [`build_base_pq_rotation_verify_payload`].
#[derive(Debug, Default)]
pub struct BasePqRotationVerifyPayloadOverrides {
    /// Optional replacement `inline_frame`.
    pub inline_frame: Option<Option<BaseArchiveRawTransactionFrame>>,
    /// Optional replacement `rpc_payload`.
    pub rpc_payload: Option<Option<BaseRpcTransportPayload>>,
    /// Optional replacement `signature_call_template`.
    pub signature_call_template: Option<SignatureCallPayload>,
}

/// Builds a valid [`BasePqRotationVerifyPayload`] carrying an inline `ML-DSA-87` rotation frame by default.
#[must_use]
pub fn build_base_pq_rotation_verify_payload(
    overrides: BasePqRotationVerifyPayloadOverrides,
) -> BasePqRotationVerifyPayload {
    let default_frame =
        build_base_archive_raw_transaction_frame(BaseArchiveRawTransactionFrameOverrides {
            to_address: Some(DEFAULT_TEST_BINDING_CONTRACT_ADDRESS),
            calldata_bytes: Some(build_valid_pq_rotation_calldata_bytes(
                SignatureSchemeId::MlDsa87,
                [0x44_u8; EVM_PRINCIPAL_ID_BYTES],
                [0x55_u8; BYTES64_IDENTIFIER_BYTES],
                [0x66_u8; BYTES64_IDENTIFIER_BYTES],
                1_u64,
                vec![0x11_u8; ML_DSA_87_PUBLIC_KEY_BYTES],
                vec![0x22_u8; ML_DSA_87_SIGNATURE_BYTES],
            )),
            ..Default::default()
        });
    BasePqRotationVerifyPayload {
        inline_frame: overrides.inline_frame.unwrap_or(Some(default_frame)),
        rpc_payload: overrides.rpc_payload.unwrap_or(None),
        signature_call_template: overrides.signature_call_template.unwrap_or_else(|| {
            build_signature_call_payload(SignatureCallPayloadOverrides::default())
        }),
    }
}

/// Standalone function mock matching [`super::RecoverArchiveEnvelopeFn`] for downstream tests.
pub fn mock_recover_archive_envelope<'a>(
    _deps: &'a BaseArchiveEnvelopeRecoveryDeps,
    _params: BaseArchiveEnvelopeRecoveryParams,
    _payload: BaseArchiveEnvelopeRecoveryPayload,
) -> RecoverArchiveEnvelopeFuture<'a> {
    Box::pin(ready(Err(Box::new(
        BaseChainErrorDetail::ArchiveRecovery {
            reason: BaseArchiveRecoveryReason::EnvelopeEventMissing,
        },
    ))))
}

/// Standalone function mock matching [`super::VerifyPqRotationFn`] for downstream tests.
pub fn mock_verify_pq_rotation_calldata<'a>(
    _deps: &'a BasePqRotationVerifyDeps,
    _params: BasePqRotationVerifyParams,
    _payload: BasePqRotationVerifyPayload,
) -> VerifyPqRotationFuture<'a> {
    Box::pin(ready(Err(Box::new(
        BaseChainErrorDetail::ArchiveRecovery {
            reason: BaseArchiveRecoveryReason::RotationSelfSignatureRejected,
        },
    ))))
}
