//! `test-support` builders for [`AccountLifecycleResumeDefaults`] and [`AccountLifecycleRuntimeConfig`] in [`super`].

use std::collections::BTreeSet;

use at_rest_cipher_port::call::AtRestCipherCallParams;
use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use chain_forms_port::declaration::ChainFormsIdentifier;
use chain_port::quorum_view::ReadQuorumViewParams;
use clock_port::call::CallClockParams;
use clock_port::declaration::{
    ClockAuthorityScope, ClockIdentifier, ClockRequestForm, ClockStagePlanParams,
};
use custody_port::declaration::CustodyIdentifier;
use custody_port::reconcile::{CustodyReconcileParams, CustodyReconcilePayload};
use envelope_port::call::EnvelopeCallParams;
use hashing_port::declaration::HashingIdentifier;
use idempotency_store_port::call::IdempotencyStoreCallParams;
use idempotency_store_port::declaration::{
    DerivedTablePlanParams, IdempotencyNamespace, IdempotencyNamespaceConstructorParams,
    IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    IdempotencyStorePlanParams, RetentionAndLeasePolicy, RetentionAndLeasePolicyConstructorParams,
};
use identity_port::declaration::IdentityCallParams;
use pairing_stage_port::call::PairingStageCallParams;
use protocol_products::deployment_identity::{
    CompatibilitySuiteId, CompatibilitySuiteIdConstructorParamsOverrides, DeploymentId,
    DeploymentIdConstructorParamsOverrides, EVM_PRINCIPAL_ID_BYTES,
    EvmBytes20PrincipalViewOverrides, ParameterSetDigest,
    ParameterSetDigestConstructorParamsOverrides, PrincipalId,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    build_compatibility_suite_id, build_deployment_id, build_evm_bytes20_principal_view,
    build_parameter_set_digest, build_principal_id,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProduct, EnvelopeProductConstructorParamsOverrides, EnvelopeProductFormDescriptor,
    EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProduct,
    EnvelopePublicKeyProductConstructorParamsOverrides, build_envelope_product,
    build_envelope_public_key_product,
};
use protocol_products::key_commitment::{
    DidDocumentAnchor, DidDocumentAnchorConstructorParamsOverrides, HandshakeKeyCommitment,
    HandshakeKeyCommitmentConstructorParamsOverrides, PqKeyCommitment,
    PqKeyCommitmentConstructorParamsOverrides, build_did_document_anchor,
    build_handshake_key_commitment, build_pq_key_commitment,
};
use submission_port::call::SubmissionCallParams;
use submission_port::reconcile::{SubmissionReconcileParams, SubmissionReconcilePayload};
use wallet_port::call::WalletCallParams;

use crate::backup_policy::BackupProfileMode;

use super::interface::{AccountLifecycleResumeDefaults, AccountLifecycleRuntimeConfig};

/// Optional field overrides for [`build_account_lifecycle_resume_defaults`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AccountLifecycleResumeDefaultsOverrides {
    /// Optional replacement account principal identifier.
    pub principal: Option<PrincipalId>,
    /// Optional replacement distinct successor principal identifier.
    pub successor_principal: Option<PrincipalId>,
    /// Optional replacement handshake key commitment.
    pub handshake_key_commitment: Option<HandshakeKeyCommitment>,
    /// Optional replacement `ML-DSA-87` post-quantum key commitment.
    pub pq_key_commitment: Option<PqKeyCommitment>,
    /// Optional replacement DID document anchor.
    pub did_document_anchor: Option<DidDocumentAnchor>,
    /// Optional replacement recipient envelope public key product.
    pub envelope_public_key: Option<EnvelopePublicKeyProduct>,
    /// Optional replacement `Q17g` pairwise sync envelope product.
    pub pairwise_envelope: Option<EnvelopeProduct>,
    /// Optional replacement parameter-set digest.
    pub parameter_set: Option<ParameterSetDigest>,
    /// Optional replacement compatibility suite identifier.
    pub suite: Option<CompatibilitySuiteId>,
    /// Optional replacement deployment identifier.
    pub deployment: Option<DeploymentId>,
}

/// Builds a valid [`AccountLifecycleResumeDefaults`] fixture.
#[must_use]
pub fn build_account_lifecycle_resume_defaults(
    overrides: AccountLifecycleResumeDefaultsOverrides,
) -> AccountLifecycleResumeDefaults {
    AccountLifecycleResumeDefaults {
        principal: overrides.principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        successor_principal: overrides.successor_principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides {
                form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
                view: Some(PrincipalIdView::EvmBytes20(
                    build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                        bytes: Some([0x77_u8; EVM_PRINCIPAL_ID_BYTES]),
                    }),
                )),
            })
        }),
        handshake_key_commitment: overrides.handshake_key_commitment.unwrap_or_else(|| {
            build_handshake_key_commitment(
                HandshakeKeyCommitmentConstructorParamsOverrides::default(),
            )
        }),
        pq_key_commitment: overrides.pq_key_commitment.unwrap_or_else(|| {
            build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides::default())
        }),
        did_document_anchor: overrides.did_document_anchor.unwrap_or_else(|| {
            build_did_document_anchor(DidDocumentAnchorConstructorParamsOverrides::default())
        }),
        envelope_public_key: overrides.envelope_public_key.unwrap_or_else(|| {
            build_envelope_public_key_product(EnvelopePublicKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient),
                view: None,
            })
        }),
        pairwise_envelope: overrides.pairwise_envelope.unwrap_or_else(|| {
            build_envelope_product(EnvelopeProductConstructorParamsOverrides {
                form_descriptor: Some(EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync),
                view: None,
            })
        }),
        parameter_set: overrides.parameter_set.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        suite: overrides.suite.unwrap_or_else(|| {
            build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides::default())
        }),
        deployment: overrides.deployment.unwrap_or_else(|| {
            build_deployment_id(DeploymentIdConstructorParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_account_lifecycle_runtime_config`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AccountLifecycleRuntimeConfigOverrides {
    /// Optional replacement profile mode.
    pub profile_mode: Option<BackupProfileMode>,
    /// Optional replacement `SagaRun` key.
    pub run_key: Option<StageIdempotencyKey>,
    /// Optional replacement `clock-port` read parameters.
    pub clock_read_params: Option<CallClockParams>,
    /// Optional replacement `idempotency-store-port` call parameters.
    pub idempotency_store_params: Option<IdempotencyStoreCallParams>,
    /// Optional replacement `hashing-port` member identifier.
    pub hashing_identifier: Option<HashingIdentifier>,
    /// Optional replacement `chain-forms-port` member identifier.
    pub chain_forms_identifier: Option<ChainFormsIdentifier>,
    /// Optional replacement `custody-port` member identifier.
    pub custody_identifier: Option<CustodyIdentifier>,
    /// Optional replacement `at-rest-cipher-port` template.
    pub at_rest_cipher_params: Option<Option<AtRestCipherCallParams>>,
    /// Optional replacement `envelope-port` template.
    pub envelope_params: Option<Option<EnvelopeCallParams>>,
    /// Optional replacement `pairing-stage-port` template.
    pub pairing_stage_params: Option<Option<PairingStageCallParams>>,
    /// Optional replacement `wallet-port` template.
    pub wallet_params: Option<Option<WalletCallParams>>,
    /// Optional replacement `identity-port` template.
    pub identity_params: Option<Option<IdentityCallParams>>,
    /// Optional replacement `submission-port` template.
    pub submission_params: Option<Option<SubmissionCallParams>>,
    /// Optional replacement `chain-port/quorum_view` template.
    pub quorum_view_params: Option<Option<ReadQuorumViewParams>>,
    /// Optional replacement `custody-port/reconcile` template.
    pub custody_reconcile_config: Option<Option<(CustodyReconcileParams, CustodyReconcilePayload)>>,
    /// Optional replacement `submission-port/reconcile` template.
    pub submission_reconcile_config:
        Option<Option<(SubmissionReconcileParams, SubmissionReconcilePayload)>>,
    /// Optional replacement non-secret resume metadata defaults.
    pub resume_defaults: Option<AccountLifecycleResumeDefaults>,
}

/// Builds a valid [`AccountLifecycleRuntimeConfig`] fixture.
#[must_use]
pub fn build_account_lifecycle_runtime_config(
    overrides: AccountLifecycleRuntimeConfigOverrides,
) -> AccountLifecycleRuntimeConfig {
    let default_store_params = || {
        let namespace = IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
            namespace: String::from("stage.identity.account_lifecycle"),
        })
        .unwrap_or_else(|_| unreachable!());
        let timing_policy =
            RetentionAndLeasePolicy::try_new(RetentionAndLeasePolicyConstructorParams {
                lease_duration_millis: 30_000_u64,
                retention_duration_millis: 300_000_u64,
            })
            .unwrap_or_else(|_| unreachable!());
        let plan_params = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
            namespace,
            timing_policy,
            primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            additional_tables: BTreeSet::new(),
            primary_operation: IdempotencyStoreOperationKind::AcquireStageLease,
            additional_operations: BTreeSet::from([
                IdempotencyStoreOperationKind::ResumeStageByKey,
                IdempotencyStoreOperationKind::SettleStageOutcome,
            ]),
        });
        IdempotencyStoreCallParams {
            identifier: IdempotencyStoreIdentifier::Redb,
            plan_params,
        }
    };
    AccountLifecycleRuntimeConfig {
        profile_mode: overrides
            .profile_mode
            .unwrap_or(BackupProfileMode::FullNetworked),
        run_key: overrides.run_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(IdempotencyScopeKind::SagaRun),
                ..StageIdempotencyKeyConstructorParamsOverrides::default()
            })
        }),
        clock_read_params: overrides.clock_read_params.unwrap_or(CallClockParams {
            identifier: ClockIdentifier::OsClock,
            plan_params: ClockStagePlanParams {
                required_authority_scope: ClockAuthorityScope::WallClockReadOnly,
                requested_form: ClockRequestForm::WallClockSample,
            },
        }),
        idempotency_store_params: overrides
            .idempotency_store_params
            .unwrap_or_else(default_store_params),
        hashing_identifier: overrides
            .hashing_identifier
            .unwrap_or(HashingIdentifier::CtMerkle),
        chain_forms_identifier: overrides
            .chain_forms_identifier
            .unwrap_or(ChainFormsIdentifier::Evm),
        custody_identifier: overrides
            .custody_identifier
            .unwrap_or(CustodyIdentifier::Keyring),
        at_rest_cipher_params: overrides.at_rest_cipher_params.unwrap_or(None),
        envelope_params: overrides.envelope_params.unwrap_or(None),
        pairing_stage_params: overrides.pairing_stage_params.unwrap_or(None),
        wallet_params: overrides.wallet_params.unwrap_or(None),
        identity_params: overrides.identity_params.unwrap_or(None),
        submission_params: overrides.submission_params.unwrap_or(None),
        quorum_view_params: overrides.quorum_view_params.unwrap_or(None),
        custody_reconcile_config: overrides.custody_reconcile_config.unwrap_or(None),
        submission_reconcile_config: overrides.submission_reconcile_config.unwrap_or(None),
        resume_defaults: overrides.resume_defaults.unwrap_or_else(|| {
            build_account_lifecycle_resume_defaults(
                AccountLifecycleResumeDefaultsOverrides::default(),
            )
        }),
    }
}
