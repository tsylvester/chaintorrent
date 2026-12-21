//! Reusable `test-support` `Option`-override builders for collaborators, parameters, verification expectations, and payloads alongside re-exports for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, InputFingerprint, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use idempotency_store_port::call::{
    IdempotencyStoreCallDeps, IdempotencyStoreCallDepsOverrides, IdempotencyStoreCallParams,
    IdempotencyStoreCallParamsOverrides, build_idempotency_store_call_deps,
    build_idempotency_store_call_params,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecordForm, IdempotencyOutcomeRecordFormOverrides,
    IdempotencyRecordTableKind, IdempotencyStoreOperationKind, IdempotencyStorePlanParamsOverrides,
    ServiceDeduplicationIdentity, SingleUseCustodySlotForm, build_idempotency_outcome_record_form,
    build_idempotency_store_plan_params,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    PrincipalId, PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor,
    build_principal_id,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProduct,
    EnvelopePublicKeyProductConstructorParamsOverrides, build_envelope_public_key_product,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParamsOverrides,
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitment,
    PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
    build_handshake_key_commitment, build_pq_key_commitment,
};

use crate::declaration::{
    CustodyBlobVersion, CustodyIdentifier, CustodyInputFormDescriptor, CustodyMemberDeclaration,
    CustodyMemberDeclarationOverrides, CustodyRecoveryMode, CustodyStagePlanParams,
    CustodyStagePlanParamsOverrides, RecipientEnvelopeAlgebra, build_custody_member_declaration,
    build_custody_stage_plan_params,
};

use super::interface::{
    CustodyReconcileDeps, CustodyReconcileMember, CustodyReconcileMemberMap,
    CustodyReconcileParams, CustodyReconcilePayload, CustodyReconcileVerificationExpectation,
    FinalizeUpgradeReconcileExpectation, RootRecoveryReconcileExpectation, SharedCustodyPort,
    UpgradeReconcileExpectation,
};

pub use super::mock_outcomes::{
    CustodyDefinitiveRefusalErrorOverrides, CustodyDefinitiveRefusalPartsOverrides,
    CustodyReconciledCommitOutcomeOverrides, CustodySettledPostEffectErrorOverrides,
    CustodySettledReplayOutcomeOverrides, CustodySettlementStoreFailureOverrides,
    CustodyUnresolvableReconcileErrorOverrides, build_custody_definitive_refusal_error,
    build_custody_definitive_refusal_parts, build_custody_reconciled_commit_outcome,
    build_custody_settled_post_effect_error, build_custody_settled_replay_outcome,
    build_custody_settlement_store_failure, build_custody_unresolvable_reconcile_error,
    mock_reconcile_custody,
};

const DEFAULT_RECONCILE_START_OFFSET_MILLIS: u64 = 10_000_u64;

/// Optional field overrides for [`build_custody_reconcile_member`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CustodyReconcileMemberOverrides {
    /// Optional replacement [`CustodyMemberDeclaration`].
    pub declaration: Option<CustodyMemberDeclaration>,
}

/// Builds a [`CustodyReconcileMember`] taking handed `port` ahead of `overrides` in field order.
#[must_use]
pub fn build_custody_reconcile_member(
    port: SharedCustodyPort,
    overrides: CustodyReconcileMemberOverrides,
) -> CustodyReconcileMember {
    CustodyReconcileMember {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_custody_member_declaration(CustodyMemberDeclarationOverrides::default())
        }),
        port,
    }
}

/// Optional field overrides for [`build_custody_reconcile_deps`].
#[derive(Clone, Debug, Default)]
pub struct CustodyReconcileDepsOverrides {
    /// Optional replacement [`CustodyReconcileMemberMap`].
    pub custody_members: Option<CustodyReconcileMemberMap>,
    /// Optional replacement [`IdempotencyStoreCallDeps`].
    pub idempotency_store: Option<IdempotencyStoreCallDeps>,
}

/// Builds a [`CustodyReconcileDeps`] defaulting `custody_members` to an empty [`BTreeMap`] and `idempotency_store` via [`build_idempotency_store_call_deps`].
#[must_use]
pub fn build_custody_reconcile_deps(
    overrides: CustodyReconcileDepsOverrides,
) -> CustodyReconcileDeps {
    CustodyReconcileDeps {
        custody_members: overrides.custody_members.unwrap_or_default(),
        idempotency_store: overrides.idempotency_store.unwrap_or_else(|| {
            build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_custody_reconcile_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CustodyReconcileParamsOverrides {
    /// Optional replacement [`CustodyIdentifier`].
    pub custody_identifier: Option<CustodyIdentifier>,
    /// Optional replacement [`CustodyStagePlanParams`].
    pub custody_plan_params: Option<CustodyStagePlanParams>,
    /// Optional replacement [`IdempotencyStoreCallParams`].
    pub store_params: Option<IdempotencyStoreCallParams>,
}

/// Builds a valid [`CustodyReconcileParams`] admitting `ResumeStageByKey` and `SettleStageOutcome` on `StageLeasesAndOutcomes`.
#[must_use]
pub fn build_custody_reconcile_params(
    overrides: CustodyReconcileParamsOverrides,
) -> CustodyReconcileParams {
    let store_params = overrides.store_params.unwrap_or_else(|| {
        build_idempotency_store_call_params(IdempotencyStoreCallParamsOverrides {
            identifier: None,
            plan_params: Some(build_idempotency_store_plan_params(
                IdempotencyStorePlanParamsOverrides {
                    namespace: None,
                    timing_policy: None,
                    admitted_tables: Some(BTreeSet::from([
                        IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                    ])),
                    admitted_operations: Some(BTreeSet::from([
                        IdempotencyStoreOperationKind::AcquireStageLease,
                        IdempotencyStoreOperationKind::ResumeStageByKey,
                        IdempotencyStoreOperationKind::SettleStageOutcome,
                    ])),
                },
            )),
        })
    });
    CustodyReconcileParams {
        custody_identifier: overrides
            .custody_identifier
            .unwrap_or(CustodyIdentifier::Keyring),
        custody_plan_params: overrides.custody_plan_params.unwrap_or_else(|| {
            build_custody_stage_plan_params(CustodyStagePlanParamsOverrides::default())
        }),
        store_params,
    }
}

/// Optional field overrides for [`build_upgrade_reconcile_expectation`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UpgradeReconcileExpectationOverrides {
    /// Optional replacement `expected_principal`.
    pub expected_principal: Option<PrincipalId>,
    /// Optional replacement `expected_handshake_commitment`.
    pub expected_handshake_commitment: Option<HandshakeKeyCommitment>,
    /// Optional replacement `Option<PqKeyCommitment>` (`Some(None)` clears, `Some(Some(v))` sets).
    pub expected_pq_anchor_commitment: Option<Option<PqKeyCommitment>>,
    /// Optional replacement `expected_envelope_public_keys`.
    pub expected_envelope_public_keys:
        Option<BTreeMap<RecipientEnvelopeAlgebra, EnvelopePublicKeyProduct>>,
    /// Optional replacement `expected_held_suites`.
    pub expected_held_suites: Option<BTreeSet<CredentialForm>>,
    /// Optional replacement `min_verified_held_envelope_count`.
    pub min_verified_held_envelope_count: Option<u32>,
}

/// Builds a valid [`UpgradeReconcileExpectation`] aligned with [`crate::port::build_verify_and_stage_in_place_upgrade_response`] defaults.
#[must_use]
pub fn build_upgrade_reconcile_expectation(
    overrides: UpgradeReconcileExpectationOverrides,
) -> UpgradeReconcileExpectation {
    UpgradeReconcileExpectation {
        expected_principal: overrides.expected_principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        expected_handshake_commitment: overrides.expected_handshake_commitment.unwrap_or_else(
            || {
                build_handshake_key_commitment(
                    HandshakeKeyCommitmentConstructorParamsOverrides::default(),
                )
            },
        ),
        expected_pq_anchor_commitment: overrides.expected_pq_anchor_commitment.unwrap_or_else(
            || {
                Some(build_pq_key_commitment(
                    PqKeyCommitmentConstructorParamsOverrides::default(),
                ))
            },
        ),
        expected_envelope_public_keys: overrides.expected_envelope_public_keys.unwrap_or_else(
            || {
                BTreeMap::from([(
                    RecipientEnvelopeAlgebra::ModuleLweCat5,
                    build_envelope_public_key_product(
                        EnvelopePublicKeyProductConstructorParamsOverrides {
                            form_descriptor: Some(
                                EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                            ),
                            view: None,
                        },
                    ),
                )])
            },
        ),
        expected_held_suites: overrides
            .expected_held_suites
            .unwrap_or_else(|| BTreeSet::from([CredentialForm::C12MpCat5Asset])),
        min_verified_held_envelope_count: overrides.min_verified_held_envelope_count.unwrap_or(1),
    }
}

/// Optional field overrides for [`build_finalize_upgrade_reconcile_expectation`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FinalizeUpgradeReconcileExpectationOverrides {
    /// Optional replacement `expected_principal`.
    pub expected_principal: Option<PrincipalId>,
    /// Optional replacement `expected_active_blob_version`.
    pub expected_active_blob_version: Option<CustodyBlobVersion>,
}

/// Builds a valid [`FinalizeUpgradeReconcileExpectation`] aligned with [`crate::port::build_finalize_verified_upgrade_response`] defaults.
#[must_use]
pub fn build_finalize_upgrade_reconcile_expectation(
    overrides: FinalizeUpgradeReconcileExpectationOverrides,
) -> FinalizeUpgradeReconcileExpectation {
    FinalizeUpgradeReconcileExpectation {
        expected_principal: overrides.expected_principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        expected_active_blob_version: overrides
            .expected_active_blob_version
            .unwrap_or(CustodyBlobVersion::V1),
    }
}

/// Optional field overrides for [`build_root_recovery_reconcile_expectation`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RootRecoveryReconcileExpectationOverrides {
    /// Optional replacement `expected_recovery_mode`.
    pub expected_recovery_mode: Option<CustodyRecoveryMode>,
    /// Optional replacement `expected_principal`.
    pub expected_principal: Option<PrincipalId>,
    /// Optional replacement `expected_handshake_commitment`.
    pub expected_handshake_commitment: Option<HandshakeKeyCommitment>,
    /// Optional replacement `expected_pq_anchor_commitment`.
    pub expected_pq_anchor_commitment: Option<PqKeyCommitment>,
    /// Optional replacement `expected_envelope_algebras`.
    pub expected_envelope_algebras: Option<BTreeSet<RecipientEnvelopeAlgebra>>,
}

/// Builds a valid [`RootRecoveryReconcileExpectation`] aligned with [`crate::port::build_recover_root_from_holder_seed_response`] defaults.
#[must_use]
pub fn build_root_recovery_reconcile_expectation(
    overrides: RootRecoveryReconcileExpectationOverrides,
) -> RootRecoveryReconcileExpectation {
    RootRecoveryReconcileExpectation {
        expected_recovery_mode: overrides
            .expected_recovery_mode
            .unwrap_or(CustodyRecoveryMode::PreserveBindings),
        expected_principal: overrides.expected_principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        expected_handshake_commitment: overrides.expected_handshake_commitment.unwrap_or_else(
            || {
                build_handshake_key_commitment(
                    HandshakeKeyCommitmentConstructorParamsOverrides::default(),
                )
            },
        ),
        expected_pq_anchor_commitment: overrides.expected_pq_anchor_commitment.unwrap_or_else(
            || build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides::default()),
        ),
        expected_envelope_algebras: overrides
            .expected_envelope_algebras
            .unwrap_or_else(|| BTreeSet::from([RecipientEnvelopeAlgebra::ModuleLweCat5])),
    }
}

/// Optional field overrides for [`build_custody_reconcile_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CustodyReconcilePayloadOverrides {
    /// Optional replacement `run_key`.
    pub run_key: Option<StageIdempotencyKey>,
    /// Optional replacement `stage_key`.
    pub stage_key: Option<StageIdempotencyKey>,
    /// Optional replacement `reconcile_started_at_unix_millis`.
    pub reconcile_started_at_unix_millis: Option<u64>,
    /// Optional replacement `expected_input_form`.
    pub expected_input_form: Option<CustodyInputFormDescriptor>,
    /// Optional replacement `custodied_input_slots`.
    pub custodied_input_slots: Option<Vec<SingleUseCustodySlotForm>>,
    /// Optional replacement `Option<InputFingerprint>` (`Some(None)` clears, `Some(Some(v))` sets).
    pub expected_fingerprint: Option<Option<InputFingerprint>>,
    /// Optional replacement `Option<ServiceDeduplicationIdentity>` (`Some(None)` clears, `Some(Some(v))` sets).
    pub expected_deduplication: Option<Option<ServiceDeduplicationIdentity>>,
    /// Optional replacement `expected_outcome_form`.
    pub expected_outcome_form: Option<IdempotencyOutcomeRecordForm>,
    /// Optional replacement `verification_expectation`.
    pub verification_expectation: Option<CustodyReconcileVerificationExpectation>,
}

/// Builds a valid [`CustodyReconcilePayload`] aligned with `Root` `ProvisionRootAuthority` defaults.
#[must_use]
pub fn build_custody_reconcile_payload(
    overrides: CustodyReconcilePayloadOverrides,
) -> CustodyReconcilePayload {
    let run_key = overrides.run_key.unwrap_or_else(|| {
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::SagaRun),
            ..Default::default()
        })
    });
    let stage_key = overrides.stage_key.unwrap_or_else(|| {
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::StageExecution),
            ..Default::default()
        })
    });
    let reconcile_started_at_unix_millis = overrides.reconcile_started_at_unix_millis.unwrap_or(
        stage_key
            .issued_at_unix_millis()
            .saturating_add(DEFAULT_RECONCILE_START_OFFSET_MILLIS),
    );
    CustodyReconcilePayload {
        run_key,
        stage_key,
        reconcile_started_at_unix_millis,
        expected_input_form: overrides.expected_input_form.unwrap_or(
            CustodyInputFormDescriptor::ProvisionRootAuthority {
                blob_version: CustodyBlobVersion::V1,
                principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
                handshake_commitment_form:
                    HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                signing_scheme: SignatureSchemeId::MlDsa87,
                pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            },
        ),
        custodied_input_slots: overrides.custodied_input_slots.unwrap_or_default(),
        expected_fingerprint: overrides.expected_fingerprint.unwrap_or(None),
        expected_deduplication: overrides.expected_deduplication.unwrap_or(None),
        expected_outcome_form: overrides.expected_outcome_form.unwrap_or_else(|| {
            build_idempotency_outcome_record_form(IdempotencyOutcomeRecordFormOverrides::default())
        }),
        verification_expectation: overrides
            .verification_expectation
            .unwrap_or(CustodyReconcileVerificationExpectation::Unconstrained),
    }
}
