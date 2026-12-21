//! Construction, declaration inspection, synchronous snapshotting, and synchronous state mutation for [`super::InMemoryIngestPortSubstitute`].

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Mutex, MutexGuard, PoisonError};

use package_host_port::declaration::PackageAliasKey;
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::merkle_commitment::{CommitmentSchemeId, PlaintextRootDisclosureMode};

use crate::acceptance::{
    IngestAcceptanceDeps, IngestAcceptanceInputForms, IngestAcceptanceParams,
    IngestAcceptancePayload, admit_ingest_composition,
};
use crate::declaration::{
    EscrowProvenanceFormDescriptor, IngestCallBudget, IngestCallBudgetConstructorParams,
    IngestDeclarationError, IngestInputFormBundle, IngestInputSlot, IngestMemberDeclaration,
    IngestOperationKind, IngestStagePlanParams, MIN_INGEST_RETRY_BACKOFF_MILLIS,
    ReleaseAttestationFormDescriptor, UpstreamTarballFormDescriptor, UpstreamTarballProduct,
    UpstreamTarballProductConstructorParams, UpstreamTarballView,
};

use super::interface::{
    ApplyIngestSubstituteMutationParams, InMemoryIngestPortSubstitute,
    InMemoryIngestPortSubstituteConstructorParams, InMemoryIngestPortSubstituteReturn,
    IngestSubstituteError, IngestSubstituteMutableState, IngestSubstituteMutation,
    IngestSubstituteMutationReturn, IngestSubstituteSnapshot, IngestSubstituteTarballFixture,
};

const ALL_ZERO_SOURCE_KEY_ID: [u8; BYTES64_IDENTIFIER_BYTES] = [0_u8; BYTES64_IDENTIFIER_BYTES];

pub(super) fn lock_state(
    mutex: &Mutex<IngestSubstituteMutableState>,
) -> MutexGuard<'_, IngestSubstituteMutableState> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(super) fn build_snapshot(state: &IngestSubstituteMutableState) -> IngestSubstituteSnapshot {
    IngestSubstituteSnapshot {
        service_state: state.service_state,
        remaining_transient_failures: state.transient_failure_sequence.iter().copied().collect(),
        hosted_tarball_count: state.hosted_tarballs.len(),
        revoked_source_key_ids: state.revoked_source_key_ids.clone(),
        forged_signature_key_ids: state.forged_signature_key_ids.clone(),
        recorded_dead_roots: state.recorded_dead_roots.clone(),
        bound_escrow_deployments: state.bound_escrow_deployments.clone(),
        total_invocations: state.total_invocations,
        total_upstream_attempts: state.total_upstream_attempts,
        last_admitted_execution_key: state.last_admitted_execution_key,
    }
}

fn validate_declaration_for_substitute(
    declaration: &IngestMemberDeclaration,
) -> Result<(), IngestSubstituteError> {
    let base_budget = IngestCallBudget::try_new(IngestCallBudgetConstructorParams {
        deadline_millis: declaration.min_deadline_millis(),
        max_attempts: 1,
        base_backoff_millis: MIN_INGEST_RETRY_BACKOFF_MILLIS,
    })
    .map_err(IngestSubstituteError::DeclarationEncoding)?;

    let tls_profile_form = declaration
        .accepted_tls_profile_forms()
        .iter()
        .next()
        .copied()
        .ok_or(IngestSubstituteError::DeclarationEncoding(
            IngestDeclarationError::IncompleteMemberDeclaration,
        ))?;
    let commitment_scheme = declaration
        .accepted_commitment_schemes()
        .iter()
        .next()
        .copied()
        .ok_or(IngestSubstituteError::DeclarationEncoding(
            IngestDeclarationError::IncompleteMemberDeclaration,
        ))?;
    let deployment_id_form = declaration
        .accepted_deployment_id_forms()
        .iter()
        .next()
        .copied()
        .ok_or(IngestSubstituteError::DeclarationEncoding(
            IngestDeclarationError::IncompleteMemberDeclaration,
        ))?;
    let parameter_set_form = declaration
        .accepted_parameter_set_forms()
        .iter()
        .next()
        .copied()
        .ok_or(IngestSubstituteError::DeclarationEncoding(
            IngestDeclarationError::IncompleteMemberDeclaration,
        ))?;

    let mut presented_single_use_slots = BTreeMap::new();
    let mut presented_secret_slots = BTreeMap::new();
    for slot in IngestInputSlot::ALL {
        presented_single_use_slots.insert(slot, None);
        presented_secret_slots.insert(slot, None);
    }

    for &scheme_policy in declaration.admitted_scheme_policies() {
        let input_bundle = IngestInputFormBundle {
            tarball_fetch: UpstreamTarballFormDescriptor::FetchRequest {
                source_id: declaration.identifier(),
                namespace: declaration.namespace(),
                tarball_ceiling: declaration.min_tarball_ceiling(),
                call_budget: base_budget,
                mutability_posture: declaration.mutability_posture(),
                tls_profile_form,
            },
            attestation_query: ReleaseAttestationFormDescriptor::VerificationQuery {
                source_id: declaration.identifier(),
                namespace: declaration.namespace(),
                scheme_policy,
                commitment_scheme,
            },
            escrow_binding: EscrowProvenanceFormDescriptor::BindingInput {
                source_id: declaration.identifier(),
                namespace: declaration.namespace(),
                scheme_policy,
                commitment_scheme,
                deployment_id_form,
                parameter_set_form,
                authority_posture: declaration.authority_posture(),
            },
        };
        for operation_kind in IngestOperationKind::ALL {
            let plan_params = IngestStagePlanParams {
                operation_kind,
                source_id: declaration.identifier(),
                namespace: declaration.namespace(),
                scheme_policy,
                tarball_ceiling: declaration.min_tarball_ceiling(),
                call_budget: base_budget,
                mutability_posture: declaration.mutability_posture(),
                tls_profile_form,
                commitment_scheme,
                deployment_id_form,
                parameter_set_form,
                authority_posture: declaration.authority_posture(),
            };
            let _ = admit_ingest_composition(
                &IngestAcceptanceDeps {},
                IngestAcceptanceParams {
                    declaration: declaration.clone(),
                    plan_params,
                },
                IngestAcceptancePayload {
                    input_forms: IngestAcceptanceInputForms::FullBundle(input_bundle),
                    plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
                    presented_single_use_slots: presented_single_use_slots.clone(),
                    presented_secret_slots: presented_secret_slots.clone(),
                    execution_key: None,
                    required_attestation_schemes: BTreeSet::new(),
                },
            )
            .map_err(IngestSubstituteError::InvalidDeclaration)?;
        }
    }
    Ok(())
}

fn validate_hosted_tarball_fixture(
    declaration: &IngestMemberDeclaration,
    fixture: &IngestSubstituteTarballFixture,
    fixture_index: usize,
) -> Result<(), IngestSubstituteError> {
    if fixture.tarball.alias_key.namespace() != declaration.namespace() {
        return Err(IngestSubstituteError::HostedTarballNamespaceMismatch { fixture_index });
    }
    let _ = UpstreamTarballProduct::try_new(UpstreamTarballProductConstructorParams {
        form_descriptor: UpstreamTarballFormDescriptor::VerifiedTarball {
            source_id: declaration.identifier(),
            namespace: declaration.namespace(),
            tarball_ceiling: declaration.max_tarball_ceiling(),
            mutability_posture: declaration.mutability_posture(),
            commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        },
        view: UpstreamTarballView::VerifiedTarball(fixture.tarball.clone()),
    })
    .map_err(IngestSubstituteError::DeclarationEncoding)?;
    Ok(())
}

impl InMemoryIngestPortSubstitute {
    /// Validates `params.declaration`, non-zero source-key identifiers, and unique valid hosted tarball fixtures, returning a sealed stateful [`InMemoryIngestPortSubstitute`].
    pub fn try_new(
        params: InMemoryIngestPortSubstituteConstructorParams,
    ) -> InMemoryIngestPortSubstituteReturn {
        validate_declaration_for_substitute(&params.declaration)?;

        if params
            .revoked_source_key_ids
            .contains(&ALL_ZERO_SOURCE_KEY_ID)
            || params
                .forged_signature_key_ids
                .contains(&ALL_ZERO_SOURCE_KEY_ID)
        {
            return Err(IngestSubstituteError::AllZeroSourceKeyIdentifier);
        }

        let mut seen_aliases: BTreeSet<PackageAliasKey> = BTreeSet::new();
        for (fixture_index, fixture) in params.hosted_tarballs.iter().enumerate() {
            if !seen_aliases.insert(fixture.tarball.alias_key.clone()) {
                return Err(IngestSubstituteError::DuplicateHostedTarballAlias {
                    duplicate_index: fixture_index,
                });
            }
            validate_hosted_tarball_fixture(&params.declaration, fixture, fixture_index)?;
        }

        Ok(Self {
            declaration: params.declaration,
            state: Mutex::new(IngestSubstituteMutableState {
                service_state: params.initial_service_state,
                transient_failure_sequence: VecDeque::from(params.transient_failure_sequence),
                hosted_tarballs: params.hosted_tarballs,
                revoked_source_key_ids: params.revoked_source_key_ids,
                forged_signature_key_ids: params.forged_signature_key_ids,
                recorded_dead_roots: params.initial_dead_roots,
                bound_escrow_deployments: BTreeMap::new(),
                total_invocations: 0,
                total_upstream_attempts: 0,
                last_admitted_execution_key: None,
            }),
        })
    }

    /// Borrows the sealed [`IngestMemberDeclaration`] governing this substitute.
    #[must_use]
    pub const fn declaration(&self) -> &IngestMemberDeclaration {
        &self.declaration
    }

    /// Captures a synchronous point-in-time [`IngestSubstituteSnapshot`] without holding any lock across `.await`.
    #[must_use]
    pub fn snapshot(&self) -> IngestSubstituteSnapshot {
        let guard = lock_state(&self.state);
        build_snapshot(&guard)
    }

    /// Validates `payload` ahead of mutation, applies the transition synchronously under the single `Mutex`, and returns the updated [`IngestSubstituteSnapshot`].
    pub fn apply_mutation(
        &self,
        params: ApplyIngestSubstituteMutationParams,
        payload: IngestSubstituteMutation,
    ) -> IngestSubstituteMutationReturn {
        let ApplyIngestSubstituteMutationParams {} = params;
        match &payload {
            IngestSubstituteMutation::RevokeSourceKey { source_key_id }
            | IngestSubstituteMutation::MarkForgedSignatureKey { source_key_id }
                if *source_key_id == ALL_ZERO_SOURCE_KEY_ID =>
            {
                return Err(IngestSubstituteError::AllZeroSourceKeyIdentifier);
            }
            IngestSubstituteMutation::UpsertHostedTarball { fixture } => {
                validate_hosted_tarball_fixture(&self.declaration, fixture, 0)?;
            }
            IngestSubstituteMutation::SetServiceState { .. }
            | IngestSubstituteMutation::EnqueueTransientFailures { .. }
            | IngestSubstituteMutation::ClearTransientFailures
            | IngestSubstituteMutation::RemoveHostedTarballByRoot { .. }
            | IngestSubstituteMutation::RevokeSourceKey { .. }
            | IngestSubstituteMutation::MarkForgedSignatureKey { .. }
            | IngestSubstituteMutation::RecordDeadRoot { .. } => {}
        }

        let mut guard = lock_state(&self.state);
        match payload {
            IngestSubstituteMutation::SetServiceState { service_state } => {
                guard.service_state = service_state;
            }
            IngestSubstituteMutation::EnqueueTransientFailures { failures } => {
                guard.transient_failure_sequence.extend(failures);
            }
            IngestSubstituteMutation::ClearTransientFailures => {
                guard.transient_failure_sequence.clear();
            }
            IngestSubstituteMutation::UpsertHostedTarball { fixture } => {
                let fixture = *fixture;
                if let Some(existing) = guard
                    .hosted_tarballs
                    .iter_mut()
                    .find(|entry| entry.tarball.alias_key == fixture.tarball.alias_key)
                {
                    *existing = fixture;
                } else {
                    guard.hosted_tarballs.push(fixture);
                }
            }
            IngestSubstituteMutation::RemoveHostedTarballByRoot { asset_root } => {
                guard
                    .hosted_tarballs
                    .retain(|entry| entry.tarball.asset_root != asset_root);
            }
            IngestSubstituteMutation::RevokeSourceKey { source_key_id } => {
                guard.revoked_source_key_ids.insert(source_key_id);
            }
            IngestSubstituteMutation::MarkForgedSignatureKey { source_key_id } => {
                guard.forged_signature_key_ids.insert(source_key_id);
            }
            IngestSubstituteMutation::RecordDeadRoot { dead_root } => {
                guard.recorded_dead_roots.insert(dead_root);
            }
        }
        let snapshot = build_snapshot(&guard);
        drop(guard);
        Ok(snapshot)
    }
}
