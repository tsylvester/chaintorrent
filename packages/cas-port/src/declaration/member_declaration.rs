//! Cohesive [`super::CasMemberDeclaration`] implementation for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;

use super::interface::{
    CasCiphertextIsolationForm, CasCohesiveMemberDeclarationParams, CasCommitProvenanceKind,
    CasCrossSlotRelation, CasDeclarationError, CasEvictionFormDescriptor, CasHitAccessBoundaryForm,
    CasIdentifier, CasIndependentCiphertextGuarantee, CasInnerSelectionPolicy,
    CasLocalHitBoundaryGuarantee, CasMemberDeclaration, CasMemberDeclarationConstructorParams,
    CasMemberDeclarationTryNewReturn, CasOperationDeclaration, CasOperationKind,
    CasPinFormDescriptor, CasPrimaryIrreversibleOperationKind, CasProvenanceAcceptanceProfile,
    CasPublicOutputCustodyGuarantee, CasQuotaMode, CasReadOnlyOperationKind, CasRootFormDescriptor,
    CasSymlinkPolicyForm, CasTarballByteLimit, CasValidOperationDeclarationParams,
    CasZeroSymlinkGuarantee,
};
use super::interface_error::InternalDeclarationReturn;

fn non_empty_set<T: Ord>(primary: T, mut additional: BTreeSet<T>) -> BTreeSet<T> {
    additional.insert(primary);
    additional
}

fn extract_operation(
    map: &BTreeMap<CasOperationKind, CasOperationDeclaration>,
    expected: CasOperationKind,
) -> InternalDeclarationReturn<CasOperationDeclaration> {
    match map.get(&expected) {
        None => Err(CasDeclarationError::MissingCohesiveOperation {
            missing_operation: expected,
        }),
        Some(declaration) if declaration.operation() != expected => {
            Err(CasDeclarationError::MismatchedOperationDeclarationKind {
                key_operation: expected,
                declared_operation: declaration.operation(),
            })
        }
        Some(declaration) => Ok(declaration.clone()),
    }
}

impl CasMemberDeclaration {
    /// Infallibly constructs a cohesive, policy-compliant [`CasMemberDeclaration`] covering all eight [`CasOperationKind::ALL`] entries.
    #[must_use]
    pub fn from_cohesive(params: CasCohesiveMemberDeclarationParams) -> Self {
        let accepted_root_forms =
            non_empty_set(params.primary_root_form, params.additional_root_forms);
        let accepted_pin_forms =
            non_empty_set(params.primary_pin_form, params.additional_pin_forms);
        let accepted_quota_modes =
            non_empty_set(params.primary_quota_mode, params.additional_quota_modes);
        let accepted_eviction_forms = non_empty_set(
            params.primary_eviction_form,
            params.additional_eviction_forms,
        );
        let (accepted_commit_provenance_kinds, accepted_deployment_id_forms) =
            match params.provenance_profile {
                CasProvenanceAcceptanceProfile::UpstreamOnly => (
                    BTreeSet::from([CasCommitProvenanceKind::PublicUpstreamIngest]),
                    BTreeSet::new(),
                ),
                CasProvenanceAcceptanceProfile::AuthorizedDecryptionOnly {
                    primary_deployment_id_form,
                    additional_deployment_id_forms,
                } => (
                    BTreeSet::from([CasCommitProvenanceKind::AuthorizedCiphertextDecryption]),
                    non_empty_set(primary_deployment_id_form, additional_deployment_id_forms),
                ),
                CasProvenanceAcceptanceProfile::UpstreamAndAuthorizedDecryption {
                    primary_deployment_id_form,
                    additional_deployment_id_forms,
                } => (
                    BTreeSet::from([
                        CasCommitProvenanceKind::PublicUpstreamIngest,
                        CasCommitProvenanceKind::AuthorizedCiphertextDecryption,
                    ]),
                    non_empty_set(primary_deployment_id_form, additional_deployment_id_forms),
                ),
            };
        let accepted_symlink_policy = match params.symlink_guarantee {
            CasZeroSymlinkGuarantee::ZeroSymlinks => CasSymlinkPolicyForm::ZeroSymlinks,
        };
        let ciphertext_isolation = match params.ciphertext_isolation_guarantee {
            CasIndependentCiphertextGuarantee::IndependentFromSeedHostObligations => {
                CasCiphertextIsolationForm::IndependentFromSeedHostObligations
            }
        };
        let hit_access_boundary = match params.hit_access_boundary_guarantee {
            CasLocalHitBoundaryGuarantee::LocalRetainedZeroRemoteZeroAuth => {
                CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth
            }
        };
        let output_slot_custody_mode = match params.output_slot_custody_guarantee {
            CasPublicOutputCustodyGuarantee::PublicMultiUse => {
                OutputSlotCustodyMode::PublicMultiUse
            }
        };

        let commit_artifact_operation = CasOperationDeclaration::from_valid(
            CasValidOperationDeclarationParams::PrimaryIrreversible {
                operation: CasPrimaryIrreversibleOperationKind::CommitArtifact,
                params: params.operations.commit_artifact,
            },
        );
        let finalize_commit_operation = CasOperationDeclaration::from_valid(
            CasValidOperationDeclarationParams::Finalizer(params.operations.finalize_commit),
        );
        let compensate_commit_operation = CasOperationDeclaration::from_valid(
            CasValidOperationDeclarationParams::Compensation(params.operations.compensate_commit),
        );
        let serve_hit_operation =
            CasOperationDeclaration::from_valid(CasValidOperationDeclarationParams::ReadOnly {
                operation: CasReadOnlyOperationKind::ServeHit,
                params: params.operations.serve_hit,
            });
        let pin_project_operation = CasOperationDeclaration::from_valid(
            CasValidOperationDeclarationParams::PrimaryIrreversible {
                operation: CasPrimaryIrreversibleOperationKind::PinProject,
                params: params.operations.pin_project,
            },
        );
        let unpin_project_operation = CasOperationDeclaration::from_valid(
            CasValidOperationDeclarationParams::PrimaryIrreversible {
                operation: CasPrimaryIrreversibleOperationKind::UnpinProject,
                params: params.operations.unpin_project,
            },
        );
        let enforce_quota_eviction_operation = CasOperationDeclaration::from_valid(
            CasValidOperationDeclarationParams::Eviction(params.operations.enforce_quota_eviction),
        );
        let inspect_cache_policy_operation =
            CasOperationDeclaration::from_valid(CasValidOperationDeclarationParams::ReadOnly {
                operation: CasReadOnlyOperationKind::InspectCachePolicy,
                params: params.operations.inspect_cache_policy,
            });

        let supported_operations = BTreeMap::from([
            (
                CasOperationKind::CommitArtifact,
                commit_artifact_operation.clone(),
            ),
            (
                CasOperationKind::FinalizeCommit,
                finalize_commit_operation.clone(),
            ),
            (
                CasOperationKind::CompensateCommit,
                compensate_commit_operation.clone(),
            ),
            (CasOperationKind::ServeHit, serve_hit_operation.clone()),
            (CasOperationKind::PinProject, pin_project_operation.clone()),
            (
                CasOperationKind::UnpinProject,
                unpin_project_operation.clone(),
            ),
            (
                CasOperationKind::EnforceQuotaEviction,
                enforce_quota_eviction_operation.clone(),
            ),
            (
                CasOperationKind::InspectCachePolicy,
                inspect_cache_policy_operation.clone(),
            ),
        ]);

        Self {
            identifier: params.identifier,
            accepted_root_forms,
            accepted_pin_forms,
            accepted_quota_modes,
            accepted_eviction_forms,
            accepted_commit_provenance_kinds,
            accepted_deployment_id_forms,
            accepted_symlink_policy,
            ciphertext_isolation,
            hit_access_boundary,
            admits_public_single_use_input: params.admits_public_single_use_input,
            max_tarball_byte_length: params.max_tarball_byte_length,
            required_slot_relations: params.required_slot_relations,
            inner_selection_policy: params.inner_selection_policy,
            outcome_record_version: params.outcome_record_version,
            output_slot_custody_mode,
            supported_operations,
            commit_artifact_operation,
            finalize_commit_operation,
            compensate_commit_operation,
            serve_hit_operation,
            pin_project_operation,
            unpin_project_operation,
            enforce_quota_eviction_operation,
            inspect_cache_policy_operation,
        }
    }

    /// Validates an unvalidated boundary member declaration against `PR-04`, `PR-05`, `PR-06`, non-empty sets, and eight-operation coverage.
    pub fn try_new(
        params: CasMemberDeclarationConstructorParams,
    ) -> CasMemberDeclarationTryNewReturn {
        if params.accepted_root_forms.is_empty() {
            return Err(CasDeclarationError::EmptyAcceptedRootForms);
        }
        if params.accepted_pin_forms.is_empty() {
            return Err(CasDeclarationError::EmptyAcceptedPinForms);
        }
        if params.accepted_quota_modes.is_empty() {
            return Err(CasDeclarationError::EmptyAcceptedQuotaModes);
        }
        if params.accepted_eviction_forms.is_empty() {
            return Err(CasDeclarationError::EmptyAcceptedEvictionForms);
        }
        if params.accepted_commit_provenance_kinds.is_empty() {
            return Err(CasDeclarationError::EmptyAcceptedCommitProvenanceKinds);
        }
        if params
            .accepted_commit_provenance_kinds
            .contains(&CasCommitProvenanceKind::AuthorizedCiphertextDecryption)
            && params.accepted_deployment_id_forms.is_empty()
        {
            return Err(CasDeclarationError::MissingAcceptedDeploymentIdForms);
        }
        if params.accepted_symlink_policy != CasSymlinkPolicyForm::ZeroSymlinks {
            return Err(CasDeclarationError::SymlinksNotPermittedOnCasMember);
        }
        if params.ciphertext_isolation
            != CasCiphertextIsolationForm::IndependentFromSeedHostObligations
        {
            return Err(CasDeclarationError::CiphertextStoreCouplingRefused);
        }
        if params.hit_access_boundary != CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth {
            return Err(CasDeclarationError::RemoteOrAuthOnCasHitRefused);
        }
        if params.output_slot_custody_mode != OutputSlotCustodyMode::PublicMultiUse {
            return Err(CasDeclarationError::NonPublicOutputSlotCustodyRefused {
                actual_mode: params.output_slot_custody_mode,
            });
        }

        let commit_artifact_operation = extract_operation(
            &params.supported_operations,
            CasOperationKind::CommitArtifact,
        )?;
        let finalize_commit_operation = extract_operation(
            &params.supported_operations,
            CasOperationKind::FinalizeCommit,
        )?;
        let compensate_commit_operation = extract_operation(
            &params.supported_operations,
            CasOperationKind::CompensateCommit,
        )?;
        let serve_hit_operation =
            extract_operation(&params.supported_operations, CasOperationKind::ServeHit)?;
        let pin_project_operation =
            extract_operation(&params.supported_operations, CasOperationKind::PinProject)?;
        let unpin_project_operation =
            extract_operation(&params.supported_operations, CasOperationKind::UnpinProject)?;
        let enforce_quota_eviction_operation = extract_operation(
            &params.supported_operations,
            CasOperationKind::EnforceQuotaEviction,
        )?;
        let inspect_cache_policy_operation = extract_operation(
            &params.supported_operations,
            CasOperationKind::InspectCachePolicy,
        )?;

        Ok(Self {
            identifier: params.identifier,
            accepted_root_forms: params.accepted_root_forms,
            accepted_pin_forms: params.accepted_pin_forms,
            accepted_quota_modes: params.accepted_quota_modes,
            accepted_eviction_forms: params.accepted_eviction_forms,
            accepted_commit_provenance_kinds: params.accepted_commit_provenance_kinds,
            accepted_deployment_id_forms: params.accepted_deployment_id_forms,
            accepted_symlink_policy: params.accepted_symlink_policy,
            ciphertext_isolation: params.ciphertext_isolation,
            hit_access_boundary: params.hit_access_boundary,
            admits_public_single_use_input: params.admits_public_single_use_input,
            max_tarball_byte_length: params.max_tarball_byte_length,
            required_slot_relations: params.required_slot_relations,
            inner_selection_policy: params.inner_selection_policy,
            outcome_record_version: params.outcome_record_version,
            output_slot_custody_mode: params.output_slot_custody_mode,
            supported_operations: params.supported_operations,
            commit_artifact_operation,
            finalize_commit_operation,
            compensate_commit_operation,
            serve_hit_operation,
            pin_project_operation,
            unpin_project_operation,
            enforce_quota_eviction_operation,
            inspect_cache_policy_operation,
        })
    }

    /// Resolves any [`CasOperationKind`] via an exhaustive eight-arm match with zero `Option` or panicking lookup.
    #[must_use]
    pub const fn operation_declaration(
        &self,
        operation: CasOperationKind,
    ) -> &CasOperationDeclaration {
        match operation {
            CasOperationKind::CommitArtifact => &self.commit_artifact_operation,
            CasOperationKind::FinalizeCommit => &self.finalize_commit_operation,
            CasOperationKind::CompensateCommit => &self.compensate_commit_operation,
            CasOperationKind::ServeHit => &self.serve_hit_operation,
            CasOperationKind::PinProject => &self.pin_project_operation,
            CasOperationKind::UnpinProject => &self.unpin_project_operation,
            CasOperationKind::EnforceQuotaEviction => &self.enforce_quota_eviction_operation,
            CasOperationKind::InspectCachePolicy => &self.inspect_cache_policy_operation,
        }
    }

    /// Returns the declared [`CasIdentifier`].
    #[must_use]
    pub const fn identifier(&self) -> CasIdentifier {
        self.identifier
    }

    /// Borrows the non-empty accepted root form set.
    #[must_use]
    pub const fn accepted_root_forms(&self) -> &BTreeSet<CasRootFormDescriptor> {
        &self.accepted_root_forms
    }

    /// Borrows the non-empty accepted pin form set.
    #[must_use]
    pub const fn accepted_pin_forms(&self) -> &BTreeSet<CasPinFormDescriptor> {
        &self.accepted_pin_forms
    }

    /// Borrows the non-empty accepted quota mode set.
    #[must_use]
    pub const fn accepted_quota_modes(&self) -> &BTreeSet<CasQuotaMode> {
        &self.accepted_quota_modes
    }

    /// Borrows the non-empty accepted eviction form set.
    #[must_use]
    pub const fn accepted_eviction_forms(&self) -> &BTreeSet<CasEvictionFormDescriptor> {
        &self.accepted_eviction_forms
    }

    /// Borrows the non-empty accepted commit provenance kind set.
    #[must_use]
    pub const fn accepted_commit_provenance_kinds(&self) -> &BTreeSet<CasCommitProvenanceKind> {
        &self.accepted_commit_provenance_kinds
    }

    /// Borrows the accepted deployment-id form descriptor set.
    #[must_use]
    pub const fn accepted_deployment_id_forms(&self) -> &BTreeSet<DeploymentIdFormDescriptor> {
        &self.accepted_deployment_id_forms
    }

    /// Returns the accepted symlink policy (`ZeroSymlinks`).
    #[must_use]
    pub const fn accepted_symlink_policy(&self) -> CasSymlinkPolicyForm {
        self.accepted_symlink_policy
    }

    /// Returns the ciphertext lifecycle isolation policy (`IndependentFromSeedHostObligations`).
    #[must_use]
    pub const fn ciphertext_isolation(&self) -> CasCiphertextIsolationForm {
        self.ciphertext_isolation
    }

    /// Returns the local hit access boundary (`LocalRetainedZeroRemoteZeroAuth`).
    #[must_use]
    pub const fn hit_access_boundary(&self) -> CasHitAccessBoundaryForm {
        self.hit_access_boundary
    }

    /// Returns whether optional non-secret `PublicUnscoped` single-use ticket inputs are admitted.
    #[must_use]
    pub const fn admits_public_single_use_input(&self) -> bool {
        self.admits_public_single_use_input
    }

    /// Returns the validated per-tarball byte ceiling.
    #[must_use]
    pub const fn max_tarball_byte_length(&self) -> CasTarballByteLimit {
        self.max_tarball_byte_length
    }

    /// Borrows the required cross-slot consistency relation set.
    #[must_use]
    pub const fn required_slot_relations(&self) -> &BTreeSet<CasCrossSlotRelation> {
        &self.required_slot_relations
    }

    /// Returns the declared [`CasInnerSelectionPolicy`].
    #[must_use]
    pub const fn inner_selection_policy(&self) -> CasInnerSelectionPolicy {
        self.inner_selection_policy
    }

    /// Returns the declared [`SettlementOutcomeRecordVersion`].
    #[must_use]
    pub const fn outcome_record_version(&self) -> SettlementOutcomeRecordVersion {
        self.outcome_record_version
    }

    /// Returns the declared [`OutputSlotCustodyMode`] (`PublicMultiUse`).
    #[must_use]
    pub const fn output_slot_custody_mode(&self) -> OutputSlotCustodyMode {
        self.output_slot_custody_mode
    }

    /// Borrows the full ordered map of all eight cohesive operation declarations.
    #[must_use]
    pub const fn supported_operations(
        &self,
    ) -> &BTreeMap<CasOperationKind, CasOperationDeclaration> {
        &self.supported_operations
    }
}
