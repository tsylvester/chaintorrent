//! Validated grant-batch, prefetch, independence-report, and health output constructors plus output projections.

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::single_use_wrapper::SingleUseCommitReceipt;
use protocol_products::deployment_identity::{DeploymentId, ParameterSetDigest, PrincipalId};
use protocol_products::merkle_commitment::CtMerkle512Root;

use super::interface::{
    ActiveHealthProbeStatus, AssetIndependenceState, DurableGrantRequestState,
    HealthProbeComponent, IndependencePendingReason, MAX_GRANT_REQUEST_BATCH_SIZE,
    MAX_PROJECT_INDEPENDENCE_ASSETS, PrefetchDeferralConstraint, ResolutionOperatingMode,
    ResolutionStageOperationKind, SetMatchStatus,
};
use super::interface_forms_and_policies::ResolutionStageOutputForm;
use super::interface_outputs_and_error::{
    AssetIndependenceReport, AssetIndependenceReportConstructorParams,
    AssetIndependenceReportTryNewReturn, EnqueuedGrantRequestBatchOutput,
    EnqueuedGrantRequestBatchOutputConstructorParams, EnqueuedGrantRequestBatchOutputTryNewReturn,
    EvaluatedIndependenceHealthOutput, EvaluatedIndependenceHealthOutputConstructorParams,
    EvaluatedIndependenceHealthOutputTryNewReturn, PrefetchedSetMatchOutput,
    PrefetchedSetMatchOutputConstructorParams, PrefetchedSetMatchOutputTryNewReturn,
    ResolutionStageDeclarationError, ResolutionStageOutput,
};

impl EnqueuedGrantRequestBatchOutput {
    /// Validates and constructs an [`EnqueuedGrantRequestBatchOutput`] enforcing `PR-10` and `LC-12`.
    pub fn try_new(
        params: EnqueuedGrantRequestBatchOutputConstructorParams,
    ) -> EnqueuedGrantRequestBatchOutputTryNewReturn {
        let actual_operation = params.output_form.operation_kind();
        match actual_operation {
            ResolutionStageOperationKind::EnqueueGrantRequestBatch => {}
            ResolutionStageOperationKind::ResolvePackage
            | ResolutionStageOperationKind::SynthesizeOutagePackument
            | ResolutionStageOperationKind::PrefetchSetMatch
            | ResolutionStageOperationKind::EvaluateIndependenceHealth => {
                return Err(
                    ResolutionStageDeclarationError::OutputFormOperationMismatch {
                        expected_operation: ResolutionStageOperationKind::EnqueueGrantRequestBatch,
                        actual_operation,
                    },
                );
            }
        }
        let max_count = usize::from(MAX_GRANT_REQUEST_BATCH_SIZE);
        if params.submitted_asset_roots.len() > max_count {
            return Err(
                ResolutionStageDeclarationError::SubmittedGrantBatchCountExceedsMaximum {
                    actual_count: params.submitted_asset_roots.len(),
                    max_count,
                },
            );
        }
        Ok(Self {
            output_form: params.output_form,
            requester_principal: params.requester_principal,
            request_state: params.request_state,
            submitted_asset_roots: params.submitted_asset_roots,
            withdrawn_asset_roots: params.withdrawn_asset_roots,
            priced_notice_asset_roots: params.priced_notice_asset_roots,
            explicit_publisher_routed_roots: params.explicit_publisher_routed_roots,
            commit_receipts: params.commit_receipts,
        })
    }

    /// Returns the declared [`ResolutionStageOutputForm`].
    #[must_use]
    pub const fn output_form(&self) -> ResolutionStageOutputForm {
        self.output_form
    }

    /// Returns the requester principal identifier.
    #[must_use]
    pub const fn requester_principal(&self) -> &PrincipalId {
        &self.requester_principal
    }

    /// Returns the durable grant-request lifecycle state.
    #[must_use]
    pub const fn request_state(&self) -> DurableGrantRequestState {
        self.request_state
    }

    /// Returns the submitted asset roots set.
    #[must_use]
    pub const fn submitted_asset_roots(&self) -> &BTreeSet<CtMerkle512Root> {
        &self.submitted_asset_roots
    }

    /// Returns the withdrawn dead-deployment asset roots set.
    #[must_use]
    pub const fn withdrawn_asset_roots(&self) -> &BTreeSet<CtMerkle512Root> {
        &self.withdrawn_asset_roots
    }

    /// Returns the priced notice-only asset roots set.
    #[must_use]
    pub const fn priced_notice_asset_roots(&self) -> &BTreeSet<CtMerkle512Root> {
        &self.priced_notice_asset_roots
    }

    /// Returns the explicit publisher routed asset roots set.
    #[must_use]
    pub const fn explicit_publisher_routed_roots(&self) -> &BTreeSet<CtMerkle512Root> {
        &self.explicit_publisher_routed_roots
    }

    /// Returns the secret-free single-use commit receipts.
    #[must_use]
    pub fn commit_receipts(&self) -> &[SingleUseCommitReceipt] {
        &self.commit_receipts
    }
}

impl PrefetchedSetMatchOutput {
    /// Validates and constructs a [`PrefetchedSetMatchOutput`] enforcing `PR-11`.
    pub fn try_new(
        params: PrefetchedSetMatchOutputConstructorParams,
    ) -> PrefetchedSetMatchOutputTryNewReturn {
        let actual_operation = params.output_form.operation_kind();
        match actual_operation {
            ResolutionStageOperationKind::PrefetchSetMatch => {}
            ResolutionStageOperationKind::ResolvePackage
            | ResolutionStageOperationKind::SynthesizeOutagePackument
            | ResolutionStageOperationKind::EnqueueGrantRequestBatch
            | ResolutionStageOperationKind::EvaluateIndependenceHealth => {
                return Err(
                    ResolutionStageDeclarationError::OutputFormOperationMismatch {
                        expected_operation: ResolutionStageOperationKind::PrefetchSetMatch,
                        actual_operation,
                    },
                );
            }
        }
        Ok(Self {
            output_form: params.output_form,
            asset_root: params.asset_root,
            deployment_id: params.deployment_id,
            held_parameter_set_digest: params.held_parameter_set_digest,
            set_match_status: params.set_match_status,
            pinned_and_seeding: params.pinned_and_seeding,
            deferred_by: params.deferred_by,
        })
    }

    /// Returns the declared [`ResolutionStageOutputForm`].
    #[must_use]
    pub const fn output_form(&self) -> ResolutionStageOutputForm {
        self.output_form
    }

    /// Returns the universal plaintext asset root.
    #[must_use]
    pub const fn asset_root(&self) -> CtMerkle512Root {
        self.asset_root
    }

    /// Returns the prefetched deployment identifier.
    #[must_use]
    pub const fn deployment_id(&self) -> &DeploymentId {
        &self.deployment_id
    }

    /// Returns the held parameter set digest.
    #[must_use]
    pub const fn held_parameter_set_digest(&self) -> &ParameterSetDigest {
        &self.held_parameter_set_digest
    }

    /// Returns the resulting `SET_MATCH` status.
    #[must_use]
    pub const fn set_match_status(&self) -> SetMatchStatus {
        self.set_match_status
    }

    /// Returns whether ciphertext and sidecar are pinned and blind-seeded.
    #[must_use]
    pub const fn pinned_and_seeding(&self) -> bool {
        self.pinned_and_seeding
    }

    /// Returns the active prefetch deferral constraints.
    #[must_use]
    pub const fn deferred_by(&self) -> &BTreeSet<PrefetchDeferralConstraint> {
        &self.deferred_by
    }
}

impl AssetIndependenceReport {
    /// Validates and constructs an [`AssetIndependenceReport`] enforcing `PR-12`.
    pub fn try_new(
        params: AssetIndependenceReportConstructorParams,
    ) -> AssetIndependenceReportTryNewReturn {
        let all_four_held = params.plaintext_held
            && params.ciphertext_and_sidecar_held
            && params.credential_held
            && params.set_matched;
        let state_valid = match params.state {
            AssetIndependenceState::Independent => {
                all_four_held && params.pending_reasons.is_empty()
            }
            AssetIndependenceState::Pending => !all_four_held && !params.pending_reasons.is_empty(),
            AssetIndependenceState::CacheOnlyNotApplicable => params.pending_reasons.is_empty(),
        };
        if !state_valid {
            return Err(
                ResolutionStageDeclarationError::AssetIndependenceStateMismatch {
                    state: params.state,
                },
            );
        }
        Ok(Self {
            asset_root: params.asset_root,
            plaintext_held: params.plaintext_held,
            ciphertext_and_sidecar_held: params.ciphertext_and_sidecar_held,
            credential_held: params.credential_held,
            set_matched: params.set_matched,
            state: params.state,
            pending_reasons: params.pending_reasons,
        })
    }

    /// Returns the universal plaintext asset root.
    #[must_use]
    pub const fn asset_root(&self) -> CtMerkle512Root {
        self.asset_root
    }

    /// Returns whether plaintext is cached locally in CAS.
    #[must_use]
    pub const fn plaintext_held(&self) -> bool {
        self.plaintext_held
    }

    /// Returns whether ciphertext and matching sidecar are held locally.
    #[must_use]
    pub const fn ciphertext_and_sidecar_held(&self) -> bool {
        self.ciphertext_and_sidecar_held
    }

    /// Returns whether an authorized credential is held locally.
    #[must_use]
    pub const fn credential_held(&self) -> bool {
        self.credential_held
    }

    /// Returns whether `SET_MATCH` holds between held deployment and granted parameter set.
    #[must_use]
    pub const fn set_matched(&self) -> bool {
        self.set_matched
    }

    /// Returns the classified [`AssetIndependenceState`].
    #[must_use]
    pub const fn state(&self) -> AssetIndependenceState {
        self.state
    }

    /// Returns the typed pending reasons set.
    #[must_use]
    pub const fn pending_reasons(&self) -> &BTreeSet<IndependencePendingReason> {
        &self.pending_reasons
    }
}

impl EvaluatedIndependenceHealthOutput {
    /// Validates and constructs an [`EvaluatedIndependenceHealthOutput`] enforcing `PR-12`, `SI-13`, and `SI-20`.
    pub fn try_new(
        params: EvaluatedIndependenceHealthOutputConstructorParams,
    ) -> EvaluatedIndependenceHealthOutputTryNewReturn {
        let actual_operation = params.output_form.operation_kind();
        match actual_operation {
            ResolutionStageOperationKind::EvaluateIndependenceHealth => {}
            ResolutionStageOperationKind::ResolvePackage
            | ResolutionStageOperationKind::SynthesizeOutagePackument
            | ResolutionStageOperationKind::EnqueueGrantRequestBatch
            | ResolutionStageOperationKind::PrefetchSetMatch => {
                return Err(
                    ResolutionStageDeclarationError::OutputFormOperationMismatch {
                        expected_operation:
                            ResolutionStageOperationKind::EvaluateIndependenceHealth,
                        actual_operation,
                    },
                );
            }
        }
        let max_count = usize::from(MAX_PROJECT_INDEPENDENCE_ASSETS);
        if params.asset_reports.len() > max_count {
            return Err(
                ResolutionStageDeclarationError::ProjectAssetCountExceedsMaximum {
                    actual_count: params.asset_reports.len(),
                    max_count,
                },
            );
        }
        if params.component_probes.is_empty() {
            return Err(ResolutionStageDeclarationError::EmptyHealthProbeComponents);
        }
        let expected_independent = params.operating_mode == ResolutionOperatingMode::DefaultHedged
            && !params.asset_reports.is_empty()
            && params
                .asset_reports
                .iter()
                .all(|report| report.state() == AssetIndependenceState::Independent);
        if params.project_independent != expected_independent {
            return Err(
                ResolutionStageDeclarationError::ProjectIndependenceFlagMismatch {
                    expected_independent,
                    actual_independent: params.project_independent,
                },
            );
        }
        let mut saw_admitted_component = false;
        let mut all_admitted_ready = true;
        for (&component, &status) in &params.component_probes {
            if component.is_admitted_in_mode(params.operating_mode) {
                saw_admitted_component = true;
                if !status.is_ready() {
                    all_admitted_ready = false;
                }
            }
        }
        let expected_ready = saw_admitted_component && all_admitted_ready;
        if params.overall_ready != expected_ready {
            return Err(
                ResolutionStageDeclarationError::ActiveHealthReadinessFlagMismatch {
                    expected_ready,
                    actual_ready: params.overall_ready,
                },
            );
        }
        Ok(Self {
            output_form: params.output_form,
            operating_mode: params.operating_mode,
            asset_reports: params.asset_reports,
            project_independent: params.project_independent,
            component_probes: params.component_probes,
            overall_ready: params.overall_ready,
        })
    }

    /// Returns the declared [`ResolutionStageOutputForm`].
    #[must_use]
    pub const fn output_form(&self) -> ResolutionStageOutputForm {
        self.output_form
    }

    /// Returns the evaluated [`ResolutionOperatingMode`].
    #[must_use]
    pub const fn operating_mode(&self) -> ResolutionOperatingMode {
        self.operating_mode
    }

    /// Returns the ordered per-asset independence reports.
    #[must_use]
    pub fn asset_reports(&self) -> &[AssetIndependenceReport] {
        &self.asset_reports
    }

    /// Returns whether every lockfile asset in the project is independent.
    #[must_use]
    pub const fn project_independent(&self) -> bool {
        self.project_independent
    }

    /// Returns the active end-to-end health probe results by component.
    #[must_use]
    pub const fn component_probes(
        &self,
    ) -> &BTreeMap<HealthProbeComponent, ActiveHealthProbeStatus> {
        &self.component_probes
    }

    /// Returns whether all mode-admitted probed components passed active end-to-end readiness probes.
    #[must_use]
    pub const fn overall_ready(&self) -> bool {
        self.overall_ready
    }
}

impl ResolutionStageOutput {
    /// Returns the owning [`ResolutionStageOperationKind`] for this output variant.
    #[must_use]
    pub const fn operation_kind(&self) -> ResolutionStageOperationKind {
        match self {
            Self::ResolvedPackage(_) => ResolutionStageOperationKind::ResolvePackage,
            Self::SynthesizedOutagePackument(_) => {
                ResolutionStageOperationKind::SynthesizeOutagePackument
            }
            Self::EnqueuedGrantRequestBatch(_) => {
                ResolutionStageOperationKind::EnqueueGrantRequestBatch
            }
            Self::PrefetchedSetMatch(_) => ResolutionStageOperationKind::PrefetchSetMatch,
            Self::EvaluatedIndependenceHealth(_) => {
                ResolutionStageOperationKind::EvaluateIndependenceHealth
            }
        }
    }

    /// Returns the declared [`ResolutionStageOutputForm`] carried by this output variant.
    #[must_use]
    pub const fn output_form(&self) -> ResolutionStageOutputForm {
        match self {
            Self::ResolvedPackage(output) => output.output_form(),
            Self::SynthesizedOutagePackument(output) => output.output_form(),
            Self::EnqueuedGrantRequestBatch(output) => output.output_form(),
            Self::PrefetchedSetMatch(output) => output.output_form(),
            Self::EvaluatedIndependenceHealth(output) => output.output_form(),
        }
    }
}
