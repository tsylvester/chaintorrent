//! Execution-context validation, move-only single-use recovery, and resolved/outage output constructors.

use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, InputFingerprint, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::DeploymentId;
use protocol_products::intent_and_voucher_forms::{
    SignedIntentFormDescriptor, SignedIntentProduct,
};
use protocol_products::merkle_commitment::CtMerkle512Root;

use super::interface::{
    MAX_COMPETING_ROOTS_REPORTED, OutageAliasEvidenceKind, ResolutionOperatingMode,
    ResolutionPathReason, ResolutionSourceStage, ResolutionStageOperationKind,
};
use super::interface_envelopes::{
    ResolutionStageExecutionContext, ResolutionStageExecutionContextConstructorParams,
    ResolutionStageExecutionContextTryNewReturn, ResolutionStageFreshInput,
    ResolutionStageUnconsumedSignedIntentsParams, ResolutionStageUnconsumedSingleUseInputs,
    ResolutionStageUnconsumedSingleUseInputsParams, ResolutionStageUnconsumedSingleUseInputsParts,
};
use super::interface_forms_and_policies::{ResolutionStageInputForm, ResolutionStageOutputForm};
use super::interface_outputs_and_error::{
    ResolutionStageDeclarationError, ResolvedPackageOutput, ResolvedPackageOutputConstructorParams,
    ResolvedPackageOutputTryNewReturn, SynthesizedOutagePackumentOutput,
    SynthesizedOutagePackumentOutputConstructorParams,
    SynthesizedOutagePackumentOutputTryNewReturn,
};

impl ResolutionStageExecutionContext {
    /// Validates and constructs a [`ResolutionStageExecutionContext`], requiring a fencing token on reconcilable operations.
    pub const fn try_new(
        params: ResolutionStageExecutionContextConstructorParams,
    ) -> ResolutionStageExecutionContextTryNewReturn {
        if params
            .operation_kind
            .requires_reconciliation_on_lease_lapse()
            && params.fencing_token.is_none()
        {
            return Err(
                ResolutionStageDeclarationError::MissingFencingTokenForReconcilableOperation {
                    operation_kind: params.operation_kind,
                },
            );
        }
        Ok(Self {
            operation_kind: params.operation_kind,
            idempotency_key: params.idempotency_key,
            fencing_token: params.fencing_token,
            input_fingerprint: params.input_fingerprint,
            outcome_record_version: params.outcome_record_version,
        })
    }

    /// Returns the active [`ResolutionStageOperationKind`].
    #[must_use]
    pub const fn operation_kind(self) -> ResolutionStageOperationKind {
        self.operation_kind
    }

    /// Returns the execution stage idempotency key.
    #[must_use]
    pub const fn idempotency_key(self) -> ExecutionStageIdempotencyKey {
        self.idempotency_key
    }

    /// Returns the optional authoritative fencing token.
    #[must_use]
    pub const fn fencing_token(self) -> Option<FencingToken> {
        self.fencing_token
    }

    /// Returns the secret-safe keyed input fingerprint.
    #[must_use]
    pub const fn input_fingerprint(self) -> InputFingerprint {
        self.input_fingerprint
    }

    /// Returns the durable settlement outcome record version.
    #[must_use]
    pub const fn outcome_record_version(self) -> SettlementOutcomeRecordVersion {
        self.outcome_record_version
    }
}

impl ResolutionStageUnconsumedSingleUseInputs {
    /// Constructs an empty [`ResolutionStageUnconsumedSingleUseInputs`] carrier.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            signed_intents: Vec::new(),
            extra_single_use: Vec::new(),
        }
    }

    /// Constructs a carrier holding recovered move-only signed intent products.
    #[must_use]
    pub fn from_signed_intents(params: ResolutionStageUnconsumedSignedIntentsParams) -> Self {
        Self {
            signed_intents: params.signed_intents,
            extra_single_use: Vec::new(),
        }
    }

    /// Constructs a carrier from explicit signed intent products and extra single-use wrappers.
    #[must_use]
    pub fn from_parts(params: ResolutionStageUnconsumedSingleUseInputsParams) -> Self {
        Self {
            signed_intents: params.signed_intents,
            extra_single_use: params.extra_single_use,
        }
    }

    /// Returns `true` when zero unconsumed single-use inputs are held.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.signed_intents.is_empty() && self.extra_single_use.is_empty()
    }

    /// Returns the count of recovered move-only signed intent products.
    #[must_use]
    pub const fn signed_intent_count(&self) -> usize {
        self.signed_intents.len()
    }

    /// Returns the count of recovered move-only extra single-use wrappers.
    #[must_use]
    pub const fn extra_single_use_count(&self) -> usize {
        self.extra_single_use.len()
    }

    /// Consumes the carrier and returns the intact move-only signed intent products.
    #[must_use]
    pub fn into_signed_intents(self) -> Vec<SignedIntentProduct> {
        self.signed_intents
    }

    /// Consumes the carrier and returns its named owned single-use parts.
    #[must_use]
    pub fn into_parts(self) -> ResolutionStageUnconsumedSingleUseInputsParts {
        ResolutionStageUnconsumedSingleUseInputsParts {
            signed_intents: self.signed_intents,
            extra_single_use: self.extra_single_use,
        }
    }
}

impl Debug for ResolutionStageUnconsumedSingleUseInputs {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let signed_intent_forms: Vec<SignedIntentFormDescriptor> = self
            .signed_intents
            .iter()
            .map(SignedIntentProduct::form_descriptor)
            .collect();
        let extra_single_use_forms: Vec<SingleUseFormDescriptor> = self
            .extra_single_use
            .iter()
            .map(boundary_wrappers::single_use_wrapper::SingleUseWrapper::form_descriptor)
            .collect();
        f.debug_struct("ResolutionStageUnconsumedSingleUseInputs")
            .field("signed_intent_count", &self.signed_intents.len())
            .field("signed_intent_forms", &signed_intent_forms)
            .field("extra_single_use_count", &self.extra_single_use.len())
            .field("extra_single_use_forms", &extra_single_use_forms)
            .finish()
    }
}

impl Display for ResolutionStageUnconsumedSingleUseInputs {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ResolutionStageUnconsumedSingleUseInputs(signed_intents={}, extra_single_use={})",
            self.signed_intents.len(),
            self.extra_single_use.len()
        )
    }
}

impl ResolutionStageFreshInput {
    /// Returns the owning [`ResolutionStageOperationKind`] for this fresh input variant.
    #[must_use]
    pub const fn operation_kind(&self) -> ResolutionStageOperationKind {
        match self {
            Self::ResolvePackage(_) => ResolutionStageOperationKind::ResolvePackage,
            Self::SynthesizeOutagePackument(_) => {
                ResolutionStageOperationKind::SynthesizeOutagePackument
            }
            Self::EnqueueGrantRequestBatch(_) => {
                ResolutionStageOperationKind::EnqueueGrantRequestBatch
            }
            Self::PrefetchSetMatch(_) => ResolutionStageOperationKind::PrefetchSetMatch,
            Self::EvaluateIndependenceHealth(_) => {
                ResolutionStageOperationKind::EvaluateIndependenceHealth
            }
        }
    }

    /// Returns the declared [`ResolutionStageInputForm`] carried by this fresh input.
    #[must_use]
    pub const fn input_form(&self) -> ResolutionStageInputForm {
        match self {
            Self::ResolvePackage(input) => input.input_form,
            Self::SynthesizeOutagePackument(input) => input.input_form,
            Self::EnqueueGrantRequestBatch(input) => input.input_form,
            Self::PrefetchSetMatch(input) => input.input_form,
            Self::EvaluateIndependenceHealth(input) => input.input_form,
        }
    }

    /// Consumes this fresh input and returns all unconsumed single-use inputs by move (`XA-04`).
    #[must_use]
    pub fn into_unconsumed_single_use_inputs(self) -> ResolutionStageUnconsumedSingleUseInputs {
        match self {
            Self::EnqueueGrantRequestBatch(input) => {
                ResolutionStageUnconsumedSingleUseInputs::from_signed_intents(
                    ResolutionStageUnconsumedSignedIntentsParams {
                        signed_intents: input.signed_intents,
                    },
                )
            }
            Self::ResolvePackage(_)
            | Self::SynthesizeOutagePackument(_)
            | Self::PrefetchSetMatch(_)
            | Self::EvaluateIndependenceHealth(_) => {
                ResolutionStageUnconsumedSingleUseInputs::empty()
            }
        }
    }
}

impl ResolvedPackageOutput {
    /// Validates and constructs a [`ResolvedPackageOutput`] enforcing `PR-03`, `PR-06`–`PR-08`, and `SI-20`.
    pub fn try_new(
        params: ResolvedPackageOutputConstructorParams,
    ) -> ResolvedPackageOutputTryNewReturn {
        let actual_operation = params.output_form.operation_kind();
        match actual_operation {
            ResolutionStageOperationKind::ResolvePackage => {}
            ResolutionStageOperationKind::SynthesizeOutagePackument
            | ResolutionStageOperationKind::EnqueueGrantRequestBatch
            | ResolutionStageOperationKind::PrefetchSetMatch
            | ResolutionStageOperationKind::EvaluateIndependenceHealth => {
                return Err(
                    ResolutionStageDeclarationError::OutputFormOperationMismatch {
                        expected_operation: ResolutionStageOperationKind::ResolvePackage,
                        actual_operation,
                    },
                );
            }
        }
        let is_cache_only_output = match params.output_form {
            ResolutionStageOutputForm::ResolvedPackageCacheOnly { .. } => true,
            ResolutionStageOutputForm::ResolvedPackageHedged { .. }
            | ResolutionStageOutputForm::SynthesizedOutagePackument { .. }
            | ResolutionStageOutputForm::EnqueuedGrantRequestBatch { .. }
            | ResolutionStageOutputForm::PrefetchedSetMatch { .. }
            | ResolutionStageOutputForm::EvaluatedIndependenceHealth { .. } => false,
        };
        if is_cache_only_output
            && (!params
                .chosen_stage
                .is_admitted_in_mode(ResolutionOperatingMode::CacheOnly)
                || params.background_grant_request_queued
                || params.background_prefetch_queued
                || params.marked_deployment_dead.is_some())
        {
            return Err(ResolutionStageDeclarationError::CacheOnlyOutputViolation);
        }
        match params.chosen_stage {
            ResolutionSourceStage::LocalPlaintextCas => {
                if params.decryption_authorized {
                    return Err(
                        ResolutionStageDeclarationError::PlaintextCasHitCannotRequireDecryption,
                    );
                }
            }
            ResolutionSourceStage::LocalCiphertextHeldCredential
            | ResolutionSourceStage::SwarmCiphertextHeldCredential
            | ResolutionSourceStage::SwarmCiphertextBoundedWaitGrant => {
                if !params.decryption_authorized {
                    return Err(
                        ResolutionStageDeclarationError::CiphertextServeRequiresDecryptionAuthorization {
                            stage: params.chosen_stage,
                        },
                    );
                }
            }
            ResolutionSourceStage::IngestSource => {
                if !params.served_without_blocking_background {
                    return Err(ResolutionStageDeclarationError::BlockingUpstreamServeForbidden);
                }
            }
        }
        Ok(Self {
            output_form: params.output_form,
            asset_root: params.asset_root,
            chosen_stage: params.chosen_stage,
            path_reason: params.path_reason,
            served_without_blocking_background: params.served_without_blocking_background,
            decryption_authorized: params.decryption_authorized,
            marked_deployment_dead: params.marked_deployment_dead,
            background_grant_request_queued: params.background_grant_request_queued,
            background_prefetch_queued: params.background_prefetch_queued,
        })
    }

    /// Returns the declared [`ResolutionStageOutputForm`].
    #[must_use]
    pub const fn output_form(&self) -> ResolutionStageOutputForm {
        self.output_form
    }

    /// Returns the universal plaintext `CtMerkle512Root`.
    #[must_use]
    pub const fn asset_root(&self) -> CtMerkle512Root {
        self.asset_root
    }

    /// Returns the source stage that served the package.
    #[must_use]
    pub const fn chosen_stage(&self) -> ResolutionSourceStage {
        self.chosen_stage
    }

    /// Returns the typed resolution path reason.
    #[must_use]
    pub const fn path_reason(&self) -> ResolutionPathReason {
        self.path_reason
    }

    /// Returns whether the package was served without blocking on background work.
    #[must_use]
    pub const fn served_without_blocking_background(&self) -> bool {
        self.served_without_blocking_background
    }

    /// Returns whether decryption authorization was required and verified.
    #[must_use]
    pub const fn decryption_authorized(&self) -> bool {
        self.decryption_authorized
    }

    /// Returns the optional dead deployment mark recorded during resolution.
    #[must_use]
    pub const fn marked_deployment_dead(&self) -> Option<&DeploymentId> {
        self.marked_deployment_dead.as_ref()
    }

    /// Returns whether a background grant request was queued.
    #[must_use]
    pub const fn background_grant_request_queued(&self) -> bool {
        self.background_grant_request_queued
    }

    /// Returns whether a background prefetch was queued.
    #[must_use]
    pub const fn background_prefetch_queued(&self) -> bool {
        self.background_prefetch_queued
    }
}

impl SynthesizedOutagePackumentOutput {
    /// Validates and constructs a [`SynthesizedOutagePackumentOutput`] enforcing `PR-09`.
    pub fn try_new(
        params: SynthesizedOutagePackumentOutputConstructorParams,
    ) -> SynthesizedOutagePackumentOutputTryNewReturn {
        let actual_operation = params.output_form.operation_kind();
        match actual_operation {
            ResolutionStageOperationKind::SynthesizeOutagePackument => {}
            ResolutionStageOperationKind::ResolvePackage
            | ResolutionStageOperationKind::EnqueueGrantRequestBatch
            | ResolutionStageOperationKind::PrefetchSetMatch
            | ResolutionStageOperationKind::EvaluateIndependenceHealth => {
                return Err(
                    ResolutionStageDeclarationError::OutputFormOperationMismatch {
                        expected_operation: ResolutionStageOperationKind::SynthesizeOutagePackument,
                        actual_operation,
                    },
                );
            }
        }
        if !params.dist_tags_best_effort {
            return Err(ResolutionStageDeclarationError::DistTagsMustBeBestEffortOnOutage);
        }
        let max_count = usize::from(MAX_COMPETING_ROOTS_REPORTED);
        if params.competing_roots.len() > max_count {
            return Err(
                ResolutionStageDeclarationError::CompetingRootsCountExceedsMaximum {
                    actual_count: params.competing_roots.len(),
                    max_count,
                },
            );
        }
        if params.evidence_kind.resolves_unambiguously() != params.competing_roots.is_empty() {
            return Err(
                ResolutionStageDeclarationError::CompetingRootsEvidenceMismatch {
                    evidence_kind: params.evidence_kind,
                },
            );
        }
        Ok(Self {
            output_form: params.output_form,
            resolved_roots: params.resolved_roots,
            evidence_kind: params.evidence_kind,
            dist_tags_best_effort: params.dist_tags_best_effort,
            competing_roots: params.competing_roots,
        })
    }

    /// Returns the declared [`ResolutionStageOutputForm`].
    #[must_use]
    pub const fn output_form(&self) -> ResolutionStageOutputForm {
        self.output_form
    }

    /// Returns the ordered resolved asset roots.
    #[must_use]
    pub fn resolved_roots(&self) -> &[CtMerkle512Root] {
        &self.resolved_roots
    }

    /// Returns the client-side alias evidence kind.
    #[must_use]
    pub const fn evidence_kind(&self) -> OutageAliasEvidenceKind {
        self.evidence_kind
    }

    /// Returns whether `dist-tags` are marked best effort (`true`).
    #[must_use]
    pub const fn dist_tags_best_effort(&self) -> bool {
        self.dist_tags_best_effort
    }

    /// Returns the ordered competing roots reported on unresolved conflicts.
    #[must_use]
    pub fn competing_roots(&self) -> &[CtMerkle512Root] {
        &self.competing_roots
    }
}
