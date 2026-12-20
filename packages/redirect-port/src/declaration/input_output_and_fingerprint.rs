//! `RedirectInput` receipt decoding and composite fingerprinting, `RedirectExecutionPayload` scope validation and single-use recovery, and `RedirectOutput` receipt verification for [`super`].

use std::fmt::{Debug, Formatter};

use boundary_wrappers::idempotency_primitives::{
    CompositeInputFingerprintParams, InputFingerprint,
};
use boundary_wrappers::secret_wrapper::KeyedDigestParams;
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use protocol_products::deployment_identity::{PrincipalIdReceiptParams, PrincipalIdView};
use protocol_products::merkle_commitment::MerkleRoot;

use super::interface::{
    REDIRECT_INPUT_FINGERPRINT_CUSTOMIZATION, REDIRECT_PRESENCE_NONCE_DIGEST_CUSTOMIZATION,
    RedirectBackupSnapshot, RedirectBackupSnapshotForm, RedirectBackupSnapshotReceiptView,
    RedirectConsentInput, RedirectConsentSlotForm, RedirectDeclarationError,
    RedirectExecutionPayload, RedirectExecutionScopeCheckReturn, RedirectInput,
    RedirectInputFingerprintParams, RedirectInputFingerprintReturn, RedirectInputReceiptParams,
    RedirectInputReceiptReturn, RedirectInputSlotForms, RedirectInputSlotFormsReturn,
    RedirectInvocationEnvelope, RedirectOperationKind, RedirectOutput, RedirectOutputReceiptReturn,
    RedirectOutputSlotForms, RedirectPresentRootForm, RedirectScopeForm, RedirectScopedBindingForm,
    RedirectSnapshotLifecycleState, RedirectValidatedInputView, RedirectValidatedOutputView,
};

const TRANSCRIPT_FORMAT_VERSION: u8 = 1_u8;

pub(super) fn checked_transcript_addition(
    left: usize,
    right: usize,
) -> Result<usize, RedirectDeclarationError> {
    left.checked_add(right)
        .ok_or(RedirectDeclarationError::TranscriptLengthOverflow)
}

fn push_present_root_form(buf: &mut Vec<u8>, form: RedirectPresentRootForm) {
    match form {
        RedirectPresentRootForm::PlaintextPublicCtMerkle512 { codec_kind } => {
            buf.push(1_u8);
            buf.push(form.scheme_id().wire_code());
            buf.push(codec_kind.wire_code());
        }
        RedirectPresentRootForm::PlaintextKeyed {
            scheme_id,
            codec_kind,
        } => {
            buf.push(2_u8);
            buf.push(scheme_id.wire_code());
            buf.push(codec_kind.wire_code());
        }
    }
}

fn push_scoped_binding_form(buf: &mut Vec<u8>, form: RedirectScopedBindingForm) {
    buf.push(form.scope().tag());
    buf.push(form.target_binding_kind().tag());
    match form.directory_root_form() {
        None => buf.push(0_u8),
        Some(root_form) => {
            buf.push(1_u8);
            push_present_root_form(buf, root_form);
        }
    }
}

fn push_scope_form(buf: &mut Vec<u8>, form: RedirectScopeForm) {
    buf.push(form.member.tag());
    push_scoped_binding_form(buf, form.scoped_binding);
    buf.push(form.backup_policy.tag());
    buf.push(form.principal_form.wire_code());
    push_present_root_form(buf, form.applied_config_root_form);
}

fn push_principal_view(buf: &mut Vec<u8>, view: PrincipalIdView) {
    match view {
        PrincipalIdView::EvmBytes20(evm) => {
            buf.push(1_u8);
            buf.extend_from_slice(&evm.bytes);
        }
        PrincipalIdView::ProtocolBytes64(proto) => {
            buf.push(2_u8);
            buf.extend_from_slice(&proto.bytes);
        }
    }
}

fn push_optional_merkle_root(buf: &mut Vec<u8>, root: Option<MerkleRoot>) {
    match root {
        None => buf.push(0_u8),
        Some(value) => {
            buf.push(1_u8);
            buf.push(value.scheme_id().wire_code());
            buf.extend_from_slice(value.as_bytes());
        }
    }
}

fn push_snapshot_view(buf: &mut Vec<u8>, view: &RedirectBackupSnapshotReceiptView) {
    buf.push(view.form.member.tag());
    push_scoped_binding_form(buf, view.form.scoped_binding);
    buf.push(view.form.backup_policy.tag());
    buf.push(view.form.principal_form.wire_code());
    push_present_root_form(buf, view.form.config_root_form);
    buf.push(view.form.lifecycle_state.tag());
    buf.push(view.originating_key.scope_kind().tag());
    buf.extend_from_slice(view.originating_key.correlation_id());
    buf.extend_from_slice(view.originating_key.stage_identity_digest());
    buf.extend_from_slice(&view.originating_key.issued_at_unix_millis().to_le_bytes());
    push_principal_view(buf, view.authorizing_principal);
    push_optional_merkle_root(buf, view.directory_root);
    buf.extend_from_slice(&view.loopback_port.get().to_le_bytes());
    buf.push(view.prior_baseline_state.tag());
    push_optional_merkle_root(buf, view.prior_config_root);
    match view.preserved_passthrough_count {
        None => buf.push(0_u8),
        Some(count) => {
            buf.push(1_u8);
            buf.extend_from_slice(&count.get().to_le_bytes());
        }
    }
    buf.push(view.applied_config_root.scheme_id().wire_code());
    buf.extend_from_slice(view.applied_config_root.as_bytes());
}

fn validate_prior_snapshot_for_operation(
    operation: RedirectOperationKind,
    scope_target: RedirectScopeForm,
    expected_prior_form: Option<RedirectBackupSnapshotForm>,
    actual_prior: Option<&RedirectBackupSnapshot>,
) -> Result<Option<RedirectBackupSnapshotReceiptView>, RedirectDeclarationError> {
    match operation {
        RedirectOperationKind::BackupAndApply => {
            if actual_prior.is_some() || expected_prior_form.is_some() {
                return Err(RedirectDeclarationError::UnexpectedPriorSnapshotForApply);
            }
            Ok(None)
        }
        RedirectOperationKind::CompensateRestore | RedirectOperationKind::FinalizeRedirect => {
            let Some(snapshot) = actual_prior else {
                return Err(
                    RedirectDeclarationError::MissingPriorSnapshotForTransition { operation },
                );
            };
            let actual_lifecycle = snapshot.form().lifecycle_state;
            let lifecycle_admitted = match (operation, actual_lifecycle) {
                (
                    RedirectOperationKind::CompensateRestore,
                    RedirectSnapshotLifecycleState::ProvisionalApplied
                    | RedirectSnapshotLifecycleState::FinalizedActive,
                )
                | (
                    RedirectOperationKind::FinalizeRedirect,
                    RedirectSnapshotLifecycleState::ProvisionalApplied,
                ) => true,
                (
                    RedirectOperationKind::CompensateRestore,
                    RedirectSnapshotLifecycleState::CompensatedRestored,
                )
                | (
                    RedirectOperationKind::FinalizeRedirect,
                    RedirectSnapshotLifecycleState::CompensatedRestored
                    | RedirectSnapshotLifecycleState::FinalizedActive,
                )
                | (
                    RedirectOperationKind::BackupAndApply,
                    RedirectSnapshotLifecycleState::ProvisionalApplied
                    | RedirectSnapshotLifecycleState::CompensatedRestored
                    | RedirectSnapshotLifecycleState::FinalizedActive,
                ) => false,
            };
            if !lifecycle_admitted {
                return Err(
                    RedirectDeclarationError::InvalidPriorSnapshotLifecycleForOperation {
                        operation,
                        lifecycle_state: actual_lifecycle,
                    },
                );
            }
            let Some(expected_form) = expected_prior_form else {
                return Err(
                    RedirectDeclarationError::MissingPriorSnapshotForTransition { operation },
                );
            };
            let scope_aligned_form = RedirectBackupSnapshotForm {
                member: scope_target.member,
                scoped_binding: scope_target.scoped_binding,
                backup_policy: scope_target.backup_policy,
                principal_form: scope_target.principal_form,
                config_root_form: scope_target.applied_config_root_form,
                lifecycle_state: expected_form.lifecycle_state,
            };
            if expected_form != scope_aligned_form {
                return Err(RedirectDeclarationError::BackupSnapshotFormMismatch {
                    expected_form: scope_aligned_form,
                    actual_form: snapshot.form(),
                });
            }
            snapshot.verify_receipt(expected_form).map(Some)
        }
    }
}

impl Debug for RedirectValidatedInputView<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedirectValidatedInputView")
            .field("authorizing_principal", &self.authorizing_principal)
            .field("directory_root", &self.directory_root)
            .field(
                "presence_nonce_byte_length",
                &self.presence_nonce_bytes.map(<[u8]>::len),
            )
            .field("prior_snapshot", &self.prior_snapshot)
            .finish()
    }
}

impl RedirectInput {
    /// Derives all three [`RedirectInputSlotForms`] by shared reference without consuming `self.consent`.
    pub fn input_slot_forms(&self) -> RedirectInputSlotFormsReturn {
        let consent_nonce = self.consent.slot_form()?;
        Ok(RedirectInputSlotForms {
            scope_target: self.scope_form,
            consent_nonce,
            prior_snapshot: self
                .prior_snapshot
                .as_ref()
                .map(RedirectBackupSnapshot::form),
        })
    }

    /// Validates every slot form, operation precondition, loopback port, and inner product receipt by shared reference without consuming `self.consent`.
    pub fn decode_receipt(
        &self,
        params: RedirectInputReceiptParams,
    ) -> RedirectInputReceiptReturn<'_> {
        let actual_consent_form = self.consent.slot_form()?;
        if self.scope_form != params.expected_slot_forms.scope_target {
            return Err(RedirectDeclarationError::ScopeFormMismatch {
                expected_form: params.expected_slot_forms.scope_target,
                actual_form: self.scope_form,
            });
        }
        let _ = params
            .expected_slot_forms
            .consent_nonce
            .validate_for_operation(params.operation)?;
        let _ = actual_consent_form.validate_for_operation(params.operation)?;
        if self.loopback_port != params.expected_loopback_port {
            return Err(RedirectDeclarationError::LoopbackPortMismatch {
                expected_port: params.expected_loopback_port,
                actual_port: self.loopback_port,
            });
        }
        let authorizing_principal = self
            .authorizing_principal
            .decode_receipt(PrincipalIdReceiptParams {
                accepted_form: self.scope_form.principal_form,
            })
            .map_err(RedirectDeclarationError::DeploymentIdentity)?;
        let directory_root = self
            .scoped_binding
            .verify_receipt(self.scope_form.scoped_binding)?;
        let presence_nonce_bytes = self
            .consent
            .inspect_for_receipt(params.expected_slot_forms.consent_nonce)?;
        let prior_snapshot = validate_prior_snapshot_for_operation(
            params.operation,
            params.expected_slot_forms.scope_target,
            params.expected_slot_forms.prior_snapshot,
            self.prior_snapshot.as_ref(),
        )?;
        Ok(RedirectValidatedInputView {
            authorizing_principal,
            directory_root,
            presence_nonce_bytes,
            prior_snapshot,
        })
    }

    /// Computes a deterministic domain-separated `KMAC256` [`InputFingerprint`] without exposing raw nonce bytes or consuming `self.consent`.
    pub fn compute_input_fingerprint(
        &self,
        params: RedirectInputFingerprintParams<'_>,
    ) -> RedirectInputFingerprintReturn {
        let presence_digest = match &self.consent {
            RedirectConsentInput::SagaGoverned => None,
            RedirectConsentInput::PresenceConfirmed { presence_nonce } => {
                let digest = presence_nonce
                    .keyed_digest(KeyedDigestParams {
                        digest_key: params.digest_key,
                        customization: REDIRECT_PRESENCE_NONCE_DIGEST_CUSTOMIZATION,
                        context: params.context,
                    })
                    .map_err(RedirectDeclarationError::SingleUseWrapper)?;
                Some(digest)
            }
        };
        let consent_slot_form = self.consent.slot_form()?;
        let principal_view = self
            .authorizing_principal
            .decode_receipt(PrincipalIdReceiptParams {
                accepted_form: self.scope_form.principal_form,
            })
            .map_err(RedirectDeclarationError::DeploymentIdentity)?;
        let directory_root = self
            .scoped_binding
            .verify_receipt(self.scope_form.scoped_binding)?;
        let prior_snapshot_view = match &self.prior_snapshot {
            None => None,
            Some(snapshot) => Some(snapshot.verify_receipt(snapshot.form())?),
        };

        let context_len_u32 = u32::try_from(params.context.len())
            .map_err(|_| RedirectDeclarationError::TranscriptLengthOverflow)?;
        let capacity = checked_transcript_addition(512_usize, params.context.len())?;
        let mut transcript = Vec::with_capacity(capacity);
        transcript.push(TRANSCRIPT_FORMAT_VERSION);
        push_scope_form(&mut transcript, self.scope_form);
        transcript.extend_from_slice(&self.loopback_port.get().to_le_bytes());
        push_principal_view(&mut transcript, principal_view);
        push_optional_merkle_root(&mut transcript, directory_root);
        match consent_slot_form {
            RedirectConsentSlotForm::SagaGoverned => transcript.push(0_u8),
            RedirectConsentSlotForm::PresenceConfirmed { nonce_length } => {
                transcript.push(1_u8);
                let nonce_len_u32 = u32::try_from(nonce_length.get())
                    .map_err(|_| RedirectDeclarationError::TranscriptLengthOverflow)?;
                transcript.extend_from_slice(&nonce_len_u32.to_le_bytes());
            }
        }
        match &prior_snapshot_view {
            None => transcript.push(0_u8),
            Some(view) => {
                transcript.push(1_u8);
                push_snapshot_view(&mut transcript, view);
            }
        }
        transcript.extend_from_slice(&context_len_u32.to_le_bytes());
        transcript.extend_from_slice(params.context);

        InputFingerprint::from_components(CompositeInputFingerprintParams {
            digest_key: params.digest_key,
            customization: REDIRECT_INPUT_FINGERPRINT_CUSTOMIZATION,
            public_input_bytes: &transcript,
            secret_digests: presence_digest.as_slice(),
        })
        .map_err(RedirectDeclarationError::IdempotencyPrimitive)
    }

    /// Consumes `self` and moves out any unconsumed [`SingleUseWrapper`] for pre-effect recovery.
    #[must_use]
    pub fn into_unconsumed_single_use(self) -> Option<SingleUseWrapper> {
        self.consent.into_unconsumed_single_use()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for RedirectInput {
    fn eq(&self, other: &Self) -> bool {
        self.scope_form == other.scope_form
            && self.authorizing_principal == other.authorizing_principal
            && self.scoped_binding == other.scoped_binding
            && self.loopback_port == other.loopback_port
            && self.consent == other.consent
            && self.prior_snapshot == other.prior_snapshot
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for RedirectInput {}

impl RedirectInvocationEnvelope {
    /// Consumes `self` and moves out any unconsumed [`SingleUseWrapper`] from `Fresh` envelopes.
    #[must_use]
    pub fn into_unconsumed_single_use(self) -> Option<SingleUseWrapper> {
        match self {
            Self::Fresh(input) => input.into_unconsumed_single_use(),
            Self::ResumeByKey => None,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for RedirectInvocationEnvelope {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Fresh(left), Self::Fresh(right)) => left == right,
            (Self::ResumeByKey, Self::ResumeByKey) => true,
            (Self::Fresh(_), Self::ResumeByKey) | (Self::ResumeByKey, Self::Fresh(_)) => false,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for RedirectInvocationEnvelope {}

impl RedirectExecutionPayload {
    /// Verifies that `self.idempotency_key.execution_scope_kind()` is admitted for `operation`.
    pub fn validate_scope_for_operation(
        &self,
        operation: RedirectOperationKind,
    ) -> RedirectExecutionScopeCheckReturn {
        let scope_kind = self.idempotency_key.execution_scope_kind();
        if operation.admits_execution_scope(scope_kind) {
            Ok(scope_kind)
        } else {
            Err(
                RedirectDeclarationError::ExecutionScopeDisallowedForOperation {
                    operation,
                    scope_kind,
                },
            )
        }
    }

    /// Consumes `self` and moves out any unconsumed [`SingleUseWrapper`] for pre-effect recovery.
    #[must_use]
    pub fn into_unconsumed_single_use(self) -> Option<SingleUseWrapper> {
        self.envelope.into_unconsumed_single_use()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for RedirectExecutionPayload {
    fn eq(&self, other: &Self) -> bool {
        self.idempotency_key == other.idempotency_key && self.envelope == other.envelope
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for RedirectExecutionPayload {}

impl RedirectOutput {
    /// Validates `operation`, `active_scope_form`, and `backup_snapshot` against `expected_forms`.
    pub fn verify_receipt(
        &self,
        expected_forms: &RedirectOutputSlotForms,
    ) -> RedirectOutputReceiptReturn {
        if self.operation != expected_forms.operation {
            return Err(RedirectDeclarationError::OutputOperationMismatch {
                expected_operation: expected_forms.operation,
                actual_operation: self.operation,
            });
        }
        if self.active_scope_form != expected_forms.active_scope_form {
            return Err(RedirectDeclarationError::ScopeFormMismatch {
                expected_form: expected_forms.active_scope_form,
                actual_form: self.active_scope_form,
            });
        }
        let backup_snapshot = self
            .backup_snapshot
            .verify_receipt(expected_forms.backup_snapshot_form)?;
        Ok(RedirectValidatedOutputView {
            operation: self.operation,
            active_scope_form: self.active_scope_form,
            backup_snapshot,
        })
    }
}
