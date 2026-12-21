//! Deterministic `V1` [`RedirectSettledOutput`] durable outcome-slot encoder, receipt-view decomposition, and [`IdempotencyOutcomeRecord`] assembler for [`super`].

use boundary_wrappers::idempotency_primitives::{
    OutputSlotCustodyMode, SettledOutputSlot, SettledOutputSlotConstructorParams,
    SettledOutputSlotReturn, SettlementOutcomeEnvelope, SettlementOutcomeEnvelopeConstructorParams,
    SettlementOutcomePayload, SettlementOutcomeRecordVersion,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyOutcomeRecordReturn, IdempotencyStoreDeclarationError, MultiUseOutputCustodyMode,
    OutcomeOutputSlotDeclaration, ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams,
};
use protocol_products::deployment_identity::PrincipalIdView;
use protocol_products::merkle_commitment::{CommitmentSchemeId, PlaintextRootDisclosureMode};

use crate::declaration::{
    RedirectBackupBaselineState, RedirectBackupSnapshotReceiptView, RedirectDeclarationError,
    RedirectOutput, RedirectPresentRootForm, RedirectScopedBindingForm,
};

use super::interface_identifiers::{
    MAX_REDIRECT_SETTLED_SLOT_BYTES, REDIRECT_OUTCOME_OUTPUT_SLOT_INDEX, RedirectOutcomeSlotVersion,
};
use super::interface_settled::{
    RedirectSettledOutcomeRecordParams, RedirectSettledOutput, ValidatedRedirectBaselineParts,
    ValidatedRedirectBindingParts, ValidatedRedirectSettledOutputParams,
};

fn push_present_root_triple(buf: &mut Vec<u8>, form: RedirectPresentRootForm) {
    match form {
        RedirectPresentRootForm::PlaintextPublicCtMerkle512 { codec_kind } => {
            buf.push(PlaintextRootDisclosureMode::Public.wire_code());
            buf.push(CommitmentSchemeId::CtMerkle512_4kV1.wire_code());
            buf.push(codec_kind.wire_code());
        }
        RedirectPresentRootForm::PlaintextKeyed {
            scheme_id,
            codec_kind,
        } => {
            buf.push(PlaintextRootDisclosureMode::Keyed.wire_code());
            buf.push(scheme_id.wire_code());
            buf.push(codec_kind.wire_code());
        }
    }
}

pub(super) fn validated_settled_params_from_view(
    output: RedirectOutput,
    view: &RedirectBackupSnapshotReceiptView,
) -> Result<ValidatedRedirectSettledOutputParams, RedirectDeclarationError> {
    let binding_parts = match (view.form.scoped_binding, view.directory_root) {
        (RedirectScopedBindingForm::User, _) => ValidatedRedirectBindingParts::User,
        (RedirectScopedBindingForm::Project { .. }, Some(directory_root)) => {
            ValidatedRedirectBindingParts::Project { directory_root }
        }
        (RedirectScopedBindingForm::Workspace { .. }, Some(directory_root)) => {
            ValidatedRedirectBindingParts::Workspace { directory_root }
        }
        (RedirectScopedBindingForm::ProxyUser, _) => ValidatedRedirectBindingParts::ProxyUser,
        (RedirectScopedBindingForm::ProxyDirectory { .. }, Some(directory_root)) => {
            ValidatedRedirectBindingParts::ProxyDirectory { directory_root }
        }
        (RedirectScopedBindingForm::CustomRegistryUser, _) => {
            ValidatedRedirectBindingParts::CustomRegistryUser
        }
        (RedirectScopedBindingForm::CustomRegistryDirectory { .. }, Some(directory_root)) => {
            ValidatedRedirectBindingParts::CustomRegistryDirectory { directory_root }
        }
        (
            RedirectScopedBindingForm::Project { .. }
            | RedirectScopedBindingForm::Workspace { .. }
            | RedirectScopedBindingForm::ProxyDirectory { .. }
            | RedirectScopedBindingForm::CustomRegistryDirectory { .. },
            None,
        ) => {
            return Err(RedirectDeclarationError::BackupSnapshotFormMismatch {
                expected_form: view.form,
                actual_form: output.backup_snapshot.form(),
            });
        }
    };
    let baseline_parts = match (
        view.prior_baseline_state,
        view.prior_config_root,
        view.preserved_passthrough_count,
    ) {
        (RedirectBackupBaselineState::PriorAbsent, _, _) => {
            ValidatedRedirectBaselineParts::PriorAbsent
        }
        (
            RedirectBackupBaselineState::PriorPresent,
            Some(prior_root),
            Some(preserved_passthrough_count),
        ) => ValidatedRedirectBaselineParts::PriorPresent {
            prior_root,
            preserved_passthrough_count,
        },
        (RedirectBackupBaselineState::PriorPresent, None, _)
        | (RedirectBackupBaselineState::PriorPresent, Some(_), None) => {
            return Err(RedirectDeclarationError::BackupSnapshotFormMismatch {
                expected_form: view.form,
                actual_form: output.backup_snapshot.form(),
            });
        }
    };
    Ok(ValidatedRedirectSettledOutputParams {
        output,
        principal_view: view.authorizing_principal,
        binding_parts,
        baseline_parts,
        applied_config_root: view.applied_config_root,
    })
}

impl RedirectSettledOutput {
    /// Constructs a canonical `V1` [`RedirectSettledOutput`] infallibly from receipt-validated state with zero runtime checks.
    #[must_use]
    pub fn from_validated_output(params: ValidatedRedirectSettledOutputParams) -> Self {
        let slot_version = RedirectOutcomeSlotVersion::V1;
        let scope_form = params.output.active_scope_form;
        let snapshot = &params.output.backup_snapshot;
        let originating_key = snapshot.originating_key();
        let mut slot_bytes = Vec::with_capacity(MAX_REDIRECT_SETTLED_SLOT_BYTES);

        slot_bytes.push(slot_version.tag());
        slot_bytes.push(params.output.operation.tag());
        slot_bytes.push(scope_form.member.tag());
        slot_bytes.push(scope_form.scoped_binding.scope().tag());
        slot_bytes.push(scope_form.scoped_binding.target_binding_kind().tag());
        if let Some(dir_form) = scope_form.scoped_binding.directory_root_form() {
            push_present_root_triple(&mut slot_bytes, dir_form);
        }
        slot_bytes.push(scope_form.backup_policy.tag());
        slot_bytes.push(scope_form.principal_form.wire_code());
        push_present_root_triple(&mut slot_bytes, scope_form.applied_config_root_form);
        slot_bytes.push(snapshot.form().lifecycle_state.tag());

        slot_bytes.push(originating_key.scope_kind().tag());
        slot_bytes.extend_from_slice(originating_key.correlation_id());
        slot_bytes.extend_from_slice(originating_key.stage_identity_digest());
        slot_bytes.extend_from_slice(&originating_key.issued_at_unix_millis().to_le_bytes());

        match params.principal_view {
            PrincipalIdView::EvmBytes20(evm) => slot_bytes.extend_from_slice(&evm.bytes),
            PrincipalIdView::ProtocolBytes64(proto) => slot_bytes.extend_from_slice(&proto.bytes),
        }

        match params.binding_parts {
            ValidatedRedirectBindingParts::User
            | ValidatedRedirectBindingParts::ProxyUser
            | ValidatedRedirectBindingParts::CustomRegistryUser => {}
            ValidatedRedirectBindingParts::Project { directory_root }
            | ValidatedRedirectBindingParts::Workspace { directory_root }
            | ValidatedRedirectBindingParts::ProxyDirectory { directory_root }
            | ValidatedRedirectBindingParts::CustomRegistryDirectory { directory_root } => {
                slot_bytes.extend_from_slice(directory_root.as_bytes());
            }
        }

        slot_bytes.extend_from_slice(&snapshot.loopback_port().get().to_le_bytes());

        match params.baseline_parts {
            ValidatedRedirectBaselineParts::PriorAbsent => {
                slot_bytes.push(RedirectBackupBaselineState::PriorAbsent.tag());
            }
            ValidatedRedirectBaselineParts::PriorPresent {
                prior_root,
                preserved_passthrough_count,
            } => {
                slot_bytes.push(RedirectBackupBaselineState::PriorPresent.tag());
                slot_bytes.extend_from_slice(prior_root.as_bytes());
                slot_bytes.extend_from_slice(&preserved_passthrough_count.get().to_le_bytes());
            }
        }

        slot_bytes.extend_from_slice(params.applied_config_root.as_bytes());

        Self {
            slot_version,
            output: params.output,
            slot_bytes,
        }
    }

    /// Returns the additive-versioned [`RedirectOutcomeSlotVersion`] framing this slot.
    #[must_use]
    pub const fn slot_version(&self) -> RedirectOutcomeSlotVersion {
        self.slot_version
    }

    /// Borrows the receipt-verified [`RedirectOutput`] carried by this settled slot.
    #[must_use]
    pub const fn output(&self) -> &RedirectOutput {
        &self.output
    }

    /// Borrows the canonical deterministic slot byte slice (`203..=380` bytes on `V1`).
    #[must_use]
    pub fn slot_bytes(&self) -> &[u8] {
        &self.slot_bytes
    }

    /// Consumes `self` and returns the owned [`RedirectOutput`].
    #[must_use]
    pub fn into_output(self) -> RedirectOutput {
        self.output
    }

    /// Wraps the canonical slot bytes in a [`SettledOutputSlot`] at [`REDIRECT_OUTCOME_OUTPUT_SLOT_INDEX`] under [`OutputSlotCustodyMode::PublicMultiUse`].
    pub fn to_settled_output_slot(&self) -> SettledOutputSlotReturn {
        SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
            slot_index: REDIRECT_OUTCOME_OUTPUT_SLOT_INDEX,
            custody_mode: OutputSlotCustodyMode::PublicMultiUse,
            encoded_bytes: self.slot_bytes.clone(),
        })
    }

    /// Assembles a durable `V1` `OutputProducts` [`IdempotencyOutcomeRecord`] conforming to `self.slot_version().expected_outcome_record_form()`.
    pub fn to_outcome_record(
        &self,
        params: RedirectSettledOutcomeRecordParams,
    ) -> IdempotencyOutcomeRecordReturn {
        let slot = self
            .to_settled_output_slot()
            .map_err(IdempotencyStoreDeclarationError::IdempotencyPrimitive)?;
        let record_version = match self.slot_version {
            RedirectOutcomeSlotVersion::V1 => SettlementOutcomeRecordVersion::V1,
        };
        let envelope =
            SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
                record_version,
                fencing_token: params.fencing_token,
                settled_at_unix_millis: params.settled_at_unix_millis,
                payload: SettlementOutcomePayload::OutputProducts { slots: vec![slot] },
            })
            .map_err(IdempotencyStoreDeclarationError::IdempotencyPrimitive)?;
        let slot_decl =
            OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
                slot_index: REDIRECT_OUTCOME_OUTPUT_SLOT_INDEX,
                slot_kind: ValidOutcomeOutputSlotKind::MultiUse(
                    MultiUseOutputCustodyMode::PublicCanonical,
                ),
            });
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: params.namespace,
            stage_key: params.stage_key,
            input_fingerprint: params.input_fingerprint,
            deduplication_identity: params.deduplication_identity,
            envelope,
            output_slot_declarations: vec![slot_decl],
        })
    }
}
