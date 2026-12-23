//! Post-fold construction validation, secret-free `Debug`, `Display`/`Error::source` for [`super::IpcOperatorEscalationAdapterSetupError`], accessors, and bounded pending-alert cache operations for [`super::IpcOperatorEscalationAdapter`] (`XA-03`, `XA-04`, `RO-05`).

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;
use std::sync::{Mutex, PoisonError};

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, InputFingerprint, SettlementOutcomeRecordVersion, StageIdempotencyKey,
};
use boundary_wrappers::secret_wrapper::MAX_DIGEST_KEY_BYTE_LENGTH;
use clock_port::declaration::ClockRequestForm;
use idempotency_store_port::acceptance::{
    IdempotencyStoreAcceptanceDeps, IdempotencyStoreAcceptanceParams,
    IdempotencyStoreAcceptancePayload, IdempotencyStoreOperationSlotForms,
    accept_idempotency_store_forms,
};
use operator_escalation_port::declaration::{
    MAX_PRODUCT_DIGEST_CONTEXT_BYTES, OperatorEscalationAlertFormDescriptor,
    OperatorEscalationIdentifier, OperatorEscalationMemberDeclaration,
};

use crate::declaration::IpcOperatorEscalationDeclaration;

use super::interface::{
    CachedPendingAlert, IpcOperatorEscalationAdapter,
    IpcOperatorEscalationAdapterConstructorParams, IpcOperatorEscalationAdapterReturn,
    IpcOperatorEscalationAdapterSetupError, MAX_IN_FLIGHT_ALERT_CACHE_ENTRIES, PendingAlertCache,
};

impl fmt::Display for IpcOperatorEscalationAdapterSetupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OverrideMemberIdentifierMismatch { actual_identifier } => write!(
                f,
                "adapter_setup member={} override_member_identifier_mismatch actual={}",
                OperatorEscalationIdentifier::Ipc.name(),
                actual_identifier.name(),
            ),
            Self::OverrideInnerDependenciesMismatch => write!(
                f,
                "adapter_setup member={} override_inner_dependencies_mismatch",
                OperatorEscalationIdentifier::Ipc.name(),
            ),
            Self::OverrideAcceptedFormsWidened => write!(
                f,
                "adapter_setup member={} override_accepted_forms_widened",
                OperatorEscalationIdentifier::Ipc.name(),
            ),
            Self::AllZeroDigestSecretMaterial => write!(
                f,
                "adapter_setup member={} all_zero_digest_secret_material",
                OperatorEscalationIdentifier::Ipc.name(),
            ),
            Self::EmptyDigestKey => write!(
                f,
                "adapter_setup member={} empty_digest_key",
                OperatorEscalationIdentifier::Ipc.name(),
            ),
            Self::DigestKeyExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "adapter_setup member={} digest_key_exceeds_maximum actual_bytes={actual_bytes} max_bytes={max_bytes}",
                OperatorEscalationIdentifier::Ipc.name(),
            ),
            Self::TranscriptContextExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "adapter_setup member={} transcript_context_exceeds_maximum actual_bytes={actual_bytes} max_bytes={max_bytes}",
                OperatorEscalationIdentifier::Ipc.name(),
            ),
            Self::MissingIdempotencyStoreMember {
                expected_identifier,
            } => write!(
                f,
                "adapter_setup member={} missing_idempotency_store_member expected={}",
                OperatorEscalationIdentifier::Ipc.name(),
                expected_identifier.name(),
            ),
            Self::IncompatibleIdempotencyStoreDeclaration { refusal } => write!(
                f,
                "adapter_setup member={} incompatible_idempotency_store_declaration refusal={refusal}",
                OperatorEscalationIdentifier::Ipc.name(),
            ),
            Self::MissingClockMember {
                expected_identifier,
            } => write!(
                f,
                "adapter_setup member={} missing_clock_member expected={}",
                OperatorEscalationIdentifier::Ipc.name(),
                expected_identifier.name(),
            ),
            Self::IncompatibleClockDeclaration {
                required_scope,
                granted_scope,
            } => write!(
                f,
                "adapter_setup member={} incompatible_clock_declaration required_scope={} granted_scope={}",
                OperatorEscalationIdentifier::Ipc.name(),
                required_scope.name(),
                granted_scope.name(),
            ),
        }
    }
}

impl Error for IpcOperatorEscalationAdapterSetupError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::IncompatibleIdempotencyStoreDeclaration { refusal } => Some(refusal.as_ref()),
            Self::OverrideMemberIdentifierMismatch { .. }
            | Self::OverrideInnerDependenciesMismatch
            | Self::OverrideAcceptedFormsWidened
            | Self::AllZeroDigestSecretMaterial
            | Self::EmptyDigestKey
            | Self::DigestKeyExceedsMaximum { .. }
            | Self::TranscriptContextExceedsMaximum { .. }
            | Self::MissingIdempotencyStoreMember { .. }
            | Self::MissingClockMember { .. }
            | Self::IncompatibleClockDeclaration { .. } => None,
        }
    }
}

impl fmt::Debug for IpcOperatorEscalationAdapterConstructorParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let settings = self.declaration.settings();
        f.debug_struct("IpcOperatorEscalationAdapterConstructorParams")
            .field("member_identifier", &OperatorEscalationIdentifier::Ipc)
            .field(
                "effective_member_declaration",
                self.member_declaration_override
                    .as_ref()
                    .unwrap_or_else(|| self.declaration.member_declaration()),
            )
            .field(
                "idempotency_store_selection",
                self.declaration.idempotency_store_selection(),
            )
            .field("clock_selection", self.declaration.clock_selection())
            .field("sink_transport", &settings.sink_endpoint().transport())
            .field("max_alert_frame_bytes", &settings.max_alert_frame_bytes())
            .field(
                "max_receipt_frame_bytes",
                &settings.max_receipt_frame_bytes(),
            )
            .field("call_deadline_millis", &settings.call_deadline_millis())
            .field("digest_witness", &self.digest_witness)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for IpcOperatorEscalationAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let settings = self.declaration.settings();
        f.debug_struct("IpcOperatorEscalationAdapter")
            .field("member_identifier", &OperatorEscalationIdentifier::Ipc)
            .field(
                "effective_member_declaration",
                &self.effective_member_declaration,
            )
            .field(
                "idempotency_store_selection",
                self.declaration.idempotency_store_selection(),
            )
            .field("clock_selection", self.declaration.clock_selection())
            .field("sink_transport", &settings.sink_endpoint().transport())
            .field("max_alert_frame_bytes", &settings.max_alert_frame_bytes())
            .field(
                "max_receipt_frame_bytes",
                &settings.max_receipt_frame_bytes(),
            )
            .field("call_deadline_millis", &settings.call_deadline_millis())
            .field("digest_witness", &self.digest_witness)
            .finish_non_exhaustive()
    }
}

impl IpcOperatorEscalationAdapter {
    /// Validates optional monotonic least-authority member narrowing, keyed-digest witness bounds, and injected `idempotency-store-port/call` and `clock-port/call` compatibility before constructing [`IpcOperatorEscalationAdapter`].
    pub fn try_new(
        params: IpcOperatorEscalationAdapterConstructorParams,
    ) -> IpcOperatorEscalationAdapterReturn {
        let base_member_decl = params.declaration.member_declaration();
        let effective_member_declaration = match params.member_declaration_override {
            None => base_member_decl.clone(),
            Some(override_decl) => {
                if override_decl.identifier() != OperatorEscalationIdentifier::Ipc {
                    return Err(
                        IpcOperatorEscalationAdapterSetupError::OverrideMemberIdentifierMismatch {
                            actual_identifier: override_decl.identifier(),
                        },
                    );
                }
                if override_decl.declared_inner_dependencies()
                    != base_member_decl.declared_inner_dependencies()
                {
                    return Err(
                        IpcOperatorEscalationAdapterSetupError::OverrideInnerDependenciesMismatch,
                    );
                }
                if !override_decl
                    .accepted_incident_alert_forms()
                    .is_subset(base_member_decl.accepted_incident_alert_forms())
                {
                    return Err(
                        IpcOperatorEscalationAdapterSetupError::OverrideAcceptedFormsWidened,
                    );
                }
                override_decl
            }
        };

        let non_zero_acc = params
            .digest_witness
            .key_secret
            .expose_secret_bytes()
            .iter()
            .fold(0_u8, |acc, &byte| acc | byte);
        if non_zero_acc == 0_u8 {
            return Err(IpcOperatorEscalationAdapterSetupError::AllZeroDigestSecretMaterial);
        }
        if params.digest_witness.digest_key.is_empty() {
            return Err(IpcOperatorEscalationAdapterSetupError::EmptyDigestKey);
        }
        if params.digest_witness.digest_key.len() > MAX_DIGEST_KEY_BYTE_LENGTH {
            return Err(
                IpcOperatorEscalationAdapterSetupError::DigestKeyExceedsMaximum {
                    actual_bytes: params.digest_witness.digest_key.len(),
                    max_bytes: MAX_DIGEST_KEY_BYTE_LENGTH,
                },
            );
        }
        if params.digest_witness.transcript_context.len() > MAX_PRODUCT_DIGEST_CONTEXT_BYTES {
            return Err(
                IpcOperatorEscalationAdapterSetupError::TranscriptContextExceedsMaximum {
                    actual_bytes: params.digest_witness.transcript_context.len(),
                    max_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
                },
            );
        }

        let store_selection = params.declaration.idempotency_store_selection();
        let expected_store_id = store_selection.identifier();
        let Some(store_member) = params.idempotency_store.members.get(&expected_store_id) else {
            return Err(
                IpcOperatorEscalationAdapterSetupError::MissingIdempotencyStoreMember {
                    expected_identifier: expected_store_id,
                },
            );
        };
        if store_member.declaration.identifier() != expected_store_id {
            return Err(
                IpcOperatorEscalationAdapterSetupError::MissingIdempotencyStoreMember {
                    expected_identifier: expected_store_id,
                },
            );
        }
        let acceptance_params = IdempotencyStoreAcceptanceParams {
            declaration: store_member.declaration.clone(),
            plan_params: store_selection.plan_params().clone(),
        };
        let required_store_checks = [
            IdempotencyStoreOperationSlotForms::AcquireStageLease {
                scope_kind: IdempotencyScopeKind::StageExecution,
                fingerprint_slots: vec![store_selection.input_fingerprint_slot_form()],
                custody_slots: Vec::new(),
                deduplication_form: None,
                expected_outcome_form: store_selection.outcome_record_form().clone(),
                expected_issuance_scope: None,
                expected_artifact_commitment_scheme: None,
                expected_replay_keying_mode: None,
                required_minimum_settlement_tier: None,
            },
            IdempotencyStoreOperationSlotForms::ResumeStageByKey {
                scope_kind: IdempotencyScopeKind::StageExecution,
                custodied_input_slots: Vec::new(),
                expected_outcome_form: store_selection.outcome_record_form().clone(),
            },
            IdempotencyStoreOperationSlotForms::RenewStageLease {
                scope_kind: IdempotencyScopeKind::StageExecution,
            },
            IdempotencyStoreOperationSlotForms::SettleStageOutcome {
                scope_kind: IdempotencyScopeKind::StageExecution,
                record_version: SettlementOutcomeRecordVersion::V1,
                outcome_form: store_selection.outcome_record_form().clone(),
                observed_fact_kind: None,
            },
        ];
        for operation_slots in required_store_checks {
            let input_form = operation_slots.to_input_form();
            if let Err(refusal) = accept_idempotency_store_forms(
                &IdempotencyStoreAcceptanceDeps,
                acceptance_params.clone(),
                IdempotencyStoreAcceptancePayload {
                    input_form,
                    operation_slots,
                },
            ) {
                return Err(
                    IpcOperatorEscalationAdapterSetupError::IncompatibleIdempotencyStoreDeclaration {
                        refusal: Box::new(refusal),
                    },
                );
            }
        }

        let clock_selection = params.declaration.clock_selection();
        let expected_clock_id = clock_selection.identifier();
        let Some(clock_member) = params.clock.members.get(&expected_clock_id) else {
            return Err(IpcOperatorEscalationAdapterSetupError::MissingClockMember {
                expected_identifier: expected_clock_id,
            });
        };
        if clock_member.declaration.identifier() != expected_clock_id {
            return Err(IpcOperatorEscalationAdapterSetupError::MissingClockMember {
                expected_identifier: expected_clock_id,
            });
        }
        let required_scope = clock_selection.required_authority_scope();
        let granted_scope = clock_member.declaration.granted_authority_scope();
        if !granted_scope.permits_scope(required_scope)
            || !clock_member
                .declaration
                .accepts_request_form(ClockRequestForm::WallClockSample)
            || !clock_member
                .declaration
                .accepts_request_form(ClockRequestForm::MonotonicSample)
        {
            return Err(
                IpcOperatorEscalationAdapterSetupError::IncompatibleClockDeclaration {
                    required_scope,
                    granted_scope,
                },
            );
        }

        Ok(Self {
            declaration: params.declaration,
            effective_member_declaration,
            digest_witness: params.digest_witness,
            idempotency_store: params.idempotency_store,
            clock: params.clock,
            pending_alerts: Mutex::new(PendingAlertCache {
                next_order: 0_u64,
                entries: BTreeMap::new(),
            }),
        })
    }

    /// Borrows the admitted settings-bound [`IpcOperatorEscalationDeclaration`] without mutation or lock acquisition.
    #[must_use]
    pub const fn declaration(&self) -> &IpcOperatorEscalationDeclaration {
        &self.declaration
    }

    /// Borrows the effective [`OperatorEscalationMemberDeclaration`] (incorporating any validated monotonic narrowing override) without mutation or lock acquisition.
    #[must_use]
    pub const fn effective_member_declaration(&self) -> &OperatorEscalationMemberDeclaration {
        &self.effective_member_declaration
    }

    pub(super) fn cache_pending_alert(
        &self,
        store_stage_key: StageIdempotencyKey,
        alert_form: OperatorEscalationAlertFormDescriptor,
        alert_fingerprint: InputFingerprint,
        wire_alert_bytes: Vec<u8>,
    ) {
        let mut cache = self
            .pending_alerts
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if !cache.entries.contains_key(&store_stage_key)
            && cache.entries.len() >= MAX_IN_FLIGHT_ALERT_CACHE_ENTRIES
            && let Some((&oldest_key, _)) = cache
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.insertion_order)
        {
            let _ = cache.entries.remove(&oldest_key);
        }
        let insertion_order = cache.next_order;
        cache.next_order = cache.next_order.saturating_add(1_u64);
        let _ = cache.entries.insert(
            store_stage_key,
            CachedPendingAlert {
                insertion_order,
                alert_form,
                alert_fingerprint,
                wire_alert_bytes,
            },
        );
    }

    pub(super) fn get_pending_alert(
        &self,
        store_stage_key: StageIdempotencyKey,
    ) -> Option<(
        OperatorEscalationAlertFormDescriptor,
        InputFingerprint,
        Vec<u8>,
    )> {
        let cache = self
            .pending_alerts
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        cache.entries.get(&store_stage_key).map(|entry| {
            (
                entry.alert_form,
                entry.alert_fingerprint,
                entry.wire_alert_bytes.clone(),
            )
        })
    }

    pub(super) fn evict_pending_alert(&self, store_stage_key: StageIdempotencyKey) {
        let mut cache = self
            .pending_alerts
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let _ = cache.entries.remove(&store_stage_key);
    }
}
