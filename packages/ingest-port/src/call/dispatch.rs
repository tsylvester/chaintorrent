//! Primary `ingest-port` family call entrypoint [`call_ingest`] with pre-decode receipt gating, intact member error propagation, post-invoke `decode_receipt` verification, and `Send`-safe `tracing` telemetry.

use std::collections::{BTreeMap, BTreeSet};

use protocol_products::key_commitment::SignatureSchemeId;
use protocol_products::merkle_commitment::PlaintextRootDisclosureMode;

use crate::acceptance::{
    IngestAcceptanceDeps, IngestAcceptanceInputForms, IngestAcceptanceParams,
    IngestAcceptancePayload, IngestAcceptedComposition, IngestCompositionRefusal,
    IngestReceivedSlotForm, admit_ingest_composition,
};
use crate::declaration::{
    DecodeEscrowProvenanceParams, DecodeReleaseAttestationParams, DecodeUpstreamTarballParams,
    IngestAttestationSchemePolicy, IngestDeclarationError, IngestInputSlot, IngestOutputSlot,
    MAX_INGEST_RETRY_BACKOFF_MILLIS, MIN_INGEST_RETRY_BACKOFF_MILLIS,
};
use crate::error::{
    IngestBoundarySlot, IngestError, RecoverableIngestRefusalDetail,
    RecoverableRefusalIngestErrorParams,
};
use crate::port::{
    IngestCallFuture, IngestInputFormDescriptor, IngestOutput, IngestOutputFormDescriptor,
    IngestPortParams, IngestPortPayload, PortValidationIntoIngestErrorParams,
    ValidateIngestInvocationParams,
};

use super::deps::{
    CallTelemetryTimer, build_call_telemetry, emit_composition_refusal_event, emit_error_event,
    emit_success_event, emit_unselected_member_event,
};
use super::interface::{IngestCallDeps, IngestCallParams, IngestCallPayload};

pub(super) const fn to_received_slot_form(
    form: IngestInputFormDescriptor,
) -> IngestReceivedSlotForm {
    match form {
        IngestInputFormDescriptor::TarballFetch(descriptor) => {
            IngestReceivedSlotForm::TarballFetch(descriptor)
        }
        IngestInputFormDescriptor::AttestationQuery(descriptor) => {
            IngestReceivedSlotForm::AttestationQuery(descriptor)
        }
        IngestInputFormDescriptor::EscrowBinding(descriptor) => {
            IngestReceivedSlotForm::EscrowBinding(descriptor)
        }
    }
}

const fn expected_output_form_from_composition(
    accepted: &IngestAcceptedComposition,
) -> IngestOutputFormDescriptor {
    match accepted.active_output_slot {
        IngestOutputSlot::VerifiedUpstreamTarball => {
            IngestOutputFormDescriptor::VerifiedTarball(accepted.output_forms.verified_tarball)
        }
        IngestOutputSlot::ValidatedReleaseAttestation => {
            IngestOutputFormDescriptor::ValidatedAttestation(
                accepted.output_forms.validated_attestation,
            )
        }
        IngestOutputSlot::EscrowProvenanceRecord => {
            IngestOutputFormDescriptor::EscrowRecord(accepted.output_forms.escrow_record)
        }
    }
}

fn map_composition_refusal_to_detail(
    refusal: IngestCompositionRefusal,
) -> RecoverableIngestRefusalDetail {
    match refusal {
        IngestCompositionRefusal::DisallowedIdempotencyScope { scope_kind } => {
            RecoverableIngestRefusalDetail::DisallowedIdempotencyScope { scope_kind }
        }
        IngestCompositionRefusal::InvalidUpstreamTlsProfileForm { actual_form } => {
            RecoverableIngestRefusalDetail::DisallowedTlsProfile { actual_form }
        }
        IngestCompositionRefusal::UnsupportedAttestationSchemePolicy { requested_policy } => {
            let scheme_id = match requested_policy {
                IngestAttestationSchemePolicy::EcdsaP256Only => SignatureSchemeId::EcdsaP256,
                IngestAttestationSchemePolicy::EcdsaP256OrP384 => SignatureSchemeId::EcdsaP384,
            };
            RecoverableIngestRefusalDetail::DisallowedAttestationScheme {
                policy: requested_policy,
                scheme_id,
            }
        }
        IngestCompositionRefusal::DisallowedAttestationSignatureScheme {
            scheme_policy,
            disallowed_scheme,
        } => RecoverableIngestRefusalDetail::DisallowedAttestationScheme {
            policy: scheme_policy,
            scheme_id: disallowed_scheme,
        },
        IngestCompositionRefusal::TarballCeilingOutsideDeclaration {
            requested_ceiling,
            min_declared,
            max_declared,
        } => RecoverableIngestRefusalDetail::DeclarationOrProductValidation {
            error: IngestDeclarationError::TarballCeilingOutOfBounds {
                attempted_bytes: requested_ceiling.max_bytes(),
                min_bytes: min_declared.max_bytes(),
                max_bytes: max_declared.max_bytes(),
            },
        },
        IngestCompositionRefusal::DeadlineOutsideDeclaration {
            requested_deadline_millis,
            min_declared_millis,
            max_declared_millis,
        } => RecoverableIngestRefusalDetail::DeclarationOrProductValidation {
            error: IngestDeclarationError::DeadlineOutOfBounds {
                attempted_millis: requested_deadline_millis,
                min_millis: min_declared_millis,
                max_millis: max_declared_millis,
            },
        },
        IngestCompositionRefusal::RetryBudgetOutsideDeclaration {
            requested_attempts,
            max_declared_attempts,
            base_backoff_millis,
            deadline_millis,
        } => {
            let error = if requested_attempts == 0 || requested_attempts > max_declared_attempts {
                IngestDeclarationError::RetryAttemptsOutOfBounds {
                    attempted_count: requested_attempts,
                    max_count: max_declared_attempts,
                }
            } else {
                IngestDeclarationError::RetryBackoffOutOfBounds {
                    attempted_millis: base_backoff_millis,
                    min_millis: MIN_INGEST_RETRY_BACKOFF_MILLIS,
                    max_millis: MAX_INGEST_RETRY_BACKOFF_MILLIS,
                    deadline_millis,
                }
            };
            RecoverableIngestRefusalDetail::DeclarationOrProductValidation { error }
        }
        IngestCompositionRefusal::NonCtMerkle512PlaintextScheme {
            slot: None,
            actual_scheme,
        } => RecoverableIngestRefusalDetail::DeclarationOrProductValidation {
            error: IngestDeclarationError::PublicPlaintextRequiresCtMerkle512 { actual_scheme },
        },
        IngestCompositionRefusal::NonCtMerkle512PlaintextScheme {
            slot: Some(slot), ..
        } => RecoverableIngestRefusalDetail::ReceiptFormRefusal {
            slot: IngestBoundarySlot::Input(slot),
        },
        IngestCompositionRefusal::NonPublicPlaintextDisclosureMode { .. } => {
            RecoverableIngestRefusalDetail::DeclarationOrProductValidation {
                error: IngestDeclarationError::FormDescriptorMismatch,
            }
        }
        IngestCompositionRefusal::MemberAndNamespaceAlignment {
            requested_source,
            requested_namespace,
            ..
        } => RecoverableIngestRefusalDetail::DeclarationOrProductValidation {
            error: IngestDeclarationError::SourceNamespaceMismatch {
                source_id: requested_source,
                namespace: requested_namespace,
            },
        },
        IngestCompositionRefusal::MissingDeclaredSingleUseSlot { .. }
        | IngestCompositionRefusal::MissingRequiredCrossSlotRelation { .. }
        | IngestCompositionRefusal::MissingRequiredInnerSelection { .. }
        | IngestCompositionRefusal::InvalidOutputInheritance { .. } => {
            RecoverableIngestRefusalDetail::DeclarationOrProductValidation {
                error: IngestDeclarationError::IncompleteMemberDeclaration,
            }
        }
        IngestCompositionRefusal::SingleUseCustodyForbidden {
            slot,
            forbidden_form,
        } => RecoverableIngestRefusalDetail::DeclarationOrProductValidation {
            error: IngestDeclarationError::LeastAuthorityForbidsSingleUseSlot {
                slot,
                forbidden_form,
            },
        },
        IngestCompositionRefusal::SecretMaterialForbidden { slot, .. }
        | IngestCompositionRefusal::UnexpectedOutputFormOnInputSlot { slot }
        | IngestCompositionRefusal::CrossSlotSchemePolicyMismatch { slot, .. }
        | IngestCompositionRefusal::CrossSlotDescriptorFieldMismatch { slot } => {
            RecoverableIngestRefusalDetail::ReceiptFormRefusal {
                slot: IngestBoundarySlot::Input(slot),
            }
        }
        IngestCompositionRefusal::OperationSlotMismatch { received_slot, .. } => {
            RecoverableIngestRefusalDetail::ReceiptFormRefusal {
                slot: IngestBoundarySlot::Input(received_slot),
            }
        }
        IngestCompositionRefusal::InputSlotTarballCeilingMismatch { .. }
        | IngestCompositionRefusal::InputSlotCallBudgetMismatch { .. } => {
            RecoverableIngestRefusalDetail::ReceiptFormRefusal {
                slot: IngestBoundarySlot::Input(IngestInputSlot::TarballFetchRequest),
            }
        }
    }
}

fn verify_and_decode_output(
    output: &IngestOutput,
    port_params: IngestPortParams,
    accepted_output_form: IngestOutputFormDescriptor,
    params: IngestCallParams,
    stage_idempotency_key: boundary_wrappers::idempotency_primitives::StageIdempotencyKey,
) -> Result<(), IngestError> {
    let verified_form = output.verify_for_port_params(port_params).map_err(|err| {
        err.into_ingest_error(PortValidationIntoIngestErrorParams {
            source_id: params.identifier,
            operation_kind: params.plan_params.operation_kind,
            stage_idempotency_key: Some(stage_idempotency_key),
            unconsumed_single_use_inputs: BTreeMap::new(),
        })
    })?;
    if verified_form != accepted_output_form {
        return Err(IngestError::from_recoverable_refusal(
            RecoverableRefusalIngestErrorParams {
                source_id: params.identifier,
                operation_kind: params.plan_params.operation_kind,
                stage_idempotency_key: Some(stage_idempotency_key),
                detail: RecoverableIngestRefusalDetail::ReceiptFormRefusal {
                    slot: IngestBoundarySlot::Output(output.output_slot()),
                },
                unconsumed_single_use_inputs: BTreeMap::new(),
            },
        ));
    }

    let decode_res: Result<(), IngestDeclarationError> = match (output, accepted_output_form) {
        (
            IngestOutput::VerifiedUpstreamTarball(product),
            IngestOutputFormDescriptor::VerifiedTarball(accepted_form),
        ) => product
            .decode_receipt(DecodeUpstreamTarballParams { accepted_form })
            .map(|_| ()),
        (
            IngestOutput::ValidatedReleaseAttestation(product),
            IngestOutputFormDescriptor::ValidatedAttestation(accepted_form),
        ) => product
            .decode_receipt(DecodeReleaseAttestationParams { accepted_form })
            .map(|_| ()),
        (
            IngestOutput::EscrowProvenanceRecord(product),
            IngestOutputFormDescriptor::EscrowRecord(accepted_form),
        ) => product
            .decode_receipt(DecodeEscrowProvenanceParams { accepted_form })
            .map(|_| ()),
        (
            IngestOutput::VerifiedUpstreamTarball(_),
            IngestOutputFormDescriptor::ValidatedAttestation(_)
            | IngestOutputFormDescriptor::EscrowRecord(_),
        )
        | (
            IngestOutput::ValidatedReleaseAttestation(_),
            IngestOutputFormDescriptor::VerifiedTarball(_)
            | IngestOutputFormDescriptor::EscrowRecord(_),
        )
        | (
            IngestOutput::EscrowProvenanceRecord(_),
            IngestOutputFormDescriptor::VerifiedTarball(_)
            | IngestOutputFormDescriptor::ValidatedAttestation(_),
        ) => {
            return Err(IngestError::from_recoverable_refusal(
                RecoverableRefusalIngestErrorParams {
                    source_id: params.identifier,
                    operation_kind: params.plan_params.operation_kind,
                    stage_idempotency_key: Some(stage_idempotency_key),
                    detail: RecoverableIngestRefusalDetail::ReceiptFormRefusal {
                        slot: IngestBoundarySlot::Output(output.output_slot()),
                    },
                    unconsumed_single_use_inputs: BTreeMap::new(),
                },
            ));
        }
    };

    decode_res.map_err(|error| {
        IngestError::from_recoverable_refusal(RecoverableRefusalIngestErrorParams {
            source_id: params.identifier,
            operation_kind: params.plan_params.operation_kind,
            stage_idempotency_key: Some(stage_idempotency_key),
            detail: RecoverableIngestRefusalDetail::DeclarationOrProductValidation { error },
            unconsumed_single_use_inputs: BTreeMap::new(),
        })
    })
}

/// Sole `ingest-port` family call entrypoint enforcing member lookup, pre-decode composition and receipt gating, intact member error propagation, post-invoke `decode_receipt` verification, and `Send`-safe secret-free `tracing` telemetry (`FF-01`, `PC-02`, `LC08`, `S30`).
///
/// # Examples
///
/// ```
/// // Covers: FF-01, PC-02, LC08, S30, BRANCH-CALL-UNSELECTED-IDENTIFIER
/// // Contract: call_ingest refuses an unregistered IngestIdentifier ahead of any port call with PreEffectFailure and UnselectedIdentifier.
/// // Arrange: empty IngestCallDeps, valid Npm VerifyReleaseAttestation IngestCallParams, and valid StageExecution IngestCallPayload.
/// // Act: poll call_ingest's Send future to completion.
/// // Assert: returns Err(IngestError) with PreEffectFailure, FamilyDispatch, CorrectAdmittedPlanSelection, and UnselectedIdentifier { identifier: Npm }.
/// use std::collections::BTreeMap;
/// use std::future::Future;
/// use std::pin::Pin;
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::idempotency_primitives::{
///     IdempotencyScopeKind, StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use ingest_port::call::{
///     IngestCallDeps, IngestCallParams, IngestCallPayload, call_ingest,
/// };
/// use ingest_port::declaration::{
///     AttestationStatementConstructorParams, AttestationStatementPreimage,
///     AttestationVerificationQueryView, CandidateUpstreamAttestation, EscrowAuthorityPosture,
///     IngestAttestationSchemePolicy, IngestCallBudget, IngestCallBudgetConstructorParams,
///     IngestIdentifier, IngestOperationKind, IngestStagePlanParams,
///     ReleaseAttestationFormDescriptor, ReleaseAttestationProduct,
///     ReleaseAttestationProductConstructorParams, ReleaseAttestationView,
///     TarballMutabilityPosture, UpstreamTarballSizeCeiling,
///     UpstreamTarballSizeCeilingConstructorParams,
/// };
/// use ingest_port::error::{
///     IngestDisposition, IngestError, IngestFailedCapability, IngestRecoveryAction,
///     IngestRefusalDetail, RecoverableIngestRefusalDetail, RecoverableRefusalIngestErrorParams,
/// };
/// use ingest_port::port::{IngestInput, IngestInvocationEnvelope};
/// use protocol_products::deployment_identity::{
///     DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
/// };
/// use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, CtMerkle512Root, CtMerkle512RootConstructorParams,
/// };
///
/// // Arrange
/// let ceiling = UpstreamTarballSizeCeiling::try_new(
///     UpstreamTarballSizeCeilingConstructorParams { max_bytes: 65_536 },
/// )?;
/// let budget = IngestCallBudget::try_new(IngestCallBudgetConstructorParams {
///     deadline_millis: 5_000,
///     max_attempts: 2,
///     base_backoff_millis: 100,
/// })?;
/// let plan_params = IngestStagePlanParams {
///     operation_kind: IngestOperationKind::VerifyReleaseAttestation,
///     source_id: IngestIdentifier::Npm,
///     namespace: IngestIdentifier::Npm.namespace(),
///     scheme_policy: IngestAttestationSchemePolicy::EcdsaP256Only,
///     tarball_ceiling: ceiling,
///     call_budget: budget,
///     mutability_posture: TarballMutabilityPosture::ImmutableBytesRequired,
///     tls_profile_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
///     commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
///     deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
///     parameter_set_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
///     authority_posture: EscrowAuthorityPosture::ZeroMaintainerCommitmentNoPublisherGrant,
/// };
/// let mut sri_b64 = String::with_capacity(88);
/// for _ in 0..21 {
///     sri_b64.push_str("QUFB");
/// }
/// sri_b64.push_str("QQ==");
/// let preimage = AttestationStatementPreimage::try_new(AttestationStatementConstructorParams {
///     statement: format!("lodash@1.0.0:sha512-{sri_b64}"),
/// })?;
/// let asset_root = CtMerkle512Root::try_new(CtMerkle512RootConstructorParams {
///     bytes: [0x22_u8; 64],
/// })?;
/// let product = ReleaseAttestationProduct::try_new(ReleaseAttestationProductConstructorParams {
///     form_descriptor: ReleaseAttestationFormDescriptor::VerificationQuery {
///         source_id: IngestIdentifier::Npm,
///         namespace: IngestIdentifier::Npm.namespace(),
///         scheme_policy: IngestAttestationSchemePolicy::EcdsaP256Only,
///         commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
///     },
///     view: ReleaseAttestationView::VerificationQuery(AttestationVerificationQueryView {
///         alias_key: preimage.alias_key().clone(),
///         asset_root,
///         tarball_integrity: preimage.covered_integrity(),
///         observed_at_unix_millis: 1_700_000_000_000,
///         published_source_keys: BTreeMap::new(),
///         candidate_attestation: CandidateUpstreamAttestation::Absent,
///     }),
/// })?;
/// let key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; 32],
///     stage_identity_digest: [0x22_u8; 64],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let deps = IngestCallDeps {
///     members: BTreeMap::new(),
/// };
/// let params = IngestCallParams {
///     identifier: IngestIdentifier::Npm,
///     plan_params,
/// };
/// let payload = IngestCallPayload {
///     stage_idempotency_key: key,
///     envelope: IngestInvocationEnvelope::Fresh(IngestInput::AttestationVerificationQuery(product)),
/// };
///
/// // Act
/// let mut fut = call_ingest(&deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let Poll::Ready(outcome) = Pin::as_mut(&mut fut).poll(&mut cx) else {
///     return Err("expected immediate refusal".into());
/// };
///
/// // Assert
/// let expected_err = IngestError::from_recoverable_refusal(RecoverableRefusalIngestErrorParams {
///     source_id: IngestIdentifier::Npm,
///     operation_kind: IngestOperationKind::VerifyReleaseAttestation,
///     stage_idempotency_key: Some(key),
///     detail: RecoverableIngestRefusalDetail::UnselectedIdentifier {
///         identifier: IngestIdentifier::Npm,
///     },
///     unconsumed_single_use_inputs: BTreeMap::new(),
/// });
/// let err = outcome.err().ok_or("expected UnselectedIdentifier error")?;
/// assert_eq!(err, expected_err);
/// assert_eq!(err.disposition(), IngestDisposition::PreEffectFailure);
/// assert_eq!(err.failed_capability(), IngestFailedCapability::FamilyDispatch);
/// assert_eq!(
///     err.recovery_action(),
///     IngestRecoveryAction::CorrectAdmittedPlanSelection
/// );
/// assert_eq!(
///     err.refusal_detail(),
///     Some(&IngestRefusalDetail::UnselectedIdentifier {
///         identifier: IngestIdentifier::Npm,
///     })
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn call_ingest<'a>(
    deps: &'a IngestCallDeps,
    params: IngestCallParams,
    payload: IngestCallPayload,
) -> IngestCallFuture<'a> {
    Box::pin(async move {
        let timer = CallTelemetryTimer::start();
        let telemetry = build_call_telemetry(params, &payload);
        let stage_idempotency_key = payload.stage_idempotency_key;

        let Some(registered) = deps.members.get(&params.identifier) else {
            let error =
                IngestError::from_recoverable_refusal(RecoverableRefusalIngestErrorParams {
                    source_id: params.identifier,
                    operation_kind: params.plan_params.operation_kind,
                    stage_idempotency_key: Some(stage_idempotency_key),
                    detail: RecoverableIngestRefusalDetail::UnselectedIdentifier {
                        identifier: params.identifier,
                    },
                    unconsumed_single_use_inputs: BTreeMap::new(),
                });
            emit_unselected_member_event(&telemetry, timer.elapsed_micros(), &error);
            return Err(error);
        };

        let received_input = payload.envelope.input();
        let input_slot = received_input.input_slot();
        let received_slot_form = to_received_slot_form(received_input.form_descriptor());
        let presented_single_use_slots =
            BTreeMap::from([(input_slot, received_input.single_use_form_descriptor())]);

        let accepted = match admit_ingest_composition(
            &IngestAcceptanceDeps {},
            IngestAcceptanceParams {
                declaration: registered.declaration.clone(),
                plan_params: params.plan_params,
            },
            IngestAcceptancePayload {
                input_forms: IngestAcceptanceInputForms::ActiveSlot(received_slot_form),
                plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
                presented_single_use_slots,
                presented_secret_slots: BTreeMap::new(),
                execution_key: Some(stage_idempotency_key),
                required_attestation_schemes: BTreeSet::new(),
            },
        ) {
            Ok(accepted) => accepted,
            Err(refusal) => {
                let detail = map_composition_refusal_to_detail(refusal.clone());
                let error =
                    IngestError::from_recoverable_refusal(RecoverableRefusalIngestErrorParams {
                        source_id: params.identifier,
                        operation_kind: params.plan_params.operation_kind,
                        stage_idempotency_key: Some(stage_idempotency_key),
                        detail,
                        unconsumed_single_use_inputs: BTreeMap::new(),
                    });
                emit_composition_refusal_event(
                    &telemetry,
                    timer.elapsed_micros(),
                    &refusal,
                    &error,
                );
                return Err(error);
            }
        };

        if registered.declaration.identifier() != params.identifier {
            let refusal = IngestCompositionRefusal::MemberAndNamespaceAlignment {
                declared_source: registered.declaration.identifier(),
                requested_source: params.identifier,
                declared_namespace: registered.declaration.namespace(),
                requested_namespace: params.identifier.namespace(),
            };
            let error =
                IngestError::from_recoverable_refusal(RecoverableRefusalIngestErrorParams {
                    source_id: params.identifier,
                    operation_kind: params.plan_params.operation_kind,
                    stage_idempotency_key: Some(stage_idempotency_key),
                    detail: map_composition_refusal_to_detail(refusal.clone()),
                    unconsumed_single_use_inputs: BTreeMap::new(),
                });
            emit_composition_refusal_event(&telemetry, timer.elapsed_micros(), &refusal, &error);
            return Err(error);
        }

        let port_params = IngestPortParams {
            plan_params: params.plan_params,
        };
        let port_payload = IngestPortPayload {
            stage_idempotency_key,
            envelope: payload.envelope,
        };
        if let Err(val_err) = port_payload.validate_invocation(ValidateIngestInvocationParams {
            declaration: &registered.declaration,
            port_params,
        }) {
            let error = val_err.into_ingest_error(PortValidationIntoIngestErrorParams {
                source_id: params.identifier,
                operation_kind: params.plan_params.operation_kind,
                stage_idempotency_key: Some(stage_idempotency_key),
                unconsumed_single_use_inputs: BTreeMap::new(),
            });
            emit_error_event(&telemetry, timer.elapsed_micros(), &error);
            return Err(error);
        }

        let output = match registered.port.invoke(port_params, port_payload).await {
            Ok(output) => output,
            Err(member_error) => {
                emit_error_event(&telemetry, timer.elapsed_micros(), &member_error);
                return Err(member_error);
            }
        };

        let expected_output_form = expected_output_form_from_composition(&accepted);
        if let Err(output_error) = verify_and_decode_output(
            &output,
            port_params,
            expected_output_form,
            params,
            stage_idempotency_key,
        ) {
            emit_error_event(&telemetry, timer.elapsed_micros(), &output_error);
            return Err(output_error);
        }

        emit_success_event(&telemetry, timer.elapsed_micros(), &output);
        Ok(output)
    })
}
