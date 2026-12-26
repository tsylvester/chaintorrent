//! Single `package-host-port` family call entrypoint [`call_package_host`] with pre-decode receipt gating, single-use move recovery, and post-dispatch output verification.

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyPrimitiveError, MIN_ISSUED_AT_UNIX_MILLIS,
};
use protocol_products::merkle_commitment::PlaintextRootDisclosureMode;

use crate::acceptance::{
    PackageHostAcceptanceDeps, PackageHostAcceptanceParams, PackageHostAcceptancePayload,
    PackageHostCompositionRefusal, accept_package_host,
};
use crate::declaration::{
    PackageHostDeclarationError, PackageHostInputFormBundle, PackageHostInputSlot,
};
use crate::error::{
    PackageHostAuthorityViolation, PackageHostError, PackageHostSlot,
    PreEffectPackageHostRefusalDetail, PreEffectRefusalErrorParams,
};
use crate::port::{
    PackageHostCallFuture, PackageHostInput, PackageHostPortParams, PackageHostPortPayload,
};

use super::interface::{
    PackageHostCallDeps, PackageHostCallParams, PackageHostCallPayload,
    PackageHostSingleUseFormMap, PackageHostSingleUseInputMap,
};

fn overlay_active_input_form(
    port_params: PackageHostPortParams,
    input: &PackageHostInput,
) -> PackageHostInputFormBundle {
    let mut bundle = port_params.expected_input_forms();
    if input.input_slot() != port_params.expected_input_slot() {
        return bundle;
    }
    match input {
        PackageHostInput::ServeLoopbackRequest { loopback_request } => {
            bundle.loopback_request = loopback_request.form_descriptor();
        }
        PackageHostInput::ResolveClientEvidenceAlias { alias_lookup } => {
            bundle.alias_lookup = alias_lookup.form_descriptor();
        }
        PackageHostInput::SynthesizePortablePackument { packument_input } => {
            bundle.packument_input = packument_input.form_descriptor();
        }
    }
    bundle
}

fn map_acceptance_refusal(
    params: PackageHostCallParams,
    port_params: PackageHostPortParams,
    refusal: PackageHostCompositionRefusal,
    unconsumed_single_use_inputs: PackageHostSingleUseInputMap,
) -> PackageHostError {
    let detail = match refusal {
        PackageHostCompositionRefusal::DisallowedSingleUseSlotBinding {
            slot,
            offered_form,
            ..
        } => PreEffectPackageHostRefusalDetail::LeastAuthorityViolation {
            scope: params.plan_params.authority_scope,
            violation: PackageHostAuthorityViolation::SingleUseInputOnReadOnlySlot {
                slot,
                single_use_form: offered_form,
            },
        },
        PackageHostCompositionRefusal::DisallowedIdempotencyKeyScope { actual_scope } => {
            PreEffectPackageHostRefusalDetail::LeastAuthorityViolation {
                scope: params.plan_params.authority_scope,
                violation: PackageHostAuthorityViolation::NonExecutionIdempotencyScope {
                    scope_kind: actual_scope,
                },
            }
        }
        PackageHostCompositionRefusal::PreParseCeilingOutsideDeclarationRange {
            requested_ceiling,
            min_declared_ceiling,
            max_declared_ceiling,
        } => PreEffectPackageHostRefusalDetail::Declaration(
            PackageHostDeclarationError::PreParseCeilingOutOfBounds {
                attempted_bytes: requested_ceiling.max_bytes(),
                min_bytes: min_declared_ceiling.max_bytes(),
                max_bytes: max_declared_ceiling.max_bytes(),
            },
        ),
        PackageHostCompositionRefusal::PlaintextCommitmentPolicyViolation {
            commitment_scheme,
            ..
        } => PreEffectPackageHostRefusalDetail::UnsupportedCommitmentOrDeploymentForm {
            namespace: params.plan_params.namespace,
            commitment_scheme,
            deployment_id_form: params.plan_params.deployment_id_form,
        },
        PackageHostCompositionRefusal::SlotCommitmentSchemeMismatch { actual_scheme, .. } => {
            PreEffectPackageHostRefusalDetail::UnsupportedCommitmentOrDeploymentForm {
                namespace: params.plan_params.namespace,
                commitment_scheme: actual_scheme,
                deployment_id_form: params.plan_params.deployment_id_form,
            }
        }
        PackageHostCompositionRefusal::InnerCollaboratorSetMismatch { .. } => {
            PreEffectPackageHostRefusalDetail::Declaration(
                PackageHostDeclarationError::IncompleteMemberDeclaration,
            )
        }
        PackageHostCompositionRefusal::NamespaceBindingMismatch { .. }
        | PackageHostCompositionRefusal::UnadmittedAliasEvidencePolicy { .. } => {
            PreEffectPackageHostRefusalDetail::ReceiptFormRefusal {
                expected_slot: PackageHostSlot::Input(port_params.expected_input_slot()),
            }
        }
        PackageHostCompositionRefusal::InvalidInputSlotFormDirection { slot, .. } => {
            PreEffectPackageHostRefusalDetail::ReceiptFormRefusal {
                expected_slot: PackageHostSlot::Input(slot),
            }
        }
        PackageHostCompositionRefusal::LoopbackCeilingMismatch { .. } => {
            PreEffectPackageHostRefusalDetail::ReceiptFormRefusal {
                expected_slot: PackageHostSlot::Input(PackageHostInputSlot::LoopbackInboundRequest),
            }
        }
        PackageHostCompositionRefusal::SlotEvidencePolicyMismatch { .. } => {
            PreEffectPackageHostRefusalDetail::ReceiptFormRefusal {
                expected_slot: PackageHostSlot::Input(PackageHostInputSlot::AliasLookupQuery),
            }
        }
        PackageHostCompositionRefusal::PackumentAvailabilityMismatch { .. } => {
            PreEffectPackageHostRefusalDetail::ReceiptFormRefusal {
                expected_slot: PackageHostSlot::Input(
                    PackageHostInputSlot::PackumentSynthesisInput,
                ),
            }
        }
    };
    PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
        detail,
        unconsumed_single_use_inputs,
    })
}

/// Sole runtime `package-host-port` family call entrypoint dispatching by [`crate::declaration::PackageHostIdentifier`] over [`PackageHostCallDeps`] with pre-decode receipt gating, move-only single-use recovery, and post-dispatch output verification (`XA-01`, `PR-01`, `PR-02`, `PR-09`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01@v3, PR-01@v3, BRANCH-CALL-UNSELECTED-IDENTIFIER@v3
/// // Contract: call_package_host refuses an unregistered PackageHostIdentifier ahead of timestamp, acceptance, or port dispatch and returns ValueRefusal with UnselectedIdentifier.
/// // Arrange: empty PackageHostCallDeps, ServeLoopbackRequest call params, and a valid GET /-/ping payload.
/// // Act: invoke call_package_host and poll the returned Send future.
/// // Assert: outcome is Err(PackageHostError) holding ValueRefusal and UnselectedIdentifier { identifier: Npm }.
/// use std::collections::BTreeMap;
/// use std::pin::Pin;
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use package_host_port::call::{
///     EmptyPackageHostCallDepsParams, PackageHostCallDeps, PackageHostCallParams,
///     PackageHostCallPayload, call_package_host,
/// };
/// use package_host_port::declaration::{
///     AliasEvidencePolicy, DistTagsTrustClass, LoopbackRegistryProduct, MetadataStorePolicy,
///     PackageHostAuthorityScope, PackageHostIdentifier, PackageHostOperationKind,
///     PackageHostStagePlanParams, PackageNamespaceIdentifier, PreParseRequestCeiling,
///     PreParseRequestCeilingConstructorParams, RawLoopbackRequestParams,
///     UpstreamRegistryAvailability,
/// };
/// use package_host_port::error::{PackageHostDisposition, PackageHostRefusalDetail};
/// use package_host_port::port::PackageHostInput;
/// use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
/// use protocol_products::merkle_commitment::CommitmentSchemeId;
///
/// // Arrange
/// let deps = PackageHostCallDeps::from_empty(EmptyPackageHostCallDepsParams {});
/// let ceiling = PreParseRequestCeiling::try_new(PreParseRequestCeilingConstructorParams {
///     max_bytes: 512,
/// })?;
/// let params = PackageHostCallParams {
///     identifier: PackageHostIdentifier::Npm,
///     plan_params: PackageHostStagePlanParams {
///         operation_kind: PackageHostOperationKind::ServeLoopbackRequest,
///         namespace: PackageNamespaceIdentifier::Npm,
///         authority_scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
///         pre_parse_ceiling: ceiling,
///         evidence_policy: AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity,
///         metadata_store_policy: MetadataStorePolicy::ZeroLocalMetadataStore,
///         dist_tags_trust: DistTagsTrustClass::BestEffortMutableSourceState,
///         upstream_availability: UpstreamRegistryAvailability::Available,
///         commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
///         deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
///     },
/// };
/// let request = LoopbackRegistryProduct::try_from_raw_request(RawLoopbackRequestParams {
///     form_descriptor: params.port_params().expected_input_forms().loopback_request,
///     raw_bytes: b"GET /-/ping HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
/// })?;
/// let key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let payload = PackageHostCallPayload {
///     idempotency_key: key,
///     observed_at_unix_millis: 1_700_000_001_000,
///     input: PackageHostInput::ServeLoopbackRequest {
///         loopback_request: request,
///     },
///     single_use_inputs: BTreeMap::new(),
/// };
///
/// // Act
/// let mut future = call_package_host(&deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let outcome = match Pin::as_mut(&mut future).poll(&mut cx) {
///     Poll::Ready(res) => res,
///     Poll::Pending => return Err("ready future unexpectedly returned Pending".into()),
/// };
///
/// // Assert
/// let Err(err) = outcome else {
///     return Err("unselected identifier must be refused".into());
/// };
/// assert_eq!(err.disposition(), PackageHostDisposition::ValueRefusal);
/// assert_eq!(
///     err.refusal_detail(),
///     Some(&PackageHostRefusalDetail::UnselectedIdentifier {
///         identifier: PackageHostIdentifier::Npm,
///     })
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn call_package_host<'a>(
    deps: &'a PackageHostCallDeps,
    params: PackageHostCallParams,
    payload: PackageHostCallPayload,
) -> PackageHostCallFuture<'a> {
    Box::pin(async move {
        let Some(registered) = deps.get_member(params.identifier) else {
            return Err(PackageHostError::from_pre_effect_refusal(
                PreEffectRefusalErrorParams {
                    detail: PreEffectPackageHostRefusalDetail::UnselectedIdentifier {
                        identifier: params.identifier,
                    },
                    unconsumed_single_use_inputs: payload.single_use_inputs,
                },
            ));
        };

        if payload.observed_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
            return Err(PackageHostError::from_pre_effect_refusal(
                PreEffectRefusalErrorParams {
                    detail: PreEffectPackageHostRefusalDetail::Declaration(
                        PackageHostDeclarationError::IdempotencyPrimitive(
                            IdempotencyPrimitiveError::ZeroObservationTimestamp,
                        ),
                    ),
                    unconsumed_single_use_inputs: payload.single_use_inputs,
                },
            ));
        }

        let port_params = params.port_params();
        let offered_single_use_forms: PackageHostSingleUseFormMap = payload
            .single_use_inputs
            .iter()
            .map(|(&slot, wrapper)| (slot, wrapper.form_descriptor()))
            .collect();
        let overlaid_input_forms = overlay_active_input_form(port_params, &payload.input);

        let accepted_forms = match accept_package_host(
            &PackageHostAcceptanceDeps,
            PackageHostAcceptanceParams {
                plan_params: params.plan_params,
                expected_namespace_id: params.plan_params.namespace.namespace_id_bytes32(),
                plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
                expected_inner_selections: registered
                    .declaration()
                    .fixed_inner_selections()
                    .clone(),
            },
            PackageHostAcceptancePayload {
                declaration: registered.declaration(),
                input_forms: overlaid_input_forms,
                offered_single_use_forms,
                stage_idempotency_key: Some(payload.idempotency_key),
            },
        ) {
            Ok(accepted) => accepted,
            Err(refusal) => {
                return Err(map_acceptance_refusal(
                    params,
                    port_params,
                    refusal,
                    payload.single_use_inputs,
                ));
            }
        };

        if payload.input.input_slot() != port_params.expected_input_slot() {
            return Err(PackageHostError::from_pre_effect_refusal(
                PreEffectRefusalErrorParams {
                    detail: PreEffectPackageHostRefusalDetail::ReceiptFormRefusal {
                        expected_slot: PackageHostSlot::Input(port_params.expected_input_slot()),
                    },
                    unconsumed_single_use_inputs: payload.single_use_inputs,
                },
            ));
        }

        port_params.validate_commitment_and_deployment_posture()?;

        let admitted = payload
            .into_port_payload()
            .admit_for_invocation(port_params)?;

        if admitted.input_forms != port_params.expected_input_forms() {
            return Err(PackageHostError::from_pre_effect_refusal(
                PreEffectRefusalErrorParams {
                    detail: PreEffectPackageHostRefusalDetail::ReceiptFormRefusal {
                        expected_slot: PackageHostSlot::Input(port_params.expected_input_slot()),
                    },
                    unconsumed_single_use_inputs: BTreeMap::new(),
                },
            ));
        }

        let port = Arc::clone(registered.port_arc());
        let verified_port_payload = PackageHostPortPayload {
            idempotency_key: admitted.execution_key.into_stage_idempotency_key(),
            input: admitted.input,
            single_use_inputs: BTreeMap::new(),
        };

        let output = port.invoke(port_params, verified_port_payload).await?;

        if output.output_slot() != accepted_forms.active_output_slot {
            return Err(PackageHostError::from_pre_effect_refusal(
                PreEffectRefusalErrorParams {
                    detail: PreEffectPackageHostRefusalDetail::ReceiptFormRefusal {
                        expected_slot: PackageHostSlot::Output(port_params.expected_output_slot()),
                    },
                    unconsumed_single_use_inputs: BTreeMap::new(),
                },
            ));
        }

        output.decode_verified_output(port_params)?;
        Ok(output)
    })
}
