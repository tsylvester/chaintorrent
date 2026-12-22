//! Single `package-host-port` family call entrypoint [`call_package_host`] with direct `tracing::Instrument` telemetry, pre-decode receipt gating, single-use move recovery, and post-dispatch output verification.

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyPrimitiveError, MIN_ISSUED_AT_UNIX_MILLIS,
};
use protocol_products::merkle_commitment::PlaintextRootDisclosureMode;
use tracing::Instrument;

use crate::acceptance::{
    PackageHostAcceptanceDeps, PackageHostAcceptanceParams, PackageHostAcceptancePayload,
    PackageHostCompositionRefusal, accept_package_host,
};
use crate::declaration::{
    PackageHostDeclarationError, PackageHostInputFormBundle, PackageHostInputSlot,
};
use crate::error::{
    PackageHostAuthorityViolation, PackageHostError, PackageHostRefusalDetail, PackageHostSlot,
    PreEffectPackageHostRefusalDetail, PreEffectRefusalErrorParams,
};
use crate::port::{
    PackageHostCallFuture, PackageHostInput, PackageHostPortParams, PackageHostPortPayload,
};

use super::interface::{
    PackageHostCallDeps, PackageHostCallParams, PackageHostCallPayload,
    PackageHostSingleUseFormMap, PackageHostSingleUseInputMap,
};

const LOWER_HEX_DIGITS: [u8; 16] = *b"0123456789abcdef";
const PRE_PARSE_CEILING_SETTING_NAME: &str = "package_host.pre_parse_request_ceiling_bytes";

fn encode_lower_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        let hi = usize::from(byte >> 4);
        let lo = usize::from(byte & 0x0F);
        out.push(char::from(LOWER_HEX_DIGITS[hi]));
        out.push(char::from(LOWER_HEX_DIGITS[lo]));
    }
    out
}

const fn is_pre_parse_ceiling_declaration_error(err: &PackageHostDeclarationError) -> bool {
    match err {
        PackageHostDeclarationError::PreParseCeilingOutOfBounds { .. }
        | PackageHostDeclarationError::RawRequestExceedsPreParseCeiling { .. } => true,
        PackageHostDeclarationError::SecretWrapper(_)
        | PackageHostDeclarationError::IdempotencyPrimitive(_)
        | PackageHostDeclarationError::DeploymentIdentity(_)
        | PackageHostDeclarationError::MerkleCommitment(_)
        | PackageHostDeclarationError::EmptyProductEncoding
        | PackageHostDeclarationError::UnsupportedEncodingVersion { .. }
        | PackageHostDeclarationError::ProductEncodingExceedsMaximum { .. }
        | PackageHostDeclarationError::MalformedCanonicalFrame
        | PackageHostDeclarationError::NonCanonicalReencoding
        | PackageHostDeclarationError::UnknownIdentifierName { .. }
        | PackageHostDeclarationError::UnknownWireCode { .. }
        | PackageHostDeclarationError::FingerprintContextExceedsMaximum { .. }
        | PackageHostDeclarationError::FingerprintTranscriptOverflow
        | PackageHostDeclarationError::EmptyRawRequest
        | PackageHostDeclarationError::MalformedHttpRequestLine
        | PackageHostDeclarationError::InvalidPackageName { .. }
        | PackageHostDeclarationError::InvalidPackageVersion { .. }
        | PackageHostDeclarationError::InvalidPackageAliasSpecifier { .. }
        | PackageHostDeclarationError::InvalidDistTagName { .. }
        | PackageHostDeclarationError::AllZeroIntegrityDigest
        | PackageHostDeclarationError::InvalidSriIntegrity { .. }
        | PackageHostDeclarationError::InvalidCanonicalRegistryHost { .. }
        | PackageHostDeclarationError::InvalidCanonicalTarballUrl { .. }
        | PackageHostDeclarationError::InvalidLoopbackRegistryRoute { .. }
        | PackageHostDeclarationError::InvalidTarballPayloadLength { .. }
        | PackageHostDeclarationError::AllZeroSourceKeyId
        | PackageHostDeclarationError::InvalidAliasSignatureLength { .. }
        | PackageHostDeclarationError::EmptyCompetingRoots
        | PackageHostDeclarationError::TooManyAliasCandidates { .. }
        | PackageHostDeclarationError::TooManyTrustedSourceKeys { .. }
        | PackageHostDeclarationError::AliasStatementKeyMismatch { .. }
        | PackageHostDeclarationError::AliasEvidenceViolatesPolicy { .. }
        | PackageHostDeclarationError::CompetingOrUnverifiedAliasRoots { .. }
        | PackageHostDeclarationError::FormDescriptorMismatch
        | PackageHostDeclarationError::ViewDoesNotMatchForm
        | PackageHostDeclarationError::PublicPlaintextRequiresCtMerkle512 { .. }
        | PackageHostDeclarationError::EmptyPackumentVersions
        | PackageHostDeclarationError::TooManyPackumentVersions { .. }
        | PackageHostDeclarationError::TooManyPackumentDistTags { .. }
        | PackageHostDeclarationError::InvalidTarballPackageJson { .. }
        | PackageHostDeclarationError::TarballUrlMismatch
        | PackageHostDeclarationError::AliasStatementIntegrityMismatch
        | PackageHostDeclarationError::DistTagReferencesMissingVersion { .. }
        | PackageHostDeclarationError::InvertedDeclarationCeilingRange { .. }
        | PackageHostDeclarationError::LeastAuthorityForbidsSingleUseSlot { .. }
        | PackageHostDeclarationError::IncompleteMemberDeclaration => false,
    }
}

const fn is_pre_parse_ceiling_refusal_detail(detail: &PackageHostRefusalDetail) -> bool {
    match detail {
        PackageHostRefusalDetail::PreParseRequestSizeBounds { .. } => true,
        PackageHostRefusalDetail::Declaration(decl) => is_pre_parse_ceiling_declaration_error(decl),
        PackageHostRefusalDetail::ReceiptFormRefusal { .. }
        | PackageHostRefusalDetail::UnselectedIdentifier { .. }
        | PackageHostRefusalDetail::ReplayedFailure { .. }
        | PackageHostRefusalDetail::LiveLeaseConflict
        | PackageHostRefusalDetail::KeyPayloadMismatch
        | PackageHostRefusalDetail::AlreadyClaimedSingleUseOutput
        | PackageHostRefusalDetail::LeastAuthorityViolation { .. }
        | PackageHostRefusalDetail::UnsupportedCommitmentOrDeploymentForm { .. }
        | PackageHostRefusalDetail::CompetingAliasRoots { .. }
        | PackageHostRefusalDetail::UnregisteredPackageAlias { .. }
        | PackageHostRefusalDetail::VerifiedTarballRootMismatch { .. }
        | PackageHostRefusalDetail::PackumentSynthesis { .. } => false,
    }
}

fn emit_refusal_telemetry(duration_millis: u64, error: &PackageHostError) {
    let disposition = error.disposition().name();
    let refusal_detail = error
        .refusal_detail()
        .map_or("member_source", PackageHostRefusalDetail::detail_name);
    let single_use_forms = format!("{:?}", error.unconsumed_single_use_forms());
    tracing::warn!(
        duration_millis = duration_millis,
        disposition = disposition,
        refusal_detail = refusal_detail,
        unconsumed_single_use_forms = %single_use_forms,
        "package_host_call_refused"
    );
    if let Some(detail) = error.refusal_detail()
        && is_pre_parse_ceiling_refusal_detail(detail)
    {
        tracing::warn!(
            setting = PRE_PARSE_CEILING_SETTING_NAME,
            duration_millis = duration_millis,
            refusal_detail = refusal_detail,
            "package_host_pre_parse_ceiling_bound_refused"
        );
    }
}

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

/// Sole runtime `package-host-port` family call entrypoint dispatching by [`crate::declaration::PackageHostIdentifier`] over [`PackageHostCallDeps`] with pre-decode receipt gating, move-only single-use recovery, direct `tracing` telemetry, and post-dispatch output verification (`XA-01`, `PR-01`, `PR-02`, `PR-09`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, PR-01, BRANCH-CALL-UNSELECTED-IDENTIFIER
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
    let run_key = encode_lower_hex(payload.idempotency_key.correlation_id());
    let digest_hex = encode_lower_hex(payload.idempotency_key.stage_identity_digest());
    let stage_id = format!(
        "{}:{digest_hex}",
        payload.idempotency_key.scope_kind().name()
    );
    let issued_at_unix_millis = payload.idempotency_key.issued_at_unix_millis();
    let duration_millis = if payload.observed_at_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS {
        payload
            .observed_at_unix_millis
            .saturating_sub(issued_at_unix_millis)
    } else {
        0_u64
    };
    let span = tracing::info_span!(
        "package_host_port.call_package_host",
        run_key = %run_key,
        stage_id = %stage_id,
        member_id = params.identifier.name(),
        operation_kind = params.plan_params.operation_kind.name(),
        issued_at_unix_millis = issued_at_unix_millis,
    );

    Box::pin(
        async move {
            let Some(registered) = deps.get_member(params.identifier) else {
                let err = PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
                    detail: PreEffectPackageHostRefusalDetail::UnselectedIdentifier {
                        identifier: params.identifier,
                    },
                    unconsumed_single_use_inputs: payload.single_use_inputs,
                });
                emit_refusal_telemetry(duration_millis, &err);
                return Err(err);
            };

            if payload.observed_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
                let err = PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
                    detail: PreEffectPackageHostRefusalDetail::Declaration(
                        PackageHostDeclarationError::IdempotencyPrimitive(
                            IdempotencyPrimitiveError::ZeroObservationTimestamp,
                        ),
                    ),
                    unconsumed_single_use_inputs: payload.single_use_inputs,
                });
                emit_refusal_telemetry(0_u64, &err);
                return Err(err);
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
                    let err = map_acceptance_refusal(
                        params,
                        port_params,
                        refusal,
                        payload.single_use_inputs,
                    );
                    emit_refusal_telemetry(duration_millis, &err);
                    return Err(err);
                }
            };

            if payload.input.input_slot() != port_params.expected_input_slot() {
                let err = PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
                    detail: PreEffectPackageHostRefusalDetail::ReceiptFormRefusal {
                        expected_slot: PackageHostSlot::Input(port_params.expected_input_slot()),
                    },
                    unconsumed_single_use_inputs: payload.single_use_inputs,
                });
                emit_refusal_telemetry(duration_millis, &err);
                return Err(err);
            }

            if let Err(err) = port_params.validate_commitment_and_deployment_posture() {
                emit_refusal_telemetry(duration_millis, &err);
                return Err(err);
            }

            let admitted = match payload
                .into_port_payload()
                .admit_for_invocation(port_params)
            {
                Ok(admitted) => admitted,
                Err(err) => {
                    emit_refusal_telemetry(duration_millis, &err);
                    return Err(err);
                }
            };

            if admitted.input_forms != port_params.expected_input_forms() {
                let err = PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
                    detail: PreEffectPackageHostRefusalDetail::ReceiptFormRefusal {
                        expected_slot: PackageHostSlot::Input(port_params.expected_input_slot()),
                    },
                    unconsumed_single_use_inputs: BTreeMap::new(),
                });
                emit_refusal_telemetry(duration_millis, &err);
                return Err(err);
            }

            let port = Arc::clone(registered.port_arc());
            let verified_port_payload = PackageHostPortPayload {
                idempotency_key: admitted.execution_key.into_stage_idempotency_key(),
                input: admitted.input,
                single_use_inputs: BTreeMap::new(),
            };

            let output = match port.invoke(port_params, verified_port_payload).await {
                Ok(output) => output,
                Err(member_error) => {
                    emit_refusal_telemetry(duration_millis, &member_error);
                    return Err(member_error);
                }
            };

            if output.output_slot() != accepted_forms.active_output_slot {
                let err = PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
                    detail: PreEffectPackageHostRefusalDetail::ReceiptFormRefusal {
                        expected_slot: PackageHostSlot::Output(port_params.expected_output_slot()),
                    },
                    unconsumed_single_use_inputs: BTreeMap::new(),
                });
                emit_refusal_telemetry(duration_millis, &err);
                return Err(err);
            }

            if let Err(decode_err) = output.decode_verified_output(port_params) {
                emit_refusal_telemetry(duration_millis, &decode_err);
                return Err(decode_err);
            }

            tracing::info!(
                duration_millis = duration_millis,
                active_input_slot = accepted_forms.active_input_slot.name(),
                active_output_slot = output.output_slot().name(),
                "package_host_call_completed"
            );
            Ok(output)
        }
        .instrument(span),
    )
}
