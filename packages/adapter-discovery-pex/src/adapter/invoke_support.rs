//! Private construction (`try_new_adapter`), exhaustive `DiscoveryCompositionRefusal` mapping,
//! locator-target decoding, and direct `tracing` telemetry helpers for [`super::invoke`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use clock_port::acceptance::{
    AcceptClockFormsDeps, AcceptClockFormsParams, AcceptClockFormsPayload, accept_clock_forms,
};
use clock_port::declaration::{
    ClockAuthorityScope, ClockOperationKind, ClockRequestForm, ClockStagePlanParams,
    RetryBackoffBounds, RetryBackoffBoundsParams,
};
use clock_port::error::{
    ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParams, ClockProductSlot,
    ClockRefusalDetail,
};
use discovery_port::acceptance::DiscoveryCompositionRefusal;
use discovery_port::declaration::{
    DiscoveryDeclarationError, DiscoveryIdentifier, DiscoveryInputSlot, DiscoveryLocatorQuery,
    DiscoveryLocatorQueryForm, DiscoveryMemberCandidateBatch,
    DiscoveryMemberCandidateBatchConstructorParams, DiscoveryMemberOutputForm, DiscoveryOutputSlot,
};
use discovery_port::error::{
    DiscoveryDisposition, DiscoveryError, DiscoveryReceiptSlotFormMismatch, DiscoveryRefusalDetail,
    DiscoveryRefusalDetailErrorParams, DiscoveryRefusalKind,
};
use protocol_products::merkle_commitment::MerkleRoot;
use protocol_products::swarm_locators::{
    BTIH_V1_BYTE_LENGTH, CandidatePeerEndpoint, CandidatePeerProduct,
    CandidatePeerProductConstructorParams, CandidatePeerView, DecodeSwarmLocatorParams,
    DiscoverySourceId, SwarmLocatorPayloadView,
};

use crate::declaration::{
    PEX_DISCOVERY_IDENTIFIER, PexDiscoveryDeclarationDeps, PexDiscoveryDeclarationParams,
    PexDiscoveryDeclarationPayload, build_pex_discovery_declaration,
};
use crate::error::{
    PexDiscoveryError, PexInnerClockErrorParams, PexTargetRefusalReason,
    PexUnsupportedTargetErrorParams,
};
use crate::settings::PexDiscoverySettingField;

use super::interface::{
    PexDiscoveryAdapter, PexDiscoveryAdapterConstructReturn, PexDiscoveryAdapterConstructorParams,
};

pub(super) fn hex_encode_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        let hi = usize::from(byte >> 4);
        let lo = usize::from(byte & 0x0F_u8);
        out.push(char::from(HEX[hi]));
        out.push(char::from(HEX[lo]));
    }
    out
}

pub(super) fn emit_discovery_error_event(span: &tracing::Span, error: &DiscoveryError) {
    let disposition = error.disposition().name();
    let cause_kind = error.cause_kind().name();
    let refusal_detail = error
        .refusal_kind()
        .map_or("none", DiscoveryRefusalKind::name);
    let (error_kind, recovery_action) = error
        .downcast_member_source::<PexDiscoveryError>()
        .map_or(("none", "none"), |pex| {
            (pex.kind().name(), pex.recovery_action().name())
        });
    span.in_scope(|| {
        tracing::warn!(
            target: "adapter_discovery_pex::adapter",
            outcome = "error",
            disposition = disposition,
            cause_kind = cause_kind,
            refusal_detail = refusal_detail,
            error_kind = error_kind,
            recovery_action = recovery_action,
            "pex discovery invocation failed",
        );
    });
}

pub(super) fn emit_setting_deadline_event(span: &tracing::Span, deadline_millis: u64) {
    span.in_scope(|| {
        tracing::warn!(
            target: "adapter_discovery_pex::adapter",
            setting = PexDiscoverySettingField::CallDeadlineMillis.name(),
            deadline_millis = deadline_millis,
            "pex discovery call deadline exceeded",
        );
    });
}

pub(super) fn emit_setting_retry_event(
    span: &tracing::Span,
    attempt_index: u32,
    max_retry_attempts: u8,
    backoff_ceiling_millis: u64,
) {
    span.in_scope(|| {
        tracing::info!(
            target: "adapter_discovery_pex::adapter",
            setting = PexDiscoverySettingField::RetryBackoffCeilingMillis.name(),
            attempt_index = attempt_index,
            max_retry_attempts = max_retry_attempts,
            backoff_ceiling_millis = backoff_ceiling_millis,
            "pex discovery scheduling bounded retry wait",
        );
    });
}

pub(super) fn emit_setting_bound_event(
    span: &tracing::Span,
    field: PexDiscoverySettingField,
    value: u64,
) {
    span.in_scope(|| {
        tracing::info!(
            target: "adapter_discovery_pex::adapter",
            setting = field.name(),
            bound_value = value,
            "pex discovery reached configured bound",
        );
    });
}

pub(super) fn clock_receipt_refusal(operation: ClockOperationKind) -> PexDiscoveryError {
    PexDiscoveryError::inner_clock(PexInnerClockErrorParams {
        operation,
        source: ClockError::new(ClockErrorConstructorParams {
            disposition: ClockDisposition::ValueRefusal,
            cause: ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal {
                expected_slot: ClockProductSlot::RequestInput,
            }),
        }),
    })
}

pub(super) fn try_new_adapter(
    params: PexDiscoveryAdapterConstructorParams,
) -> PexDiscoveryAdapterConstructReturn {
    let Some(wired_clock) = params.clock_deps.members.get(&params.clock_identifier) else {
        return Err(PexDiscoveryError::inner_clock(PexInnerClockErrorParams {
            operation: ClockOperationKind::MonotonicSample,
            source: ClockError::new(ClockErrorConstructorParams {
                disposition: ClockDisposition::ValueRefusal,
                cause: ClockErrorCause::RefusalDetail(ClockRefusalDetail::UnselectedIdentifier {
                    identifier: params.clock_identifier,
                }),
            }),
        }));
    };

    let (retry_backoff_bounds, required_clock_scope) = if params.settings.max_retry_attempts() == 0
    {
        (None, ClockAuthorityScope::MonotonicReadOnly)
    } else {
        let bounds = RetryBackoffBounds::try_new(RetryBackoffBoundsParams {
            base_delay_millis: params.settings.retry_initial_backoff_millis(),
            max_ceiling_millis: params.settings.retry_backoff_ceiling_millis(),
            max_attempts: u32::from(params.settings.max_retry_attempts()),
        })
        .map_err(|_| clock_receipt_refusal(ClockOperationKind::RetryBackoffWait))?;
        (Some(bounds), ClockAuthorityScope::MonotonicReadAndWait)
    };

    let accept_deps = AcceptClockFormsDeps {};
    accept_clock_forms(
        &accept_deps,
        AcceptClockFormsParams {
            declaration: wired_clock.declaration.clone(),
            plan_params: ClockStagePlanParams {
                required_authority_scope: required_clock_scope,
                requested_form: ClockRequestForm::MonotonicSample,
            },
        },
        AcceptClockFormsPayload {
            request_form: ClockRequestForm::MonotonicSample,
        },
    )
    .map_err(|_| clock_receipt_refusal(ClockOperationKind::MonotonicSample))?;

    if let Some(bounds) = retry_backoff_bounds {
        let wait_form = ClockRequestForm::RetryBackoffWait(bounds);
        accept_clock_forms(
            &accept_deps,
            AcceptClockFormsParams {
                declaration: wired_clock.declaration.clone(),
                plan_params: ClockStagePlanParams {
                    required_authority_scope: ClockAuthorityScope::MonotonicReadAndWait,
                    requested_form: wait_form,
                },
            },
            AcceptClockFormsPayload {
                request_form: wait_form,
            },
        )
        .map_err(|_| clock_receipt_refusal(ClockOperationKind::RetryBackoffWait))?;
    }

    let declaration = build_pex_discovery_declaration(
        &PexDiscoveryDeclarationDeps {},
        PexDiscoveryDeclarationParams {},
        PexDiscoveryDeclarationPayload {
            settings: params.settings,
        },
    );

    Ok(PexDiscoveryAdapter {
        settings: params.settings,
        declaration,
        clock_identifier: params.clock_identifier,
        clock_deps: params.clock_deps,
        retry_backoff_bounds,
        required_clock_scope,
        exchange_transport: params.exchange_transport,
    })
}

pub(super) fn map_composition_refusal(
    refusal: DiscoveryCompositionRefusal,
    query_form: DiscoveryLocatorQueryForm,
    idempotency_key: StageIdempotencyKey,
) -> DiscoveryError {
    let detail = match refusal {
        DiscoveryCompositionRefusal::UnconfiguredMemberDeclaration { member }
        | DiscoveryCompositionRefusal::MissingConfiguredMemberDeclaration { member } => {
            DiscoveryRefusalDetail::UnselectedIdentifier { identifier: member }
        }
        DiscoveryCompositionRefusal::DeclarationKeyIdentifierMismatch {
            declared_identifier,
            ..
        } => DiscoveryRefusalDetail::UnselectedIdentifier {
            identifier: declared_identifier,
        },
        DiscoveryCompositionRefusal::UnexpectedSeederMapChainServiceWithoutSeederMapSource => {
            DiscoveryRefusalDetail::UnselectedIdentifier {
                identifier: DiscoveryIdentifier::SeederMap,
            }
        }
        DiscoveryCompositionRefusal::RootOnlyLocatorInChainServiceForms { offending_form } => {
            DiscoveryRefusalDetail::Declaration(
                DiscoveryDeclarationError::RootOnlyLocatorInChainDeploymentExpectation {
                    offending_form,
                },
            )
        }
        DiscoveryCompositionRefusal::UnacceptedLocatorQueryForm {
            slot,
            rejected_form,
            ..
        } => DiscoveryRefusalDetail::ReceiptFormRefusal {
            mismatch: DiscoveryReceiptSlotFormMismatch::InputLocatorQuery {
                slot,
                received_form: rejected_form,
            },
        },
        DiscoveryCompositionRefusal::UnsupportedMemberOutputCodec { .. }
        | DiscoveryCompositionRefusal::MissingSeederMapChainServiceForms
        | DiscoveryCompositionRefusal::EmptyChainServiceSettlementTiers
        | DiscoveryCompositionRefusal::EmptyChainServiceLocatorForms
        | DiscoveryCompositionRefusal::SeederMapRequiresDeploymentScopedQuery { .. }
        | DiscoveryCompositionRefusal::SeederMapSettlementTierBelowMemberMinimum { .. }
        | DiscoveryCompositionRefusal::SeederMapExpectationIncompatibleWithQuery { .. }
        | DiscoveryCompositionRefusal::SeederMapSettlementTierUnsupportedByChainService {
            ..
        }
        | DiscoveryCompositionRefusal::SeederMapChainLocatorFormUnaccepted { .. }
        | DiscoveryCompositionRefusal::SeederMapChainServiceLacksMatchingQueryLocatorForm {
            ..
        }
        | DiscoveryCompositionRefusal::InvalidReceiptIdempotencyScope { .. } => {
            DiscoveryRefusalDetail::ReceiptFormRefusal {
                mismatch: DiscoveryReceiptSlotFormMismatch::InputLocatorQuery {
                    slot: DiscoveryInputSlot::LocatorQuery,
                    received_form: query_form,
                },
            }
        }
        DiscoveryCompositionRefusal::UnsupportedResumeByKeyOnReadOnlyFamily { effect_posture } => {
            DiscoveryRefusalDetail::UnsupportedResumeEnvelope {
                idempotency_key,
                effect_posture,
            }
        }
        DiscoveryCompositionRefusal::ReceiptQueryFormMismatch {
            received_query_form,
            ..
        } => DiscoveryRefusalDetail::ReceiptFormRefusal {
            mismatch: DiscoveryReceiptSlotFormMismatch::InputLocatorQuery {
                slot: DiscoveryInputSlot::LocatorQuery,
                received_form: received_query_form,
            },
        },
        DiscoveryCompositionRefusal::ReceiptLocatorCountOutOfBounds {
            actual_count,
            max_count,
            ..
        } => {
            if actual_count == 0 {
                DiscoveryRefusalDetail::Declaration(DiscoveryDeclarationError::EmptyQueryLocators)
            } else {
                DiscoveryRefusalDetail::Declaration(
                    DiscoveryDeclarationError::TooManyQueryLocators {
                        actual_count,
                        max_count,
                    },
                )
            }
        }
        DiscoveryCompositionRefusal::ReceiptPrimaryLocatorFormMismatch {
            expected_locator_form,
            actual_locator_form,
        } => DiscoveryRefusalDetail::Declaration(
            DiscoveryDeclarationError::PrimaryQueryLocatorFormMismatch {
                expected_form: expected_locator_form,
                actual_form: actual_locator_form,
            },
        ),
        DiscoveryCompositionRefusal::ReceiptSecondaryLocatorScopeOrSchemeMismatch {
            expected_scope,
            expected_scheme_id,
            offending_locator_form,
        } => DiscoveryRefusalDetail::Declaration(
            DiscoveryDeclarationError::SecondaryQueryLocatorScopeOrSchemeMismatch {
                expected_scope,
                expected_scheme_id,
                actual_form: offending_locator_form,
            },
        ),
        DiscoveryCompositionRefusal::UnexpectedBatchSourceMember { received_member } => {
            DiscoveryRefusalDetail::UnselectedIdentifier {
                identifier: received_member,
            }
        }
        DiscoveryCompositionRefusal::MemberBatchOutputFormMismatch {
            expected_output_form,
            received_output_form,
            ..
        } => DiscoveryRefusalDetail::ReceiptFormRefusal {
            mismatch: DiscoveryReceiptSlotFormMismatch::MemberCandidateBatch {
                slot: DiscoveryOutputSlot::CandidatePeerSet,
                expected_form: expected_output_form,
                received_form: received_output_form,
            },
        },
        DiscoveryCompositionRefusal::MemberBatchExceedsEffectiveLimit {
            actual_count,
            effective_limit,
            ..
        } => DiscoveryRefusalDetail::Declaration(
            DiscoveryDeclarationError::MemberBatchExceedsSourceLimit {
                actual_count,
                max_count: effective_limit,
            },
        ),
        DiscoveryCompositionRefusal::MemberBatchCandidateFormMismatch {
            expected_candidate_form,
            offending_candidate_form,
            ..
        } => DiscoveryRefusalDetail::Declaration(
            DiscoveryDeclarationError::MemberCandidateFormMismatch {
                expected_form: expected_candidate_form,
                actual_form: offending_candidate_form,
            },
        ),
    };
    DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
        disposition: DiscoveryDisposition::ValueRefusal,
        member: Some(PEX_DISCOVERY_IDENTIFIER),
        detail,
    })
}

pub(super) fn decode_query_target(
    query: &DiscoveryLocatorQuery,
) -> Result<(MerkleRoot, [u8; BTIH_V1_BYTE_LENGTH]), DiscoveryError> {
    let mut expected_root: Option<MerkleRoot> = None;
    let mut primary_btih: Option<[u8; BTIH_V1_BYTE_LENGTH]> = None;

    for locator in query.locators() {
        let decoded = locator
            .decode_receipt(DecodeSwarmLocatorParams {
                accepted_form: locator.form(),
            })
            .map_err(|err| {
                DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
                    disposition: DiscoveryDisposition::ValueRefusal,
                    member: Some(PEX_DISCOVERY_IDENTIFIER),
                    detail: DiscoveryRefusalDetail::SwarmLocators(err),
                })
            })?;

        let actual_root = *decoded.view.target.object_root();
        if let Some(root) = expected_root {
            if actual_root != root {
                return Err(DiscoveryError::from_refusal_detail(
                    DiscoveryRefusalDetailErrorParams {
                        disposition: DiscoveryDisposition::ValueRefusal,
                        member: Some(PEX_DISCOVERY_IDENTIFIER),
                        detail: DiscoveryRefusalDetail::QueryObjectRootMismatch {
                            expected_root: root,
                            actual_root,
                        },
                    },
                ));
            }
        } else {
            expected_root = Some(actual_root);
        }

        if primary_btih.is_none()
            && let SwarmLocatorPayloadView::BitTorrentV1(v1) = decoded.view.addressing
        {
            primary_btih = Some(v1.btih);
        }
    }

    let root = expected_root.ok_or_else(|| {
        PexDiscoveryError::unsupported_target(PexUnsupportedTargetErrorParams {
            reason: PexTargetRefusalReason::MissingInfohash,
        })
        .into_discovery_error()
    })?;
    let btih = primary_btih.ok_or_else(|| {
        PexDiscoveryError::unsupported_target(PexUnsupportedTargetErrorParams {
            reason: PexTargetRefusalReason::MissingInfohash,
        })
        .into_discovery_error()
    })?;
    Ok((root, btih))
}

pub(super) fn deterministic_jitter_millis(
    idempotency_key: StageIdempotencyKey,
    attempt_index: u32,
    bounds: RetryBackoffBounds,
) -> u64 {
    let corr = idempotency_key.correlation_id();
    let idx = usize::try_from(attempt_index)
        .ok()
        .and_then(|i| i.checked_rem(corr.len()))
        .unwrap_or(0);
    let seed_byte = u64::from(corr[idx]);
    let cap = bounds.max_ceiling_millis().min(bounds.base_delay_millis());
    if cap == 0 {
        return 0;
    }
    seed_byte.checked_rem(cap).unwrap_or(0)
}

pub(super) fn encode_candidate_peer(
    output_form: DiscoveryMemberOutputForm,
    object_root: MerkleRoot,
    endpoint: CandidatePeerEndpoint,
) -> Result<CandidatePeerProduct, DiscoveryError> {
    CandidatePeerProduct::try_new(CandidatePeerProductConstructorParams {
        form: output_form.candidate_peer_form(),
        view: CandidatePeerView {
            source_id: DiscoverySourceId::Pex,
            object_root,
            endpoint,
        },
    })
    .map_err(|err| {
        DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
            disposition: DiscoveryDisposition::ValueRefusal,
            member: Some(PEX_DISCOVERY_IDENTIFIER),
            detail: DiscoveryRefusalDetail::SwarmLocators(err),
        })
    })
}

pub(super) fn build_candidate_batch(
    output_form: DiscoveryMemberOutputForm,
    candidates: Vec<CandidatePeerProduct>,
) -> Result<DiscoveryMemberCandidateBatch, DiscoveryError> {
    DiscoveryMemberCandidateBatch::try_new(DiscoveryMemberCandidateBatchConstructorParams {
        output_form,
        candidates,
    })
    .map_err(|err| {
        DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
            disposition: DiscoveryDisposition::ValueRefusal,
            member: Some(PEX_DISCOVERY_IDENTIFIER),
            detail: DiscoveryRefusalDetail::Declaration(err),
        })
    })
}
