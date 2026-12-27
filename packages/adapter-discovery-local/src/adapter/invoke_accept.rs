//! Pre-decode `accept_discovery` refusal mapping, query-locator root verification, and split
//! `clock-port/call` (`read_clock` and `wait_clock_retry`) helpers for [`super::invoke`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use clock_port::call::{CallClockParams, CallClockPayload, read_clock, wait_clock_retry};
use clock_port::declaration::{
    ClockAuthorityScope, ClockOperationKind, ClockRequestForm, ClockRequestProduct,
    ClockRequestView, ClockStagePlanParams, ClockTimestampForm, ClockTimestampView,
    EncodeClockRequestParams, RetryBackoffBounds, RetryBackoffDelayParams,
};
use clock_port::error::{
    ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParams, ClockProductSlot,
    ClockRefusalDetail,
};
use clock_port::port::ClockInvocationEnvelope;
use discovery_port::acceptance::DiscoveryCompositionRefusal;
use discovery_port::declaration::{
    DiscoveryDeclarationError, DiscoveryIdentifier, DiscoveryInputSlot, DiscoveryLocatorQuery,
    DiscoveryLocatorQueryForm, DiscoveryOutputSlot,
};
use discovery_port::error::{
    DiscoveryDisposition, DiscoveryError, DiscoveryReceiptSlotFormMismatch, DiscoveryRefusalDetail,
    DiscoveryRefusalDetailErrorParams,
};
use protocol_products::merkle_commitment::MerkleRoot;
use protocol_products::swarm_locators::DecodeSwarmLocatorParams;

use crate::error::{ClockDependencyErrorParams, LocalDiscoveryError};

use super::interface::LocalDiscoveryAdapter;
use super::telemetry::{RetryBackoffEventParams, emit_retry_backoff};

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
        member: Some(DiscoveryIdentifier::Local),
        detail,
    })
}

pub(super) fn decode_and_verify_query_root(
    query: &DiscoveryLocatorQuery,
) -> Result<MerkleRoot, DiscoveryError> {
    let mut expected_root: Option<MerkleRoot> = None;
    for locator in query.locators() {
        let decoded = locator
            .decode_receipt(DecodeSwarmLocatorParams {
                accepted_form: locator.form(),
            })
            .map_err(|err| {
                DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
                    disposition: DiscoveryDisposition::ValueRefusal,
                    member: Some(DiscoveryIdentifier::Local),
                    detail: DiscoveryRefusalDetail::SwarmLocators(err),
                })
            })?;
        let current_root = *decoded.view.target.object_root();
        match expected_root {
            None => expected_root = Some(current_root),
            Some(primary_root) if primary_root == current_root => {}
            Some(primary_root) => {
                return Err(DiscoveryError::from_refusal_detail(
                    DiscoveryRefusalDetailErrorParams {
                        disposition: DiscoveryDisposition::ValueRefusal,
                        member: Some(DiscoveryIdentifier::Local),
                        detail: DiscoveryRefusalDetail::QueryObjectRootMismatch {
                            expected_root: primary_root,
                            actual_root: current_root,
                        },
                    },
                ));
            }
        }
    }
    expected_root.ok_or_else(|| {
        DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
            disposition: DiscoveryDisposition::ValueRefusal,
            member: Some(DiscoveryIdentifier::Local),
            detail: DiscoveryRefusalDetail::Declaration(
                DiscoveryDeclarationError::EmptyQueryLocators,
            ),
        })
    })
}

impl LocalDiscoveryAdapter {
    pub(super) fn sample_monotonic_millis(
        &self,
        idempotency_key: StageIdempotencyKey,
    ) -> Result<u64, DiscoveryError> {
        let request = ClockRequestProduct::encode(EncodeClockRequestParams {
            form: ClockRequestForm::MonotonicSample,
            view: ClockRequestView::MonotonicSample,
        })
        .map_err(|decl_err| {
            let clock_err = ClockError::new(ClockErrorConstructorParams {
                disposition: ClockDisposition::ValueRefusal,
                cause: ClockErrorCause::from_member_error(decl_err),
            });
            LocalDiscoveryError::from_clock_error(ClockDependencyErrorParams {
                operation: ClockOperationKind::MonotonicSample,
                source: clock_err,
            })
            .into_discovery_error()
        })?;
        let timestamp = read_clock(
            &self.clock_deps,
            CallClockParams {
                identifier: self.clock_identifier,
                plan_params: ClockStagePlanParams {
                    required_authority_scope: ClockAuthorityScope::MonotonicReadOnly,
                    requested_form: ClockRequestForm::MonotonicSample,
                },
            },
            CallClockPayload {
                idempotency_key,
                envelope: ClockInvocationEnvelope::Fresh(request),
            },
        )
        .map_err(|clock_err| {
            LocalDiscoveryError::from_clock_error(ClockDependencyErrorParams {
                operation: ClockOperationKind::MonotonicSample,
                source: clock_err,
            })
            .into_discovery_error()
        })?;
        let decoded = timestamp
            .decode_receipt(ClockTimestampForm::Monotonic)
            .map_err(|decl_err| {
                let clock_err = ClockError::new(ClockErrorConstructorParams {
                    disposition: ClockDisposition::ValueRefusal,
                    cause: ClockErrorCause::from_member_error(decl_err),
                });
                LocalDiscoveryError::from_clock_error(ClockDependencyErrorParams {
                    operation: ClockOperationKind::MonotonicSample,
                    source: clock_err,
                })
                .into_discovery_error()
            })?;
        match decoded {
            ClockTimestampView::Monotonic { monotonic_millis } => Ok(monotonic_millis),
            ClockTimestampView::WallClock { .. }
            | ClockTimestampView::FreshnessEvaluated { .. }
            | ClockTimestampView::RetryWindowCompleted { .. } => {
                let clock_err = ClockError::new(ClockErrorConstructorParams {
                    disposition: ClockDisposition::ValueRefusal,
                    cause: ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal {
                        expected_slot: ClockProductSlot::TimestampOutput,
                    }),
                });
                Err(
                    LocalDiscoveryError::from_clock_error(ClockDependencyErrorParams {
                        operation: ClockOperationKind::MonotonicSample,
                        source: clock_err,
                    })
                    .into_discovery_error(),
                )
            }
        }
    }

    pub(super) async fn await_retry_backoff(
        &self,
        idempotency_key: StageIdempotencyKey,
        bounds: RetryBackoffBounds,
        attempt_index: u8,
    ) -> Result<(), DiscoveryError> {
        let attempt_u32 = u32::from(attempt_index);
        let computed_wait_millis = bounds
            .compute_backoff_delay(RetryBackoffDelayParams {
                attempt_index: attempt_u32,
                jitter_millis: 0_u64,
            })
            .map_err(|decl_err| {
                let clock_err = ClockError::new(ClockErrorConstructorParams {
                    disposition: ClockDisposition::ValueRefusal,
                    cause: ClockErrorCause::from_member_error(decl_err),
                });
                LocalDiscoveryError::from_clock_error(ClockDependencyErrorParams {
                    operation: ClockOperationKind::RetryBackoffWait,
                    source: clock_err,
                })
                .into_discovery_error()
            })?;
        emit_retry_backoff(RetryBackoffEventParams {
            initial_backoff_millis: self.declaration.retry_initial_backoff_millis(),
            backoff_ceiling_millis: self.declaration.retry_backoff_ceiling_millis(),
            max_retry_attempts: self.declaration.max_retry_attempts(),
            attempt_index,
            scheduled_wait_millis: computed_wait_millis,
        });
        let form = ClockRequestForm::RetryBackoffWait(bounds);
        let request = ClockRequestProduct::encode(EncodeClockRequestParams {
            form,
            view: ClockRequestView::RetryBackoffWait {
                attempt_index: attempt_u32,
                jitter_millis: 0_u64,
                computed_wait_millis,
            },
        })
        .map_err(|decl_err| {
            let clock_err = ClockError::new(ClockErrorConstructorParams {
                disposition: ClockDisposition::ValueRefusal,
                cause: ClockErrorCause::from_member_error(decl_err),
            });
            LocalDiscoveryError::from_clock_error(ClockDependencyErrorParams {
                operation: ClockOperationKind::RetryBackoffWait,
                source: clock_err,
            })
            .into_discovery_error()
        })?;
        let _completed = wait_clock_retry(
            &self.clock_deps,
            CallClockParams {
                identifier: self.clock_identifier,
                plan_params: ClockStagePlanParams {
                    required_authority_scope: ClockAuthorityScope::MonotonicReadAndWait,
                    requested_form: form,
                },
            },
            CallClockPayload {
                idempotency_key,
                envelope: ClockInvocationEnvelope::Fresh(request),
            },
        )
        .await
        .map_err(|clock_err| {
            LocalDiscoveryError::from_clock_error(ClockDependencyErrorParams {
                operation: ClockOperationKind::RetryBackoffWait,
                source: clock_err,
            })
            .into_discovery_error()
        })?;
        Ok(())
    }
}
