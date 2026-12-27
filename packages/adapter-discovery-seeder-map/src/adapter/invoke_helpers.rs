//! Query-target extraction, chain-observation context construction, monotonic deadline checks,
//! and split `clock-port/call` retry-backoff helpers for [`super::invoke`].

use std::num::NonZeroU64;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use chain_port::declaration::{ChainOperation, ReadDeploymentAndLocatorsInputForms};
use chain_port::ledger_views::{
    ChainIdentifier, ChainPqMultiRootHeaderParams, ChainReadObservationContext,
    ChainReadObservationContextConstructorParams, SettlementHeaderRoots,
    SettlementHeaderRootsConstructorParams, SettlementReference,
    ValidatedSettlementReferenceParams,
};
use clock_port::call::{CallClockParams, CallClockPayload, read_clock, wait_clock_retry};
use clock_port::declaration::{
    ClockAuthorityScope, ClockOperationKind, ClockRequestForm, ClockRequestProduct,
    ClockRequestView, ClockStagePlanParams, ClockTimestampForm, ClockTimestampView,
    EncodeClockRequestParams, RetryBackoffDelayParams,
};
use clock_port::error::{
    ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParams, ClockProductSlot,
    ClockRefusalDetail,
};
use discovery_port::declaration::DiscoveryLocatorQuery;
use discovery_port::error::{
    DiscoveryDisposition, DiscoveryError, DiscoveryRefusalDetail, DiscoveryRefusalDetailErrorParams,
};
use protocol_products::deployment_identity::{
    DeploymentId, ParameterSetDigest, SettlementTierIdentifier,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleRoot};
use protocol_products::swarm_locators::{
    DecodeSwarmLocatorParams, SwarmLocatorForm, SwarmLocatorTargetView,
};
use tracing::Span;

use crate::declaration::SEEDER_MAP_DISCOVERY_IDENTIFIER;
use crate::error::{
    CallDeadlineExpiredParams, DeploymentLocatorQueryRefusalParams, InnerClockErrorParams,
    MalformedLocatorHintParams, SeederMapDiscoveryError, SeederMapLocatorHintRejectReason,
};

use super::interface::SeederMapDiscoveryAdapter;
use super::telemetry::{emit_deadline_expired, emit_retry_wait};

pub(super) struct ExtractedQueryTarget {
    pub(super) deployment_id: DeploymentId,
    pub(super) parameter_set_digest: Option<ParameterSetDigest>,
    pub(super) object_root: MerkleRoot,
}

pub(super) fn extract_query_target(
    query: &DiscoveryLocatorQuery,
) -> Result<ExtractedQueryTarget, DiscoveryError> {
    let mut expected_target: Option<ExtractedQueryTarget> = None;
    for (idx, locator) in query.locators().iter().enumerate() {
        let accepted_form = if idx == 0 {
            query.query_form().swarm_locator_form()
        } else {
            locator.form()
        };
        let decoded = locator
            .decode_receipt(DecodeSwarmLocatorParams { accepted_form })
            .map_err(|locator_err| {
                DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
                    disposition: DiscoveryDisposition::ValueRefusal,
                    member: Some(SEEDER_MAP_DISCOVERY_IDENTIFIER),
                    detail: DiscoveryRefusalDetail::SwarmLocators(locator_err),
                })
            })?;
        let current = match decoded.view.target {
            SwarmLocatorTargetView::RootOnly { .. } => {
                return Err(SeederMapDiscoveryError::malformed_locator_hint(
                    MalformedLocatorHintParams {
                        reason: SeederMapLocatorHintRejectReason::NonDeploymentScopedLocator,
                    },
                )
                .into_discovery_error());
            }
            SwarmLocatorTargetView::DeploymentCiphertext {
                deployment_id,
                object_root,
            } => ExtractedQueryTarget {
                deployment_id,
                parameter_set_digest: None,
                object_root,
            },
            SwarmLocatorTargetView::DeploymentSidecar {
                deployment_id,
                parameter_set_digest,
                object_root,
            } => ExtractedQueryTarget {
                deployment_id,
                parameter_set_digest: Some(parameter_set_digest),
                object_root,
            },
        };
        match &expected_target {
            None => expected_target = Some(current),
            Some(primary) => {
                if current.object_root != primary.object_root {
                    return Err(DiscoveryError::from_refusal_detail(
                        DiscoveryRefusalDetailErrorParams {
                            disposition: DiscoveryDisposition::ValueRefusal,
                            member: Some(SEEDER_MAP_DISCOVERY_IDENTIFIER),
                            detail: DiscoveryRefusalDetail::QueryObjectRootMismatch {
                                expected_root: primary.object_root,
                                actual_root: current.object_root,
                            },
                        },
                    ));
                }
                if current.deployment_id != primary.deployment_id
                    || current.parameter_set_digest != primary.parameter_set_digest
                {
                    return Err(SeederMapDiscoveryError::malformed_locator_hint(
                        MalformedLocatorHintParams {
                            reason: SeederMapLocatorHintRejectReason::NonDeploymentScopedLocator,
                        },
                    )
                    .into_discovery_error());
                }
            }
        }
    }
    expected_target.ok_or_else(|| {
        SeederMapDiscoveryError::malformed_locator_hint(MalformedLocatorHintParams {
            reason: SeederMapLocatorHintRejectReason::InvalidLocatorEncoding,
        })
        .into_discovery_error()
    })
}

fn align_locator_form_scheme(
    form: SwarmLocatorForm,
    scheme_id: CommitmentSchemeId,
) -> SwarmLocatorForm {
    match form {
        SwarmLocatorForm::BitTorrentV1RootOnly { codec_kind, .. } => {
            SwarmLocatorForm::BitTorrentV1RootOnly {
                scheme_id,
                codec_kind,
            }
        }
        SwarmLocatorForm::BitTorrentV1DeploymentCiphertext { codec_kind, .. } => {
            SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                scheme_id,
                codec_kind,
            }
        }
        SwarmLocatorForm::BitTorrentV1DeploymentSidecar { codec_kind, .. } => {
            SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
                scheme_id,
                codec_kind,
            }
        }
        SwarmLocatorForm::MerkleStreamRootOnly { codec_kind, .. } => {
            SwarmLocatorForm::MerkleStreamRootOnly {
                scheme_id,
                codec_kind,
            }
        }
        SwarmLocatorForm::MerkleStreamDeploymentCiphertext { codec_kind, .. } => {
            SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
                scheme_id,
                codec_kind,
            }
        }
        SwarmLocatorForm::MerkleStreamDeploymentSidecar { codec_kind, .. } => {
            SwarmLocatorForm::MerkleStreamDeploymentSidecar {
                scheme_id,
                codec_kind,
            }
        }
    }
}

fn deterministic_jitter_millis(
    idempotency_key: StageIdempotencyKey,
    attempt_index: u32,
    upper_exclusive: u64,
) -> u64 {
    if upper_exclusive <= 1 {
        return 0_u64;
    }
    let corr = idempotency_key.correlation_id();
    let seed_bytes = [
        corr[0], corr[1], corr[2], corr[3], corr[4], corr[5], corr[6], corr[7],
    ];
    let mixed = u64::from_le_bytes(seed_bytes).wrapping_add(u64::from(attempt_index));
    mixed.rem_euclid(upper_exclusive)
}

pub(super) fn build_bootstrap_observation_context(
    chain_identifier: ChainIdentifier,
    chain_id_number: u64,
    tier: SettlementTierIdentifier,
    idempotency_key: StageIdempotencyKey,
) -> Result<ChainReadObservationContext, DiscoveryError> {
    let header_roots = match chain_identifier {
        ChainIdentifier::Base => {
            SettlementHeaderRoots::try_new(SettlementHeaderRootsConstructorParams::BaseEvm {
                block_hash: [1_u8; 32],
                state_root: [1_u8; 32],
            })
        }
        ChainIdentifier::ChainPq => SettlementHeaderRoots::try_new(
            SettlementHeaderRootsConstructorParams::ChainPqMultiRoot(Box::new(
                ChainPqMultiRootHeaderParams {
                    block_hash: [1_u8; 64],
                    state_root_64b: [1_u8; 64],
                    ancestry_mmr_root_64b: [1_u8; 64],
                    receipts_root_64b: [1_u8; 64],
                    tx_envelope_root_64b: [1_u8; 64],
                    witness_root_64b: [1_u8; 64],
                    validators_hash_64b: [1_u8; 64],
                    next_validators_hash_64b: [1_u8; 64],
                },
            )),
        ),
    }
    .map_err(|_| {
        SeederMapDiscoveryError::deployment_locator_query_refusal(
            DeploymentLocatorQueryRefusalParams {
                chain_operation: ChainOperation::CurrentSettlementReference,
            },
        )
        .into_discovery_error()
    })?;
    let chain_id_nz = NonZeroU64::new(chain_id_number).unwrap_or(NonZeroU64::MIN);
    let bootstrap_ref = SettlementReference::from_validated(ValidatedSettlementReferenceParams {
        chain_id_number: chain_id_nz,
        block_height: 0_u64,
        settlement_tier: tier,
        block_timestamp_unix_seconds: NonZeroU64::MIN,
        header_roots,
    });
    let observed_at_unix_millis = idempotency_key.issued_at_unix_millis().max(1_000_u64);
    ChainReadObservationContext::try_new(ChainReadObservationContextConstructorParams {
        settlement_reference: bootstrap_ref,
        observed_at_unix_millis,
        stage_idempotency_key: Some(idempotency_key),
        fencing_token: None,
        input_fingerprint: None,
    })
    .map_err(|_| {
        SeederMapDiscoveryError::deployment_locator_query_refusal(
            DeploymentLocatorQueryRefusalParams {
                chain_operation: ChainOperation::CurrentSettlementReference,
            },
        )
        .into_discovery_error()
    })
}

pub(super) fn build_reference_observation_context(
    reference: SettlementReference,
    idempotency_key: StageIdempotencyKey,
) -> Result<ChainReadObservationContext, DiscoveryError> {
    let ref_millis = reference
        .block_timestamp_unix_seconds()
        .saturating_mul(1_000_u64);
    let observed_at_unix_millis = idempotency_key
        .issued_at_unix_millis()
        .max(ref_millis)
        .max(1_u64);
    ChainReadObservationContext::try_new(ChainReadObservationContextConstructorParams {
        settlement_reference: reference,
        observed_at_unix_millis,
        stage_idempotency_key: Some(idempotency_key),
        fencing_token: None,
        input_fingerprint: None,
    })
    .map_err(|_| {
        SeederMapDiscoveryError::deployment_locator_query_refusal(
            DeploymentLocatorQueryRefusalParams {
                chain_operation: ChainOperation::ReadDeploymentAndLocators,
            },
        )
        .into_discovery_error()
    })
}

fn clock_timestamp_decode_error(clock_operation: ClockOperationKind) -> DiscoveryError {
    SeederMapDiscoveryError::from_clock_error(InnerClockErrorParams {
        clock_operation,
        source: ClockError::new(ClockErrorConstructorParams {
            disposition: ClockDisposition::ValueRefusal,
            cause: ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal {
                expected_slot: ClockProductSlot::TimestampOutput,
            }),
        }),
    })
    .into_discovery_error()
}

impl SeederMapDiscoveryAdapter {
    pub(super) fn read_monotonic_millis(
        &self,
        idempotency_key: StageIdempotencyKey,
    ) -> Result<u64, DiscoveryError> {
        let request = ClockRequestProduct::encode(EncodeClockRequestParams {
            form: ClockRequestForm::MonotonicSample,
            view: ClockRequestView::MonotonicSample,
        })
        .map_err(|_| clock_timestamp_decode_error(ClockOperationKind::MonotonicSample))?;
        let timestamp = read_clock(
            &self.clock_deps,
            CallClockParams {
                identifier: self.clock_identifier,
                plan_params: ClockStagePlanParams {
                    required_authority_scope: self.required_clock_scope,
                    requested_form: ClockRequestForm::MonotonicSample,
                },
            },
            CallClockPayload {
                idempotency_key,
                envelope: clock_port::port::ClockInvocationEnvelope::Fresh(request),
            },
        )
        .map_err(|clock_err| {
            SeederMapDiscoveryError::from_clock_error(InnerClockErrorParams {
                clock_operation: ClockOperationKind::MonotonicSample,
                source: clock_err,
            })
            .into_discovery_error()
        })?;
        match timestamp.decode_receipt(ClockTimestampForm::Monotonic) {
            Ok(ClockTimestampView::Monotonic { monotonic_millis }) => Ok(monotonic_millis),
            Ok(
                ClockTimestampView::WallClock { .. }
                | ClockTimestampView::FreshnessEvaluated { .. }
                | ClockTimestampView::RetryWindowCompleted { .. },
            )
            | Err(_) => Err(clock_timestamp_decode_error(
                ClockOperationKind::MonotonicSample,
            )),
        }
    }

    pub(super) fn remaining_deadline_or_expire(
        &self,
        span: &Span,
        idempotency_key: StageIdempotencyKey,
        deadline_monotonic_millis: u64,
        clock_operation: ClockOperationKind,
    ) -> Result<u64, DiscoveryError> {
        let now_millis = self.read_monotonic_millis(idempotency_key)?;
        match deadline_monotonic_millis.checked_sub(now_millis) {
            Some(remaining) if remaining > 0 => Ok(remaining),
            Some(_) | None => {
                let deadline_millis = self.settings.call_deadline_millis();
                emit_deadline_expired(span, deadline_millis);
                Err(
                    SeederMapDiscoveryError::call_deadline_expired(CallDeadlineExpiredParams {
                        clock_operation,
                        deadline_millis,
                    })
                    .into_discovery_error(),
                )
            }
        }
    }

    pub(super) async fn try_retry_wait(
        &self,
        span: &Span,
        idempotency_key: StageIdempotencyKey,
        attempt_index: u32,
        deadline_monotonic_millis: u64,
    ) -> Result<bool, DiscoveryError> {
        let Some(bounds) = self.retry_backoff_bounds else {
            return Ok(false);
        };
        if attempt_index >= u32::from(self.settings.max_retry_attempts()) {
            return Ok(false);
        }
        let jitter_millis =
            deterministic_jitter_millis(idempotency_key, attempt_index, bounds.base_delay_millis());
        let computed_wait_millis = bounds
            .compute_backoff_delay(RetryBackoffDelayParams {
                attempt_index,
                jitter_millis,
            })
            .map_err(|_| clock_timestamp_decode_error(ClockOperationKind::RetryBackoffWait))?;
        let remaining_millis = self.remaining_deadline_or_expire(
            span,
            idempotency_key,
            deadline_monotonic_millis,
            ClockOperationKind::RetryBackoffWait,
        )?;
        if computed_wait_millis > remaining_millis {
            let deadline_millis = self.settings.call_deadline_millis();
            emit_deadline_expired(span, deadline_millis);
            return Err(SeederMapDiscoveryError::call_deadline_expired(
                CallDeadlineExpiredParams {
                    clock_operation: ClockOperationKind::RetryBackoffWait,
                    deadline_millis,
                },
            )
            .into_discovery_error());
        }

        emit_retry_wait(span, attempt_index, computed_wait_millis);

        let wait_form = ClockRequestForm::RetryBackoffWait(bounds);
        let request = ClockRequestProduct::encode(EncodeClockRequestParams {
            form: wait_form,
            view: ClockRequestView::RetryBackoffWait {
                attempt_index,
                jitter_millis,
                computed_wait_millis,
            },
        })
        .map_err(|_| clock_timestamp_decode_error(ClockOperationKind::RetryBackoffWait))?;
        let timestamp = wait_clock_retry(
            &self.clock_deps,
            CallClockParams {
                identifier: self.clock_identifier,
                plan_params: ClockStagePlanParams {
                    required_authority_scope: ClockAuthorityScope::MonotonicReadAndWait,
                    requested_form: wait_form,
                },
            },
            CallClockPayload {
                idempotency_key,
                envelope: clock_port::port::ClockInvocationEnvelope::Fresh(request),
            },
        )
        .await
        .map_err(|clock_err| {
            SeederMapDiscoveryError::from_clock_error(InnerClockErrorParams {
                clock_operation: ClockOperationKind::RetryBackoffWait,
                source: clock_err,
            })
            .into_discovery_error()
        })?;
        match timestamp.decode_receipt(ClockTimestampForm::RetryWindowCompleted(bounds)) {
            Ok(ClockTimestampView::RetryWindowCompleted { .. }) => Ok(true),
            Ok(
                ClockTimestampView::WallClock { .. }
                | ClockTimestampView::Monotonic { .. }
                | ClockTimestampView::FreshnessEvaluated { .. },
            )
            | Err(_) => Err(clock_timestamp_decode_error(
                ClockOperationKind::RetryBackoffWait,
            )),
        }
    }

    pub(super) fn runtime_deployment_locators_input_forms(
        &self,
        expected_scheme: CommitmentSchemeId,
    ) -> ReadDeploymentAndLocatorsInputForms {
        let mut forms = self.deployment_locators_input_forms;
        if self.chain_identifier == ChainIdentifier::Base
            && !forms.compatibility_statement_form.uses_lattice_algebra()
        {
            forms.ciphertext_locator_form =
                align_locator_form_scheme(forms.ciphertext_locator_form, expected_scheme);
            forms.sidecar_locator_form =
                align_locator_form_scheme(forms.sidecar_locator_form, expected_scheme);
        }
        forms
    }
}
