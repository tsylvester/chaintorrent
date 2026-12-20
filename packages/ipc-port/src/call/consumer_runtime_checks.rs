//! Runtime least-authority, principal-authentication, and mutating-key/fingerprint value-refusal and recovery checks (cases 1–6) for [`super::consumer_contract`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, InputFingerprint, InputFingerprintConstructorParams, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParams,
};
use boundary_wrappers::secret_wrapper::{
    KeyedDigest, SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId,
    PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdView,
    ProtocolBytes64PrincipalView,
};

use crate::declaration::{
    IpcCallerAuthorityTier, IpcControlPrincipalConstructorParams,
    IpcControlPrincipalFormDescriptor, IpcControlPrincipalProduct, IpcControlPrincipalView,
    IpcDeclarationError, IpcFrameDirection, IpcFrameEnvelopeConstructorParams,
    IpcFrameEnvelopeProduct, IpcFrameEnvelopeView, IpcIdentifier, IpcPlanParameters,
    IpcPlanParametersConstructorParams, IpcPrincipalAuthMechanism,
};
use crate::port::IpcInput;

use super::call_ipc;
use super::consumer_malformed_checks::assert_value_refusal_and_recovery;
use super::consumer_presence_checks::verify_presence_runtime_value_refusals;
use super::contract_fixtures::{
    build_aligned_caller_principal, build_recovery_baseline, clone_optional_nonce_via_decode,
    compute_aligned_fingerprint, installing_principal_for_form,
};
use super::contract_samples::materialize_single_seeded_sample;
use super::interface::{
    IpcCallDeps, IpcCallPayload, IpcContractFixturePayload, IpcContractViolation,
};
use super::interface_contract::{
    AcceptedFormCombination, AlignedCallerPrincipalResult, ContractCountResult,
    ContractPrincipalIdResult, ContractUnitResult, MaterializedCallSample, RuntimeRefusalContext,
    SingleSampleParams,
};

fn build_principal_with_fill(
    member_id: IpcIdentifier,
    form: PrincipalIdFormDescriptor,
    fill_byte: u8,
) -> ContractPrincipalIdResult {
    match form {
        PrincipalIdFormDescriptor::EvmBytes20 => {
            PrincipalId::try_new(PrincipalIdConstructorParams {
                form_descriptor: form,
                view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                    bytes: [fill_byte; EVM_PRINCIPAL_ID_BYTES],
                }),
            })
        }
        PrincipalIdFormDescriptor::ProtocolBytes64 => {
            PrincipalId::try_new(PrincipalIdConstructorParams {
                form_descriptor: form,
                view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
                    bytes: [fill_byte; BYTES64_IDENTIFIER_BYTES],
                }),
            })
        }
    }
    .map_err(|err| IpcContractViolation::SampleEncoding {
        member_id,
        source: IpcDeclarationError::DeploymentIdentity(err),
    })
}

fn different_principal_same_form(
    member_id: IpcIdentifier,
    original: &PrincipalId,
) -> ContractPrincipalIdResult {
    let form = original.form_descriptor();
    let candidate_a = build_principal_with_fill(member_id, form, 0x1D_u8)?;
    if &candidate_a != original {
        return Ok(candidate_a);
    }
    build_principal_with_fill(member_id, form, 0x2E_u8)
}

fn build_wrong_principal_caller(
    member_id: IpcIdentifier,
    control_combo: &AcceptedFormCombination,
    fixture: &IpcContractFixturePayload,
    wrong_principal_id: &PrincipalId,
) -> AlignedCallerPrincipalResult {
    let auth_token = match control_combo.caller_principal_form {
        IpcControlPrincipalFormDescriptor::ControlPrincipalTokenFile {
            token_secret_form, ..
        } => fixture.control_auth_tokens.get(&token_secret_form).cloned(),
        IpcControlPrincipalFormDescriptor::PackageCallerOnly
        | IpcControlPrincipalFormDescriptor::ControlPrincipalPeerCreds { .. } => None,
    };
    IpcControlPrincipalProduct::try_new(IpcControlPrincipalConstructorParams {
        form_descriptor: control_combo.caller_principal_form,
        view: IpcControlPrincipalView {
            authority_tier: control_combo.inbound_frame_form.authority_tier(),
            auth_mechanism: control_combo.caller_principal_form.auth_mechanism(),
            principal: Some(wrong_principal_id.clone()),
            auth_token,
        },
    })
    .map_err(|source| IpcContractViolation::SampleEncoding { member_id, source })
}

fn build_wrong_token_caller(
    member_id: IpcIdentifier,
    token_combo: &AcceptedFormCombination,
    principal_form: PrincipalIdFormDescriptor,
    token_secret_form: SecretFormDescriptor,
    fixture: &IpcContractFixturePayload,
    wrong_bytes: &[u8],
) -> AlignedCallerPrincipalResult {
    let wrong_token = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: token_secret_form,
        secret_bytes: wrong_bytes.to_vec(),
    })
    .map_err(|err| IpcContractViolation::SampleEncoding {
        member_id,
        source: IpcDeclarationError::SecretWrapper(err),
    })?;
    IpcControlPrincipalProduct::try_new(IpcControlPrincipalConstructorParams {
        form_descriptor: token_combo.caller_principal_form,
        view: IpcControlPrincipalView {
            authority_tier: token_combo.inbound_frame_form.authority_tier(),
            auth_mechanism: IpcPrincipalAuthMechanism::UserOnlyTokenFile,
            principal: Some(installing_principal_for_form(fixture, principal_form)),
            auth_token: Some(wrong_token),
        },
    })
    .map_err(|source| IpcContractViolation::SampleEncoding { member_id, source })
}

fn increment_count(member_id: IpcIdentifier, current: usize, delta: usize) -> ContractCountResult {
    current
        .checked_add(delta)
        .ok_or(IpcContractViolation::SampleEncoding {
            member_id,
            source: IpcDeclarationError::ArithmeticOverflow,
        })
}

async fn verify_replaced_caller_refusal(
    deps: &IpcCallDeps,
    member_id: IpcIdentifier,
    fixture: &IpcContractFixturePayload,
    sample: MaterializedCallSample,
    dispatched_caller: IpcControlPrincipalProduct,
    expected_caller: &IpcControlPrincipalProduct,
) -> ContractUnitResult {
    let twin_nonce = clone_optional_nonce_via_decode(
        member_id,
        sample.call_payload.input.presence_nonce.as_ref(),
    )?;
    let result = call_ipc(
        deps,
        sample.call_params,
        IpcCallPayload {
            idempotency_key: sample.call_payload.idempotency_key,
            input_fingerprint: sample.call_payload.input_fingerprint,
            observed_at_unix_millis: fixture.observed_at_unix_millis,
            input: IpcInput {
                inbound_frame: sample.call_payload.input.inbound_frame,
                caller_principal: dispatched_caller,
                presence_nonce: sample.call_payload.input.presence_nonce,
            },
        },
    )
    .await;
    assert_value_refusal_and_recovery(
        member_id,
        sample.expected_operation,
        result,
        expected_caller,
        twin_nonce.as_ref(),
    )
}

pub(super) async fn verify_runtime_value_refusals(
    ctx: RuntimeRefusalContext<'_>,
) -> ContractCountResult {
    let member_id = ctx.member_id;
    let fixture = ctx.fixture;
    let mut verified: usize = 0;

    let Some(first_entry) = ctx.combinations.first() else {
        return Err(IpcContractViolation::NoAcceptedFormCombinations { member_id });
    };
    let first_combo = &first_entry.combination;
    let first_accepted = &first_entry.accepted_forms;

    // 1. Disallowed operation (allowlist omits the operation carried by inbound_frame).
    if first_combo.plan_params.allowed_operations().len() >= 2 {
        let mut ops = first_combo.plan_params.allowed_operations().iter().copied();
        if let (Some(kept_op), Some(omitted_op)) = (ops.next(), ops.next()) {
            let sample = materialize_single_seeded_sample(SingleSampleParams {
                member_id,
                combo: first_combo,
                accepted_forms: first_accepted,
                fixture,
                seed: ctx.seed.wrapping_add(301_u64),
                combo_salt: 30_001_u64,
            })?;
            let restricted_plan = IpcPlanParameters::try_new(IpcPlanParametersConstructorParams {
                endpoint_label: first_combo.plan_params.endpoint_label().clone(),
                frame_bound: first_combo.frame_bound,
                allowed_operations: BTreeSet::from([kept_op]),
                max_caller_authority_tier: first_combo.plan_params.max_caller_authority_tier(),
                required_presence_surfaces: first_combo
                    .plan_params
                    .required_presence_surfaces()
                    .clone(),
                presence_ttl_millis: first_combo.plan_params.presence_ttl_millis(),
                request_deadline_millis: first_combo.plan_params.request_deadline_millis(),
            })
            .map_err(|source| IpcContractViolation::SampleEncoding { member_id, source })?;
            let frame = IpcFrameEnvelopeProduct::try_new(IpcFrameEnvelopeConstructorParams {
                form_descriptor: first_combo.inbound_frame_form,
                view: IpcFrameEnvelopeView {
                    direction: IpcFrameDirection::Inbound,
                    operation: omitted_op,
                    correlation_id: sample.expected_correlation_id,
                    idempotency_key: sample.expected_frame_idempotency_key,
                    payload_body: b"disallowed-op".to_vec(),
                },
            })
            .map_err(|source| IpcContractViolation::SampleEncoding { member_id, source })?;
            let baseline = build_recovery_baseline(
                member_id,
                first_combo,
                fixture,
                sample.call_payload.input.presence_nonce.as_ref(),
            )?;
            let fp = compute_aligned_fingerprint(
                member_id,
                fixture,
                &frame,
                &sample.call_payload.input.caller_principal,
                sample.call_payload.input.presence_nonce.as_ref(),
            )?;
            let mut call_params = sample.call_params;
            call_params.port_params.plan_params = restricted_plan;
            let result = call_ipc(
                ctx.deps,
                call_params,
                IpcCallPayload {
                    idempotency_key: sample.call_payload.idempotency_key,
                    input_fingerprint: fp.input_fingerprint,
                    observed_at_unix_millis: fixture.observed_at_unix_millis,
                    input: IpcInput {
                        inbound_frame: frame,
                        caller_principal: sample.call_payload.input.caller_principal,
                        presence_nonce: sample.call_payload.input.presence_nonce,
                    },
                },
            )
            .await;
            assert_value_refusal_and_recovery(
                member_id,
                omitted_op,
                result,
                &baseline.expected_principal,
                baseline.expected_nonce.as_ref(),
            )?;
            verified = increment_count(member_id, verified, 1)?;
        }
    }

    // 2. Escalation attempt: AnyLocalCaller (PackageCallerOnly) attempting a higher-tier operation.
    if let Some(control_entry) = ctx.combinations.iter().find(|entry| {
        entry.combination.caller_principal_form
            != IpcControlPrincipalFormDescriptor::PackageCallerOnly
    }) {
        let sample = materialize_single_seeded_sample(SingleSampleParams {
            member_id,
            combo: &control_entry.combination,
            accepted_forms: &control_entry.accepted_forms,
            fixture,
            seed: ctx.seed.wrapping_add(307_u64),
            combo_salt: 30_002_u64,
        })?;
        let pkg_a = build_aligned_caller_principal(
            member_id,
            IpcControlPrincipalFormDescriptor::PackageCallerOnly,
            IpcCallerAuthorityTier::AnyLocalCaller,
            fixture,
        )?;
        let pkg_b = build_aligned_caller_principal(
            member_id,
            IpcControlPrincipalFormDescriptor::PackageCallerOnly,
            IpcCallerAuthorityTier::AnyLocalCaller,
            fixture,
        )?;
        verify_replaced_caller_refusal(ctx.deps, member_id, fixture, sample, pkg_a, &pkg_b).await?;
        verified = increment_count(member_id, verified, 1)?;
    }

    // 3. Unconfirmed ControlPrincipal attempting a presence-required operation.
    if let Some(presence_entry) = ctx
        .combinations
        .iter()
        .find(|entry| entry.combination.presence_nonce_form.is_some())
    {
        let presence_combo = &presence_entry.combination;
        let sample = materialize_single_seeded_sample(SingleSampleParams {
            member_id,
            combo: presence_combo,
            accepted_forms: &presence_entry.accepted_forms,
            fixture,
            seed: ctx.seed.wrapping_add(311_u64),
            combo_salt: 30_003_u64,
        })?;
        let unconfirmed_a = build_aligned_caller_principal(
            member_id,
            presence_combo.caller_principal_form,
            IpcCallerAuthorityTier::ControlPrincipal,
            fixture,
        )?;
        let unconfirmed_b = build_aligned_caller_principal(
            member_id,
            presence_combo.caller_principal_form,
            IpcCallerAuthorityTier::ControlPrincipal,
            fixture,
        )?;
        verify_replaced_caller_refusal(
            ctx.deps,
            member_id,
            fixture,
            sample,
            unconfirmed_a,
            &unconfirmed_b,
        )
        .await?;
        verified = increment_count(member_id, verified, 1)?;
    }

    // 4. Wrong installing PrincipalId.
    if let Some(control_entry) = ctx.combinations.iter().find(|entry| {
        entry
            .combination
            .caller_principal_form
            .principal_form()
            .is_some()
    }) && let Some(pf) = control_entry
        .combination
        .caller_principal_form
        .principal_form()
    {
        let control_combo = &control_entry.combination;
        let sample = materialize_single_seeded_sample(SingleSampleParams {
            member_id,
            combo: control_combo,
            accepted_forms: &control_entry.accepted_forms,
            fixture,
            seed: ctx.seed.wrapping_add(313_u64),
            combo_salt: 30_004_u64,
        })?;
        let installing = installing_principal_for_form(fixture, pf);
        let wrong_id = different_principal_same_form(member_id, &installing)?;
        let wrong_a = build_wrong_principal_caller(member_id, control_combo, fixture, &wrong_id)?;
        let wrong_b = build_wrong_principal_caller(member_id, control_combo, fixture, &wrong_id)?;
        verify_replaced_caller_refusal(ctx.deps, member_id, fixture, sample, wrong_a, &wrong_b)
            .await?;
        verified = increment_count(member_id, verified, 1)?;
    }

    // 5. Wrong VerificationSecret token bytes on ControlPrincipalTokenFile.
    if let Some(token_entry) =
        ctx.combinations
            .iter()
            .find(|entry| match entry.combination.caller_principal_form {
                IpcControlPrincipalFormDescriptor::ControlPrincipalTokenFile { .. } => true,
                IpcControlPrincipalFormDescriptor::PackageCallerOnly
                | IpcControlPrincipalFormDescriptor::ControlPrincipalPeerCreds { .. } => false,
            })
        && let IpcControlPrincipalFormDescriptor::ControlPrincipalTokenFile {
            principal_form,
            token_secret_form,
            ..
        } = token_entry.combination.caller_principal_form
    {
        let token_combo = &token_entry.combination;
        let sample = materialize_single_seeded_sample(SingleSampleParams {
            member_id,
            combo: token_combo,
            accepted_forms: &token_entry.accepted_forms,
            fixture,
            seed: ctx.seed.wrapping_add(317_u64),
            combo_salt: 30_005_u64,
        })?;
        let mut wrong_bytes = fixture
            .control_auth_tokens
            .get(&token_secret_form)
            .map(|w| w.expose_secret_bytes().to_vec())
            .ok_or(IpcContractViolation::MissingControlAuthToken {
                expected_form: token_secret_form,
            })?;
        if let Some(first) = wrong_bytes.first_mut() {
            *first ^= 0xFF_u8;
        }
        let bad_a = build_wrong_token_caller(
            member_id,
            token_combo,
            principal_form,
            token_secret_form,
            fixture,
            &wrong_bytes,
        )?;
        let bad_b = build_wrong_token_caller(
            member_id,
            token_combo,
            principal_form,
            token_secret_form,
            fixture,
            &wrong_bytes,
        )?;
        verify_replaced_caller_refusal(ctx.deps, member_id, fixture, sample, bad_a, &bad_b).await?;
        verified = increment_count(member_id, verified, 1)?;
    }

    // 6. Mismatched mutating StageIdempotencyKey and mismatched InputFingerprint.
    if let Some(mutating_entry) = ctx.combinations.iter().find(|entry| {
        entry
            .combination
            .inbound_frame_form
            .requires_idempotency_key()
    }) {
        let mutating_combo = &mutating_entry.combination;
        let mutating_accepted = &mutating_entry.accepted_forms;

        let sample_key = materialize_single_seeded_sample(SingleSampleParams {
            member_id,
            combo: mutating_combo,
            accepted_forms: mutating_accepted,
            fixture,
            seed: ctx.seed.wrapping_add(331_u64),
            combo_salt: 30_006_u64,
        })?;
        let mut alt_digest = *sample_key
            .call_payload
            .idempotency_key
            .stage_identity_digest();
        alt_digest[0] ^= 0xFF_u8;
        if alt_digest.iter().all(|&b| b == 0_u8) {
            alt_digest[0] = 1_u8;
        }
        let mismatched_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
            scope_kind: IdempotencyScopeKind::StageExecution,
            correlation_id: sample_key.expected_correlation_id,
            stage_identity_digest: alt_digest,
            issued_at_unix_millis: sample_key
                .call_payload
                .idempotency_key
                .issued_at_unix_millis(),
        })
        .map_err(|err| IpcContractViolation::SampleEncoding {
            member_id,
            source: IpcDeclarationError::IdempotencyPrimitive(err),
        })?;
        let baseline_a = build_recovery_baseline(
            member_id,
            mutating_combo,
            fixture,
            sample_key.call_payload.input.presence_nonce.as_ref(),
        )?;
        let res_key = call_ipc(
            ctx.deps,
            sample_key.call_params,
            IpcCallPayload {
                idempotency_key: mismatched_key,
                input_fingerprint: sample_key.call_payload.input_fingerprint,
                observed_at_unix_millis: fixture.observed_at_unix_millis,
                input: sample_key.call_payload.input,
            },
        )
        .await;
        assert_value_refusal_and_recovery(
            member_id,
            sample_key.expected_operation,
            res_key,
            &baseline_a.expected_principal,
            baseline_a.expected_nonce.as_ref(),
        )?;
        verified = increment_count(member_id, verified, 1)?;

        let sample_fp = materialize_single_seeded_sample(SingleSampleParams {
            member_id,
            combo: mutating_combo,
            accepted_forms: mutating_accepted,
            fixture,
            seed: ctx.seed.wrapping_add(337_u64),
            combo_salt: 30_007_u64,
        })?;
        let mut bad_fp_bytes = *sample_fp.call_payload.input_fingerprint.as_bytes();
        bad_fp_bytes[0] ^= 0xFF_u8;
        if bad_fp_bytes.iter().all(|&b| b == 0_u8) {
            bad_fp_bytes[0] = 1_u8;
        }
        let bad_fp = InputFingerprint::try_new(InputFingerprintConstructorParams {
            digest: KeyedDigest {
                bytes: bad_fp_bytes,
            },
        })
        .map_err(|err| IpcContractViolation::SampleEncoding {
            member_id,
            source: IpcDeclarationError::IdempotencyPrimitive(err),
        })?;
        let baseline_b = build_recovery_baseline(
            member_id,
            mutating_combo,
            fixture,
            sample_fp.call_payload.input.presence_nonce.as_ref(),
        )?;
        let res_fp = call_ipc(
            ctx.deps,
            sample_fp.call_params,
            IpcCallPayload {
                idempotency_key: sample_fp.call_payload.idempotency_key,
                input_fingerprint: bad_fp,
                observed_at_unix_millis: fixture.observed_at_unix_millis,
                input: sample_fp.call_payload.input,
            },
        )
        .await;
        assert_value_refusal_and_recovery(
            member_id,
            sample_fp.expected_operation,
            res_fp,
            &baseline_b.expected_principal,
            baseline_b.expected_nonce.as_ref(),
        )?;
        verified = increment_count(member_id, verified, 1)?;
    }

    // 7-11. Interactive XA-02 presence-nonce runtime refusals.
    let presence_count = verify_presence_runtime_value_refusals(&ctx).await?;
    increment_count(member_id, verified, presence_count)
}
