//! Synchronous fixture validation, accepted combination enumeration, and aligned principal/fingerprint/recovery helpers for [`super`] contract runners.

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::MIN_ISSUED_AT_UNIX_MILLIS;
use boundary_wrappers::secret_wrapper::SecretMaterialKind;
use protocol_products::deployment_identity::{PrincipalId, PrincipalIdFormDescriptor};

use crate::declaration::{
    IpcCallerAuthorityTier, IpcControlPrincipalConstructorParams,
    IpcControlPrincipalFormDescriptor, IpcControlPrincipalProduct, IpcControlPrincipalView,
    IpcDeclarationError, IpcEndpointLabel, IpcEndpointLabelConstructorParams,
    IpcFrameBoundFormDescriptor, IpcFrameDirection, IpcFrameEnvelopeFormDescriptor,
    IpcFrameEnvelopeProduct, IpcFrameFingerprintParams, IpcIdentifier, IpcMemberDeclaration,
    IpcOperationIdentifier, IpcPlanParameters, IpcPlanParametersConstructorParams,
    IpcPresenceNonceFormDescriptor, IpcPrincipalAuthMechanism, IpcProductKeyedDigestParams,
    PresenceNonceKeyedDigestParams, PresenceNonceReceiptParams, SingleUsePresenceNonce,
    SingleUsePresenceNonceConstructorParams,
};
use crate::port::{
    IpcControlPrincipalBinding, IpcPortAuthorityBinding, IpcPresenceEscalationBinding,
};

use super::interface::{
    IpcCallDeps, IpcContractFixturePayload, IpcContractRunnerParams, IpcContractViolation,
};
use super::interface_contract::{
    AcceptedFormCombination, AcceptedFormCombinationsResult, AlignedCallerPrincipalResult,
    AlignedFingerprint, AlignedFingerprintResult, ClonedNonceResult, NonceTimeWindow,
    NonceTimeWindowResult, OptionalClonedNonceResult, OutboundFramePolicy, RecoveryBaselinePair,
    RecoveryBaselinePairResult, ValidatedContractFixtures, ValidatedContractFixturesResult,
};

const CONTRACT_ENDPOINT_LABEL: &str = "chaintorrent.contract.ipc-v1";
const CONTRACT_REQUEST_DEADLINE_MILLIS: u64 = 5_000_u64;
pub(super) const CONTRACT_ISSUED_OFFSET_MILLIS: u64 = 1_000_u64;

pub(super) fn installing_principal_for_form(
    fixture: &IpcContractFixturePayload,
    form: PrincipalIdFormDescriptor,
) -> PrincipalId {
    match form {
        PrincipalIdFormDescriptor::EvmBytes20 => fixture.installing_evm_principal.clone(),
        PrincipalIdFormDescriptor::ProtocolBytes64 => fixture.installing_pq_principal.clone(),
    }
}

pub(super) fn derive_chacha_seed(seed: u64, salt: u64) -> [u8; 32] {
    let seed_bytes = seed.to_le_bytes();
    let salt_bytes = salt.to_le_bytes();
    let mut out = [0_u8; 32];
    for (idx, slot) in out.iter_mut().enumerate() {
        let s = seed_bytes.get(idx & 7).copied().unwrap_or(0x5A_u8);
        let t = salt_bytes.get(idx & 7).copied().unwrap_or(0xA5_u8);
        let i = u8::try_from(idx).unwrap_or(0_u8);
        *slot = s ^ t.wrapping_mul(31_u8) ^ i.wrapping_mul(13_u8);
    }
    out
}

fn frame_bound_within_ceiling(
    candidate: IpcFrameBoundFormDescriptor,
    ceiling: IpcFrameBoundFormDescriptor,
) -> bool {
    let IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes: cand_in,
        max_outbound_frame_bytes: cand_out,
        max_inbound_queue_depth: cand_q,
    } = candidate;
    let IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes: ceil_in,
        max_outbound_frame_bytes: ceil_out,
        max_inbound_queue_depth: ceil_q,
    } = ceiling;
    cand_in <= ceil_in && cand_out <= ceil_out && cand_q <= ceil_q
}

fn matching_operations_for_tier(
    declaration: &IpcMemberDeclaration,
    authority_tier: IpcCallerAuthorityTier,
    requires_idempotency_key: bool,
) -> BTreeSet<IpcOperationIdentifier> {
    declaration
        .supported_operations()
        .iter()
        .copied()
        .filter(|op| {
            authority_tier.satisfies_required_tier(op.required_authority_tier())
                && op.is_mutating() == requires_idempotency_key
                && (authority_tier == IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence)
                    == op.requires_local_presence()
        })
        .collect()
}

fn build_control_binding(
    fixture: &IpcContractFixturePayload,
    caller_principal_form: IpcControlPrincipalFormDescriptor,
) -> Option<IpcControlPrincipalBinding> {
    let principal_form = caller_principal_form.principal_form()?;
    Some(IpcControlPrincipalBinding {
        installing_principal: installing_principal_for_form(fixture, principal_form),
        accepted_principal_forms: BTreeSet::from([caller_principal_form]),
        expected_token_secret_form: caller_principal_form.token_secret_form(),
    })
}

pub(super) fn validate_contract_fixtures(
    deps: &IpcCallDeps,
    params: &IpcContractRunnerParams,
    payload: &IpcContractFixturePayload,
) -> ValidatedContractFixturesResult {
    if params.sample_count_per_form == 0 {
        return Err(IpcContractViolation::ZeroSampleCount);
    }
    if payload.observed_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
        return Err(IpcContractViolation::ZeroObservedTimestamp);
    }
    let actual_evm_form = payload.installing_evm_principal.form_descriptor();
    if actual_evm_form != PrincipalIdFormDescriptor::EvmBytes20 {
        return Err(IpcContractViolation::InstallingPrincipalForm {
            expected_form: PrincipalIdFormDescriptor::EvmBytes20,
            actual_form: actual_evm_form,
        });
    }
    let actual_pq_form = payload.installing_pq_principal.form_descriptor();
    if actual_pq_form != PrincipalIdFormDescriptor::ProtocolBytes64 {
        return Err(IpcContractViolation::InstallingPrincipalForm {
            expected_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            actual_form: actual_pq_form,
        });
    }
    let digest_key_form = payload.fingerprint_digest_key.form_descriptor();
    if digest_key_form.material_kind() != SecretMaterialKind::VerificationSecret {
        return Err(IpcContractViolation::FingerprintDigestKeyForm {
            actual_form: digest_key_form,
        });
    }
    for &principal_form in params.declaration.accepted_principal_forms() {
        if let IpcControlPrincipalFormDescriptor::ControlPrincipalTokenFile {
            token_secret_form,
            ..
        } = principal_form
        {
            let matched = payload
                .control_auth_tokens
                .get(&token_secret_form)
                .is_some_and(|wrapper| wrapper.form_descriptor() == token_secret_form);
            if !matched {
                return Err(IpcContractViolation::MissingControlAuthToken {
                    expected_form: token_secret_form,
                });
            }
        }
    }
    let member_id = params.declaration.member_id();
    if !deps.members.contains_key(&member_id) {
        return Err(IpcContractViolation::UnregisteredMember { member_id });
    }

    let combinations = enumerate_accepted_combinations(&params.declaration, payload)?;
    if combinations.is_empty() {
        return Err(IpcContractViolation::NoAcceptedFormCombinations { member_id });
    }

    Ok(ValidatedContractFixtures {
        member_id,
        combinations,
    })
}

fn enumerate_accepted_combinations(
    declaration: &IpcMemberDeclaration,
    fixture: &IpcContractFixturePayload,
) -> AcceptedFormCombinationsResult {
    let member_id = declaration.member_id();
    let endpoint_label = IpcEndpointLabel::try_new(IpcEndpointLabelConstructorParams {
        label: CONTRACT_ENDPOINT_LABEL.to_owned(),
    })
    .map_err(|source| IpcContractViolation::SampleEncoding { member_id, source })?;

    let mut combinations = Vec::new();
    for &frame_bound in declaration.accepted_frame_bounds() {
        let mut outbound_policies: BTreeSet<OutboundFramePolicy> = BTreeSet::new();
        for &outbound_form in declaration.emitted_outbound_frame_forms() {
            if frame_bound_within_ceiling(outbound_form.frame_bound(), frame_bound) {
                let _ = outbound_policies.insert(OutboundFramePolicy {
                    authority_tier: outbound_form.authority_tier(),
                    requires_idempotency_key: outbound_form.requires_idempotency_key(),
                });
            }
        }

        for &caller_principal_form in declaration.accepted_principal_forms() {
            for &policy in &outbound_policies {
                let authority_tier = policy.authority_tier;
                let requires_idempotency_key = policy.requires_idempotency_key;
                let tier_matches_principal = match caller_principal_form {
                    IpcControlPrincipalFormDescriptor::PackageCallerOnly => {
                        authority_tier == IpcCallerAuthorityTier::AnyLocalCaller
                    }
                    IpcControlPrincipalFormDescriptor::ControlPrincipalPeerCreds {
                        allows_local_presence_escalation,
                        ..
                    }
                    | IpcControlPrincipalFormDescriptor::ControlPrincipalTokenFile {
                        allows_local_presence_escalation,
                        ..
                    } => match authority_tier {
                        IpcCallerAuthorityTier::AnyLocalCaller => false,
                        IpcCallerAuthorityTier::ControlPrincipal => true,
                        IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence => {
                            allows_local_presence_escalation
                        }
                    },
                };
                if !tier_matches_principal {
                    continue;
                }

                let inbound_frame_form = IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
                    direction: IpcFrameDirection::Inbound,
                    frame_bound,
                    authority_tier,
                    requires_idempotency_key,
                };
                if inbound_frame_form.validate().is_err() {
                    continue;
                }

                let allowed_operations = matching_operations_for_tier(
                    declaration,
                    authority_tier,
                    requires_idempotency_key,
                );
                if allowed_operations.is_empty() {
                    continue;
                }

                match authority_tier {
                    IpcCallerAuthorityTier::AnyLocalCaller => {
                        let plan_params =
                            IpcPlanParameters::try_new(IpcPlanParametersConstructorParams {
                                endpoint_label: endpoint_label.clone(),
                                frame_bound,
                                allowed_operations,
                                max_caller_authority_tier: authority_tier,
                                required_presence_surfaces: BTreeSet::new(),
                                presence_ttl_millis: None,
                                request_deadline_millis: CONTRACT_REQUEST_DEADLINE_MILLIS,
                            })
                            .map_err(|source| {
                                IpcContractViolation::SampleEncoding { member_id, source }
                            })?;
                        combinations.push(AcceptedFormCombination {
                            frame_bound,
                            inbound_frame_form,
                            caller_principal_form,
                            presence_nonce_form: None,
                            presence_receipt_form: None,
                            plan_params,
                            authority_binding: IpcPortAuthorityBinding::PackageCallerOnly,
                        });
                    }
                    IpcCallerAuthorityTier::ControlPrincipal => {
                        let Some(control_binding) =
                            build_control_binding(fixture, caller_principal_form)
                        else {
                            continue;
                        };
                        let plan_params =
                            IpcPlanParameters::try_new(IpcPlanParametersConstructorParams {
                                endpoint_label: endpoint_label.clone(),
                                frame_bound,
                                allowed_operations,
                                max_caller_authority_tier: authority_tier,
                                required_presence_surfaces: BTreeSet::new(),
                                presence_ttl_millis: None,
                                request_deadline_millis: CONTRACT_REQUEST_DEADLINE_MILLIS,
                            })
                            .map_err(|source| {
                                IpcContractViolation::SampleEncoding { member_id, source }
                            })?;
                        combinations.push(AcceptedFormCombination {
                            frame_bound,
                            inbound_frame_form,
                            caller_principal_form,
                            presence_nonce_form: None,
                            presence_receipt_form: None,
                            plan_params,
                            authority_binding: IpcPortAuthorityBinding::ControlPrincipalOnly(
                                control_binding,
                            ),
                        });
                    }
                    IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence => {
                        let Some(control_binding) =
                            build_control_binding(fixture, caller_principal_form)
                        else {
                            continue;
                        };
                        let expected_pf = control_binding.installing_principal.form_descriptor();
                        for &nonce_form in declaration.accepted_presence_nonce_forms() {
                            let IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
                                max_ttl_millis,
                                principal_form: nonce_pf,
                                allowed_surface,
                                ..
                            } = nonce_form;
                            if nonce_pf != expected_pf {
                                continue;
                            }
                            for &receipt_form in declaration.accepted_presence_receipt_forms() {
                                if receipt_form.principal_form() != expected_pf
                                    || receipt_form.confirmation_surface() != allowed_surface
                                {
                                    continue;
                                }
                                let plan_params = IpcPlanParameters::try_new(
                                    IpcPlanParametersConstructorParams {
                                        endpoint_label: endpoint_label.clone(),
                                        frame_bound,
                                        allowed_operations: allowed_operations.clone(),
                                        max_caller_authority_tier: authority_tier,
                                        required_presence_surfaces: BTreeSet::from([
                                            allowed_surface,
                                        ]),
                                        presence_ttl_millis: Some(max_ttl_millis),
                                        request_deadline_millis: CONTRACT_REQUEST_DEADLINE_MILLIS,
                                    },
                                )
                                .map_err(|source| IpcContractViolation::SampleEncoding {
                                    member_id,
                                    source,
                                })?;
                                combinations.push(AcceptedFormCombination {
                                    frame_bound,
                                    inbound_frame_form,
                                    caller_principal_form,
                                    presence_nonce_form: Some(nonce_form),
                                    presence_receipt_form: Some(receipt_form),
                                    plan_params,
                                    authority_binding:
                                        IpcPortAuthorityBinding::ControlPrincipalWithPresence(
                                            IpcPresenceEscalationBinding {
                                                control_binding: control_binding.clone(),
                                                accepted_presence_nonce_forms: BTreeSet::from([
                                                    nonce_form,
                                                ]),
                                                emitted_presence_receipt_forms: BTreeSet::from([
                                                    receipt_form,
                                                ]),
                                            },
                                        ),
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(combinations)
}

pub(super) fn build_aligned_caller_principal(
    member_id: IpcIdentifier,
    caller_principal_form: IpcControlPrincipalFormDescriptor,
    authority_tier: IpcCallerAuthorityTier,
    fixture: &IpcContractFixturePayload,
) -> AlignedCallerPrincipalResult {
    let view = match caller_principal_form {
        IpcControlPrincipalFormDescriptor::PackageCallerOnly => IpcControlPrincipalView {
            authority_tier: IpcCallerAuthorityTier::AnyLocalCaller,
            auth_mechanism: IpcPrincipalAuthMechanism::UnauthenticatedLocal,
            principal: None,
            auth_token: None,
        },
        IpcControlPrincipalFormDescriptor::ControlPrincipalPeerCreds { principal_form, .. } => {
            IpcControlPrincipalView {
                authority_tier,
                auth_mechanism: IpcPrincipalAuthMechanism::OsPeerCredentials,
                principal: Some(installing_principal_for_form(fixture, principal_form)),
                auth_token: None,
            }
        }
        IpcControlPrincipalFormDescriptor::ControlPrincipalTokenFile {
            principal_form,
            token_secret_form,
            ..
        } => {
            let token = fixture
                .control_auth_tokens
                .get(&token_secret_form)
                .cloned()
                .ok_or(IpcContractViolation::MissingControlAuthToken {
                    expected_form: token_secret_form,
                })?;
            IpcControlPrincipalView {
                authority_tier,
                auth_mechanism: IpcPrincipalAuthMechanism::UserOnlyTokenFile,
                principal: Some(installing_principal_for_form(fixture, principal_form)),
                auth_token: Some(token),
            }
        }
    };
    IpcControlPrincipalProduct::try_new(IpcControlPrincipalConstructorParams {
        form_descriptor: caller_principal_form,
        view,
    })
    .map_err(|source| IpcContractViolation::SampleEncoding { member_id, source })
}

pub(super) fn compute_aligned_fingerprint(
    member_id: IpcIdentifier,
    fixture: &IpcContractFixturePayload,
    inbound_frame: &IpcFrameEnvelopeProduct,
    caller_principal: &IpcControlPrincipalProduct,
    presence_nonce: Option<&SingleUsePresenceNonce>,
) -> AlignedFingerprintResult {
    let digest_key = fixture.fingerprint_digest_key.expose_secret_bytes();
    let principal_digest = caller_principal
        .keyed_digest(IpcProductKeyedDigestParams {
            secret: &fixture.fingerprint_digest_key,
            digest_key,
            context: &[],
        })
        .map_err(|source| IpcContractViolation::SampleEncoding { member_id, source })?;
    let mut secret_digests = vec![principal_digest];
    let nonce_digest = if let Some(nonce) = presence_nonce {
        let digest = nonce
            .keyed_digest(PresenceNonceKeyedDigestParams {
                digest_key,
                context: &[],
            })
            .map_err(|source| IpcContractViolation::SampleEncoding { member_id, source })?;
        secret_digests.push(digest);
        Some(digest)
    } else {
        None
    };
    let input_fingerprint = inbound_frame
        .input_fingerprint(IpcFrameFingerprintParams {
            digest_key,
            secret_digests: &secret_digests,
        })
        .map_err(|source| IpcContractViolation::SampleEncoding { member_id, source })?;
    Ok(AlignedFingerprint {
        input_fingerprint,
        nonce_digest,
    })
}

pub(super) fn compute_nonce_window(
    member_id: IpcIdentifier,
    observed_at_unix_millis: u64,
    max_ttl_millis: u64,
) -> NonceTimeWindowResult {
    let half_ttl = max_ttl_millis.checked_div(2_u64).unwrap_or(0_u64);
    let preferred_offset = CONTRACT_ISSUED_OFFSET_MILLIS.min(half_ttl);
    let issued_at_unix_millis = observed_at_unix_millis
        .saturating_sub(preferred_offset)
        .max(MIN_ISSUED_AT_UNIX_MILLIS);
    let expires_at_unix_millis = issued_at_unix_millis.checked_add(max_ttl_millis).ok_or(
        IpcContractViolation::SampleEncoding {
            member_id,
            source: IpcDeclarationError::ArithmeticOverflow,
        },
    )?;
    if observed_at_unix_millis >= expires_at_unix_millis {
        return Err(IpcContractViolation::SampleEncoding {
            member_id,
            source: IpcDeclarationError::ArithmeticOverflow,
        });
    }
    Ok(NonceTimeWindow {
        issued_at_unix_millis,
        expires_at_unix_millis,
    })
}

pub(super) fn clone_nonce_via_decode(
    member_id: IpcIdentifier,
    nonce: &SingleUsePresenceNonce,
) -> ClonedNonceResult {
    let form = nonce.form_descriptor();
    let view = nonce
        .decode_receipt(PresenceNonceReceiptParams {
            accepted_form: form,
        })
        .map_err(|source| IpcContractViolation::SampleEncoding { member_id, source })?;
    SingleUsePresenceNonce::try_new(SingleUsePresenceNonceConstructorParams {
        form_descriptor: form,
        view,
    })
    .map_err(|source| IpcContractViolation::SampleEncoding { member_id, source })
}

pub(super) fn clone_optional_nonce_via_decode(
    member_id: IpcIdentifier,
    nonce: Option<&SingleUsePresenceNonce>,
) -> OptionalClonedNonceResult {
    nonce
        .map(|value| clone_nonce_via_decode(member_id, value))
        .transpose()
}

pub(super) fn build_recovery_baseline(
    member_id: IpcIdentifier,
    combo: &AcceptedFormCombination,
    fixture: &IpcContractFixturePayload,
    nonce: Option<&SingleUsePresenceNonce>,
) -> RecoveryBaselinePairResult {
    let expected_principal = build_aligned_caller_principal(
        member_id,
        combo.caller_principal_form,
        combo.inbound_frame_form.authority_tier(),
        fixture,
    )?;
    let expected_nonce = clone_optional_nonce_via_decode(member_id, nonce)?;
    Ok(RecoveryBaselinePair {
        expected_principal,
        expected_nonce,
    })
}
