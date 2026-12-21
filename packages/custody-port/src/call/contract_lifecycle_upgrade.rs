//! Stateful upgrade, finalize, purge, and root-recovery input builders threading active custody from [`super::contract_lifecycle::ActiveRoleCustodyState`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use proptest::test_runner::TestRunner;
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, IntervalIndexFormDescriptor, arb_entitlement_id_for_form,
    arb_interval_index_for_form, arb_principal_id_for_form,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, EnvelopeProductReceiptParams, arb_envelope_product_for_form,
};
use protocol_products::key_commitment::{
    PqKeyCommitment, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
    arb_handshake_key_commitment_for_form, arb_pq_key_commitment_for_form,
};

use crate::declaration::{
    CustodyMemberDeclaration, CustodyRecoveryMode, CustodyStagePlanParams, DeviceRole,
    RecipientEnvelopeAlgebra, UpgradeVerificationFormConstructorParams,
    UpgradeVerificationFormDescriptor,
};
use crate::port::{
    CustodyFamilyInput, FinalizeVerifiedUpgradeRequest, HeldEnvelopeUpgradeTarget,
    PurgeRevokedDeviceCustodyRequest, RecoverRootFromHolderSeedRequest,
    RecoveredEntitlementEnvelope, VerifyAndStageInPlaceUpgradeRequest,
};

use super::contract_lifecycle::{
    ActiveRoleCustodyState, PendingStepContext, pick_covered_upgrade_suite,
};
use super::contract_samples::{
    build_valid_fresh_input, make_secret, pick_from_set, pick_handshake_and_scheme, sample_value,
};
use super::contract_traits::extract_envelope_digest;

fn fallback_verify_upgrade_input(
    declaration: &CustodyMemberDeclaration,
    plan: CustodyStagePlanParams,
    step: usize,
    runner: &mut TestRunner,
) -> Option<(CustodyFamilyInput, PendingStepContext)> {
    let fallback = build_valid_fresh_input(declaration, plan, step, runner)?;
    let retained = match &fallback {
        CustodyFamilyInput::VerifyAndStageInPlaceUpgrade(req) => req.retained_blob_headers.clone(),
        CustodyFamilyInput::ProvisionRootAuthority(_)
        | CustodyFamilyInput::ProvisionDeviceAndEnvelopeSecrets(_)
        | CustodyFamilyInput::StoreErasedRzIssuanceSecret(_)
        | CustodyFamilyInput::PersistEntitlementEnvelope(_)
        | CustodyFamilyInput::FinalizeVerifiedUpgrade(_)
        | CustodyFamilyInput::RecoverRootFromHolderSeed(_)
        | CustodyFamilyInput::PurgeRevokedDeviceCustody(_)
        | CustodyFamilyInput::ReadCustodiedMaterial(_) => BTreeSet::new(),
    };
    Some((
        fallback,
        PendingStepContext {
            retained_upgrade_headers: retained,
            ..Default::default()
        },
    ))
}

pub(super) fn build_stateful_verify_upgrade_input(
    declaration: &CustodyMemberDeclaration,
    plan: CustodyStagePlanParams,
    state: &ActiveRoleCustodyState,
    step: usize,
    runner: &mut TestRunner,
) -> Option<(CustodyFamilyInput, PendingStepContext)> {
    let role = plan.device_role();
    let retained_blob_headers = state.bounded_active_headers(plan);
    let Some(expected_principal) = state.principal_id.clone() else {
        return fallback_verify_upgrade_input(declaration, plan, step, runner);
    };
    if retained_blob_headers.is_empty() || state.recipient_envelope_public_keys.is_empty() {
        return fallback_verify_upgrade_input(declaration, plan, step, runner);
    }

    let principal_form = expected_principal.form_descriptor();
    let (expected_handshake_commitment, signing_scheme) = match role {
        DeviceRole::Root => match (&state.root_handshake_commitment, state.root_signing_scheme) {
            (Some(hc), Some(scheme)) => (hc.clone(), scheme),
            _ => match &state.device_signer_commitment {
                Some(dc) => (dc.clone(), SignatureSchemeId::MlDsa87),
                None => {
                    let (hf, scheme) = pick_handshake_and_scheme(declaration, step, false)?;
                    (
                        sample_value(&arb_handshake_key_commitment_for_form(hf), runner)?,
                        scheme,
                    )
                }
            },
        },
        DeviceRole::Reader => match &state.device_signer_commitment {
            Some(dc) => (dc.clone(), SignatureSchemeId::MlDsa87),
            None => {
                let (hf, _) = pick_handshake_and_scheme(declaration, step, true)?;
                (
                    sample_value(&arb_handshake_key_commitment_for_form(hf), runner)?,
                    SignatureSchemeId::MlDsa87,
                )
            }
        },
    };
    let expected_pq_anchor_commitment = match role {
        DeviceRole::Root => match &state.root_pq_anchor_commitment {
            Some(pq) => Some(pq.clone()),
            None => {
                let pf = pick_from_set(declaration.supported_pq_anchor_forms(), step)?;
                Some(sample_value(&arb_pq_key_commitment_for_form(pf), runner)?)
            }
        },
        DeviceRole::Reader => None,
    };
    let expected_envelope_public_keys = state.recipient_envelope_public_keys.clone();
    let envelope_algebras = expected_envelope_public_keys
        .keys()
        .map(|alg| alg.into_envelope_algebra())
        .collect();
    let held_envelopes_to_verify: Vec<HeldEnvelopeUpgradeTarget> = state
        .persisted_envelopes
        .iter()
        .filter(|rec| {
            expected_envelope_public_keys.contains_key(
                &RecipientEnvelopeAlgebra::for_credential_form(rec.credential_form),
            )
        })
        .map(|rec| HeldEnvelopeUpgradeTarget {
            entitlement_id: rec.entitlement_id.clone(),
            interval_index: rec.interval_index.clone(),
            credential_form: rec.credential_form,
            parameter_set_digest: rec.parameter_set_digest.clone(),
            envelope: rec.envelope.clone(),
        })
        .collect();
    let held_envelope_suites: BTreeSet<CredentialForm> = held_envelopes_to_verify
        .iter()
        .map(|t| t.credential_form)
        .collect();
    let upgrade_form =
        UpgradeVerificationFormDescriptor::try_new(UpgradeVerificationFormConstructorParams {
            source_blob_version: plan.expected_blob_version(),
            target_blob_version: plan.expected_blob_version(),
            device_role: role,
            wrapping_key_protection: plan.wrapping_key_protection(),
            kdf_profile: plan.kdf_profile(),
            principal_id_form: principal_form,
            handshake_commitment_form: expected_handshake_commitment.form_descriptor(),
            signing_scheme,
            pq_anchor_commitment_form: expected_pq_anchor_commitment
                .as_ref()
                .map(PqKeyCommitment::form_descriptor),
            envelope_algebras,
            held_envelope_suites,
        })
        .ok()?;
    let pending_retained = retained_blob_headers.clone();
    Some((
        CustodyFamilyInput::VerifyAndStageInPlaceUpgrade(Box::new(
            VerifyAndStageInPlaceUpgradeRequest {
                upgrade_form,
                expected_principal,
                expected_handshake_commitment,
                expected_pq_anchor_commitment,
                expected_envelope_public_keys,
                retained_blob_headers,
                held_envelopes_to_verify,
                presence_confirmation_nonce: None,
            },
        )),
        PendingStepContext {
            retained_upgrade_headers: pending_retained,
            ..Default::default()
        },
    ))
}

pub(super) fn build_stateful_finalize_upgrade_input(
    declaration: &CustodyMemberDeclaration,
    plan: CustodyStagePlanParams,
    state: &ActiveRoleCustodyState,
    step: usize,
    runner: &mut TestRunner,
) -> Option<CustodyFamilyInput> {
    let Some(principal_id) = state.principal_id.clone() else {
        return build_valid_fresh_input(declaration, plan, step, runner);
    };
    if state.last_staged_blob_headers.is_empty() || state.last_superseded_blob_headers.is_empty() {
        return build_valid_fresh_input(declaration, plan, step, runner);
    }
    Some(CustodyFamilyInput::FinalizeVerifiedUpgrade(
        FinalizeVerifiedUpgradeRequest {
            source_blob_version: plan.expected_blob_version(),
            target_blob_version: plan.expected_blob_version(),
            principal_id,
            staged_blob_headers: state.last_staged_blob_headers.clone(),
            superseded_blob_headers: state.last_superseded_blob_headers.clone(),
            presence_confirmation_nonce: None,
        },
    ))
}

pub(super) fn build_stateful_purge_input(
    declaration: &CustodyMemberDeclaration,
    plan: CustodyStagePlanParams,
    state: &ActiveRoleCustodyState,
    step: usize,
    runner: &mut TestRunner,
) -> Option<CustodyFamilyInput> {
    let target_blob_headers = state.bounded_active_headers(plan);
    let Some(principal_id) = state.principal_id.clone() else {
        return build_valid_fresh_input(declaration, plan, step, runner);
    };
    if target_blob_headers.is_empty() {
        return build_valid_fresh_input(declaration, plan, step, runner);
    }
    Some(CustodyFamilyInput::PurgeRevokedDeviceCustody(
        PurgeRevokedDeviceCustodyRequest {
            principal_id,
            target_blob_headers,
            entitlement_scope_filter: None,
            presence_confirmation_nonce: None,
        },
    ))
}

pub(super) fn build_stateful_recover_root_input(
    declaration: &CustodyMemberDeclaration,
    state: &ActiveRoleCustodyState,
    step: usize,
    runner: &mut TestRunner,
) -> Option<(CustodyFamilyInput, PendingStepContext)> {
    let candidate_mode = pick_from_set(declaration.supported_recovery_modes(), step)?;
    let recovery_mode = if candidate_mode == CustodyRecoveryMode::ExplicitRotation
        && !declaration
            .supported_pq_anchor_forms()
            .contains(&PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87)
    {
        if declaration
            .supported_recovery_modes()
            .contains(&CustodyRecoveryMode::PreserveBindings)
        {
            CustodyRecoveryMode::PreserveBindings
        } else {
            return None;
        }
    } else {
        candidate_mode
    };
    let reuse_active = recovery_mode == CustodyRecoveryMode::PreserveBindings
        && state.principal_id.is_some()
        && state.root_handshake_commitment.is_some()
        && state.root_pq_anchor_commitment.is_some()
        && state.root_signing_scheme.is_some();
    let tag = if reuse_active {
        state.holder_seed_tag.unwrap_or(1_u8)
    } else {
        u8::try_from(step.rem_euclid(240).saturating_add(1)).unwrap_or(1_u8)
    };
    let holder_seed = make_secret(
        SecretFormDescriptor::HolderSeed {
            declared_byte_length: 32,
        },
        tag,
    )?;
    let (
        expected_principal,
        signing_scheme,
        expected_handshake_commitment,
        expected_pq_anchor_commitment,
    ) = if reuse_active {
        (
            state.principal_id.clone()?,
            state.root_signing_scheme?,
            state.root_handshake_commitment.clone()?,
            state.root_pq_anchor_commitment.clone()?,
        )
    } else {
        let require_ml_dsa = recovery_mode == CustodyRecoveryMode::ExplicitRotation;
        let (handshake_form, scheme) =
            pick_handshake_and_scheme(declaration, step, require_ml_dsa)?;
        let pq_anchor_form = match recovery_mode {
            CustodyRecoveryMode::ExplicitRotation => {
                PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87
            }
            CustodyRecoveryMode::PreserveBindings => {
                pick_from_set(declaration.supported_pq_anchor_forms(), step)?
            }
        };
        let principal_form = pick_from_set(declaration.supported_principal_id_forms(), step)?;
        (
            sample_value(&arb_principal_id_for_form(principal_form), runner)?,
            scheme,
            sample_value(
                &arb_handshake_key_commitment_for_form(handshake_form),
                runner,
            )?,
            sample_value(&arb_pq_key_commitment_for_form(pq_anchor_form), runner)?,
        )
    };
    let suite = pick_covered_upgrade_suite(
        declaration,
        declaration.supported_recipient_envelope_algebras(),
        step,
    )?;
    let target_alg = RecipientEnvelopeAlgebra::for_credential_form(suite);
    let env_form = EnvelopeProductFormDescriptor::from_credential_form(suite);
    let envelope = sample_value(&arb_envelope_product_for_form(env_form), runner)?;
    let view = envelope
        .decode_receipt(EnvelopeProductReceiptParams {
            accepted_form: env_form,
        })
        .ok()?;
    let parameter_set_digest = extract_envelope_digest(&view)?;
    let entitlement_id = sample_value(
        &arb_entitlement_id_for_form(EntitlementIdFormDescriptor::EvmUint256),
        runner,
    )?;
    let interval_index = sample_value(
        &arb_interval_index_for_form(IntervalIndexFormDescriptor::UnconstrainedU64),
        runner,
    )?;
    Some((
        CustodyFamilyInput::RecoverRootFromHolderSeed(Box::new(RecoverRootFromHolderSeedRequest {
            recovery_mode,
            holder_seed,
            publisher_derivation_seed: None,
            expected_principal,
            signing_scheme,
            expected_handshake_commitment,
            expected_pq_anchor_commitment,
            target_envelope_algebras: BTreeSet::from([target_alg]),
            chain_recovered_envelopes: vec![RecoveredEntitlementEnvelope {
                entitlement_id,
                interval_index,
                parameter_set_digest,
                envelope,
            }],
        })),
        PendingStepContext {
            holder_seed_tag: Some(tag),
            ..Default::default()
        },
    ))
}
