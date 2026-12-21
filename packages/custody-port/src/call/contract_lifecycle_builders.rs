//! Stateful per-operation input builders threading active provisioned custody from [`super::contract_lifecycle::ActiveRoleCustodyState`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use proptest::test_runner::TestRunner;
use protocol_products::credential_forms::{
    IssuanceSecretFormDescriptor, IssuanceSecretProductReceiptParams,
    arb_issuance_secret_product_for_form,
};
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, IntervalIndexFormDescriptor, arb_deployment_id,
    arb_entitlement_id_for_form, arb_interval_index_for_form, arb_principal_id_for_form,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, EnvelopeProductReceiptParams, EnvelopeSecretKeyProduct,
    arb_envelope_product_for_form, arb_envelope_secret_key_product_for_form,
};

use crate::declaration::{
    CustodyBlobHeader, CustodyMemberDeclaration, CustodyStagePlanParams, DeviceRole,
    IssuanceCustodyOrigin, RecipientEnvelopeAlgebra,
};
use crate::port::{
    CustodyFamilyInput, CustodyReadQuery, MAX_CUSTODY_ADDITIONAL_ENVELOPE_SECRETS,
    PersistEntitlementEnvelopeRequest, ProvisionDeviceAndEnvelopeSecretsRequest,
    ProvisionRootAuthorityRequest, ReadCustodiedMaterialRequest,
    StoreErasedRzIssuanceSecretRequest,
};

use super::contract_lifecycle::{
    ActiveRoleCustodyState, LifecycleStep, PendingStepContext, pick_covered_upgrade_suite,
};
use super::contract_lifecycle_upgrade::{
    build_stateful_finalize_upgrade_input, build_stateful_purge_input,
    build_stateful_recover_root_input, build_stateful_verify_upgrade_input,
};
use super::contract_samples::{
    build_valid_fresh_input, make_secret, pick_from_set, pick_handshake_and_scheme, sample_value,
};
use super::contract_traits::{extract_envelope_digest, extract_issuance_digest};

/// Builds the next declaration-valid [`CustodyFamilyInput`] for `lifecycle_step`, threading active provisioned state from `state` and falling back to standalone generation only when prerequisite operations are unsupported for `plan.device_role()`.
pub(super) fn build_stateful_step_input(
    declaration: &CustodyMemberDeclaration,
    plan: CustodyStagePlanParams,
    lifecycle_step: LifecycleStep,
    state: &ActiveRoleCustodyState,
    step: usize,
    runner: &mut TestRunner,
) -> Option<(CustodyFamilyInput, PendingStepContext)> {
    let tag = u8::try_from(step.rem_euclid(240).saturating_add(1)).unwrap_or(1_u8);
    match lifecycle_step {
        LifecycleStep::ProvisionRootAuthority => {
            build_stateful_provision_root_input(declaration, step, tag)
        }
        LifecycleStep::ProvisionDeviceAndEnvelopeSecrets => {
            build_stateful_provision_device_input(declaration, state, step, runner)
                .map(|input| (input, PendingStepContext::default()))
        }
        LifecycleStep::StoreErasedRzIssuanceSecret => {
            build_stateful_store_issuance_input(declaration, state, step, runner)
                .map(|input| (input, PendingStepContext::default()))
        }
        LifecycleStep::PersistEntitlementEnvelope => {
            build_stateful_persist_envelope_input(declaration, state, step, runner)
        }
        LifecycleStep::ReadCustodiedMaterial => {
            build_stateful_read_input(declaration, plan, state, step, runner)
                .map(|input| (input, PendingStepContext::default()))
        }
        LifecycleStep::VerifyAndStageInPlaceUpgrade => {
            build_stateful_verify_upgrade_input(declaration, plan, state, step, runner)
        }
        LifecycleStep::FinalizeVerifiedUpgrade => {
            build_stateful_finalize_upgrade_input(declaration, plan, state, step, runner)
                .map(|input| (input, PendingStepContext::default()))
        }
        LifecycleStep::PreRecoveryPurge | LifecycleStep::EndOfPassPurge => {
            build_stateful_purge_input(declaration, plan, state, step, runner)
                .map(|input| (input, PendingStepContext::default()))
        }
        LifecycleStep::RecoverRootFromHolderSeed => {
            build_stateful_recover_root_input(declaration, state, step, runner)
        }
    }
}

fn build_stateful_provision_root_input(
    declaration: &CustodyMemberDeclaration,
    step: usize,
    tag: u8,
) -> Option<(CustodyFamilyInput, PendingStepContext)> {
    let principal_id_form = pick_from_set(declaration.supported_principal_id_forms(), step)?;
    let (handshake_commitment_form, signing_scheme) =
        pick_handshake_and_scheme(declaration, step, false)?;
    let pq_anchor_commitment_form = pick_from_set(declaration.supported_pq_anchor_forms(), step)?;
    let holder_seed = make_secret(
        SecretFormDescriptor::HolderSeed {
            declared_byte_length: 32,
        },
        tag,
    )?;
    let publisher_derivation_seed =
        if declaration.supports_root_publisher_seed() && step.rem_euclid(2) == 1 {
            make_secret(
                SecretFormDescriptor::PublisherDerivationSeed {
                    declared_byte_length: 32,
                },
                tag.wrapping_add(1),
            )
        } else {
            None
        };
    Some((
        CustodyFamilyInput::ProvisionRootAuthority(Box::new(ProvisionRootAuthorityRequest {
            holder_seed,
            identity_signing_secret: None,
            pq_anchor_secret: None,
            publisher_derivation_seed,
            principal_id_form,
            signing_scheme,
            handshake_commitment_form,
            pq_anchor_commitment_form,
        })),
        PendingStepContext {
            holder_seed_tag: Some(tag),
            ..Default::default()
        },
    ))
}

fn build_stateful_provision_device_input(
    declaration: &CustodyMemberDeclaration,
    state: &ActiveRoleCustodyState,
    step: usize,
    runner: &mut TestRunner,
) -> Option<CustodyFamilyInput> {
    let principal_id = match &state.principal_id {
        Some(active) => active.clone(),
        None => {
            let pf = pick_from_set(declaration.supported_principal_id_forms(), step)?;
            sample_value(&arb_principal_id_for_form(pf), runner)?
        }
    };
    let (handshake_commitment_form, _ml_dsa) = pick_handshake_and_scheme(declaration, step, true)?;
    let mut chosen_algebras = BTreeSet::new();
    let preferred_suite = pick_covered_upgrade_suite(
        declaration,
        declaration.supported_recipient_envelope_algebras(),
        step,
    );
    let first_alg = preferred_suite
        .map(RecipientEnvelopeAlgebra::for_credential_form)
        .filter(|alg| {
            declaration
                .supported_recipient_envelope_algebras()
                .contains(alg)
        })
        .or_else(|| pick_from_set(declaration.supported_recipient_envelope_algebras(), step))?;
    chosen_algebras.insert(first_alg);
    if let Some(second_alg) = pick_from_set(
        declaration.supported_recipient_envelope_algebras(),
        step.saturating_add(1),
    ) {
        chosen_algebras.insert(second_alg);
    }
    let mut alg_iter = chosen_algebras.into_iter();
    let primary_alg = alg_iter.next()?;
    let primary_envelope_secret = sample_value(
        &arb_envelope_secret_key_product_for_form(primary_alg.secret_key_form()),
        runner,
    )?;
    let mut additional_envelope_secrets: [Option<EnvelopeSecretKeyProduct>;
        MAX_CUSTODY_ADDITIONAL_ENVELOPE_SECRETS] = [None, None, None, None];
    for (slot, alg) in additional_envelope_secrets.iter_mut().zip(alg_iter) {
        *slot = sample_value(
            &arb_envelope_secret_key_product_for_form(alg.secret_key_form()),
            runner,
        );
    }
    Some(CustodyFamilyInput::ProvisionDeviceAndEnvelopeSecrets(
        Box::new(ProvisionDeviceAndEnvelopeSecretsRequest {
            principal_id,
            handshake_commitment_form,
            device_signing_secret: None,
            primary_envelope_secret,
            additional_envelope_secrets,
        }),
    ))
}

fn build_stateful_store_issuance_input(
    declaration: &CustodyMemberDeclaration,
    state: &ActiveRoleCustodyState,
    step: usize,
    runner: &mut TestRunner,
) -> Option<CustodyFamilyInput> {
    let issuance_form: IssuanceSecretFormDescriptor =
        pick_from_set(declaration.supported_erased_rz_issuance_forms(), step)?;
    let credential_form = issuance_form.credential_form();
    let deployment_id = sample_value(&arb_deployment_id(), runner)?;
    let erased_rz_issuance_secret =
        sample_value(&arb_issuance_secret_product_for_form(issuance_form), runner)?;
    let view = erased_rz_issuance_secret
        .decode_receipt(IssuanceSecretProductReceiptParams {
            accepted_form: issuance_form,
        })
        .ok()?;
    let expected_parameter_set_digest = extract_issuance_digest(&view);
    let issuance_origin = if state.publisher_seed_header.is_some() && step.rem_euclid(2) == 0 {
        IssuanceCustodyOrigin::PublisherSeedDerived
    } else {
        IssuanceCustodyOrigin::RandomEscrowCustodian
    };
    let principal_id_form = state
        .principal_id_form
        .or_else(|| pick_from_set(declaration.supported_principal_id_forms(), step))?;
    Some(CustodyFamilyInput::StoreErasedRzIssuanceSecret(Box::new(
        StoreErasedRzIssuanceSecretRequest {
            deployment_id,
            credential_form,
            expected_parameter_set_digest,
            issuance_origin,
            principal_id_form,
            erased_rz_issuance_secret,
            accompanying_single_use: None,
        },
    )))
}

pub(super) fn build_stateful_persist_envelope_input(
    declaration: &CustodyMemberDeclaration,
    state: &ActiveRoleCustodyState,
    step: usize,
    runner: &mut TestRunner,
) -> Option<(CustodyFamilyInput, PendingStepContext)> {
    let principal_id_form = state
        .principal_id_form
        .or_else(|| pick_from_set(declaration.supported_principal_id_forms(), step))?;
    let active_algebras: BTreeSet<RecipientEnvelopeAlgebra> = state
        .recipient_envelope_public_keys
        .keys()
        .copied()
        .collect();
    let allowed = if active_algebras.is_empty() {
        declaration.supported_recipient_envelope_algebras()
    } else {
        &active_algebras
    };
    let credential_form = pick_covered_upgrade_suite(declaration, allowed, step)?;
    let envelope_form = EnvelopeProductFormDescriptor::from_credential_form(credential_form);
    let envelope = sample_value(&arb_envelope_product_for_form(envelope_form), runner)?;
    let view = envelope
        .decode_receipt(EnvelopeProductReceiptParams {
            accepted_form: envelope_form,
        })
        .ok()?;
    let parameter_set_digest = extract_envelope_digest(&view)?;
    let ent_form =
        EntitlementIdFormDescriptor::ALL[step.rem_euclid(EntitlementIdFormDescriptor::ALL.len())];
    let int_form =
        IntervalIndexFormDescriptor::ALL[step.rem_euclid(IntervalIndexFormDescriptor::ALL.len())];
    let entitlement_id = sample_value(&arb_entitlement_id_for_form(ent_form), runner)?;
    let interval_index = sample_value(&arb_interval_index_for_form(int_form), runner)?;
    let envelope_copy = envelope.clone();
    Some((
        CustodyFamilyInput::PersistEntitlementEnvelope(Box::new(
            PersistEntitlementEnvelopeRequest {
                principal_id_form,
                entitlement_id,
                interval_index,
                parameter_set_digest,
                envelope,
                presence_confirmation_nonce: None,
            },
        )),
        PendingStepContext {
            persisted_envelope: Some(envelope_copy),
            ..Default::default()
        },
    ))
}

fn build_stateful_read_input(
    declaration: &CustodyMemberDeclaration,
    plan: CustodyStagePlanParams,
    state: &ActiveRoleCustodyState,
    step: usize,
    runner: &mut TestRunner,
) -> Option<CustodyFamilyInput> {
    let role = plan.device_role();
    let mut active_queries: Vec<(CustodyReadQuery, Option<CustodyBlobHeader>)> = Vec::new();
    if role == DeviceRole::Root {
        if let Some(hdr) = state.holder_seed_header {
            active_queries.push((CustodyReadQuery::HolderSeed, Some(hdr)));
        }
        if let Some(hdr) = state.identity_signing_header {
            active_queries.push((CustodyReadQuery::RootIdentitySigningKey, Some(hdr)));
        }
        if let Some(hdr) = state.pq_anchor_header {
            active_queries.push((CustodyReadQuery::RootPqAnchorKey, Some(hdr)));
        }
        if let Some(hdr) = state.publisher_seed_header {
            active_queries.push((CustodyReadQuery::PublisherDerivationSeed, Some(hdr)));
        }
        if let Some(iss) = &state.stored_issuance {
            active_queries.push((
                CustodyReadQuery::ErasedRzIssuanceSecret {
                    deployment_id: iss.deployment_id.clone(),
                    credential_form: iss.credential_form,
                },
                Some(iss.blob_header),
            ));
        }
    }
    if let Some(hdr) = state.device_signer_header {
        active_queries.push((CustodyReadQuery::DeviceMlDsa87SignerKey, Some(hdr)));
    }
    for (&alg, &hdr) in &state.recipient_envelope_headers {
        active_queries.push((
            CustodyReadQuery::RecipientEnvelopeSecret {
                recipient_algebra: alg,
            },
            Some(hdr),
        ));
    }
    for env in &state.persisted_envelopes {
        active_queries.push((
            CustodyReadQuery::EntitlementEnvelopeRecord {
                entitlement_id: env.entitlement_id.clone(),
                expected_interval: Some(env.interval_index.clone()),
            },
            Some(env.blob_header),
        ));
    }

    if active_queries.is_empty() {
        return build_valid_fresh_input(declaration, plan, step, runner);
    }

    let (query, expected_blob_header) =
        active_queries.swap_remove(step.rem_euclid(active_queries.len()));
    let principal_id_form = state
        .principal_id_form
        .or_else(|| pick_from_set(declaration.supported_principal_id_forms(), step))?;
    Some(CustodyFamilyInput::ReadCustodiedMaterial(Box::new(
        ReadCustodiedMaterialRequest {
            principal_id_form,
            expected_blob_header,
            query,
        },
    )))
}
