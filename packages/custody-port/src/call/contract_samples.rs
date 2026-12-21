//! Deterministic seeded `proptest` sample builders for producer and consumer contract runners in [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::credential_forms::{
    CredentialForm, IssuanceSecretFormDescriptor, IssuanceSecretProduct,
    IssuanceSecretProductReceiptParams, arb_issuance_secret_product_for_form,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EntitlementIdFormDescriptor, IntervalIndexFormDescriptor,
    PrincipalIdFormDescriptor, arb_deployment_id, arb_entitlement_id_for_form,
    arb_interval_index_for_form, arb_principal_id_for_form,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, EnvelopeProductReceiptParams, EnvelopePublicKeyProduct,
    EnvelopeSecretKeyProduct, arb_envelope_product_for_form,
    arb_envelope_public_key_product_for_form, arb_envelope_secret_key_product_for_form,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
    arb_handshake_key_commitment_for_form, arb_pq_key_commitment_for_form,
};

use crate::declaration::{
    CustodyBlobHeader, CustodyBlobHeaderConstructorParams, CustodyDerivationBranch,
    CustodyMemberDeclaration, CustodyOperationKind, CustodyRecordKind, CustodyRecoveryMode,
    CustodyStagePlanParams, DeviceRole, IssuanceCustodyOrigin, MIN_CUSTODY_KEY_GENERATION,
    RecipientEnvelopeAlgebra, UpgradeVerificationFormConstructorParams,
    UpgradeVerificationFormDescriptor,
};
use crate::port::{
    CustodyFamilyInput, CustodyReadQuery, FinalizeVerifiedUpgradeRequest,
    HeldEnvelopeUpgradeTarget, MAX_CUSTODY_ADDITIONAL_ENVELOPE_SECRETS,
    PersistEntitlementEnvelopeRequest, ProvisionDeviceAndEnvelopeSecretsRequest,
    ProvisionRootAuthorityRequest, PurgeRevokedDeviceCustodyRequest, ReadCustodiedMaterialRequest,
    RecoverRootFromHolderSeedRequest, RecoveredEntitlementEnvelope,
    StoreErasedRzIssuanceSecretRequest, VerifyAndStageInPlaceUpgradeRequest,
};

use super::contract_traits::{extract_envelope_digest, extract_issuance_digest};

pub(super) fn new_seeded_runner(seed: u64) -> TestRunner {
    let mut seed_bytes = [0_u8; 32];
    let raw = seed.to_be_bytes();
    for (idx, slot) in seed_bytes.iter_mut().enumerate() {
        let base = raw[idx.rem_euclid(raw.len())];
        let salt = u8::try_from(idx.rem_euclid(251)).unwrap_or(1_u8);
        *slot = base ^ salt.wrapping_mul(0x3D_u8);
    }
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &seed_bytes);
    TestRunner::new_with_rng(Config::default(), rng)
}

pub(super) fn sample_value<S: Strategy>(strategy: &S, runner: &mut TestRunner) -> Option<S::Value> {
    strategy.new_tree(runner).ok().map(|tree| tree.current())
}

pub(super) fn pick_from_set<T: Copy>(set: &BTreeSet<T>, step: usize) -> Option<T> {
    let len = set.len();
    if len == 0 {
        return None;
    }
    set.iter().nth(step.rem_euclid(len)).copied()
}

pub(super) fn pick_handshake_and_scheme(
    declaration: &CustodyMemberDeclaration,
    step: usize,
    require_ml_dsa_87: bool,
) -> Option<(HandshakeKeyCommitmentFormDescriptor, SignatureSchemeId)> {
    let mut pairs = Vec::new();
    for &handshake_form in declaration.supported_handshake_commitment_forms() {
        for &scheme in declaration.supported_signing_schemes() {
            let role_ok = !require_ml_dsa_87 || scheme == SignatureSchemeId::MlDsa87;
            if role_ok && handshake_form.admits_scheme(scheme) {
                pairs.push((handshake_form, scheme));
            }
        }
    }
    if pairs.is_empty() {
        return None;
    }
    Some(pairs[step.rem_euclid(pairs.len())])
}

pub(super) fn make_secret(
    form_descriptor: SecretFormDescriptor,
    byte_tag: u8,
) -> Option<SecretWrapper> {
    let len = form_descriptor.declared_byte_length();
    let fill = if byte_tag == 0_u8 { 0x41_u8 } else { byte_tag };
    SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor,
        secret_bytes: vec![fill; len],
    })
    .ok()
}

pub(super) fn make_distinct_header(
    declaration: &CustodyMemberDeclaration,
    plan: CustodyStagePlanParams,
    record_kind: CustodyRecordKind,
    derivation_branch: CustodyDerivationBranch,
    principal_id_form: PrincipalIdFormDescriptor,
    nonce_id: u64,
) -> Option<CustodyBlobHeader> {
    let mut wrap_digest = [0x11_u8; BYTES64_IDENTIFIER_BYTES];
    let mut salt_digest = [0x22_u8; BYTES64_IDENTIFIER_BYTES];
    let tag = nonce_id.to_be_bytes();
    for (idx, b) in tag.into_iter().enumerate() {
        wrap_digest[idx] = if b == 0_u8 { 0xA1_u8 } else { b };
        salt_digest[idx] = if b == 0_u8 { 0xB2_u8 } else { b ^ 0x5A_u8 };
    }
    CustodyBlobHeader::try_new(CustodyBlobHeaderConstructorParams {
        blob_version: plan.expected_blob_version(),
        adapter_identifier: declaration.identifier(),
        device_role: plan.device_role(),
        record_kind,
        wrapping_key_protection: plan.wrapping_key_protection(),
        kdf_profile: plan.kdf_profile(),
        derivation_branch,
        principal_id_form,
        wrapping_key_generation: MIN_CUSTODY_KEY_GENERATION,
        derivation_generation: MIN_CUSTODY_KEY_GENERATION,
        wrapping_key_reference_digest: wrap_digest,
        derivation_salt_digest: salt_digest,
    })
    .ok()
}

pub(super) fn build_valid_fresh_input(
    declaration: &CustodyMemberDeclaration,
    plan: CustodyStagePlanParams,
    step: usize,
    runner: &mut TestRunner,
) -> Option<CustodyFamilyInput> {
    let tag = u8::try_from(step.rem_euclid(240).saturating_add(1)).unwrap_or(1_u8);
    let step_u64 = u64::try_from(step).unwrap_or(1_u64);
    match plan.operation_kind() {
        CustodyOperationKind::ProvisionRootAuthority => {
            let principal_id_form =
                pick_from_set(declaration.supported_principal_id_forms(), step)?;
            let (handshake_commitment_form, signing_scheme) =
                pick_handshake_and_scheme(declaration, step, false)?;
            let pq_anchor_commitment_form =
                pick_from_set(declaration.supported_pq_anchor_forms(), step)?;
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
            Some(CustodyFamilyInput::ProvisionRootAuthority(Box::new(
                ProvisionRootAuthorityRequest {
                    holder_seed,
                    identity_signing_secret: None,
                    pq_anchor_secret: None,
                    publisher_derivation_seed,
                    principal_id_form,
                    signing_scheme,
                    handshake_commitment_form,
                    pq_anchor_commitment_form,
                },
            )))
        }
        CustodyOperationKind::ProvisionDeviceAndEnvelopeSecrets => {
            let principal_form = pick_from_set(declaration.supported_principal_id_forms(), step)?;
            let principal_id = sample_value(&arb_principal_id_for_form(principal_form), runner)?;
            let (handshake_commitment_form, _ml_dsa) =
                pick_handshake_and_scheme(declaration, step, true)?;
            let mut chosen_algebras = BTreeSet::new();
            let first_alg =
                pick_from_set(declaration.supported_recipient_envelope_algebras(), step)?;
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
        CustodyOperationKind::StoreErasedRzIssuanceSecret => {
            let issuance_form: IssuanceSecretFormDescriptor =
                pick_from_set(declaration.supported_erased_rz_issuance_forms(), step)?;
            let credential_form = issuance_form.credential_form();
            let deployment_id = sample_value(&arb_deployment_id(), runner)?;
            let erased_rz_issuance_secret: IssuanceSecretProduct =
                sample_value(&arb_issuance_secret_product_for_form(issuance_form), runner)?;
            let view = erased_rz_issuance_secret
                .decode_receipt(IssuanceSecretProductReceiptParams {
                    accepted_form: issuance_form,
                })
                .ok()?;
            let expected_parameter_set_digest = extract_issuance_digest(&view);
            let issuance_origin =
                if declaration.supports_root_publisher_seed() && step.rem_euclid(2) == 0 {
                    IssuanceCustodyOrigin::PublisherSeedDerived
                } else {
                    IssuanceCustodyOrigin::RandomEscrowCustodian
                };
            let principal_id_form =
                pick_from_set(declaration.supported_principal_id_forms(), step)?;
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
        CustodyOperationKind::PersistEntitlementEnvelope => {
            let principal_id_form =
                pick_from_set(declaration.supported_principal_id_forms(), step)?;
            let credential_form =
                pick_from_set(declaration.supported_upgrade_verification_suites(), step)?;
            let envelope_form =
                EnvelopeProductFormDescriptor::from_credential_form(credential_form);
            let envelope = sample_value(&arb_envelope_product_for_form(envelope_form), runner)?;
            let view = envelope
                .decode_receipt(EnvelopeProductReceiptParams {
                    accepted_form: envelope_form,
                })
                .ok()?;
            let parameter_set_digest = extract_envelope_digest(&view)?;
            let ent_form = EntitlementIdFormDescriptor::ALL
                [step.rem_euclid(EntitlementIdFormDescriptor::ALL.len())];
            let int_form = IntervalIndexFormDescriptor::ALL
                [step.rem_euclid(IntervalIndexFormDescriptor::ALL.len())];
            let entitlement_id = sample_value(&arb_entitlement_id_for_form(ent_form), runner)?;
            let interval_index = sample_value(&arb_interval_index_for_form(int_form), runner)?;
            Some(CustodyFamilyInput::PersistEntitlementEnvelope(Box::new(
                PersistEntitlementEnvelopeRequest {
                    principal_id_form,
                    entitlement_id,
                    interval_index,
                    parameter_set_digest,
                    envelope,
                    presence_confirmation_nonce: None,
                },
            )))
        }
        CustodyOperationKind::VerifyAndStageInPlaceUpgrade => {
            let role = plan.device_role();
            let principal_form = pick_from_set(declaration.supported_principal_id_forms(), step)?;
            let require_ml_dsa = role == DeviceRole::Reader;
            let (handshake_form, signing_scheme) =
                pick_handshake_and_scheme(declaration, step, require_ml_dsa)?;
            let pq_anchor_form = match role {
                DeviceRole::Root => Some(pick_from_set(
                    declaration.supported_pq_anchor_forms(),
                    step,
                )?),
                DeviceRole::Reader => None,
            };
            let suite: CredentialForm =
                pick_from_set(declaration.supported_upgrade_verification_suites(), step)?;
            let req_algebra = RecipientEnvelopeAlgebra::for_credential_form(suite);
            let upgrade_form = UpgradeVerificationFormDescriptor::try_new(
                UpgradeVerificationFormConstructorParams {
                    source_blob_version: plan.expected_blob_version(),
                    target_blob_version: plan.expected_blob_version(),
                    device_role: role,
                    wrapping_key_protection: plan.wrapping_key_protection(),
                    kdf_profile: plan.kdf_profile(),
                    principal_id_form: principal_form,
                    handshake_commitment_form: handshake_form,
                    signing_scheme,
                    pq_anchor_commitment_form: pq_anchor_form,
                    envelope_algebras: BTreeSet::from([req_algebra.into_envelope_algebra()]),
                    held_envelope_suites: BTreeSet::from([suite]),
                },
            )
            .ok()?;
            let expected_principal =
                sample_value(&arb_principal_id_for_form(principal_form), runner)?;
            let expected_handshake_commitment = sample_value(
                &arb_handshake_key_commitment_for_form(handshake_form),
                runner,
            )?;
            let expected_pq_anchor_commitment = match pq_anchor_form {
                Some(form) => Some(sample_value(&arb_pq_key_commitment_for_form(form), runner)?),
                None => None,
            };
            let pk: EnvelopePublicKeyProduct = sample_value(
                &arb_envelope_public_key_product_for_form(req_algebra.public_key_form()),
                runner,
            )?;
            let retained_header = make_distinct_header(
                declaration,
                plan,
                CustodyRecordKind::DeviceMlDsa87SignerKey,
                CustodyDerivationBranch::EnvelopeSecrets,
                principal_form,
                step_u64.saturating_add(1),
            )?;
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
            Some(CustodyFamilyInput::VerifyAndStageInPlaceUpgrade(Box::new(
                VerifyAndStageInPlaceUpgradeRequest {
                    upgrade_form,
                    expected_principal,
                    expected_handshake_commitment,
                    expected_pq_anchor_commitment,
                    expected_envelope_public_keys: BTreeMap::from([(req_algebra, pk)]),
                    retained_blob_headers: BTreeSet::from([retained_header]),
                    held_envelopes_to_verify: vec![HeldEnvelopeUpgradeTarget {
                        entitlement_id,
                        interval_index,
                        credential_form: suite,
                        parameter_set_digest,
                        envelope,
                    }],
                    presence_confirmation_nonce: None,
                },
            )))
        }
        CustodyOperationKind::FinalizeVerifiedUpgrade => {
            let principal_form = pick_from_set(declaration.supported_principal_id_forms(), step)?;
            let principal_id = sample_value(&arb_principal_id_for_form(principal_form), runner)?;
            let staged = make_distinct_header(
                declaration,
                plan,
                CustodyRecordKind::DeviceMlDsa87SignerKey,
                CustodyDerivationBranch::EnvelopeSecrets,
                principal_form,
                step_u64.saturating_add(10),
            )?;
            let superseded = make_distinct_header(
                declaration,
                plan,
                CustodyRecordKind::DeviceMlDsa87SignerKey,
                CustodyDerivationBranch::EnvelopeSecrets,
                principal_form,
                step_u64.saturating_add(20),
            )?;
            Some(CustodyFamilyInput::FinalizeVerifiedUpgrade(
                FinalizeVerifiedUpgradeRequest {
                    source_blob_version: plan.expected_blob_version(),
                    target_blob_version: plan.expected_blob_version(),
                    principal_id,
                    staged_blob_headers: BTreeSet::from([staged]),
                    superseded_blob_headers: BTreeSet::from([superseded]),
                    presence_confirmation_nonce: None,
                },
            ))
        }
        CustodyOperationKind::RecoverRootFromHolderSeed => {
            let recovery_mode = pick_from_set(declaration.supported_recovery_modes(), step)?;
            let require_ml_dsa = recovery_mode == CustodyRecoveryMode::ExplicitRotation;
            let (handshake_form, signing_scheme) =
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
            let holder_seed = make_secret(
                SecretFormDescriptor::HolderSeed {
                    declared_byte_length: 32,
                },
                tag,
            )?;
            let expected_principal =
                sample_value(&arb_principal_id_for_form(principal_form), runner)?;
            let expected_handshake_commitment = sample_value(
                &arb_handshake_key_commitment_for_form(handshake_form),
                runner,
            )?;
            let expected_pq_anchor_commitment =
                sample_value(&arb_pq_key_commitment_for_form(pq_anchor_form), runner)?;
            let suite = pick_from_set(declaration.supported_upgrade_verification_suites(), step)?;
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
            Some(CustodyFamilyInput::RecoverRootFromHolderSeed(Box::new(
                RecoverRootFromHolderSeedRequest {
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
                },
            )))
        }
        CustodyOperationKind::PurgeRevokedDeviceCustody => {
            let principal_form = pick_from_set(declaration.supported_principal_id_forms(), step)?;
            let principal_id = sample_value(&arb_principal_id_for_form(principal_form), runner)?;
            let target_header = make_distinct_header(
                declaration,
                plan,
                CustodyRecordKind::DeviceMlDsa87SignerKey,
                CustodyDerivationBranch::EnvelopeSecrets,
                principal_form,
                step_u64.saturating_add(30),
            )?;
            Some(CustodyFamilyInput::PurgeRevokedDeviceCustody(
                PurgeRevokedDeviceCustodyRequest {
                    principal_id,
                    target_blob_headers: BTreeSet::from([target_header]),
                    entitlement_scope_filter: None,
                    presence_confirmation_nonce: None,
                },
            ))
        }
        CustodyOperationKind::ReadCustodiedMaterial => {
            let principal_id_form =
                pick_from_set(declaration.supported_principal_id_forms(), step)?;
            let role = plan.device_role();
            let mut candidates: Vec<CustodyRecordKind> = CustodyRecordKind::ALL
                .into_iter()
                .filter(|&kind| role.admits_record_kind(kind))
                .filter(|&kind| {
                    kind != CustodyRecordKind::PublisherDerivationSeed
                        || declaration.supports_root_publisher_seed()
                })
                .collect();
            if candidates.is_empty() {
                candidates.push(CustodyRecordKind::DeviceMlDsa87SignerKey);
            }
            let record_kind = candidates[step.rem_euclid(candidates.len())];
            let query = match record_kind {
                CustodyRecordKind::HolderSeed => CustodyReadQuery::HolderSeed,
                CustodyRecordKind::RootIdentitySigningKey => {
                    CustodyReadQuery::RootIdentitySigningKey
                }
                CustodyRecordKind::RootPqAnchorKey => CustodyReadQuery::RootPqAnchorKey,
                CustodyRecordKind::PublisherDerivationSeed => {
                    CustodyReadQuery::PublisherDerivationSeed
                }
                CustodyRecordKind::ErasedRzIssuanceSecret => {
                    let issuance_form =
                        pick_from_set(declaration.supported_erased_rz_issuance_forms(), step)?;
                    CustodyReadQuery::ErasedRzIssuanceSecret {
                        deployment_id: sample_value(&arb_deployment_id(), runner)?,
                        credential_form: issuance_form.credential_form(),
                    }
                }
                CustodyRecordKind::DeviceMlDsa87SignerKey => {
                    CustodyReadQuery::DeviceMlDsa87SignerKey
                }
                CustodyRecordKind::RecipientEnvelopeSecret => {
                    let alg =
                        pick_from_set(declaration.supported_recipient_envelope_algebras(), step)?;
                    CustodyReadQuery::RecipientEnvelopeSecret {
                        recipient_algebra: alg,
                    }
                }
                CustodyRecordKind::EntitlementEnvelopeRecord => {
                    let entitlement_id = sample_value(
                        &arb_entitlement_id_for_form(EntitlementIdFormDescriptor::EvmUint256),
                        runner,
                    )?;
                    CustodyReadQuery::EntitlementEnvelopeRecord {
                        entitlement_id,
                        expected_interval: None,
                    }
                }
            };
            Some(CustodyFamilyInput::ReadCustodiedMaterial(Box::new(
                ReadCustodiedMaterialRequest {
                    principal_id_form,
                    expected_blob_header: None,
                    query,
                },
            )))
        }
    }
}
