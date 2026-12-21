//! Shared `test-support` contract-runner helpers: config validation, admitted plan enumeration, deterministic `ChaCha` seed derivation, synchronous `proptest` `ValueTree` replay/shrinking, `arb_*` related-session sample generation, and member-chained session preparation for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
    ExecutionStageIdempotencyKeyConstructorParams, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParams,
};
use proptest::prelude::{BoxedStrategy, Strategy};
use proptest::strategy::ValueTree;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
    SuiteChainFormsIdentifier,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, ParameterSetDigest, ParameterSetDigestFormDescriptor,
    ParameterSetDigestReceiptParams, PrincipalId, arb_parameter_set_digest,
    arb_principal_id_for_form,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyProduct, EnvelopeSecretKeyProduct, PairwiseDeviceBindingPopView,
    PopStatementProduct, PopStatementProductConstructorParams, PopStatementView, WrapCoinsProduct,
    arb_envelope_public_key_product_for_form, arb_envelope_secret_key_product_for_form,
    arb_wrap_coins_product_for_form,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParams,
    HandshakeKeyCommitmentFormDescriptor, HandshakeKeyCommitmentView, InitialPqKeyCommitmentView,
    ML_DSA_87_SIGNATURE_BYTES, PqKeyCommitment, PqKeyCommitmentConstructorParams,
    PqKeyCommitmentFormDescriptor, PqKeyCommitmentView, SignatureSchemeId,
    arb_pq_key_commitment_for_form,
};

use crate::declaration::{
    PAIRING_COMMITMENT_BYTES, PAIRING_PRESENCE_NONCE_BYTES, PAIRING_RANDOMNESS_TOKEN_BYTES,
    PairingKemSuite, PairingStageDeclaration, PairingStagePlanParams,
    PairingStagePlanParamsConstructorParams, PairingTranscriptContext,
    PairingTranscriptContextConstructorParams, RecipientDeliverySecretForm,
    SyncedEnvelopeSecretSlotKey, SyncedEnvelopeSecretSlotKeyConstructorParams,
    VerifiedAdmissionSettlementTier,
};
use crate::port::SyncedRecipientSecretEntry;

use super::interface_contract::{
    MAX_PAIRING_CONTRACT_CASES, MAX_PAIRING_REGRESSION_CASES, MAX_PAIRING_SHRINK_STEPS,
    MIN_PAIRING_CONTRACT_CASES, PAIRING_CONTRACT_SEED_BYTES, PairingContractValidationError,
};

const DEFAULT_ISSUED_AT_UNIX_MILLIS: u64 = 1_700_000_000_000;

pub(super) fn validate_contract_config(
    cases_per_combination: u32,
    regression_count: usize,
    shrink_lengths: impl Iterator<Item = usize>,
) -> Result<(), PairingContractValidationError> {
    if cases_per_combination < MIN_PAIRING_CONTRACT_CASES {
        return Err(PairingContractValidationError::ZeroCasesPerCombination);
    }
    if cases_per_combination > MAX_PAIRING_CONTRACT_CASES {
        return Err(
            PairingContractValidationError::CasesPerCombinationExceedsMaximum {
                actual_cases: cases_per_combination,
                max_cases: MAX_PAIRING_CONTRACT_CASES,
            },
        );
    }
    if regression_count > MAX_PAIRING_REGRESSION_CASES {
        return Err(
            PairingContractValidationError::RegressionCaseCountExceedsMaximum {
                actual_count: regression_count,
                max_count: MAX_PAIRING_REGRESSION_CASES,
            },
        );
    }
    for actual_steps in shrink_lengths {
        if actual_steps > MAX_PAIRING_SHRINK_STEPS {
            return Err(PairingContractValidationError::ShrinkTraceExceedsMaximum {
                actual_steps,
                max_steps: MAX_PAIRING_SHRINK_STEPS,
            });
        }
    }
    Ok(())
}

pub(super) fn enumerate_admitted_plan_combinations(
    declaration: &PairingStageDeclaration,
    release_compatibility_form: ReleaseCompatibilitySetFormDescriptor,
) -> Vec<PairingStagePlanParams> {
    let mut plans = Vec::new();
    for &kem_suite in declaration.accepted_kem_suites() {
        for &commit_reveal_form in declaration.accepted_commit_reveal_forms() {
            for &sas_confirmation_form in declaration.accepted_sas_confirmation_forms() {
                for &session_form in declaration.accepted_session_forms() {
                    for &chain_forms in declaration.accepted_chain_forms() {
                        match (release_compatibility_form, chain_forms) {
                            (
                                ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                                SuiteChainFormsIdentifier::Evm,
                            ) => continue,
                            (
                                ReleaseCompatibilitySetFormDescriptor::DualStage,
                                SuiteChainFormsIdentifier::Evm | SuiteChainFormsIdentifier::ChainPq,
                            )
                            | (
                                ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                                SuiteChainFormsIdentifier::ChainPq,
                            ) => {}
                        }
                        for &pq_anchor_form in declaration.accepted_pq_anchor_forms() {
                            for &secret_form in declaration.accepted_recipient_secret_forms() {
                                let statement_form =
                                    CompatibilityStatementFormDescriptor::from_capability_choice(
                                        secret_form.capability_choice(),
                                    );
                                if !release_compatibility_form.admits_statement_form(statement_form)
                                {
                                    continue;
                                }
                                if !chain_forms
                                    .admits_capability_choice(secret_form.capability_choice())
                                {
                                    continue;
                                }
                                let candidate = PairingStagePlanParams::try_new(
                                    PairingStagePlanParamsConstructorParams {
                                        kem_suite,
                                        commit_reveal_form,
                                        sas_confirmation_form,
                                        session_form,
                                        chain_forms,
                                        pq_anchor_form,
                                        minimum_admission_tier: declaration
                                            .minimum_admission_tier(),
                                        synced_recipient_secret_forms: BTreeSet::from([
                                            secret_form,
                                        ]),
                                    },
                                );
                                if let Ok(plan) = candidate {
                                    plans.push(plan);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    plans
}

pub(super) fn derive_case_seed(
    base_seed: [u8; PAIRING_CONTRACT_SEED_BYTES],
    domain_tag: u64,
    combo_index: usize,
    case_index: u32,
) -> [u8; PAIRING_CONTRACT_SEED_BYTES] {
    let mut out = base_seed;
    let domain_bytes = domain_tag.to_be_bytes();
    let combo_bytes = u64::try_from(combo_index).unwrap_or(u64::MAX).to_be_bytes();
    let case_bytes = u64::from(case_index).to_be_bytes();
    for (idx, byte) in out.iter_mut().enumerate() {
        let d = domain_bytes.get(idx % 8).copied().unwrap_or(0);
        let c = combo_bytes.get(idx % 8).copied().unwrap_or(0);
        let k = case_bytes.get(idx % 8).copied().unwrap_or(0);
        let salt = u8::try_from(idx.wrapping_mul(31).wrapping_add(17) & 0xFF).unwrap_or(1);
        *byte = byte.wrapping_add(d).wrapping_add(c) ^ k ^ salt;
    }
    out
}

pub(super) fn materialize_strategy_sample<T: std::fmt::Debug>(
    strategy: &BoxedStrategy<T>,
    case_seed: [u8; PAIRING_CONTRACT_SEED_BYTES],
    shrink_trace: &[bool],
) -> Result<T, String> {
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &case_seed);
    let mut runner = TestRunner::new_with_rng(Config::default(), rng);
    let mut tree = strategy
        .new_tree(&mut runner)
        .map_err(|reason| format!("proptest ValueTree creation failed: {reason}"))?;
    for &accepted_simplify in shrink_trace {
        if accepted_simplify {
            let _ = tree.simplify();
        } else {
            let _ = tree.complicate();
        }
    }
    Ok(tree.current())
}

pub(super) fn advance_shrink_trace<T: std::fmt::Debug>(
    strategy: &BoxedStrategy<T>,
    case_seed: [u8; PAIRING_CONTRACT_SEED_BYTES],
    current_trace: &[bool],
    try_simplify: bool,
) -> Result<Option<(bool, T)>, String> {
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &case_seed);
    let mut runner = TestRunner::new_with_rng(Config::default(), rng);
    let mut tree = strategy
        .new_tree(&mut runner)
        .map_err(|reason| format!("proptest ValueTree shrink creation failed: {reason}"))?;
    for &accepted_simplify in current_trace {
        if accepted_simplify {
            let _ = tree.simplify();
        } else {
            let _ = tree.complicate();
        }
    }
    let moved = if try_simplify {
        tree.simplify()
    } else {
        tree.complicate()
    };
    if !moved {
        return Ok(None);
    }
    Ok(Some((try_simplify, tree.current())))
}

pub(super) fn default_credential_form_for_secret(
    secret_form: RecipientDeliverySecretForm,
) -> CredentialForm {
    match secret_form {
        RecipientDeliverySecretForm::ModuleLweCat5 => CredentialForm::C12MpCat5Asset,
        RecipientDeliverySecretForm::ElGamalBls12_381 => CredentialForm::BonehBoyenBls12_381Asset,
        RecipientDeliverySecretForm::ElGamalBn254 => CredentialForm::BonehBoyenBn254Asset,
        RecipientDeliverySecretForm::AlternativeDDual => {
            CredentialForm::AlternativeDDualEntitlement
        }
        RecipientDeliverySecretForm::ModuleLweCat3 => CredentialForm::C12MpCat3Asset,
    }
}

pub(super) fn incompatible_credential_form_for_secret(
    secret_form: RecipientDeliverySecretForm,
) -> CredentialForm {
    match secret_form {
        RecipientDeliverySecretForm::ModuleLweCat5 => CredentialForm::C12MpCat3Asset,
        RecipientDeliverySecretForm::ElGamalBls12_381
        | RecipientDeliverySecretForm::ElGamalBn254
        | RecipientDeliverySecretForm::AlternativeDDual
        | RecipientDeliverySecretForm::ModuleLweCat3 => CredentialForm::C12MpCat5Asset,
    }
}

#[derive(Debug)]
pub(super) struct SessionSeedBundle {
    pub(super) principal_id: PrincipalId,
    pub(super) identity_pq_anchor: PqKeyCommitment,
    pub(super) reader_commitment_bytes: [u8; PAIRING_COMMITMENT_BYTES],
    pub(super) root_commitment_bytes: [u8; PAIRING_COMMITMENT_BYTES],
    pub(super) hedged_wrap_coins: WrapCoinsProduct,
    pub(super) bundle_entries: Vec<(
        RecipientDeliverySecretForm,
        ParameterSetDigest,
        EnvelopeSecretKeyProduct,
    )>,
    pub(super) entropy_seed: [u8; PAIRING_CONTRACT_SEED_BYTES],
    pub(super) fallback_ephemeral_pk: EnvelopePublicKeyProduct,
    pub(super) fallback_ephemeral_dk: EnvelopeSecretKeyProduct,
}

pub(super) fn non_zero_array_from_seed<const N: usize>(seed: &[u8; 32], salt: u8) -> [u8; N] {
    let mut out = [0_u8; N];
    for (idx, slot) in out.iter_mut().enumerate() {
        let s = seed.get(idx % 32).copied().unwrap_or(0xA5);
        let mix = u8::try_from(idx.wrapping_mul(19).wrapping_add(7) & 0xFF).unwrap_or(1);
        *slot = s.wrapping_add(salt) ^ mix;
    }
    if out.iter().all(|&b| b == 0)
        && let Some(first) = out.first_mut()
    {
        *first = if salt == 0 { 0x01 } else { salt };
    }
    out
}

pub(super) fn arb_session_seed_bundle(
    plan_params: &PairingStagePlanParams,
) -> BoxedStrategy<SessionSeedBundle> {
    let principal_strat = arb_principal_id_for_form(plan_params.chain_forms().principal_form());
    let anchor_strat = arb_pq_key_commitment_for_form(plan_params.pq_anchor_form());
    let coins_strat =
        arb_wrap_coins_product_for_form(plan_params.kem_suite().hedged_wrap_coins_form());
    let fallback_pk_strat = arb_envelope_public_key_product_for_form(
        plan_params.kem_suite().ephemeral_public_key_form(),
    );
    let fallback_dk_strat = arb_envelope_secret_key_product_for_form(
        plan_params.kem_suite().ephemeral_secret_key_form(),
    );
    let entry_strategies: Vec<
        BoxedStrategy<(
            RecipientDeliverySecretForm,
            ParameterSetDigest,
            EnvelopeSecretKeyProduct,
        )>,
    > = plan_params
        .synced_recipient_secret_forms()
        .iter()
        .copied()
        .map(|secret_form| {
            let sk_strat = arb_envelope_secret_key_product_for_form(
                secret_form.into_envelope_secret_key_form(),
            );
            (arb_parameter_set_digest(), sk_strat)
                .prop_map(move |(digest, sk)| (secret_form, digest, sk))
                .boxed()
        })
        .collect();
    let entropy_strat = proptest::array::uniform32(proptest::prelude::any::<u8>());
    (
        principal_strat,
        anchor_strat,
        coins_strat,
        entry_strategies,
        entropy_strat,
        fallback_pk_strat,
        fallback_dk_strat,
    )
        .prop_map(
            |(
                principal_id,
                identity_pq_anchor,
                hedged_wrap_coins,
                bundle_entries,
                entropy_seed,
                fallback_ephemeral_pk,
                fallback_ephemeral_dk,
            )| {
                let reader_commitment_bytes =
                    non_zero_array_from_seed::<PAIRING_COMMITMENT_BYTES>(&entropy_seed, 0x31);
                let mut root_commitment_bytes =
                    non_zero_array_from_seed::<PAIRING_COMMITMENT_BYTES>(&entropy_seed, 0x62);
                if root_commitment_bytes == reader_commitment_bytes {
                    root_commitment_bytes[0] ^= 0xFF;
                    if root_commitment_bytes == [0_u8; PAIRING_COMMITMENT_BYTES] {
                        root_commitment_bytes[0] = 0x7F;
                    }
                }
                SessionSeedBundle {
                    principal_id,
                    identity_pq_anchor,
                    reader_commitment_bytes,
                    root_commitment_bytes,
                    hedged_wrap_coins,
                    bundle_entries,
                    entropy_seed,
                    fallback_ephemeral_pk,
                    fallback_ephemeral_dk,
                }
            },
        )
        .boxed()
}

pub(super) fn materialize_session_seed_bundle(
    plan_params: &PairingStagePlanParams,
    case_seed: [u8; PAIRING_CONTRACT_SEED_BYTES],
    shrink_trace: &[bool],
) -> Result<SessionSeedBundle, String> {
    let strategy = arb_session_seed_bundle(plan_params);
    materialize_strategy_sample(&strategy, case_seed, shrink_trace)
}

pub(super) fn advance_session_seed_bundle_shrink(
    plan_params: &PairingStagePlanParams,
    case_seed: [u8; PAIRING_CONTRACT_SEED_BYTES],
    current_trace: &[bool],
    try_simplify: bool,
) -> Result<Option<(bool, SessionSeedBundle)>, String> {
    let strategy = arb_session_seed_bundle(plan_params);
    advance_shrink_trace(&strategy, case_seed, current_trace, try_simplify)
}

pub(super) fn make_handshake_commitment(
    commitment: [u8; PAIRING_COMMITMENT_BYTES],
) -> Result<HandshakeKeyCommitment, String> {
    HandshakeKeyCommitment::try_new(HandshakeKeyCommitmentConstructorParams {
        form_descriptor: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
        view: HandshakeKeyCommitmentView {
            scheme_id: SignatureSchemeId::MlDsa87,
            commitment,
        },
    })
    .map_err(|err| format!("HandshakeKeyCommitment construction failed: {err}"))
}

pub(super) fn make_initial_pq_anchor(
    commitment: [u8; BYTES64_IDENTIFIER_BYTES],
) -> Result<PqKeyCommitment, String> {
    PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
        form_descriptor: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        view: PqKeyCommitmentView::InitialAnchor(InitialPqKeyCommitmentView {
            scheme_id: SignatureSchemeId::MlDsa87,
            commitment,
        }),
    })
    .map_err(|err| format!("InitialMlDsa87Anchor construction failed: {err}"))
}

pub(super) fn make_device_binding_pop(
    kem_suite: PairingKemSuite,
    reader_commitment_bytes: [u8; PAIRING_COMMITMENT_BYTES],
    session_commitment_digest: [u8; PAIRING_COMMITMENT_BYTES],
    entropy_seed: &[u8; 32],
) -> Result<PopStatementProduct, String> {
    let reader_pq_key_commitment = make_initial_pq_anchor(reader_commitment_bytes)?;
    let ephemeral_public_key_digest =
        non_zero_array_from_seed::<BYTES64_IDENTIFIER_BYTES>(entropy_seed, 0x47);
    let sig_fill = non_zero_array_from_seed::<1>(entropy_seed, 0x53)[0];
    let pop_view = PairwiseDeviceBindingPopView {
        reader_pq_key_commitment,
        ephemeral_public_key_digest,
        session_commitment_digest,
        reader_mldsa87_signature: vec![sig_fill; ML_DSA_87_SIGNATURE_BYTES],
    };
    let form_descriptor = kem_suite.device_binding_pop_form();
    let view = match kem_suite {
        PairingKemSuite::PureMlKem1024 => {
            PopStatementView::MlKem1024PairwiseDeviceBinding(pop_view)
        }
        PairingKemSuite::HybridMlKem1024P384 => {
            PopStatementView::MlKem1024P384PairwiseDeviceBinding(pop_view)
        }
    };
    PopStatementProduct::try_new(PopStatementProductConstructorParams {
        form_descriptor,
        view,
    })
    .map_err(|err| format!("PopStatementProduct construction failed: {err}"))
}

pub(super) fn make_root_static_hedge_salt(seed: &[u8; 32]) -> Result<SecretWrapper, String> {
    let bytes = non_zero_array_from_seed::<PAIRING_COMMITMENT_BYTES>(seed, 0x24);
    SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: PAIRING_COMMITMENT_BYTES,
        },
        secret_bytes: bytes.to_vec(),
    })
    .map_err(|err| format!("root_static_hedge_salt SecretWrapper construction failed: {err}"))
}

pub(super) fn make_ephemeral_single_use(
    seed: &[u8; 32],
    salt: u8,
) -> Result<SingleUseWrapper, String> {
    let bytes = non_zero_array_from_seed::<PAIRING_RANDOMNESS_TOKEN_BYTES>(seed, salt);
    let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: PAIRING_RANDOMNESS_TOKEN_BYTES,
        },
        secret_bytes: bytes.to_vec(),
    })
    .map_err(|err| format!("ephemeral single-use SecretWrapper failed: {err}"))?;
    SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: SingleUseFormDescriptor::Unscoped {
            secret_form: SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length: PAIRING_RANDOMNESS_TOKEN_BYTES,
            },
        },
        material: SingleUseMaterial::Secret(secret),
    })
    .map_err(|err| format!("ephemeral SingleUseWrapper failed: {err}"))
}

pub(super) fn make_presence_nonce(seed: &[u8; 32], salt: u8) -> Result<SingleUseWrapper, String> {
    let bytes = non_zero_array_from_seed::<PAIRING_PRESENCE_NONCE_BYTES>(seed, salt);
    SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: PAIRING_PRESENCE_NONCE_BYTES,
        },
        material: SingleUseMaterial::Public(bytes.to_vec()),
    })
    .map_err(|err| format!("presence nonce SingleUseWrapper failed: {err}"))
}

pub(super) fn build_recipient_secrets_bundle(
    entries: Vec<(
        RecipientDeliverySecretForm,
        ParameterSetDigest,
        EnvelopeSecretKeyProduct,
    )>,
) -> Result<BTreeMap<SyncedEnvelopeSecretSlotKey, SyncedRecipientSecretEntry>, String> {
    let mut map = BTreeMap::new();
    for (secret_form, parameter_set_digest, secret_key) in entries {
        let digest_view = parameter_set_digest
            .decode_receipt(ParameterSetDigestReceiptParams {
                accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
            })
            .map_err(|err| format!("ParameterSetDigest decode failed: {err}"))?;
        let key =
            SyncedEnvelopeSecretSlotKey::try_new(SyncedEnvelopeSecretSlotKeyConstructorParams {
                secret_form,
                parameter_set_digest_bytes: digest_view.bytes,
            })
            .map_err(|err| format!("SyncedEnvelopeSecretSlotKey construction failed: {err}"))?;
        map.insert(
            key,
            SyncedRecipientSecretEntry {
                parameter_set_digest,
                credential_form: default_credential_form_for_secret(secret_form),
                secret_key,
            },
        );
    }
    Ok(map)
}

pub(super) fn make_execution_key_and_transcript(
    plan_params: &PairingStagePlanParams,
    observed_admission_tier: VerifiedAdmissionSettlementTier,
    explicit_session_nonce: u64,
    entropy_seed: &[u8; 32],
    step_salt: u8,
) -> Result<(ExecutionStageIdempotencyKey, PairingTranscriptContext), String> {
    let correlation_id = non_zero_array_from_seed::<CORRELATION_ID_BYTE_LENGTH>(entropy_seed, 0x11);
    let stage_identity_digest =
        non_zero_array_from_seed::<STAGE_IDENTITY_DIGEST_BYTE_LENGTH>(entropy_seed, step_salt);
    let execution_key =
        ExecutionStageIdempotencyKey::try_new(ExecutionStageIdempotencyKeyConstructorParams {
            scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
            correlation_id,
            stage_identity_digest,
            issued_at_unix_millis: DEFAULT_ISSUED_AT_UNIX_MILLIS,
        })
        .map_err(|err| format!("ExecutionStageIdempotencyKey construction failed: {err}"))?;
    let admission_tx_digest =
        non_zero_array_from_seed::<PAIRING_COMMITMENT_BYTES>(entropy_seed, 0x19);
    let transcript_context =
        PairingTranscriptContext::try_new(PairingTranscriptContextConstructorParams {
            execution_key,
            chain_forms: plan_params.chain_forms(),
            admission_tx_digest,
            observed_admission_tier,
            explicit_session_nonce,
        })
        .map_err(|err| format!("PairingTranscriptContext construction failed: {err}"))?;
    Ok((execution_key, transcript_context))
}

pub(super) fn make_fallback_challenge_ct(
    kem_suite: PairingKemSuite,
    entropy_seed: &[u8; 32],
) -> Result<crate::port::PairwiseKemChallengeCiphertext, String> {
    use crate::port::{
        MlKem1024ChallengeCiphertext, MlKem1024ChallengeCiphertextConstructorParams,
        MlKem1024P384ChallengeCiphertext, MlKem1024P384ChallengeCiphertextConstructorParams,
        PairwiseKemChallengeCiphertext,
    };
    let ct = non_zero_array_from_seed::<
        { protocol_products::envelope_and_pop_forms::FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES },
    >(entropy_seed, 0x67);
    match kem_suite {
        PairingKemSuite::PureMlKem1024 => {
            MlKem1024ChallengeCiphertext::try_new(MlKem1024ChallengeCiphertextConstructorParams {
                mlkem_ciphertext_ct: ct,
            })
            .map(PairwiseKemChallengeCiphertext::PureMlKem1024)
            .map_err(|err| format!("fallback 0x0042 challenge ct failed: {err}"))
        }
        PairingKemSuite::HybridMlKem1024P384 => {
            let mut p384 = non_zero_array_from_seed::<
                { protocol_products::key_commitment::ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES },
            >(entropy_seed, 0x68);
            p384[0] = protocol_products::envelope_and_pop_forms::SEC1_UNCOMPRESSED_POINT_TAG;
            MlKem1024P384ChallengeCiphertext::try_new(
                MlKem1024P384ChallengeCiphertextConstructorParams {
                    mlkem_ciphertext_ct: ct,
                    p384_ephemeral_public_key_sec1: p384,
                },
            )
            .map(PairwiseKemChallengeCiphertext::HybridMlKem1024P384)
            .map_err(|err| format!("fallback 0x0051 challenge ct failed: {err}"))
        }
    }
}
