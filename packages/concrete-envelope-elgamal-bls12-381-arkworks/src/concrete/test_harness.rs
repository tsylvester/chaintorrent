//! Shared bounded test harness helpers, deterministic inner-port stubs, and algebraic credential fixture generators for [`super`] unit tests.

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParams, SingleUseScope,
};
use concrete_hashing_ct_merkle::concrete::{
    CtMerkleHashingConcreteConstructorParamsOverrides, build_ct_merkle_hashing_concrete,
};
use entropy_port::call::{EntropyCallDeps, EntropyCallDepsOverrides, build_entropy_call_deps};
use entropy_port::declaration::{
    EntropyDrawFormDescriptor, EntropyDrawProduct, EntropyDrawView, EntropyIdentifier,
    EntropyOutput,
};
use entropy_port::port::{EntropyCallFuture, EntropyPortParams, EntropyPortPayload, IEntropyPort};
use entropy_port::port_substitute::{
    EntropyPortSubstitute, EntropyPortSubstituteConstructorParamsOverrides,
    EntropySubstituteInitialState, build_entropy_port_substitute,
};
use envelope_port::declaration::{
    EnvelopeOperation, MIN_KEY_GENERATION_SEED_BYTES, RecipientGenerateKeysPlanParams,
};
use envelope_port::error::{EnvelopeError, EnvelopeUnconsumedSingleUseInputs};
use envelope_port::port::{
    EnvelopeGenerateKeysInput, EnvelopeGenerateKeysInvocation, EnvelopeGenerateKeysOutput,
    EnvelopeGenerateKeysParams, EnvelopeGenerateKeysPayload, EnvelopeGenerateKeysPlanParams,
    IEnvelopePort, RecipientGenerateKeysInput, RecipientGenerateKeysOutput,
};
use hashing_port::call::{HashingCallDeps, HashingCallMember};
use hashing_port::declaration::{
    HashingBytes64DigestForm, HashingBytes64DigestProduct,
    HashingBytes64DigestProductConstructorParams, HashingBytes64DigestView,
    HashingCustomizationMode, HashingDigestOutput, HashingIdentifier, HashingOutput,
    HashingSecretXofOutputForm, HashingSecretXofOutputProduct,
    HashingSecretXofOutputProductConstructorParams, HashingSecretXofOutputView,
    HashingSecurityTier, HashingStagePlanParams, HashingXofOutputEnvelope, HashingXofOutputTarget,
};
use hashing_port::error::{
    HashingError, HashingErrorConstructorParams, HashingErrorOrigin, HashingRecoverableDisposition,
    HashingRecoverableRefusalDetail,
};
use hashing_port::port::{HashingPortParams, HashingPortPayload, HashingPortReturn, IHashingPort};
use pairing_capability::bls12_381_arkworks::{
    Bls12_381ArkworksCapability, Bls12_381ArkworksConstructorParams,
};
use pairing_capability::pairing_trait::{
    DecodeScalarParams, DecodeScalarPayload, EncodePointParams, GroupConstantParams,
    GroupConstantPayload, GroupInspectPayload, GroupScalarMulParams, GroupScalarMulPayload,
    IPairingCapability, ScalarZeroPolicy, SourceGroupEncodingFormat,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::credential_forms::{
    BLS12_381_EIP2537_G1_BYTES, BLS12_381_EIP2537_G2_BYTES,
    BonehBoyenBls12_381CredentialMaterialView, CredentialForm, CredentialProduct,
    CredentialProductConstructorParamsOverrides, CredentialProductFormDescriptor, CredentialView,
    EIP2537_FP_ZERO_PAD_BYTES, PAIRING_SCALAR_BYTES, build_credential_product,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteIdConstructorParamsOverrides,
    CompatibilitySuiteIdViewOverrides, ParameterSetDigest, PrincipalIdConstructorParamsOverrides,
    PrincipalIdFormDescriptor, build_compatibility_suite_id, build_compatibility_suite_id_view,
    build_principal_id,
};
use protocol_products::envelope_and_pop_forms::{
    ElGamalWrapCoinsView, WrapCoinsFormDescriptor, WrapCoinsProduct,
    WrapCoinsProductConstructorParamsOverrides, WrapCoinsView, build_wrap_coins_product,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentFormDescriptor,
    build_handshake_key_commitment,
};

use crate::declaration::{
    ElgamalBls12_381ArkworksDeclarationOverrides, build_elgamal_bls12_381_arkworks_declaration,
};
use crate::error::{
    ElgamalBls12_381ArkworksError, ElgamalBls12_381ArkworksErrorCause,
    ElgamalBls12_381ArkworksErrorConstructorParams, ElgamalBls12_381RefusalDetail,
};

use super::ElgamalBls12_381ArkworksConcrete;

pub(super) const MAX_TEST_FUTURE_POLLS: u32 = 256;

pub(super) fn poll_future_bounded<T>(
    mut future: Pin<Box<dyn Future<Output = T> + Send + '_>>,
) -> T {
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..MAX_TEST_FUTURE_POLLS {
        if let Poll::Ready(value) = future.as_mut().poll(&mut cx) {
            return value;
        }
    }
    panic!("future did not resolve within MAX_TEST_FUTURE_POLLS")
}

pub(super) fn draw_seeded_sample<S: Strategy>(strategy: S, seed_byte: u8) -> S::Value {
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[seed_byte; 32]),
    );
    strategy
        .new_tree(&mut runner)
        .expect("seeded strategy produces value")
        .current()
}

pub(super) fn wire_healthy_entropy_deps(
    seed: u64,
) -> (EntropyCallDeps, Arc<EntropyPortSubstitute>) {
    let declaration = build_elgamal_bls12_381_arkworks_declaration(
        ElgamalBls12_381ArkworksDeclarationOverrides::default(),
    );
    let sub = Arc::new(build_entropy_port_substitute(
        EntropyPortSubstituteConstructorParamsOverrides {
            handle_scope: Some(declaration.inner_selections().entropy().handle_scope()),
            initial_state: Some(EntropySubstituteInitialState::SeededHealthy { seed }),
            ..EntropyPortSubstituteConstructorParamsOverrides::default()
        },
    ));
    let mut members: BTreeMap<EntropyIdentifier, Arc<dyn IEntropyPort>> = BTreeMap::new();
    members.insert(EntropyIdentifier::Os, sub.clone());
    (
        build_entropy_call_deps(members, EntropyCallDepsOverrides::default()),
        sub,
    )
}

pub(super) fn wire_real_hashing_deps() -> HashingCallDeps {
    let ct_concrete = build_ct_merkle_hashing_concrete(
        CtMerkleHashingConcreteConstructorParamsOverrides::default(),
    );
    let declaration = ct_concrete.member_declaration().clone();
    HashingCallDeps {
        members: BTreeMap::from([(
            HashingIdentifier::CtMerkle,
            HashingCallMember {
                declaration,
                port: Arc::new(ct_concrete),
            },
        )]),
    }
}

pub(super) struct FixedBytesEntropyPort {
    pub(super) fixed_byte: u8,
}

impl IEntropyPort for FixedBytesEntropyPort {
    fn invoke<'a>(
        &'a self,
        params: EntropyPortParams,
        _payload: EntropyPortPayload,
    ) -> EntropyCallFuture<'a> {
        let len = params.plan_params.draw_byte_length;
        let fill = self.fixed_byte;
        Box::pin(async move {
            let random_bytes = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
                    declared_byte_length: len,
                }),
                secret_bytes: Some(vec![fill; len]),
            });
            let product =
                EntropyDrawProduct::encode(entropy_port::declaration::EncodeEntropyDrawParams {
                    form_descriptor: EntropyDrawFormDescriptor::SecretRandomBytes {
                        draw_byte_length: len,
                    },
                    view: EntropyDrawView { random_bytes },
                })
                .expect("valid fixed draw product");
            Ok(EntropyOutput {
                random_bytes: product,
            })
        })
    }
}

pub(super) enum StubHashingBehavior {
    FailAllWithLeaseConflict,
    EmitZeroDigest,
    EmitIdenticalSecretXof(u8),
}

pub(super) struct StubHashingPort {
    pub(super) behavior: StubHashingBehavior,
}

impl IHashingPort for StubHashingPort {
    fn invoke(&self, params: HashingPortParams, _payload: HashingPortPayload) -> HashingPortReturn {
        match self.behavior {
            StubHashingBehavior::FailAllWithLeaseConflict => {
                Err(HashingError::new(HashingErrorConstructorParams {
                    origin: HashingErrorOrigin::PreEffectRefusal {
                        disposition: HashingRecoverableDisposition::ValueRefusal,
                        detail: HashingRecoverableRefusalDetail::LiveLeaseConflict,
                        unconsumed_single_use_inputs: Vec::new(),
                    },
                }))
            }
            StubHashingBehavior::EmitZeroDigest => match params.plan_params {
                HashingStagePlanParams::DigestBytes64 { .. } => {
                    let form = HashingBytes64DigestForm {
                        security_tier: HashingSecurityTier::PostQuantumCategory5,
                        customization_mode: HashingCustomizationMode::DomainSeparated,
                    };
                    let product = HashingBytes64DigestProduct::try_new(
                        HashingBytes64DigestProductConstructorParams {
                            form,
                            view: HashingBytes64DigestView {
                                security_tier: HashingSecurityTier::PostQuantumCategory5,
                                customization_mode: HashingCustomizationMode::DomainSeparated,
                                digest_bytes: [0_u8; 64],
                            },
                        },
                    )
                    .expect("valid zero digest product");
                    Ok(HashingOutput::DigestBytes64 {
                        digest: HashingDigestOutput::PublicDigest(product),
                    })
                }
                HashingStagePlanParams::ExpandXof { output_target, .. } => {
                    emit_secret_xof_output(output_target, 0x5A)
                }
                HashingStagePlanParams::CommitMerkle { .. }
                | HashingStagePlanParams::ExtractVerifiedSlice { .. }
                | HashingStagePlanParams::VerifySliceProof { .. }
                | HashingStagePlanParams::AnswerCustodyChallenge { .. }
                | HashingStagePlanParams::AuditCustodyResponse => {
                    unreachable!("stub only handles DigestBytes64 and ExpandXof")
                }
            },
            StubHashingBehavior::EmitIdenticalSecretXof(fill) => match params.plan_params {
                HashingStagePlanParams::ExpandXof { output_target, .. } => {
                    emit_secret_xof_output(output_target, fill)
                }
                HashingStagePlanParams::DigestBytes64 { .. }
                | HashingStagePlanParams::CommitMerkle { .. }
                | HashingStagePlanParams::ExtractVerifiedSlice { .. }
                | HashingStagePlanParams::VerifySliceProof { .. }
                | HashingStagePlanParams::AnswerCustodyChallenge { .. }
                | HashingStagePlanParams::AuditCustodyResponse => {
                    unreachable!("stub only handles ExpandXof")
                }
            },
        }
    }
}

fn emit_secret_xof_output(output_target: HashingXofOutputTarget, fill: u8) -> HashingPortReturn {
    let HashingXofOutputTarget::SecretMaterial { output_secret_form } = output_target else {
        panic!("expected secret XOF target");
    };
    let form = HashingSecretXofOutputForm {
        security_tier: HashingSecurityTier::PostQuantumCategory5,
        customization_mode: HashingCustomizationMode::DomainSeparated,
        output_secret_form,
    };
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(output_secret_form),
        secret_bytes: Some(vec![fill; output_secret_form.declared_byte_length()]),
    });
    let product =
        HashingSecretXofOutputProduct::try_new(HashingSecretXofOutputProductConstructorParams {
            form,
            view: HashingSecretXofOutputView {
                security_tier: HashingSecurityTier::PostQuantumCategory5,
                customization_mode: HashingCustomizationMode::DomainSeparated,
                output_secret: secret,
            },
        })
        .expect("valid secret XOF product");
    Ok(HashingOutput::ExpandXof {
        xof_output: HashingXofOutputEnvelope::SecretStream(product),
    })
}

pub(super) fn wire_stub_hashing_deps(behavior: StubHashingBehavior) -> HashingCallDeps {
    let ct_concrete = build_ct_merkle_hashing_concrete(
        CtMerkleHashingConcreteConstructorParamsOverrides::default(),
    );
    HashingCallDeps {
        members: BTreeMap::from([(
            HashingIdentifier::CtMerkle,
            HashingCallMember {
                declaration: ct_concrete.member_declaration().clone(),
                port: Arc::new(StubHashingPort { behavior }),
            },
        )]),
    }
}

pub(super) fn assert_member_concrete_refusal(
    actual: &EnvelopeError,
    operation: EnvelopeOperation,
    detail: ElgamalBls12_381RefusalDetail,
    expected_unconsumed_coins: Option<WrapCoinsProduct>,
) {
    let expected_member =
        ElgamalBls12_381ArkworksError::new(ElgamalBls12_381ArkworksErrorConstructorParams {
            operation,
            cause: ElgamalBls12_381ArkworksErrorCause::ConcreteRefusal(detail),
            unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
        });
    let unconsumed = match expected_unconsumed_coins {
        Some(coins) => EnvelopeUnconsumedSingleUseInputs::from_wrap_coins(coins),
        None => EnvelopeUnconsumedSingleUseInputs::empty(),
    };
    let expected_outer =
        ElgamalBls12_381ArkworksError::new(ElgamalBls12_381ArkworksErrorConstructorParams {
            operation,
            cause: ElgamalBls12_381ArkworksErrorCause::ConcreteRefusal(detail),
            unconsumed_single_use_inputs: unconsumed,
        })
        .into_envelope_error();
    assert_eq!(actual, &expected_outer);
    assert_eq!(
        actual.downcast_member_source_ref::<ElgamalBls12_381ArkworksError>(),
        Some(&expected_member)
    );
}

pub(super) fn assert_recovers_committable_coins(
    err: EnvelopeError,
    expected_coins: WrapCoinsProduct,
    expected_form: WrapCoinsFormDescriptor,
    expected_scope: SingleUseScope,
) {
    let coins = err
        .into_unconsumed_wrap_coins()
        .expect("pre-effect wrap refusal must recover unconsumed WrapCoinsProduct");
    assert_eq!(coins, expected_coins);
    assert_eq!(coins.form_descriptor(), expected_form);
    let receipt = coins
        .commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::OutputEmission,
        })
        .expect("recovered WrapCoinsProduct must commit cleanly");
    assert_eq!(receipt.commit_mode, SingleUseCommitMode::OutputEmission);
    assert_eq!(receipt.form_descriptor.scope(), expected_scope);
}

pub(super) fn off_curve_g1_bytes() -> [u8; BLS12_381_EIP2537_G1_BYTES] {
    let mut bytes = [0_u8; BLS12_381_EIP2537_G1_BYTES];
    bytes[EIP2537_FP_ZERO_PAD_BYTES..64].fill(0x01);
    bytes[64_usize.saturating_add(EIP2537_FP_ZERO_PAD_BYTES)..128].fill(0x02);
    bytes
}

pub(super) fn off_curve_g2_bytes() -> [u8; BLS12_381_EIP2537_G2_BYTES] {
    let mut bytes = [0_u8; BLS12_381_EIP2537_G2_BYTES];
    let (words, _) = bytes.as_chunks_mut::<64>();
    for word in words {
        word[EIP2537_FP_ZERO_PAD_BYTES..].fill(0x03);
    }
    bytes
}

pub(super) fn generate_keypair_bundle(
    concrete: &ElgamalBls12_381ArkworksConcrete,
    seed_byte: u8,
    suite_fill: u8,
) -> RecipientGenerateKeysOutput {
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let suite = build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides {
        view: Some(build_compatibility_suite_id_view(
            CompatibilitySuiteIdViewOverrides {
                bytes: Some([suite_fill; BYTES64_IDENTIFIER_BYTES]),
            },
        )),
        ..CompatibilitySuiteIdConstructorParamsOverrides::default()
    });
    let generated = poll_future_bounded(concrete.generate_keys(
        EnvelopeGenerateKeysParams {
            plan_params: EnvelopeGenerateKeysPlanParams::RecipientDelivery(
                RecipientGenerateKeysPlanParams {
                    chain_forms: SuiteChainFormsIdentifier::Evm,
                    signer_commitment_form:
                        HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
                },
            ),
        },
        EnvelopeGenerateKeysPayload {
            idempotency_key: key,
            invocation: EnvelopeGenerateKeysInvocation::Fresh(
                EnvelopeGenerateKeysInput::RecipientDelivery(RecipientGenerateKeysInput {
                    key_generation_seed: build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
                                declared_byte_length: MIN_KEY_GENERATION_SEED_BYTES,
                            }),
                            secret_bytes: Some(vec![seed_byte; MIN_KEY_GENERATION_SEED_BYTES]),
                        },
                    ),
                    compatibility_suite: suite,
                    recipient_principal: build_principal_id(
                        PrincipalIdConstructorParamsOverrides {
                            form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
                            ..PrincipalIdConstructorParamsOverrides::default()
                        },
                    ),
                    signer_key_commitment: build_handshake_key_commitment(
                        HandshakeKeyCommitmentConstructorParamsOverrides {
                            form_descriptor: Some(
                                HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
                            ),
                            ..HandshakeKeyCommitmentConstructorParamsOverrides::default()
                        },
                    ),
                }),
            ),
        },
    ))
    .expect("generate_keys bundle succeeds");
    let EnvelopeGenerateKeysOutput::RecipientDelivery(out) = generated else {
        panic!("expected RecipientDelivery");
    };
    out
}

pub(super) fn make_bls12_381_wrap_coins(
    credential_form: CredentialForm,
    parameter_set_digest: ParameterSetDigest,
    rho_last_byte: u8,
    sigma_last_byte: u8,
) -> WrapCoinsProduct {
    let mut rho = [0_u8; PAIRING_SCALAR_BYTES];
    rho[PAIRING_SCALAR_BYTES.saturating_sub(1)] = rho_last_byte;
    let mut sigma = [0_u8; PAIRING_SCALAR_BYTES];
    sigma[PAIRING_SCALAR_BYTES.saturating_sub(1)] = sigma_last_byte;
    let inner = ElGamalWrapCoinsView {
        credential_form,
        parameter_set_digest,
        coin_rho: build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::ProtocolWitness {
                declared_byte_length: PAIRING_SCALAR_BYTES,
            }),
            secret_bytes: Some(rho.to_vec()),
        }),
        coin_sigma: build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::ProtocolWitness {
                declared_byte_length: PAIRING_SCALAR_BYTES,
            }),
            secret_bytes: Some(sigma.to_vec()),
        }),
    };
    let (form_descriptor, view) = match credential_form {
        CredentialForm::BonehBoyenBls12_381Asset => (
            WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal,
            WrapCoinsView::BonehBoyenBls12_381AssetElGamal(inner),
        ),
        CredentialForm::BonehBoyenBls12_381Entitlement => (
            WrapCoinsFormDescriptor::BonehBoyenBls12_381EntitlementElGamal,
            WrapCoinsView::BonehBoyenBls12_381EntitlementElGamal(inner),
        ),
        other @ (CredentialForm::C12MpCat5Asset
        | CredentialForm::C12MpCat3Asset
        | CredentialForm::BonehBoyenBn254Asset
        | CredentialForm::BonehBoyenBn254Entitlement
        | CredentialForm::AlternativeDDualEntitlement) => {
            panic!("unexpected credential form {other:?}")
        }
    };
    build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: Some(view),
    })
}

pub(super) fn make_valid_bls12_381_credential(
    credential_form: CredentialForm,
    parameter_set_digest: ParameterSetDigest,
    a_exp: u8,
    b_exp: u8,
) -> CredentialProduct {
    let pairing = Bls12_381ArkworksCapability::try_new(Bls12_381ArkworksConstructorParams)
        .expect("BLS12-381 arkworks capability initializes");
    let mut a_bytes = [0_u8; PAIRING_SCALAR_BYTES];
    a_bytes[PAIRING_SCALAR_BYTES.saturating_sub(1)] = a_exp;
    let mut b_bytes = [0_u8; PAIRING_SCALAR_BYTES];
    b_bytes[PAIRING_SCALAR_BYTES.saturating_sub(1)] = b_exp;
    let s_a = pairing
        .decode_scalar(
            DecodeScalarParams {
                zero_policy: ScalarZeroPolicy::Reject,
            },
            DecodeScalarPayload { bytes: &a_bytes },
        )
        .expect("nonzero scalar a");
    let s_b = pairing
        .decode_scalar(
            DecodeScalarParams {
                zero_policy: ScalarZeroPolicy::Reject,
            },
            DecodeScalarPayload { bytes: &b_bytes },
        )
        .expect("nonzero scalar b");
    let g1 = pairing.g1_generator(GroupConstantParams, GroupConstantPayload);
    let g2 = pairing.g2_generator(GroupConstantParams, GroupConstantPayload);
    let pt_a = pairing.g1_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &g1,
            scalar: &s_a,
        },
    );
    let pt_b = pairing.g2_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &g2,
            scalar: &s_b,
        },
    );
    let inner = BonehBoyenBls12_381CredentialMaterialView {
        parameter_set_digest,
        point_a_g1: build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::DecryptedCredential {
                declared_byte_length: BLS12_381_EIP2537_G1_BYTES,
            }),
            secret_bytes: Some(
                pairing
                    .encode_g1(
                        EncodePointParams {
                            format: SourceGroupEncodingFormat::EvmPrecompile,
                        },
                        GroupInspectPayload { element: &pt_a },
                    )
                    .bytes,
            ),
        }),
        point_b_g2: build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::DecryptedCredential {
                declared_byte_length: BLS12_381_EIP2537_G2_BYTES,
            }),
            secret_bytes: Some(
                pairing
                    .encode_g2(
                        EncodePointParams {
                            format: SourceGroupEncodingFormat::EvmPrecompile,
                        },
                        GroupInspectPayload { element: &pt_b },
                    )
                    .bytes,
            ),
        }),
    };
    let form_descriptor = CredentialProductFormDescriptor::from_credential_form(credential_form);
    let view = match credential_form {
        CredentialForm::BonehBoyenBls12_381Asset => CredentialView::BonehBoyenBls12_381Asset(inner),
        CredentialForm::BonehBoyenBls12_381Entitlement => {
            CredentialView::BonehBoyenBls12_381Entitlement(inner)
        }
        other @ (CredentialForm::C12MpCat5Asset
        | CredentialForm::C12MpCat3Asset
        | CredentialForm::BonehBoyenBn254Asset
        | CredentialForm::BonehBoyenBn254Entitlement
        | CredentialForm::AlternativeDDualEntitlement) => {
            panic!("unexpected credential form {other:?}")
        }
    };
    build_credential_product(CredentialProductConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: Some(view),
    })
}
