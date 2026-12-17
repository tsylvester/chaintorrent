//! Shrinking malformed-encoding `proptest` generators (`arb_malformed_*`) and synchronous `ValueTree` sampling helpers for [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapper, SecretWrapperConstructorParams,
};
use proptest::prelude::{BoxedStrategy, Just, Strategy};
use proptest::prop_oneof;
use proptest::strategy::{Union, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, arb_capsule_product_for_form, arb_malformed_capsule_product,
};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::credential_forms::{
    CredentialProductFormDescriptor, IdentityScope, IssuanceSecretFormDescriptor,
    ParameterSetFormDescriptor, arb_credential_product_for_form,
    arb_issuance_secret_product_for_form, arb_malformed_credential_product,
    arb_malformed_issuance_secret_product, arb_malformed_parameter_set_product,
    arb_malformed_single_use_credential_product, arb_parameter_set_product_for_form,
    arb_single_use_credential_product_for_form,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, EntitlementIdFormDescriptor, arb_deployment_id,
    arb_entitlement_id_for_form, arb_malformed_deployment_id, arb_malformed_entitlement_id,
    arb_parameter_set_digest,
};
use protocol_products::piece_geometry::{GroupIndex, GroupIndexConstructorParams};

use crate::declaration::{KemIdentifier, KemOperation, KemStagePlanParams};
use crate::port::{
    KemAssetIdentityBinding, KemDecapsulateInput, KemEncapsulateCoinSource, KemEncapsulateInput,
    KemEntitlementIdentityBinding, KemIdentityBinding, KemIssueInput, KemPortInput,
    KemPublisherCapsuleSeed, KemPublisherSetupSeed, KemReissueInput, KemSetupInput,
    KemSetupSeedSource,
};

use super::interface::{SampledStepPair, SampledStepValue};
use super::mock_generators::{
    arb_identity_binding_for_capability_and_scope, distinct_digest, rebind_capsule_digest,
    rebind_credential_digest, rebind_issuance_secret_digest, rebind_parameter_set_digest,
    rebind_single_use_credential_digest,
};

pub(super) fn arb_wrong_publisher_seed_wrapper() -> BoxedStrategy<SecretWrapper> {
    let mut forms = Vec::new();
    for kind in SecretMaterialKind::ALL {
        let maybe_form = match kind {
            SecretMaterialKind::PublisherDerivationSeed => None,
            SecretMaterialKind::IdentitySigningKey => {
                Some(SecretFormDescriptor::IdentitySigningKey {
                    declared_byte_length: 32,
                })
            }
            SecretMaterialKind::PostQuantumAnchorKey => {
                Some(SecretFormDescriptor::PostQuantumAnchorKey {
                    declared_byte_length: 32,
                })
            }
            SecretMaterialKind::RecipientEnvelopeSecret => {
                Some(SecretFormDescriptor::RecipientEnvelopeSecret {
                    declared_byte_length: 32,
                })
            }
            SecretMaterialKind::IssuanceSecret => Some(SecretFormDescriptor::IssuanceSecret {
                declared_byte_length: 32,
            }),
            SecretMaterialKind::HolderSeed => Some(SecretFormDescriptor::HolderSeed {
                declared_byte_length: 32,
            }),
            SecretMaterialKind::WrappingKey => Some(SecretFormDescriptor::WrappingKey {
                declared_byte_length: 32,
            }),
            SecretMaterialKind::DecryptedCredential => {
                Some(SecretFormDescriptor::DecryptedCredential {
                    declared_byte_length: 32,
                })
            }
            SecretMaterialKind::PieceGroupKey => Some(SecretFormDescriptor::PieceGroupKey {
                declared_byte_length: 32,
            }),
            SecretMaterialKind::VerificationSecret => {
                Some(SecretFormDescriptor::VerificationSecret {
                    declared_byte_length: 32,
                })
            }
            SecretMaterialKind::CipherState => Some(SecretFormDescriptor::CipherState {
                declared_byte_length: 32,
            }),
            SecretMaterialKind::EphemeralPairingSecret => {
                Some(SecretFormDescriptor::EphemeralPairingSecret {
                    declared_byte_length: 32,
                })
            }
            SecretMaterialKind::TrapdoorSetupIntermediate => {
                Some(SecretFormDescriptor::TrapdoorSetupIntermediate {
                    declared_byte_length: 32,
                })
            }
            SecretMaterialKind::ProtocolWitness => Some(SecretFormDescriptor::ProtocolWitness {
                declared_byte_length: 32,
            }),
            SecretMaterialKind::DerivedKeyMaterial => {
                Some(SecretFormDescriptor::DerivedKeyMaterial {
                    declared_byte_length: 32,
                })
            }
            SecretMaterialKind::EntropyDraw => Some(SecretFormDescriptor::EntropyDraw {
                declared_byte_length: 32,
            }),
        };
        if let Some(form_descriptor) = maybe_form {
            forms.push(form_descriptor);
        }
    }
    (Union::new(forms.into_iter().map(Just)), 1_u8..=u8::MAX)
        .prop_map(|(form_descriptor, fill)| {
            SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor,
                secret_bytes: vec![fill; 32],
            })
            .expect("wrong-kind 32-byte SecretWrapper constructs validly")
        })
        .boxed()
}

fn arb_malformed_identity_binding_for_member_scope(
    identifier: KemIdentifier,
    identity_scope: IdentityScope,
) -> BoxedStrategy<KemIdentityBinding> {
    match identity_scope {
        IdentityScope::Asset => {
            arb_malformed_deployment_id(DeploymentIdFormDescriptor::CanonicalBytes64)
                .prop_map(|deployment_id| {
                    KemIdentityBinding::AssetDeployment(KemAssetIdentityBinding { deployment_id })
                })
                .boxed()
        }
        IdentityScope::Entitlement => {
            let mut arms: Vec<BoxedStrategy<KemIdentityBinding>> = Vec::new();
            let ent_form = if identifier.admits_chain_forms(SuiteChainFormsIdentifier::ChainPq) {
                EntitlementIdFormDescriptor::ProtocolBytes64
            } else {
                EntitlementIdFormDescriptor::EvmUint256
            };
            arms.push(
                (
                    arb_malformed_deployment_id(DeploymentIdFormDescriptor::CanonicalBytes64),
                    arb_entitlement_id_for_form(ent_form),
                )
                    .prop_map(|(deployment_id, entitlement_id)| {
                        KemIdentityBinding::EntitlementToken(KemEntitlementIdentityBinding {
                            deployment_id,
                            entitlement_id,
                        })
                    })
                    .boxed(),
            );
            arms.push(
                (arb_deployment_id(), arb_malformed_entitlement_id(ent_form))
                    .prop_map(|(deployment_id, entitlement_id)| {
                        KemIdentityBinding::EntitlementToken(KemEntitlementIdentityBinding {
                            deployment_id,
                            entitlement_id,
                        })
                    })
                    .boxed(),
            );
            Union::new(arms).boxed()
        }
    }
}

/// Shrinking malformed-encoding `proptest` strategy composing `arb_malformed_*` product generators, non-`PublisherDerivationSeed` seeds, and cross-slot `ParameterSetDigest` mismatches under accepted outer descriptors.
pub fn arb_malformed_kem_port_input_for_plan(
    identifier: KemIdentifier,
    plan_params: KemStagePlanParams,
) -> BoxedStrategy<KemPortInput> {
    let resolved_form = identifier
        .resolve_credential_form(plan_params.identity_scope)
        .unwrap_or_else(|_| identifier.admitted_credential_forms()[0]);
    let ps_form = ParameterSetFormDescriptor::from_credential_form(resolved_form);
    let is_form = IssuanceSecretFormDescriptor::from_credential_form(resolved_form);
    let cred_form = CredentialProductFormDescriptor::from_credential_form(resolved_form);
    let cap_form = CapsuleFormDescriptor::from_credential_form(resolved_form);
    let valid_binding = arb_identity_binding_for_capability_and_scope(
        resolved_form.capability_choice(),
        resolved_form.identity_scope(),
    );
    let malformed_binding =
        arb_malformed_identity_binding_for_member_scope(identifier, resolved_form.identity_scope());

    match plan_params.operation {
        KemOperation::Setup => arb_wrong_publisher_seed_wrapper()
            .prop_map(|asset_derivation_seed| {
                KemPortInput::Setup(KemSetupInput {
                    seed_source: KemSetupSeedSource::PublisherDerived(KemPublisherSetupSeed {
                        asset_derivation_seed,
                    }),
                })
            })
            .boxed(),
        KemOperation::Issue => prop_oneof![
            (
                arb_malformed_parameter_set_product(ps_form),
                arb_issuance_secret_product_for_form(is_form),
                valid_binding.clone(),
            )
                .prop_map(|(parameter_set, issuance_secret, identity_binding)| {
                    KemPortInput::Issue(KemIssueInput {
                        parameter_set,
                        issuance_secret,
                        identity_binding,
                    })
                }),
            (
                arb_parameter_set_product_for_form(ps_form),
                arb_malformed_issuance_secret_product(is_form),
                valid_binding.clone(),
            )
                .prop_map(|(parameter_set, issuance_secret, identity_binding)| {
                    KemPortInput::Issue(KemIssueInput {
                        parameter_set,
                        issuance_secret,
                        identity_binding,
                    })
                }),
            (
                arb_parameter_set_digest(),
                arb_parameter_set_product_for_form(ps_form),
                arb_issuance_secret_product_for_form(is_form),
                malformed_binding,
            )
                .prop_map(|(digest, raw_ps, raw_is, identity_binding)| {
                    KemPortInput::Issue(KemIssueInput {
                        parameter_set: rebind_parameter_set_digest(&raw_ps, digest.clone()),
                        issuance_secret: rebind_issuance_secret_digest(&raw_is, digest),
                        identity_binding,
                    })
                }),
            (
                arb_parameter_set_digest(),
                arb_parameter_set_product_for_form(ps_form),
                arb_issuance_secret_product_for_form(is_form),
                valid_binding,
            )
                .prop_map(|(digest, raw_ps, raw_is, identity_binding)| {
                    let other_digest = distinct_digest(&digest);
                    KemPortInput::Issue(KemIssueInput {
                        parameter_set: rebind_parameter_set_digest(&raw_ps, digest),
                        issuance_secret: rebind_issuance_secret_digest(&raw_is, other_digest),
                        identity_binding,
                    })
                }),
        ]
        .boxed(),
        KemOperation::Reissue => prop_oneof![
            (
                arb_malformed_parameter_set_product(ps_form),
                arb_single_use_credential_product_for_form(cred_form),
                valid_binding.clone(),
            )
                .prop_map(|(parameter_set, source_credential, identity_binding)| {
                    KemPortInput::Reissue(KemReissueInput {
                        parameter_set,
                        source_credential,
                        identity_binding,
                    })
                }),
            (
                arb_parameter_set_product_for_form(ps_form),
                arb_malformed_single_use_credential_product(cred_form),
                valid_binding.clone(),
            )
                .prop_map(|(parameter_set, source_credential, identity_binding)| {
                    KemPortInput::Reissue(KemReissueInput {
                        parameter_set,
                        source_credential,
                        identity_binding,
                    })
                }),
            (
                arb_parameter_set_digest(),
                arb_parameter_set_product_for_form(ps_form),
                arb_single_use_credential_product_for_form(cred_form),
                malformed_binding,
            )
                .prop_map(|(digest, raw_ps, raw_src, identity_binding)| {
                    KemPortInput::Reissue(KemReissueInput {
                        parameter_set: rebind_parameter_set_digest(&raw_ps, digest.clone()),
                        source_credential: rebind_single_use_credential_digest(&raw_src, digest),
                        identity_binding,
                    })
                }),
            (
                arb_parameter_set_digest(),
                arb_parameter_set_product_for_form(ps_form),
                arb_single_use_credential_product_for_form(cred_form),
                valid_binding,
            )
                .prop_map(|(digest, raw_ps, raw_src, identity_binding)| {
                    let other_digest = distinct_digest(&digest);
                    KemPortInput::Reissue(KemReissueInput {
                        parameter_set: rebind_parameter_set_digest(&raw_ps, digest),
                        source_credential: rebind_single_use_credential_digest(
                            &raw_src,
                            other_digest,
                        ),
                        identity_binding,
                    })
                }),
        ]
        .boxed(),
        KemOperation::Encapsulate => {
            let group_zero = GroupIndex::try_new(GroupIndexConstructorParams { index: 0 })
                .expect("zero GroupIndex constructs validly");
            prop_oneof![
                (
                    arb_malformed_parameter_set_product(ps_form),
                    arb_deployment_id()
                )
                    .prop_map(|(parameter_set, deployment_id)| {
                        KemPortInput::Encapsulate(KemEncapsulateInput {
                            parameter_set,
                            deployment_id,
                            coin_source: KemEncapsulateCoinSource::FreshEntropy,
                        })
                    }),
                (
                    arb_parameter_set_product_for_form(ps_form),
                    arb_malformed_deployment_id(DeploymentIdFormDescriptor::CanonicalBytes64),
                )
                    .prop_map(|(parameter_set, deployment_id)| {
                        KemPortInput::Encapsulate(KemEncapsulateInput {
                            parameter_set,
                            deployment_id,
                            coin_source: KemEncapsulateCoinSource::FreshEntropy,
                        })
                    }),
                (
                    arb_parameter_set_product_for_form(ps_form),
                    arb_deployment_id(),
                    arb_wrong_publisher_seed_wrapper(),
                )
                    .prop_map(
                        move |(parameter_set, deployment_id, asset_derivation_seed)| {
                            KemPortInput::Encapsulate(KemEncapsulateInput {
                                parameter_set,
                                deployment_id,
                                coin_source: KemEncapsulateCoinSource::PublisherDerived(
                                    KemPublisherCapsuleSeed {
                                        asset_derivation_seed,
                                        piece_group_index: group_zero,
                                    },
                                ),
                            })
                        }
                    ),
            ]
            .boxed()
        }
        KemOperation::Decapsulate => prop_oneof![
            (
                arb_malformed_parameter_set_product(ps_form),
                arb_credential_product_for_form(cred_form),
                arb_capsule_product_for_form(cap_form),
                valid_binding.clone(),
            )
                .prop_map(|(parameter_set, credential, capsule, identity_binding)| {
                    KemPortInput::Decapsulate(KemDecapsulateInput {
                        parameter_set,
                        credential,
                        capsule,
                        identity_binding,
                    })
                }),
            (
                arb_parameter_set_product_for_form(ps_form),
                arb_malformed_credential_product(cred_form),
                arb_capsule_product_for_form(cap_form),
                valid_binding.clone(),
            )
                .prop_map(|(parameter_set, credential, capsule, identity_binding)| {
                    KemPortInput::Decapsulate(KemDecapsulateInput {
                        parameter_set,
                        credential,
                        capsule,
                        identity_binding,
                    })
                }),
            (
                arb_parameter_set_product_for_form(ps_form),
                arb_credential_product_for_form(cred_form),
                arb_malformed_capsule_product(cap_form),
                valid_binding.clone(),
            )
                .prop_map(|(parameter_set, credential, capsule, identity_binding)| {
                    KemPortInput::Decapsulate(KemDecapsulateInput {
                        parameter_set,
                        credential,
                        capsule,
                        identity_binding,
                    })
                }),
            (
                arb_parameter_set_digest(),
                arb_parameter_set_product_for_form(ps_form),
                arb_credential_product_for_form(cred_form),
                arb_capsule_product_for_form(cap_form),
                malformed_binding,
            )
                .prop_map(|(digest, raw_ps, raw_cred, raw_cap, identity_binding)| {
                    KemPortInput::Decapsulate(KemDecapsulateInput {
                        parameter_set: rebind_parameter_set_digest(&raw_ps, digest.clone()),
                        credential: rebind_credential_digest(&raw_cred, digest.clone()),
                        capsule: rebind_capsule_digest(&raw_cap, digest),
                        identity_binding,
                    })
                }),
            (
                arb_parameter_set_digest(),
                arb_parameter_set_product_for_form(ps_form),
                arb_credential_product_for_form(cred_form),
                arb_capsule_product_for_form(cap_form),
                valid_binding,
            )
                .prop_map(|(digest, raw_ps, raw_cred, raw_cap, identity_binding)| {
                    let other_digest = distinct_digest(&digest);
                    KemPortInput::Decapsulate(KemDecapsulateInput {
                        parameter_set: rebind_parameter_set_digest(&raw_ps, digest.clone()),
                        credential: rebind_credential_digest(&raw_cred, other_digest),
                        capsule: rebind_capsule_digest(&raw_cap, digest),
                        identity_binding,
                    })
                }),
        ]
        .boxed(),
    }
}

pub(super) fn expand_seed_bytes(sample_seed: u64) -> [u8; 32] {
    let mut out = [0_u8; 32];
    let s0 = sample_seed;
    let s1 = sample_seed
        .wrapping_mul(0x9E37_79B9_7F4A_7C15_u64)
        .wrapping_add(1);
    let s2 = s1.wrapping_mul(0xBF58_476D_1CE4_E5B9_u64).wrapping_add(3);
    let s3 = s2.wrapping_mul(0x94D0_49BB_1331_11EB_u64).wrapping_add(7);
    out[0..8].copy_from_slice(&s0.to_le_bytes());
    out[8..16].copy_from_slice(&s1.to_le_bytes());
    out[16..24].copy_from_slice(&s2.to_le_bytes());
    out[24..32].copy_from_slice(&s3.to_le_bytes());
    out
}

pub(super) fn sample_strategy_at_step<T: std::fmt::Debug>(
    strategy: BoxedStrategy<T>,
    sample_seed: u64,
    shrink_step: u32,
) -> SampledStepValue<T> {
    let seed_bytes = expand_seed_bytes(sample_seed);
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &seed_bytes),
    );
    let mut tree = strategy
        .new_tree(&mut runner)
        .expect("deterministic BoxedStrategy constructs ValueTree");
    for _ in 0..shrink_step {
        if !tree.simplify() {
            return SampledStepValue {
                value: tree.current(),
                advanced_all: false,
            };
        }
    }
    SampledStepValue {
        value: tree.current(),
        advanced_all: true,
    }
}

pub(super) fn sample_pair_at_step<T: std::fmt::Debug>(
    strategy: BoxedStrategy<T>,
    sample_seed: u64,
    shrink_step: u32,
) -> SampledStepPair<T> {
    let seed_bytes = expand_seed_bytes(sample_seed);
    let mut runner_a = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &seed_bytes),
    );
    let mut tree_a = strategy
        .new_tree(&mut runner_a)
        .expect("deterministic BoxedStrategy constructs ValueTree");
    let mut advanced_all = true;
    for _ in 0..shrink_step {
        if !tree_a.simplify() {
            advanced_all = false;
            break;
        }
    }
    let first = tree_a.current();
    drop(tree_a);

    let mut runner_b = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &seed_bytes),
    );
    let mut tree_b = strategy
        .new_tree(&mut runner_b)
        .expect("deterministic BoxedStrategy constructs ValueTree");
    for _ in 0..shrink_step {
        if !tree_b.simplify() {
            break;
        }
    }
    let second = tree_b.current();
    SampledStepPair {
        first,
        second,
        advanced_all,
    }
}
