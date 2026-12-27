//! Concrete `setup` execution routine and scope-form projection helpers backing [`kem_port::port::IKemPort`] on [`super::Bb1Bls12_381ArkworksConcrete`].

use boundary_wrappers::secret_wrapper::SecretMaterialKind;
use kdf_port::declaration::KdfDomainProfile;
use kdf_port::port::{BoundedPublicTranscriptContext, KdfContextInput};
use kem_port::acceptance::{
    KemAcceptanceDeps, KemAcceptanceParams, KemAcceptancePayload, accept_kem_forms,
};
use kem_port::declaration::{
    KemIdentityBindingForm, KemInputSlot, KemInputSlotForms, KemOperation, KemOutputSlot,
};
use kem_port::error::KemError;
use kem_port::port::{
    KemIdentityBinding, KemSetupCallFuture, KemSetupOutput, KemSetupParams, KemSetupPayload,
    KemSetupSeedSource,
};
use pairing_protocol_capability::bb1_kem::{
    Bb1PublicGeneratorsPayload, Bb1SealIssuanceSecretParams, Bb1SealIssuanceSecretPayload,
    Bb1SetupParams, Bb1SetupPayload, IBb1KemCapability,
};
use protocol_products::credential_forms::{
    BLS12_381_EIP2537_G1_BYTES, BLS12_381_EIP2537_G2_BYTES,
    BonehBoyenBls12_381ParameterSetMaterialView, CredentialForm, CredentialProductFormDescriptor,
    IdentityScope, IssuanceSecretFormDescriptor, ParameterSetFormDescriptor, ParameterSetProduct,
    ParameterSetProductConstructorParams, ParameterSetView,
};

use crate::error::{
    Bb1Bls12_381ArkworksCodecFailure, Bb1Bls12_381ArkworksError, Bb1Bls12_381ArkworksErrorCause,
    Bb1Bls12_381ArkworksErrorParams,
};

use super::error_map::{extract_refusal_slot, lift_error, map_bb1_kem_error};
use super::inner_calls::{
    InternalConcreteReturn, derive_inner_key, derive_kdf_wide_coin, draw_wide_entropy,
    normalize_publisher_seed,
};
use super::inner_calls_digest::{ParameterSetDigestInput, compute_parameter_set_digest};
use super::interface::Bb1Bls12_381ArkworksConcrete;

pub(super) const fn identity_binding_form(binding: &KemIdentityBinding) -> KemIdentityBindingForm {
    match binding {
        KemIdentityBinding::AssetDeployment(asset) => KemIdentityBindingForm::AssetDeployment {
            deployment_id_form: asset.deployment_id.form_descriptor(),
        },
        KemIdentityBinding::EntitlementToken(entitlement) => {
            KemIdentityBindingForm::EntitlementToken {
                deployment_id_form: entitlement.deployment_id.form_descriptor(),
                entitlement_id_form: entitlement.entitlement_id.form_descriptor(),
            }
        }
    }
}

pub(super) const fn scope_credential_form(identity_scope: IdentityScope) -> CredentialForm {
    match identity_scope {
        IdentityScope::Asset => CredentialForm::BonehBoyenBls12_381Asset,
        IdentityScope::Entitlement => CredentialForm::BonehBoyenBls12_381Entitlement,
    }
}

pub(super) const fn scope_parameter_set_form(
    identity_scope: IdentityScope,
) -> ParameterSetFormDescriptor {
    match identity_scope {
        IdentityScope::Asset => ParameterSetFormDescriptor::BonehBoyenBls12_381Asset,
        IdentityScope::Entitlement => ParameterSetFormDescriptor::BonehBoyenBls12_381Entitlement,
    }
}

pub(super) const fn scope_issuance_secret_form(
    identity_scope: IdentityScope,
) -> IssuanceSecretFormDescriptor {
    match identity_scope {
        IdentityScope::Asset => IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
        IdentityScope::Entitlement => IssuanceSecretFormDescriptor::BonehBoyenBls12_381Entitlement,
    }
}

pub(super) const fn scope_credential_product_form(
    identity_scope: IdentityScope,
) -> CredentialProductFormDescriptor {
    match identity_scope {
        IdentityScope::Asset => CredentialProductFormDescriptor::BonehBoyenBls12_381Asset,
        IdentityScope::Entitlement => {
            CredentialProductFormDescriptor::BonehBoyenBls12_381Entitlement
        }
    }
}

fn copy_fixed_bytes<const N: usize>(
    slice: &[u8],
    operation: KemOperation,
    slot: KemOutputSlot,
) -> InternalConcreteReturn<[u8; N]> {
    <[u8; N]>::try_from(slice).map_err(|_| {
        Box::new(Bb1Bls12_381ArkworksError::new(
            Bb1Bls12_381ArkworksErrorParams {
                operation,
                cause: Bb1Bls12_381ArkworksErrorCause::OutputEncoding {
                    slot,
                    reason: Bb1Bls12_381ArkworksCodecFailure::UnexpectedByteWidth,
                },
            },
        ))
    })
}

fn setup_kdf_context(
    credential_form: CredentialForm,
    identity_scope: IdentityScope,
    role_tag: &[u8],
) -> KdfContextInput {
    let mut transcript = Vec::with_capacity(2_usize.saturating_add(role_tag.len()));
    transcript.push(credential_form.wire_code());
    transcript.push(identity_scope.wire_code());
    transcript.extend_from_slice(role_tag);
    KdfContextInput::BoundedPublicTranscript(BoundedPublicTranscriptContext {
        transcript_bytes: transcript,
    })
}

pub(super) fn execute_setup<'a>(
    concrete: &'a Bb1Bls12_381ArkworksConcrete,
    params: KemSetupParams,
    payload: KemSetupPayload,
) -> KemSetupCallFuture<'a> {
    Box::pin(async move {
        if let Err(refusal) = accept_kem_forms(
            &KemAcceptanceDeps {},
            KemAcceptanceParams {
                declaration: concrete.declaration.member_declaration().clone(),
                plan_params: params.plan_params,
                suite_expectations: None,
            },
            KemAcceptancePayload {
                input_forms: KemInputSlotForms::Setup,
                single_use_input_form: None,
            },
        ) {
            return Err(KemError::from_receipt_form_refusal(
                KemOperation::Setup,
                extract_refusal_slot(&refusal),
                None,
            ));
        }

        let identity_scope = params.plan_params.identity_scope;
        let credential_form = scope_credential_form(identity_scope);
        let param_set_form = scope_parameter_set_form(identity_scope);
        let posture = concrete.declaration.verification_posture();

        let (master_coin, u0_coin, u1_coin) = match payload.input.seed_source {
            KemSetupSeedSource::FreshEntropy => {
                let k_master = derive_inner_key(
                    payload.idempotency_key,
                    b"bb1_bls12_381_arkworks.setup.master_scalar_coin",
                    KemOperation::Setup,
                )
                .map_err(|err| lift_error(*err, None))?;
                let k_u0 = derive_inner_key(
                    payload.idempotency_key,
                    b"bb1_bls12_381_arkworks.setup.u0_coin",
                    KemOperation::Setup,
                )
                .map_err(|err| lift_error(*err, None))?;
                let k_u1 = derive_inner_key(
                    payload.idempotency_key,
                    b"bb1_bls12_381_arkworks.setup.u1_coin",
                    KemOperation::Setup,
                )
                .map_err(|err| lift_error(*err, None))?;
                let master = draw_wide_entropy(
                    &concrete.deps.entropy_call_deps,
                    k_master,
                    KemOperation::Setup,
                )
                .await
                .map_err(|err| lift_error(*err, None))?;
                let u0 =
                    draw_wide_entropy(&concrete.deps.entropy_call_deps, k_u0, KemOperation::Setup)
                        .await
                        .map_err(|err| lift_error(*err, None))?;
                let u1 =
                    draw_wide_entropy(&concrete.deps.entropy_call_deps, k_u1, KemOperation::Setup)
                        .await
                        .map_err(|err| lift_error(*err, None))?;
                (master, u0, u1)
            }
            KemSetupSeedSource::PublisherDerived(seed) => {
                if seed.asset_derivation_seed.form_descriptor().material_kind()
                    != SecretMaterialKind::PublisherDerivationSeed
                {
                    return Err(lift_error(
                        Bb1Bls12_381ArkworksError::new(Bb1Bls12_381ArkworksErrorParams {
                            operation: KemOperation::Setup,
                            cause: Bb1Bls12_381ArkworksErrorCause::InputEncoding {
                                slot: KemInputSlot::ParameterSet,
                                reason: Bb1Bls12_381ArkworksCodecFailure::MalformedHeader,
                            },
                        }),
                        None,
                    ));
                }
                let k_master = derive_inner_key(
                    payload.idempotency_key,
                    b"bb1_bls12_381_arkworks.setup.kdf_master_scalar_coin",
                    KemOperation::Setup,
                )
                .map_err(|err| lift_error(*err, None))?;
                let k_u0 = derive_inner_key(
                    payload.idempotency_key,
                    b"bb1_bls12_381_arkworks.setup.kdf_u0_coin",
                    KemOperation::Setup,
                )
                .map_err(|err| lift_error(*err, None))?;
                let k_u1 = derive_inner_key(
                    payload.idempotency_key,
                    b"bb1_bls12_381_arkworks.setup.kdf_u1_coin",
                    KemOperation::Setup,
                )
                .map_err(|err| lift_error(*err, None))?;
                let normalized_seed = normalize_publisher_seed(
                    &concrete.deps.hashing_call_deps,
                    payload.idempotency_key,
                    KemOperation::Setup,
                    seed.asset_derivation_seed,
                )
                .map_err(|err| lift_error(*err, None))?;
                let master = derive_kdf_wide_coin(
                    &concrete.deps.kdf_call_deps,
                    k_master,
                    KemOperation::Setup,
                    KdfDomainProfile::ParameterSetIssuanceSeed,
                    normalized_seed.clone(),
                    setup_kdf_context(credential_form, identity_scope, b"master_scalar_alpha"),
                )
                .map_err(|err| lift_error(*err, None))?;
                let u0 = derive_kdf_wide_coin(
                    &concrete.deps.kdf_call_deps,
                    k_u0,
                    KemOperation::Setup,
                    KdfDomainProfile::ParameterSetPublicCoins,
                    normalized_seed.clone(),
                    setup_kdf_context(credential_form, identity_scope, b"generator_u0"),
                )
                .map_err(|err| lift_error(*err, None))?;
                let u1 = derive_kdf_wide_coin(
                    &concrete.deps.kdf_call_deps,
                    k_u1,
                    KemOperation::Setup,
                    KdfDomainProfile::ParameterSetPublicCoins,
                    normalized_seed,
                    setup_kdf_context(credential_form, identity_scope, b"generator_u1"),
                )
                .map_err(|err| lift_error(*err, None))?;
                (master, u0, u1)
            }
        };

        let setup_raw = concrete
            .bb1_capability
            .setup(
                Bb1SetupParams { credential_form },
                Bb1SetupPayload {
                    master_scalar_coin: &master_coin,
                    public_generators: Bb1PublicGeneratorsPayload::FromSecretCoins {
                        u0_coin: &u0_coin,
                        u1_coin: &u1_coin,
                    },
                },
            )
            .map_err(|err| {
                lift_error(
                    map_bb1_kem_error(
                        KemOperation::Setup,
                        KemInputSlot::ParameterSet,
                        Some(KemOutputSlot::ParameterSet),
                        posture,
                        &err,
                    ),
                    None,
                )
            })?;

        let g1: [u8; BLS12_381_EIP2537_G1_BYTES] = copy_fixed_bytes(
            &setup_raw.g1_evm_bytes,
            KemOperation::Setup,
            KemOutputSlot::ParameterSet,
        )
        .map_err(|err| lift_error(*err, None))?;
        let u0: [u8; BLS12_381_EIP2537_G1_BYTES] = copy_fixed_bytes(
            &setup_raw.u0_evm_bytes,
            KemOperation::Setup,
            KemOutputSlot::ParameterSet,
        )
        .map_err(|err| lift_error(*err, None))?;
        let u1: [u8; BLS12_381_EIP2537_G1_BYTES] = copy_fixed_bytes(
            &setup_raw.u1_evm_bytes,
            KemOperation::Setup,
            KemOutputSlot::ParameterSet,
        )
        .map_err(|err| lift_error(*err, None))?;
        let g2: [u8; BLS12_381_EIP2537_G2_BYTES] = copy_fixed_bytes(
            &setup_raw.g2_evm_bytes,
            KemOperation::Setup,
            KemOutputSlot::ParameterSet,
        )
        .map_err(|err| lift_error(*err, None))?;
        let hpub: [u8; BLS12_381_EIP2537_G2_BYTES] = copy_fixed_bytes(
            &setup_raw.hpub_evm_bytes,
            KemOperation::Setup,
            KemOutputSlot::ParameterSet,
        )
        .map_err(|err| lift_error(*err, None))?;

        let k_hash = derive_inner_key(
            payload.idempotency_key,
            b"bb1_bls12_381_arkworks.setup.parameter_set_digest",
            KemOperation::Setup,
        )
        .map_err(|err| lift_error(*err, None))?;
        let parameter_set_digest = compute_parameter_set_digest(
            &concrete.deps.hashing_call_deps,
            k_hash,
            ParameterSetDigestInput {
                credential_form,
                identity_scope,
                g1: &g1,
                u0: &u0,
                u1: &u1,
                g2: &g2,
                hpub: &hpub,
            },
        )
        .map_err(|err| lift_error(*err, None))?;

        let material_view = BonehBoyenBls12_381ParameterSetMaterialView {
            parameter_set_digest: parameter_set_digest.clone(),
            g1,
            u0,
            u1,
            g2,
            hpub,
        };
        let view = match identity_scope {
            IdentityScope::Asset => ParameterSetView::BonehBoyenBls12_381Asset(material_view),
            IdentityScope::Entitlement => {
                ParameterSetView::BonehBoyenBls12_381Entitlement(material_view)
            }
        };
        let parameter_set = ParameterSetProduct::try_new(ParameterSetProductConstructorParams {
            form_descriptor: param_set_form,
            view,
        })
        .map_err(|_| {
            lift_error(
                Bb1Bls12_381ArkworksError::new(Bb1Bls12_381ArkworksErrorParams {
                    operation: KemOperation::Setup,
                    cause: Bb1Bls12_381ArkworksErrorCause::OutputEncoding {
                        slot: KemOutputSlot::ParameterSet,
                        reason: Bb1Bls12_381ArkworksCodecFailure::MalformedHeader,
                    },
                }),
                None,
            )
        })?;
        let issuance_secret = concrete
            .bb1_capability
            .seal_issuance_secret(
                Bb1SealIssuanceSecretParams {
                    parameter_set_form: param_set_form,
                },
                Bb1SealIssuanceSecretPayload {
                    parameter_set: &parameter_set,
                    master_scalar_alpha: &setup_raw.master_scalar_alpha,
                },
            )
            .map_err(|err| {
                lift_error(
                    map_bb1_kem_error(
                        KemOperation::Setup,
                        KemInputSlot::ParameterSet,
                        Some(KemOutputSlot::IssuanceSecret),
                        posture,
                        &err,
                    ),
                    None,
                )
            })?;

        Ok(KemSetupOutput {
            parameter_set,
            issuance_secret,
            parameter_set_digest,
        })
    })
}
