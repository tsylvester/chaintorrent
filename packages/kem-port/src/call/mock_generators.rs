//! Multi-sample seeded `proptest` plan-parameter, identity-binding, and valid related-tuple input generators (`arb_*`) for [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    MIN_SECRET_BYTE_LENGTH, SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use proptest::collection;
use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::prop_oneof;
use proptest::strategy::Union;
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, CapsuleProduct, CapsuleProductConstructorParams,
    CapsuleProductReceiptParams, CapsuleView, arb_capsule_product_for_form,
};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, CredentialProduct,
    CredentialProductConstructorParams, CredentialProductFormDescriptor,
    CredentialProductReceiptParams, CredentialView, IdentityScope, IssuanceSecretFormDescriptor,
    IssuanceSecretProduct, IssuanceSecretProductConstructorParams,
    IssuanceSecretProductReceiptParams, IssuanceSecretView, ParameterSetFormDescriptor,
    ParameterSetProduct, ParameterSetProductConstructorParams, ParameterSetProductReceiptParams,
    ParameterSetView, SingleUseCredentialProduct, SingleUseCredentialProductConstructorParams,
    SingleUseCredentialProductReceiptParams, arb_credential_product_for_form,
    arb_issuance_secret_product_for_form, arb_parameter_set_product_for_form,
    arb_single_use_credential_product_for_form,
};
use protocol_products::delivery_statements::DeliveryPurpose;
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, ParameterSetDigest, ParameterSetDigestConstructorParams,
    ParameterSetDigestFormDescriptor, ParameterSetDigestReceiptParams, ParameterSetDigestView,
    arb_deployment_id, arb_entitlement_id_for_form, arb_parameter_set_digest,
};
use protocol_products::piece_geometry::{GroupIndex, GroupIndexConstructorParams, MAX_GROUP_INDEX};

use crate::declaration::{KemIdentifier, KemOperation, KemStagePlanParams};
use crate::port::{
    KemAssetIdentityBinding, KemDecapsulateInput, KemEncapsulateCoinSource, KemEncapsulateInput,
    KemEntitlementIdentityBinding, KemIdentityBinding, KemIssueInput, KemPortInput,
    KemPublisherCapsuleSeed, KemPublisherSetupSeed, KemReissueInput, KemSetupInput,
    KemSetupSeedSource,
};

pub(super) fn distinct_digest(digest: &ParameterSetDigest) -> ParameterSetDigest {
    let mut bytes = digest
        .decode_receipt(ParameterSetDigestReceiptParams {
            accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        })
        .expect("valid ParameterSetDigest decodes")
        .bytes;
    bytes[0] = if bytes[0] == 0xFE { 0x13 } else { 0xFE };
    ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
        form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        view: ParameterSetDigestView { bytes },
    })
    .expect("non-zero mutated digest encodes validly")
}

pub(super) fn rebind_parameter_set_digest(
    product: &ParameterSetProduct,
    digest: ParameterSetDigest,
) -> ParameterSetProduct {
    let form_descriptor = product.form_descriptor();
    let mut view = product
        .decode_receipt(ParameterSetProductReceiptParams {
            accepted_form: form_descriptor,
        })
        .expect("valid ParameterSetProduct decodes");
    match &mut view {
        ParameterSetView::C12MpCat5Asset(m) | ParameterSetView::C12MpCat3Asset(m) => {
            m.parameter_set_digest = digest;
        }
        ParameterSetView::BonehBoyenBls12_381Asset(m)
        | ParameterSetView::BonehBoyenBls12_381Entitlement(m) => {
            m.parameter_set_digest = digest;
        }
        ParameterSetView::BonehBoyenBn254Asset(m)
        | ParameterSetView::BonehBoyenBn254Entitlement(m) => {
            m.parameter_set_digest = digest;
        }
        ParameterSetView::AlternativeDDualEntitlement(m) => {
            m.parameter_set_digest = digest;
        }
    }
    ParameterSetProduct::try_new(ParameterSetProductConstructorParams {
        form_descriptor,
        view,
    })
    .expect("rebound ParameterSetProduct encodes validly")
}

pub(super) fn rebind_issuance_secret_digest(
    product: &IssuanceSecretProduct,
    digest: ParameterSetDigest,
) -> IssuanceSecretProduct {
    let form_descriptor = product.form_descriptor();
    let mut view = product
        .decode_receipt(IssuanceSecretProductReceiptParams {
            accepted_form: form_descriptor,
        })
        .expect("valid IssuanceSecretProduct decodes");
    match &mut view {
        IssuanceSecretView::C12MpCat5Asset(m) | IssuanceSecretView::C12MpCat3Asset(m) => {
            m.parameter_set_digest = digest;
        }
        IssuanceSecretView::BonehBoyenBls12_381Asset(m)
        | IssuanceSecretView::BonehBoyenBls12_381Entitlement(m)
        | IssuanceSecretView::BonehBoyenBn254Asset(m)
        | IssuanceSecretView::BonehBoyenBn254Entitlement(m) => {
            m.parameter_set_digest = digest;
        }
        IssuanceSecretView::AlternativeDDualEntitlement(m) => {
            m.parameter_set_digest = digest;
        }
    }
    IssuanceSecretProduct::try_new(IssuanceSecretProductConstructorParams {
        form_descriptor,
        view,
    })
    .expect("rebound IssuanceSecretProduct encodes validly")
}

fn mutate_credential_view_digest(view: &mut CredentialView, digest: ParameterSetDigest) {
    match view {
        CredentialView::C12MpCat5Asset(m) | CredentialView::C12MpCat3Asset(m) => {
            m.parameter_set_digest = digest;
        }
        CredentialView::BonehBoyenBls12_381Asset(m)
        | CredentialView::BonehBoyenBls12_381Entitlement(m) => {
            m.parameter_set_digest = digest;
        }
        CredentialView::BonehBoyenBn254Asset(m) | CredentialView::BonehBoyenBn254Entitlement(m) => {
            m.parameter_set_digest = digest;
        }
        CredentialView::AlternativeDDualEntitlement(m) => {
            m.parameter_set_digest = digest;
        }
    }
}

pub(super) fn rebind_single_use_credential_digest(
    product: &SingleUseCredentialProduct,
    digest: ParameterSetDigest,
) -> SingleUseCredentialProduct {
    let form_descriptor = product.form_descriptor();
    let mut view = product
        .decode_receipt(SingleUseCredentialProductReceiptParams {
            accepted_form: form_descriptor,
        })
        .expect("valid SingleUseCredentialProduct decodes");
    mutate_credential_view_digest(&mut view, digest);
    SingleUseCredentialProduct::try_new(SingleUseCredentialProductConstructorParams {
        form_descriptor,
        view,
    })
    .expect("rebound SingleUseCredentialProduct encodes validly")
}

pub(super) fn rebind_credential_digest(
    product: &CredentialProduct,
    digest: ParameterSetDigest,
) -> CredentialProduct {
    let form_descriptor = product.form_descriptor();
    let mut view = product
        .decode_receipt(CredentialProductReceiptParams {
            accepted_form: form_descriptor,
        })
        .expect("valid CredentialProduct decodes");
    mutate_credential_view_digest(&mut view, digest);
    CredentialProduct::try_new(CredentialProductConstructorParams {
        form_descriptor,
        view,
    })
    .expect("rebound CredentialProduct encodes validly")
}

pub(super) fn rebind_capsule_digest(
    product: &CapsuleProduct,
    digest: ParameterSetDigest,
) -> CapsuleProduct {
    let form_descriptor = product.form_descriptor();
    let mut view = product
        .decode_receipt(CapsuleProductReceiptParams {
            accepted_form: form_descriptor,
        })
        .expect("valid CapsuleProduct decodes");
    match &mut view {
        CapsuleView::C12MpCat5Asset(m) | CapsuleView::C12MpCat3Asset(m) => {
            m.parameter_set_digest = digest;
        }
        CapsuleView::BonehBoyenBls12_381Asset(m)
        | CapsuleView::BonehBoyenBls12_381Entitlement(m) => {
            m.parameter_set_digest = digest;
        }
        CapsuleView::BonehBoyenBn254Asset(m) | CapsuleView::BonehBoyenBn254Entitlement(m) => {
            m.parameter_set_digest = digest;
        }
        CapsuleView::AlternativeDDualEntitlement(m) => {
            m.parameter_set_digest = digest;
        }
    }
    CapsuleProduct::try_new(CapsuleProductConstructorParams {
        form_descriptor,
        view,
    })
    .expect("rebound CapsuleProduct encodes validly")
}

pub(super) fn arb_publisher_seed_wrapper() -> BoxedStrategy<SecretWrapper> {
    let len_strategy = prop_oneof![
        Just(MIN_SECRET_BYTE_LENGTH),
        Just(32_usize),
        Just(64_usize),
        Just(128_usize),
        MIN_SECRET_BYTE_LENGTH..=256_usize,
    ];
    (
        len_strategy,
        1_u8..=u8::MAX,
        collection::vec(any::<u8>(), 1..=32),
    )
        .prop_map(|(len, non_zero, prefix)| {
            let mut bytes = vec![non_zero; len];
            let copy_len = prefix.len().min(len);
            bytes[..copy_len].copy_from_slice(&prefix[..copy_len]);
            bytes[0] = non_zero;
            SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: SecretFormDescriptor::PublisherDerivationSeed {
                    declared_byte_length: len,
                },
                secret_bytes: bytes,
            })
            .expect("non-zero PublisherDerivationSeed SecretWrapper constructs validly")
        })
        .boxed()
}

fn arb_group_index() -> BoxedStrategy<GroupIndex> {
    let max_minus_one = MAX_GROUP_INDEX.checked_sub(1).unwrap_or(MAX_GROUP_INDEX);
    prop_oneof![
        Just(0_u64),
        Just(1_u64),
        Just(u64::from(u32::MAX)),
        Just(max_minus_one),
        Just(MAX_GROUP_INDEX),
        0_u64..=MAX_GROUP_INDEX,
    ]
    .prop_map(|index| {
        GroupIndex::try_new(GroupIndexConstructorParams { index })
            .expect("bounded index within 0..=MAX_GROUP_INDEX constructs a valid GroupIndex")
    })
    .boxed()
}

pub(super) fn arb_identity_binding_for_capability_and_scope(
    capability: AlgebraicCapabilityChoice,
    identity_scope: IdentityScope,
) -> BoxedStrategy<KemIdentityBinding> {
    match identity_scope {
        IdentityScope::Asset => arb_deployment_id()
            .prop_map(|deployment_id| {
                KemIdentityBinding::AssetDeployment(KemAssetIdentityBinding { deployment_id })
            })
            .boxed(),
        IdentityScope::Entitlement => {
            let mut forms: Vec<EntitlementIdFormDescriptor> = SuiteChainFormsIdentifier::ALL
                .into_iter()
                .filter(|chain_forms| chain_forms.admits_capability_choice(capability))
                .map(SuiteChainFormsIdentifier::entitlement_form)
                .collect();
            if forms.is_empty() {
                forms.push(EntitlementIdFormDescriptor::EvmUint256);
            }
            let entitlement_arms: Vec<BoxedStrategy<_>> =
                forms.into_iter().map(arb_entitlement_id_for_form).collect();
            (arb_deployment_id(), Union::new(entitlement_arms))
                .prop_map(|(deployment_id, entitlement_id)| {
                    KemIdentityBinding::EntitlementToken(KemEntitlementIdentityBinding {
                        deployment_id,
                        entitlement_id,
                    })
                })
                .boxed()
        }
    }
}

/// Multi-sample `proptest` strategy spanning all seven closed [`KemIdentifier::ALL`] members.
pub fn arb_kem_identifier() -> BoxedStrategy<KemIdentifier> {
    Union::new(KemIdentifier::ALL.into_iter().map(Just)).boxed()
}

/// Multi-sample `proptest` strategy emitting every accepted [`KemStagePlanParams`] combination for `identifier` (`CD-08`).
pub fn arb_kem_stage_plan_params_for_member(
    identifier: KemIdentifier,
) -> BoxedStrategy<KemStagePlanParams> {
    let mut candidates = Vec::new();
    for &identity_scope in identifier.supported_scopes().as_slice() {
        candidates.push(KemStagePlanParams {
            operation: KemOperation::Setup,
            identity_scope,
            delivery_purpose: None,
        });
        candidates.push(KemStagePlanParams {
            operation: KemOperation::Issue,
            identity_scope,
            delivery_purpose: Some(DeliveryPurpose::Mint),
        });
        candidates.push(KemStagePlanParams {
            operation: KemOperation::Issue,
            identity_scope,
            delivery_purpose: Some(DeliveryPurpose::Replacement),
        });
        candidates.push(KemStagePlanParams {
            operation: KemOperation::Reissue,
            identity_scope,
            delivery_purpose: Some(DeliveryPurpose::Resale),
        });
        if identity_scope.admits_holder_assisted_grant() {
            candidates.push(KemStagePlanParams {
                operation: KemOperation::Reissue,
                identity_scope,
                delivery_purpose: Some(DeliveryPurpose::Grant),
            });
        }
        candidates.push(KemStagePlanParams {
            operation: KemOperation::Encapsulate,
            identity_scope,
            delivery_purpose: None,
        });
        candidates.push(KemStagePlanParams {
            operation: KemOperation::Decapsulate,
            identity_scope,
            delivery_purpose: None,
        });
    }
    Union::new(candidates.into_iter().map(Just)).boxed()
}

/// Multi-sample `proptest` strategy emitting unaccepted [`KemStagePlanParams`] covering unsupported member scopes, invalid `(KemOperation, Option<DeliveryPurpose>)` pairs, and `CD-08` entitlement-scope grants.
pub fn arb_unaccepted_kem_stage_plan_params_for_member(
    identifier: KemIdentifier,
) -> BoxedStrategy<KemStagePlanParams> {
    let mut unaccepted = Vec::new();
    for identity_scope in IdentityScope::ALL {
        unaccepted.push(KemStagePlanParams {
            operation: KemOperation::Setup,
            identity_scope,
            delivery_purpose: Some(DeliveryPurpose::Mint),
        });
        unaccepted.push(KemStagePlanParams {
            operation: KemOperation::Issue,
            identity_scope,
            delivery_purpose: None,
        });
        unaccepted.push(KemStagePlanParams {
            operation: KemOperation::Issue,
            identity_scope,
            delivery_purpose: Some(DeliveryPurpose::Resale),
        });
        unaccepted.push(KemStagePlanParams {
            operation: KemOperation::Issue,
            identity_scope,
            delivery_purpose: Some(DeliveryPurpose::Grant),
        });
        unaccepted.push(KemStagePlanParams {
            operation: KemOperation::Reissue,
            identity_scope,
            delivery_purpose: None,
        });
        unaccepted.push(KemStagePlanParams {
            operation: KemOperation::Reissue,
            identity_scope,
            delivery_purpose: Some(DeliveryPurpose::Mint),
        });
        unaccepted.push(KemStagePlanParams {
            operation: KemOperation::Encapsulate,
            identity_scope,
            delivery_purpose: Some(DeliveryPurpose::Resale),
        });
        unaccepted.push(KemStagePlanParams {
            operation: KemOperation::Decapsulate,
            identity_scope,
            delivery_purpose: Some(DeliveryPurpose::Replacement),
        });
        if !identifier.admits_identity_scope(identity_scope) {
            unaccepted.push(KemStagePlanParams {
                operation: KemOperation::Setup,
                identity_scope,
                delivery_purpose: None,
            });
            unaccepted.push(KemStagePlanParams {
                operation: KemOperation::Issue,
                identity_scope,
                delivery_purpose: Some(DeliveryPurpose::Mint),
            });
            unaccepted.push(KemStagePlanParams {
                operation: KemOperation::Reissue,
                identity_scope,
                delivery_purpose: Some(DeliveryPurpose::Resale),
            });
            unaccepted.push(KemStagePlanParams {
                operation: KemOperation::Encapsulate,
                identity_scope,
                delivery_purpose: None,
            });
            unaccepted.push(KemStagePlanParams {
                operation: KemOperation::Decapsulate,
                identity_scope,
                delivery_purpose: None,
            });
        }
    }
    unaccepted.push(KemStagePlanParams {
        operation: KemOperation::Reissue,
        identity_scope: IdentityScope::Entitlement,
        delivery_purpose: Some(DeliveryPurpose::Grant),
    });
    Union::new(unaccepted.into_iter().map(Just)).boxed()
}

/// Multi-sample `proptest` strategy emitting capability-admitted [`KemIdentityBinding`] instances for `(identifier, identity_scope)`.
pub fn arb_kem_identity_binding_for_member_scope(
    identifier: KemIdentifier,
    identity_scope: IdentityScope,
) -> BoxedStrategy<KemIdentityBinding> {
    arb_identity_binding_for_capability_and_scope(identifier.capability_choice(), identity_scope)
}

/// Multi-sample `proptest` strategy for [`KemSetupInput`] covering `FreshEntropy` and `PublisherDerived` seed sources.
pub fn arb_kem_setup_input() -> BoxedStrategy<KemSetupInput> {
    let fresh = Just(KemSetupInput {
        seed_source: KemSetupSeedSource::FreshEntropy,
    });
    let derived = arb_publisher_seed_wrapper().prop_map(|asset_derivation_seed| KemSetupInput {
        seed_source: KemSetupSeedSource::PublisherDerived(KemPublisherSetupSeed {
            asset_derivation_seed,
        }),
    });
    prop_oneof![fresh, derived].boxed()
}

/// Multi-sample related-tuple `proptest` strategy for [`KemIssueInput`] aligning shared [`ParameterSetDigest`] across `ParameterSetProduct` and `IssuanceSecretProduct` for `credential_form`.
pub fn arb_kem_related_issue_input_for_form(
    credential_form: CredentialForm,
) -> BoxedStrategy<KemIssueInput> {
    let ps_form = ParameterSetFormDescriptor::from_credential_form(credential_form);
    let is_form = IssuanceSecretFormDescriptor::from_credential_form(credential_form);
    let binding_strategy = arb_identity_binding_for_capability_and_scope(
        credential_form.capability_choice(),
        credential_form.identity_scope(),
    );
    (
        arb_parameter_set_digest(),
        arb_parameter_set_product_for_form(ps_form),
        arb_issuance_secret_product_for_form(is_form),
        binding_strategy,
    )
        .prop_map(
            |(shared_digest, raw_ps, raw_is, identity_binding)| KemIssueInput {
                parameter_set: rebind_parameter_set_digest(&raw_ps, shared_digest.clone()),
                issuance_secret: rebind_issuance_secret_digest(&raw_is, shared_digest),
                identity_binding,
            },
        )
        .boxed()
}

/// Multi-sample related-tuple `proptest` strategy for [`KemReissueInput`] aligning shared [`ParameterSetDigest`] across `ParameterSetProduct` and `SingleUseCredentialProduct` for `credential_form`.
pub fn arb_kem_related_reissue_input_for_form(
    credential_form: CredentialForm,
) -> BoxedStrategy<KemReissueInput> {
    let ps_form = ParameterSetFormDescriptor::from_credential_form(credential_form);
    let cred_form = CredentialProductFormDescriptor::from_credential_form(credential_form);
    let binding_strategy = arb_identity_binding_for_capability_and_scope(
        credential_form.capability_choice(),
        credential_form.identity_scope(),
    );
    (
        arb_parameter_set_digest(),
        arb_parameter_set_product_for_form(ps_form),
        arb_single_use_credential_product_for_form(cred_form),
        binding_strategy,
    )
        .prop_map(
            |(shared_digest, raw_ps, raw_src, identity_binding)| KemReissueInput {
                parameter_set: rebind_parameter_set_digest(&raw_ps, shared_digest.clone()),
                source_credential: rebind_single_use_credential_digest(&raw_src, shared_digest),
                identity_binding,
            },
        )
        .boxed()
}

/// Multi-sample `proptest` strategy for [`KemEncapsulateInput`] covering `FreshEntropy` and `GroupIndex`-bounded `PublisherDerived` coin sources for `credential_form`.
pub fn arb_kem_encapsulate_input_for_form(
    credential_form: CredentialForm,
) -> BoxedStrategy<KemEncapsulateInput> {
    let ps_form = ParameterSetFormDescriptor::from_credential_form(credential_form);
    let coin_strategy = prop_oneof![
        Just(KemEncapsulateCoinSource::FreshEntropy),
        (arb_publisher_seed_wrapper(), arb_group_index()).prop_map(
            |(asset_derivation_seed, piece_group_index)| {
                KemEncapsulateCoinSource::PublisherDerived(KemPublisherCapsuleSeed {
                    asset_derivation_seed,
                    piece_group_index,
                })
            }
        ),
    ];
    (
        arb_parameter_set_product_for_form(ps_form),
        arb_deployment_id(),
        coin_strategy,
    )
        .prop_map(
            |(parameter_set, deployment_id, coin_source)| KemEncapsulateInput {
                parameter_set,
                deployment_id,
                coin_source,
            },
        )
        .boxed()
}

/// Multi-sample related-tuple `proptest` strategy for [`KemDecapsulateInput`] aligning shared [`ParameterSetDigest`] across `ParameterSetProduct`, `CredentialProduct`, and `CapsuleProduct` for `credential_form`.
pub fn arb_kem_related_decapsulate_input_for_form(
    credential_form: CredentialForm,
) -> BoxedStrategy<KemDecapsulateInput> {
    let ps_form = ParameterSetFormDescriptor::from_credential_form(credential_form);
    let cred_form = CredentialProductFormDescriptor::from_credential_form(credential_form);
    let cap_form = CapsuleFormDescriptor::from_credential_form(credential_form);
    let binding_strategy = arb_identity_binding_for_capability_and_scope(
        credential_form.capability_choice(),
        credential_form.identity_scope(),
    );
    (
        arb_parameter_set_digest(),
        arb_parameter_set_product_for_form(ps_form),
        arb_credential_product_for_form(cred_form),
        arb_capsule_product_for_form(cap_form),
        binding_strategy,
    )
        .prop_map(
            |(shared_digest, raw_ps, raw_cred, raw_cap, identity_binding)| KemDecapsulateInput {
                parameter_set: rebind_parameter_set_digest(&raw_ps, shared_digest.clone()),
                credential: rebind_credential_digest(&raw_cred, shared_digest.clone()),
                capsule: rebind_capsule_digest(&raw_cap, shared_digest),
                identity_binding,
            },
        )
        .boxed()
}

/// Multi-sample `proptest` strategy for [`KemPortInput`] matching `(identifier, plan_params)`.
pub fn arb_kem_port_input_for_plan(
    identifier: KemIdentifier,
    plan_params: KemStagePlanParams,
) -> BoxedStrategy<KemPortInput> {
    let credential_form = identifier
        .resolve_credential_form(plan_params.identity_scope)
        .unwrap_or_else(|_| identifier.admitted_credential_forms()[0]);
    match plan_params.operation {
        KemOperation::Setup => arb_kem_setup_input().prop_map(KemPortInput::Setup).boxed(),
        KemOperation::Issue => arb_kem_related_issue_input_for_form(credential_form)
            .prop_map(KemPortInput::Issue)
            .boxed(),
        KemOperation::Reissue => arb_kem_related_reissue_input_for_form(credential_form)
            .prop_map(KemPortInput::Reissue)
            .boxed(),
        KemOperation::Encapsulate => arb_kem_encapsulate_input_for_form(credential_form)
            .prop_map(KemPortInput::Encapsulate)
            .boxed(),
        KemOperation::Decapsulate => arb_kem_related_decapsulate_input_for_form(credential_form)
            .prop_map(KemPortInput::Decapsulate)
            .boxed(),
    }
}
