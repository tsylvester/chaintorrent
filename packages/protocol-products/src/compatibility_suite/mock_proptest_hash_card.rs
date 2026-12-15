//! Multi-sample seeded `proptest` form builders for [`DeploymentHashCardProduct`] and admitted `(ReleaseCompatibilitySetProduct, DeploymentHashCardProduct)` pairs.

#![allow(clippy::expect_used)]

use proptest::collection;
use proptest::prelude::{Just, Strategy, any};
use proptest::prop_oneof;
use proptest::strategy::Union;

use crate::credential_forms::CredentialForm;
use crate::deployment_identity::{
    ContentTermsFormDescriptor, ContentTermsProductConstructorParamsOverrides,
    ContentTermsViewOverrides, PrincipalIdFormDescriptor, SettlementTierIdentifier,
    arb_content_terms_product_for_form, arb_deployment_id, arb_principal_id_for_form,
    build_content_terms_product, build_content_terms_view,
};
use crate::key_commitment::{
    PqKeyCommitmentFormDescriptor, SignatureSchemeId, arb_pq_key_commitment_for_form,
};
use crate::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot, MerkleRootConstructorParams,
    PlaintextRootCommitment, PlaintextRootCommitmentConstructorParams, PlaintextRootDisclosureMode,
};
use crate::piece_geometry::{
    AddressableExtent, AddressableExtentConstructorParams,
    CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES, CounterLayout, EncodePieceGeometryParams,
    ExtentWireWidth, MIN_PIECE_SIZE_BYTES, PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES, PieceGeometry,
    PieceGeometryConstructorParams, PieceGeometryForm, PieceGeometryProduct, PieceGeometryView,
    PieceGroupSize, PieceGroupSizeConstructorParams, PieceSize, PieceSizeConstructorParams,
};

use super::interface::{
    AES_CTR_64_IV_BYTES, AES_CTR_96_IV_BYTES, AdvisoryBacklinkStrategy,
    DeploymentHashCardFormDescriptor, LayoutAndIvSample, LayoutAndIvStrategy,
    MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS, MAX_ATTESTED_STATEMENT_BYTES,
    MIN_ATTESTED_STATEMENT_BYTES, MerkleRootStrategy, PieceGeometryProductStrategy,
    PlaintextCommitmentStrategy, SuiteChainFormsIdentifier, UpstreamAttestationStrategy,
};
use super::interface_error::{
    CompatibilityStatementProductStrategy, DeploymentHashCardProductStrategy,
};
use super::interface_hash_card::{
    DeploymentHashCardConstructorParams, DeploymentHashCardProduct, DeploymentHashCardView,
};
use super::interface_products::{
    CompatibilityStatementReceiptParams, HashCardAdvisoryBacklinkView,
    HashCardUpstreamAttestationView, PayloadCipherIv, PayloadCipherIvConstructorParams,
    SignedUpstreamAttestationView,
};
use super::mock_hash_card::default_signature_len_for_scheme;
use super::mock_proptest::{
    arb_classical_statement_for_credential_forms, arb_hybrid_statement_with_chain,
    arb_non_zero_bytes64, arb_pure_pq_statement_with_chain,
};
use super::mock_proptest_pairs::{arb_ciphertext_locators, arb_live_sidecars};

fn arb_statement_for_hash_card_form(
    hash_card_form: DeploymentHashCardFormDescriptor,
) -> CompatibilityStatementProductStrategy {
    let any_chain = prop_oneof![
        Just(SuiteChainFormsIdentifier::Evm),
        Just(SuiteChainFormsIdentifier::ChainPq),
    ]
    .boxed();
    match hash_card_form {
        DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic => prop_oneof![
            arb_pure_pq_statement_with_chain(any_chain),
            arb_classical_statement_for_credential_forms(vec![
                CredentialForm::BonehBoyenBls12_381Asset,
                CredentialForm::BonehBoyenBn254Asset,
            ]),
        ]
        .boxed(),
        DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder
        | DeploymentHashCardFormDescriptor::ExplicitPublisherPublicProjectPackage => prop_oneof![
            arb_pure_pq_statement_with_chain(any_chain.clone()),
            arb_hybrid_statement_with_chain(any_chain),
            arb_classical_statement_for_credential_forms(vec![
                CredentialForm::BonehBoyenBls12_381Asset,
                CredentialForm::BonehBoyenBls12_381Entitlement,
                CredentialForm::BonehBoyenBn254Asset,
                CredentialForm::BonehBoyenBn254Entitlement,
            ]),
        ]
        .boxed(),
        DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential => prop_oneof![
            arb_pure_pq_statement_with_chain(Just(SuiteChainFormsIdentifier::ChainPq).boxed()),
            arb_hybrid_statement_with_chain(Just(SuiteChainFormsIdentifier::ChainPq).boxed()),
        ]
        .boxed(),
    }
}

fn arb_counter_layout_and_iv() -> LayoutAndIvStrategy {
    prop_oneof![
        collection::vec(1_u8..=u8::MAX, AES_CTR_64_IV_BYTES).prop_map(|bytes| {
            let initialization_vector =
                PayloadCipherIv::try_new(PayloadCipherIvConstructorParams {
                    counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                    bytes: &bytes,
                })
                .expect("8B non-zero IV builds");
            LayoutAndIvSample {
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                initialization_vector,
            }
        }),
        collection::vec(1_u8..=u8::MAX, AES_CTR_96_IV_BYTES).prop_map(|bytes| {
            let initialization_vector =
                PayloadCipherIv::try_new(PayloadCipherIvConstructorParams {
                    counter_layout: CounterLayout::NinetySixIvThirtyTwo,
                    bytes: &bytes,
                })
                .expect("12B non-zero IV builds");
            LayoutAndIvSample {
                counter_layout: CounterLayout::NinetySixIvThirtyTwo,
                initialization_vector,
            }
        }),
    ]
    .boxed()
}

fn arb_geometry_for_layout(
    counter_layout: CounterLayout,
    uses_lattice: bool,
) -> PieceGeometryProductStrategy {
    let default_group = if uses_lattice {
        PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES
    } else {
        CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES
    };
    let group_strategy = prop_oneof![
        Just(CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES),
        Just(PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES),
        Just(default_group),
    ];
    let extent_strategy = prop_oneof![
        Just(0_u128),
        Just(16_384_u128),
        Just(4_194_304_u128),
        1_u128..=16_777_216_u128,
    ];
    let width_strategy = prop_oneof![
        Just(ExtentWireWidth::SixtyFour),
        Just(ExtentWireWidth::TwoFiftySix),
    ];
    (
        group_strategy,
        extent_strategy,
        width_strategy,
        any::<bool>(),
    )
        .prop_map(
            move |(group_bytes, total_bytes, extent_width, use_evm_abi)| {
                let geometry = PieceGeometry::try_new(PieceGeometryConstructorParams {
                    piece_size: PieceSize::try_new(PieceSizeConstructorParams {
                        bytes: MIN_PIECE_SIZE_BYTES,
                    })
                    .expect("16 KiB piece size valid"),
                    piece_group_size: PieceGroupSize::try_new(PieceGroupSizeConstructorParams {
                        bytes: group_bytes,
                    })
                    .expect("aligned group size valid"),
                    addressable_extent: AddressableExtent::try_new(
                        AddressableExtentConstructorParams {
                            counter_layout,
                            total_bytes,
                        },
                    )
                    .expect("bounded total_bytes valid"),
                })
                .expect("aligned geometry valid");
                let form = if use_evm_abi {
                    PieceGeometryForm::EvmAbi {
                        counter_layout,
                        extent_width,
                    }
                } else {
                    PieceGeometryForm::FieldFrame {
                        counter_layout,
                        extent_width,
                    }
                };
                PieceGeometryProduct::encode(EncodePieceGeometryParams {
                    form,
                    view: PieceGeometryView { geometry },
                })
                .expect("PieceGeometryProduct encodes validly")
            },
        )
        .boxed()
}

fn arb_merkle_root_for_scheme(scheme_id: CommitmentSchemeId) -> MerkleRootStrategy {
    arb_non_zero_bytes64()
        .prop_map(move |raw| {
            let bytes = match scheme_id {
                CommitmentSchemeId::CtMerkle512_4kV1 => raw,
                CommitmentSchemeId::Blake3Bao1k => {
                    let mut arr = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
                    arr[..32].copy_from_slice(&raw[..32]);
                    if arr[..32] == [0_u8; 32] {
                        arr[0] = 1;
                    }
                    arr
                }
            };
            MerkleRoot::try_new(MerkleRootConstructorParams { scheme_id, bytes })
                .expect("non-zero canonical MerkleRoot valid")
        })
        .boxed()
}

fn arb_plaintext_commitment_for_form(
    hash_card_form: DeploymentHashCardFormDescriptor,
    deployment_scheme_id: CommitmentSchemeId,
) -> PlaintextCommitmentStrategy {
    match hash_card_form {
        DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential => prop_oneof![
            arb_merkle_root_for_scheme(deployment_scheme_id).prop_map(move |keyed_root| {
                PlaintextRootCommitment::try_new(PlaintextRootCommitmentConstructorParams {
                    disclosure_mode: PlaintextRootDisclosureMode::Keyed,
                    deployment_scheme_id,
                    root_bytes: keyed_root.to_bytes(),
                })
                .expect("Keyed Option C1 commitment valid")
            }),
            Just(
                PlaintextRootCommitment::try_new(PlaintextRootCommitmentConstructorParams {
                    disclosure_mode: PlaintextRootDisclosureMode::Absent,
                    deployment_scheme_id,
                    root_bytes: [0_u8; MERKLE_ROOT_BYTE_LENGTH],
                })
                .expect("Absent Option C1 commitment valid"),
            ),
        ]
        .boxed(),
        DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic
        | DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder
        | DeploymentHashCardFormDescriptor::ExplicitPublisherPublicProjectPackage => {
            arb_non_zero_bytes64()
                .prop_map(move |root_bytes| {
                    PlaintextRootCommitment::try_new(PlaintextRootCommitmentConstructorParams {
                        disclosure_mode: PlaintextRootDisclosureMode::Public,
                        deployment_scheme_id,
                        root_bytes,
                    })
                    .expect("Public Option C1 CtMerkle512_4kV1 commitment valid")
                })
                .boxed()
        }
    }
}

fn arb_upstream_attestation() -> UpstreamAttestationStrategy {
    let scheme_strategy = Union::new(
        SignatureSchemeId::ALL
            .into_iter()
            .map(|scheme| Just(scheme).boxed()),
    )
    .boxed();
    let payload_len_strategy = prop_oneof![
        Just(MIN_ATTESTED_STATEMENT_BYTES),
        Just(MAX_ATTESTED_STATEMENT_BYTES),
        16_usize..=256_usize,
    ];
    prop_oneof![
        Just(HashCardUpstreamAttestationView::RecordedAbsence),
        (
            arb_non_zero_bytes64(),
            scheme_strategy,
            payload_len_strategy,
            1_u8..=u8::MAX,
        )
            .prop_map(|(source_key_id, attestation_scheme, payload_len, fill)| {
                let sig_len = default_signature_len_for_scheme(attestation_scheme);
                HashCardUpstreamAttestationView::SignedSourceStatement(
                    SignedUpstreamAttestationView {
                        source_key_id,
                        attestation_scheme,
                        attested_statement_bytes: vec![fill; payload_len],
                        signature_bytes: vec![fill; sig_len],
                    },
                )
            }),
    ]
    .boxed()
}

fn arb_advisory_backlink() -> AdvisoryBacklinkStrategy {
    prop_oneof![
        Just(HashCardAdvisoryBacklinkView::Unanchored),
        arb_non_zero_bytes64()
            .prop_map(|advisory_root| { HashCardAdvisoryBacklinkView::Anchored { advisory_root } }),
    ]
    .boxed()
}

/// Multi-sample seeded `proptest` form builder for [`DeploymentHashCardProduct`] under `form_descriptor`.
pub fn arb_deployment_hash_card_product_for_form(
    form_descriptor: DeploymentHashCardFormDescriptor,
) -> DeploymentHashCardProductStrategy {
    let authority_posture = form_descriptor.authority_posture();
    let tau_strategy = prop_oneof![
        Just(1_u32),
        Just(MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS),
        60_u32..=3_600_u32,
    ];
    (
        arb_deployment_id(),
        arb_statement_for_hash_card_form(form_descriptor),
        arb_counter_layout_and_iv(),
        tau_strategy.clone(),
        tau_strategy,
        any::<bool>(),
        arb_upstream_attestation(),
        arb_advisory_backlink(),
    )
        .prop_flat_map(
            move |(
                deployment_id,
                compatibility_statement,
                layout_iv,
                tau_soft_seconds,
                tau_wallet_seconds,
                price_coin,
                upstream_attestation,
                advisory_backlink,
            )| {
                let stmt_view = compatibility_statement
                    .decode_receipt(CompatibilityStatementReceiptParams {
                        accepted_form: compatibility_statement.form_descriptor(),
                    })
                    .expect("seeded compatibility_statement decodes");
                let uses_lattice = stmt_view.capability_choice().uses_lattice_algebra();
                let scheme_id = stmt_view.commitment_scheme();
                let principal_form: PrincipalIdFormDescriptor =
                    stmt_view.chain_forms().principal_form();
                let is_priced = match form_descriptor {
                    DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic => false,
                    DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder => {
                        uses_lattice && price_coin
                    }
                    DeploymentHashCardFormDescriptor::ExplicitPublisherPublicProjectPackage
                    | DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential => price_coin,
                };
                let tier_strategy = if is_priced {
                    prop_oneof![
                        Just(SettlementTierIdentifier::Soft),
                        Just(SettlementTierIdentifier::Hard),
                        Just(SettlementTierIdentifier::Settled),
                    ]
                    .boxed()
                } else {
                    prop_oneof![
                        Just(SettlementTierIdentifier::Included),
                        Just(SettlementTierIdentifier::Soft),
                        Just(SettlementTierIdentifier::Hard),
                        Just(SettlementTierIdentifier::Settled),
                    ]
                    .boxed()
                };
                let terms_strategy = match form_descriptor {
                    DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic
                    | DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder => {
                        arb_content_terms_product_for_form(ContentTermsFormDescriptor::RightsHolder)
                    }
                    DeploymentHashCardFormDescriptor::ExplicitPublisherPublicProjectPackage => {
                        arb_content_terms_product_for_form(
                            ContentTermsFormDescriptor::ProjectPackage,
                        )
                    }
                    DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential => prop_oneof![
                        arb_content_terms_product_for_form(
                            ContentTermsFormDescriptor::RightsHolder,
                        ),
                        Just(build_content_terms_product(
                            ContentTermsProductConstructorParamsOverrides {
                                form_descriptor: Some(ContentTermsFormDescriptor::ProjectPackage),
                                view: Some(build_content_terms_view(ContentTermsViewOverrides {
                                    policy: Some(
                                        ContentTermsFormDescriptor::ProjectPackage.policy(),
                                    ),
                                    obligates_entitlement_for_use: Some(true),
                                    obligates_license_per_distributed_copy: Some(true),
                                    ..ContentTermsViewOverrides::default()
                                })),
                            },
                        )),
                    ]
                    .boxed(),
                };
                let dep_for_loc = deployment_id.clone();
                let dep_for_side = deployment_id.clone();
                (
                    arb_geometry_for_layout(layout_iv.counter_layout, uses_lattice),
                    arb_merkle_root_for_scheme(scheme_id),
                    arb_plaintext_commitment_for_form(form_descriptor, scheme_id),
                    tier_strategy,
                    arb_principal_id_for_form(principal_form),
                    arb_principal_id_for_form(principal_form),
                    arb_principal_id_for_form(principal_form),
                    arb_pq_key_commitment_for_form(
                        PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                    ),
                    terms_strategy,
                    arb_live_sidecars(dep_for_side, scheme_id),
                )
                    .prop_flat_map(
                        move |(
                            piece_geometry,
                            ciphertext_root,
                            plaintext_commitment,
                            min_settlement_tier,
                            registry_contract,
                            entitlement_contract,
                            authority_principal,
                            authority_pq_key_commitment,
                            content_terms,
                            live_sidecars,
                        )| {
                            let dep_id = deployment_id.clone();
                            let stmt = compatibility_statement.clone();
                            let att = upstream_attestation.clone();
                            arb_ciphertext_locators(dep_for_loc.clone(), ciphertext_root).prop_map(
                                move |ciphertext_locators| {
                                    DeploymentHashCardProduct::try_new(
                                        DeploymentHashCardConstructorParams {
                                            form_descriptor,
                                            view: DeploymentHashCardView {
                                                hash_card_form: form_descriptor,
                                                authority_posture,
                                                deployment_id: dep_id.clone(),
                                                compatibility_statement: stmt.clone(),
                                                counter_layout: layout_iv.counter_layout,
                                                initialization_vector: layout_iv
                                                    .initialization_vector,
                                                piece_geometry: piece_geometry.clone(),
                                                deployment_commitment_scheme: scheme_id,
                                                ciphertext_root,
                                                plaintext_commitment,
                                                tau_soft_seconds,
                                                tau_wallet_seconds,
                                                is_priced,
                                                min_settlement_tier,
                                                registry_contract: registry_contract.clone(),
                                                entitlement_contract: entitlement_contract.clone(),
                                                authority_principal: authority_principal.clone(),
                                                authority_pq_key_commitment:
                                                    authority_pq_key_commitment.clone(),
                                                content_terms: content_terms.clone(),
                                                upstream_attestation: att.clone(),
                                                advisory_backlink,
                                                ciphertext_locators,
                                                live_sidecars: live_sidecars.clone(),
                                            },
                                        },
                                    )
                                    .expect("seeded DeploymentHashCardProduct encodes validly")
                                },
                            )
                        },
                    )
            },
        )
        .boxed()
}

/// Multi-sample seeded `proptest` form builder spanning all `4` closed [`DeploymentHashCardFormDescriptor`] variants.
pub fn arb_deployment_hash_card_product() -> DeploymentHashCardProductStrategy {
    Union::new(
        DeploymentHashCardFormDescriptor::ALL
            .into_iter()
            .map(arb_deployment_hash_card_product_for_form),
    )
    .boxed()
}
