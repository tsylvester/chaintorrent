//! Test-support owned-object `Overrides` and `build_*` builder for [`DeploymentHashCardProduct`].

#![allow(clippy::expect_used)]

use crate::credential_forms::IdentityScope;
use crate::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, ContentTermsFormDescriptor,
    ContentTermsProductConstructorParamsOverrides, ContentTermsViewOverrides, DeploymentId,
    DeploymentIdConstructorParamsOverrides, EVM_PRINCIPAL_ID_BYTES,
    EvmBytes20PrincipalViewOverrides, ParameterSetDigest,
    ParameterSetDigestConstructorParamsOverrides, PrincipalId,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    ProtocolBytes64PrincipalViewOverrides, SettlementTierIdentifier, build_content_terms_product,
    build_content_terms_view, build_deployment_id, build_evm_bytes20_principal_view,
    build_parameter_set_digest, build_principal_id, build_protocol_bytes64_principal_view,
};
use crate::key_commitment::{
    InitialPqKeyCommitmentViewOverrides, ML_DSA_87_SIGNATURE_BYTES, PqKeyCommitment,
    PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor, PqKeyCommitmentView,
    SignatureSchemeId, build_initial_pq_key_commitment_view, build_pq_key_commitment,
};
use crate::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot, MerkleRootConstructorParamsOverrides,
    PlaintextRootCommitment, PlaintextRootCommitmentConstructorParamsOverrides,
    PlaintextRootDisclosureMode, build_merkle_root, build_plaintext_root_commitment,
};
use crate::piece_geometry::{
    AddressableExtentConstructorParamsOverrides, CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES,
    CounterLayout, ExtentWireWidth, MIN_PIECE_SIZE_BYTES, PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
    PieceGeometryConstructorParamsOverrides, PieceGeometryForm, PieceGeometryProduct,
    PieceGeometryProductOverrides, PieceGeometryViewOverrides,
    PieceGroupSizeConstructorParamsOverrides, PieceSizeConstructorParamsOverrides,
    build_addressable_extent, build_piece_geometry, build_piece_geometry_product,
    build_piece_geometry_view, build_piece_group_size, build_piece_size,
};
use crate::swarm_locators::{
    MerkleStreamLocatorView, SwarmCodecKind, SwarmLocatorForm, SwarmLocatorPayloadView,
    SwarmLocatorProduct, SwarmLocatorProductConstructorParams, SwarmLocatorTargetView,
    SwarmLocatorView,
};

use super::interface::{
    AES_CTR_64_IV_BYTES, AES_CTR_96_IV_BYTES, CompatibilityStatementFormDescriptor,
    DeploymentAuthorityPosture, DeploymentHashCardFormDescriptor, MIN_UPSTREAM_SIGNATURE_BYTES,
    ML_DSA_65_SIGNATURE_BYTES,
};
use super::interface_hash_card::{
    DeploymentHashCardConstructorParams, DeploymentHashCardProduct,
    DeploymentHashCardReceiptParams, DeploymentHashCardView,
};
use super::interface_products::{
    CompatibilityStatementProduct, CompatibilityStatementReceiptParams,
    HashCardAdvisoryBacklinkView, HashCardSidecarBindingView, HashCardUpstreamAttestationView,
    PayloadCipherIv, ReleaseCompatibilitySetProduct, SignedUpstreamAttestationView,
};
use super::mock::{
    CompatibilityStatementConstructorParamsOverrides, PayloadCipherIvOverrides,
    build_compatibility_statement_product, build_payload_cipher_iv,
};

pub(super) fn default_signature_len_for_scheme(scheme: SignatureSchemeId) -> usize {
    match scheme {
        SignatureSchemeId::Ed25519
        | SignatureSchemeId::Secp256k1
        | SignatureSchemeId::EcdsaP256 => MIN_UPSTREAM_SIGNATURE_BYTES,
        SignatureSchemeId::EcdsaP384 => 96,
        SignatureSchemeId::MlDsa65 => ML_DSA_65_SIGNATURE_BYTES,
        SignatureSchemeId::MlDsa87 => ML_DSA_87_SIGNATURE_BYTES,
        SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512 => 3_405,
        SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512 => 4_723,
    }
}

/// Optional field overrides for [`build_signed_upstream_attestation_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SignedUpstreamAttestationViewOverrides {
    /// Optional replacement `64`-byte `source_key_id`.
    pub source_key_id: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement [`SignatureSchemeId`].
    pub attestation_scheme: Option<SignatureSchemeId>,
    /// Optional replacement attested statement byte payload.
    pub attested_statement_bytes: Option<Vec<u8>>,
    /// Optional replacement signature byte payload.
    pub signature_bytes: Option<Vec<u8>>,
}

/// Builds a valid [`SignedUpstreamAttestationView`] with scheme-aligned signature width defaults.
pub fn build_signed_upstream_attestation_view(
    overrides: SignedUpstreamAttestationViewOverrides,
) -> SignedUpstreamAttestationView {
    let attestation_scheme = overrides
        .attestation_scheme
        .unwrap_or(SignatureSchemeId::MlDsa87);
    let sig_len = default_signature_len_for_scheme(attestation_scheme);
    SignedUpstreamAttestationView {
        source_key_id: overrides
            .source_key_id
            .unwrap_or([0x61_u8; BYTES64_IDENTIFIER_BYTES]),
        attestation_scheme,
        attested_statement_bytes: overrides
            .attested_statement_bytes
            .unwrap_or_else(|| b"chaintorrent-upstream-source-statement-v1".to_vec()),
        signature_bytes: overrides
            .signature_bytes
            .unwrap_or_else(|| vec![0x73_u8; sig_len]),
    }
}

pub(super) fn build_default_principal_for_form(
    form: PrincipalIdFormDescriptor,
    fill: u8,
) -> PrincipalId {
    let view = match form {
        PrincipalIdFormDescriptor::EvmBytes20 => PrincipalIdView::EvmBytes20(
            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                bytes: Some([fill.max(1); EVM_PRINCIPAL_ID_BYTES]),
            }),
        ),
        PrincipalIdFormDescriptor::ProtocolBytes64 => PrincipalIdView::ProtocolBytes64(
            build_protocol_bytes64_principal_view(ProtocolBytes64PrincipalViewOverrides {
                bytes: Some([fill.max(1); BYTES64_IDENTIFIER_BYTES]),
            }),
        ),
    };
    build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(form),
        view: Some(view),
    })
}

pub(super) fn build_default_ciphertext_locator(
    deployment_id: &DeploymentId,
    ciphertext_root: MerkleRoot,
    codec_kind: SwarmCodecKind,
) -> SwarmLocatorProduct {
    SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
        form: SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
            scheme_id: ciphertext_root.scheme_id(),
            codec_kind,
        },
        view: SwarmLocatorView {
            target: SwarmLocatorTargetView::DeploymentCiphertext {
                deployment_id: deployment_id.clone(),
                object_root: ciphertext_root,
            },
            addressing: SwarmLocatorPayloadView::MerkleStreamNative(MerkleStreamLocatorView {
                relay_hint_uri: None,
            }),
        },
    })
    .expect("default ciphertext SwarmLocatorProduct builds validly")
}

pub(super) fn build_default_sidecar_locator(
    deployment_id: &DeploymentId,
    parameter_set_digest: &ParameterSetDigest,
    sidecar_root: MerkleRoot,
    codec_kind: SwarmCodecKind,
) -> SwarmLocatorProduct {
    SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
        form: SwarmLocatorForm::MerkleStreamDeploymentSidecar {
            scheme_id: sidecar_root.scheme_id(),
            codec_kind,
        },
        view: SwarmLocatorView {
            target: SwarmLocatorTargetView::DeploymentSidecar {
                deployment_id: deployment_id.clone(),
                parameter_set_digest: parameter_set_digest.clone(),
                object_root: sidecar_root,
            },
            addressing: SwarmLocatorPayloadView::MerkleStreamNative(MerkleStreamLocatorView {
                relay_hint_uri: None,
            }),
        },
    })
    .expect("default sidecar SwarmLocatorProduct builds validly")
}

/// Optional field overrides for [`build_hash_card_sidecar_binding_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct HashCardSidecarBindingViewOverrides {
    /// Optional replacement [`ParameterSetDigest`].
    pub parameter_set_digest: Option<ParameterSetDigest>,
    /// Optional replacement sidecar [`MerkleRoot`].
    pub sidecar_root: Option<MerkleRoot>,
    /// Optional replacement sidecar [`SwarmLocatorProduct`] list.
    pub sidecar_locators: Option<Vec<SwarmLocatorProduct>>,
}

/// Builds a valid [`HashCardSidecarBindingView`] bound to the default deployment identifier when `sidecar_locators` is unspecified.
pub fn build_hash_card_sidecar_binding_view(
    overrides: HashCardSidecarBindingViewOverrides,
) -> HashCardSidecarBindingView {
    let parameter_set_digest = overrides.parameter_set_digest.unwrap_or_else(|| {
        build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
    });
    let sidecar_root = overrides
        .sidecar_root
        .unwrap_or_else(|| build_merkle_root(MerkleRootConstructorParamsOverrides::default()));
    let sidecar_locators = overrides.sidecar_locators.unwrap_or_else(|| {
        let default_dep = build_deployment_id(DeploymentIdConstructorParamsOverrides::default());
        vec![build_default_sidecar_locator(
            &default_dep,
            &parameter_set_digest,
            sidecar_root,
            SwarmCodecKind::EvmAbi,
        )]
    });
    HashCardSidecarBindingView {
        parameter_set_digest,
        sidecar_root,
        sidecar_locators,
    }
}

/// Optional field overrides for [`build_deployment_hash_card_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeploymentHashCardViewOverrides {
    /// Optional replacement [`DeploymentHashCardFormDescriptor`].
    pub hash_card_form: Option<DeploymentHashCardFormDescriptor>,
    /// Optional replacement [`DeploymentAuthorityPosture`].
    pub authority_posture: Option<DeploymentAuthorityPosture>,
    /// Optional replacement [`DeploymentId`].
    pub deployment_id: Option<DeploymentId>,
    /// Optional replacement [`CompatibilityStatementProduct`].
    pub compatibility_statement: Option<CompatibilityStatementProduct>,
    /// Optional replacement [`CounterLayout`].
    pub counter_layout: Option<CounterLayout>,
    /// Optional replacement [`PayloadCipherIv`].
    pub initialization_vector: Option<PayloadCipherIv>,
    /// Optional replacement [`PieceGeometryProduct`].
    pub piece_geometry: Option<PieceGeometryProduct>,
    /// Optional replacement [`CommitmentSchemeId`].
    pub deployment_commitment_scheme: Option<CommitmentSchemeId>,
    /// Optional replacement ciphertext [`MerkleRoot`].
    pub ciphertext_root: Option<MerkleRoot>,
    /// Optional replacement [`PlaintextRootCommitment`].
    pub plaintext_commitment: Option<PlaintextRootCommitment>,
    /// Optional replacement `tau_soft_seconds`.
    pub tau_soft_seconds: Option<u32>,
    /// Optional replacement `tau_wallet_seconds`.
    pub tau_wallet_seconds: Option<u32>,
    /// Optional replacement `is_priced`.
    pub is_priced: Option<bool>,
    /// Optional replacement [`SettlementTierIdentifier`].
    pub min_settlement_tier: Option<SettlementTierIdentifier>,
    /// Optional replacement `registry_contract`.
    pub registry_contract: Option<PrincipalId>,
    /// Optional replacement `entitlement_contract`.
    pub entitlement_contract: Option<PrincipalId>,
    /// Optional replacement `authority_principal`.
    pub authority_principal: Option<PrincipalId>,
    /// Optional replacement `authority_pq_key_commitment`.
    pub authority_pq_key_commitment: Option<PqKeyCommitment>,
    /// Optional replacement `content_terms`.
    pub content_terms: Option<crate::deployment_identity::ContentTermsProduct>,
    /// Optional replacement `upstream_attestation`.
    pub upstream_attestation: Option<HashCardUpstreamAttestationView>,
    /// Optional replacement `advisory_backlink`.
    pub advisory_backlink: Option<HashCardAdvisoryBacklinkView>,
    /// Optional replacement `ciphertext_locators`.
    pub ciphertext_locators: Option<Vec<SwarmLocatorProduct>>,
    /// Optional replacement `live_sidecars`.
    pub live_sidecars: Option<Vec<HashCardSidecarBindingView>>,
}

/// Builds a valid [`DeploymentHashCardView`] with posture-, disclosure-, chain-, and scheme-aligned defaults.
pub fn build_deployment_hash_card_view(
    overrides: DeploymentHashCardViewOverrides,
) -> DeploymentHashCardView {
    let hash_card_form = overrides
        .hash_card_form
        .unwrap_or(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic);
    let authority_posture = overrides
        .authority_posture
        .unwrap_or_else(|| hash_card_form.authority_posture());
    let deployment_id = overrides
        .deployment_id
        .unwrap_or_else(|| build_deployment_id(DeploymentIdConstructorParamsOverrides::default()));
    let compatibility_statement = overrides.compatibility_statement.unwrap_or_else(|| {
        build_compatibility_statement_product(CompatibilityStatementConstructorParamsOverrides {
            form_descriptor: Some(CompatibilityStatementFormDescriptor::PurePostQuantumLattice),
            view: None,
        })
    });
    let stmt_view = compatibility_statement
        .decode_receipt(CompatibilityStatementReceiptParams {
            accepted_form: compatibility_statement.form_descriptor(),
        })
        .expect("default or supplied compatibility_statement decodes cleanly");
    let counter_layout = overrides
        .counter_layout
        .unwrap_or(CounterLayout::SixtyFourIvSixtyFour);
    let iv_width = match counter_layout {
        CounterLayout::SixtyFourIvSixtyFour => AES_CTR_64_IV_BYTES,
        CounterLayout::NinetySixIvThirtyTwo => AES_CTR_96_IV_BYTES,
    };
    let initialization_vector = overrides.initialization_vector.unwrap_or_else(|| {
        build_payload_cipher_iv(PayloadCipherIvOverrides {
            counter_layout: Some(counter_layout),
            bytes: Some(vec![0x5C_u8; iv_width]),
        })
    });
    let default_group_bytes = if stmt_view.capability_choice().uses_lattice_algebra() {
        PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES
    } else {
        CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES
    };
    let piece_geometry = overrides.piece_geometry.unwrap_or_else(|| {
        let geom = build_piece_geometry(PieceGeometryConstructorParamsOverrides {
            piece_size: Some(build_piece_size(PieceSizeConstructorParamsOverrides {
                bytes: Some(MIN_PIECE_SIZE_BYTES),
            })),
            piece_group_size: Some(build_piece_group_size(
                PieceGroupSizeConstructorParamsOverrides {
                    bytes: Some(default_group_bytes),
                },
            )),
            addressable_extent: Some(build_addressable_extent(
                AddressableExtentConstructorParamsOverrides {
                    counter_layout: Some(counter_layout),
                    total_bytes: Some(u128::from(default_group_bytes)),
                },
            )),
        });
        build_piece_geometry_product(PieceGeometryProductOverrides {
            form: Some(PieceGeometryForm::EvmAbi {
                counter_layout,
                extent_width: ExtentWireWidth::SixtyFour,
            }),
            view: Some(build_piece_geometry_view(PieceGeometryViewOverrides {
                geometry: Some(geom),
            })),
        })
    });
    let deployment_commitment_scheme = overrides
        .deployment_commitment_scheme
        .unwrap_or_else(|| stmt_view.commitment_scheme());
    let ciphertext_root = overrides.ciphertext_root.unwrap_or_else(|| {
        build_merkle_root(MerkleRootConstructorParamsOverrides {
            scheme_id: Some(deployment_commitment_scheme),
            bytes: None,
        })
    });
    let default_disclosure = match hash_card_form {
        DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential => {
            PlaintextRootDisclosureMode::Keyed
        }
        DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic
        | DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder
        | DeploymentHashCardFormDescriptor::ExplicitPublisherPublicProjectPackage => {
            PlaintextRootDisclosureMode::Public
        }
    };
    let plaintext_commitment = overrides.plaintext_commitment.unwrap_or_else(|| {
        build_plaintext_root_commitment(PlaintextRootCommitmentConstructorParamsOverrides {
            disclosure_mode: Some(default_disclosure),
            deployment_scheme_id: Some(deployment_commitment_scheme),
            root_bytes: None,
        })
    });
    let default_priced = match hash_card_form {
        DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic => false,
        DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder
        | DeploymentHashCardFormDescriptor::ExplicitPublisherPublicProjectPackage
        | DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential => {
            stmt_view.identity_scope() == IdentityScope::Entitlement
        }
    };
    let is_priced = overrides.is_priced.unwrap_or(default_priced);
    let min_settlement_tier = overrides.min_settlement_tier.unwrap_or(if is_priced {
        SettlementTierIdentifier::Soft
    } else {
        SettlementTierIdentifier::Included
    });
    let p_form = stmt_view.chain_forms().principal_form();
    let registry_contract = overrides
        .registry_contract
        .unwrap_or_else(|| build_default_principal_for_form(p_form, 0xB1));
    let entitlement_contract = overrides
        .entitlement_contract
        .unwrap_or_else(|| build_default_principal_for_form(p_form, 0xB2));
    let authority_principal = overrides
        .authority_principal
        .unwrap_or_else(|| build_default_principal_for_form(p_form, 0xB3));
    let authority_pq_key_commitment = overrides.authority_pq_key_commitment.unwrap_or_else(|| {
        build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
            form_descriptor: Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
            view: Some(PqKeyCommitmentView::InitialAnchor(
                build_initial_pq_key_commitment_view(InitialPqKeyCommitmentViewOverrides {
                    scheme_id: Some(SignatureSchemeId::MlDsa87),
                    commitment: Some([0x84_u8; BYTES64_IDENTIFIER_BYTES]),
                }),
            )),
        })
    });
    let default_terms_form = match hash_card_form {
        DeploymentHashCardFormDescriptor::ExplicitPublisherPublicProjectPackage => {
            ContentTermsFormDescriptor::ProjectPackage
        }
        DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential => {
            if is_priced && !stmt_view.capability_choice().uses_lattice_algebra() {
                ContentTermsFormDescriptor::ProjectPackage
            } else {
                ContentTermsFormDescriptor::RightsHolder
            }
        }
        DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic
        | DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder => {
            ContentTermsFormDescriptor::RightsHolder
        }
    };
    let content_terms = overrides.content_terms.unwrap_or_else(|| {
        build_content_terms_product(ContentTermsProductConstructorParamsOverrides {
            form_descriptor: Some(default_terms_form),
            view: Some(build_content_terms_view(ContentTermsViewOverrides {
                policy: Some(default_terms_form.policy()),
                obligates_entitlement_for_use: Some(
                    default_terms_form == ContentTermsFormDescriptor::ProjectPackage,
                ),
                obligates_license_per_distributed_copy: Some(true),
                ..ContentTermsViewOverrides::default()
            })),
        })
    });
    let ciphertext_locators = overrides.ciphertext_locators.unwrap_or_else(|| {
        vec![build_default_ciphertext_locator(
            &deployment_id,
            ciphertext_root,
            SwarmCodecKind::EvmAbi,
        )]
    });
    let live_sidecars = overrides.live_sidecars.unwrap_or_else(|| {
        let param_digest =
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default());
        let sidecar_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
            scheme_id: Some(deployment_commitment_scheme),
            bytes: Some(match deployment_commitment_scheme {
                CommitmentSchemeId::CtMerkle512_4kV1 => [0x92_u8; MERKLE_ROOT_BYTE_LENGTH],
                CommitmentSchemeId::Blake3Bao1k => {
                    let mut arr = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
                    arr[..32].fill(0x92);
                    arr
                }
            }),
        });
        let sidecar_loc = build_default_sidecar_locator(
            &deployment_id,
            &param_digest,
            sidecar_root,
            SwarmCodecKind::EvmAbi,
        );
        vec![HashCardSidecarBindingView {
            parameter_set_digest: param_digest,
            sidecar_root,
            sidecar_locators: vec![sidecar_loc],
        }]
    });

    DeploymentHashCardView {
        hash_card_form,
        authority_posture,
        deployment_id,
        compatibility_statement,
        counter_layout,
        initialization_vector,
        piece_geometry,
        deployment_commitment_scheme,
        ciphertext_root,
        plaintext_commitment,
        tau_soft_seconds: overrides.tau_soft_seconds.unwrap_or(300),
        tau_wallet_seconds: overrides.tau_wallet_seconds.unwrap_or(900),
        is_priced,
        min_settlement_tier,
        registry_contract,
        entitlement_contract,
        authority_principal,
        authority_pq_key_commitment,
        content_terms,
        upstream_attestation: overrides
            .upstream_attestation
            .unwrap_or(HashCardUpstreamAttestationView::RecordedAbsence),
        advisory_backlink: overrides
            .advisory_backlink
            .unwrap_or(HashCardAdvisoryBacklinkView::Unanchored),
        ciphertext_locators,
        live_sidecars,
    }
}

/// Optional field overrides for [`build_deployment_hash_card_constructor_params`] and [`build_deployment_hash_card_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeploymentHashCardConstructorParamsOverrides {
    /// Optional replacement [`DeploymentHashCardFormDescriptor`].
    pub form_descriptor: Option<DeploymentHashCardFormDescriptor>,
    /// Optional replacement [`DeploymentHashCardView`].
    pub view: Option<DeploymentHashCardView>,
}

/// Builds valid [`DeploymentHashCardConstructorParams`].
pub fn build_deployment_hash_card_constructor_params(
    overrides: DeploymentHashCardConstructorParamsOverrides,
) -> DeploymentHashCardConstructorParams {
    match (overrides.form_descriptor, overrides.view) {
        (Some(form_descriptor), Some(view)) => DeploymentHashCardConstructorParams {
            form_descriptor,
            view,
        },
        (Some(form_descriptor), None) => DeploymentHashCardConstructorParams {
            form_descriptor,
            view: build_deployment_hash_card_view(DeploymentHashCardViewOverrides {
                hash_card_form: Some(form_descriptor),
                ..DeploymentHashCardViewOverrides::default()
            }),
        },
        (None, Some(view)) => DeploymentHashCardConstructorParams {
            form_descriptor: view.hash_card_form,
            view,
        },
        (None, None) => {
            let form_descriptor = DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic;
            DeploymentHashCardConstructorParams {
                form_descriptor,
                view: build_deployment_hash_card_view(DeploymentHashCardViewOverrides::default()),
            }
        }
    }
}

/// Builds a real [`DeploymentHashCardProduct`] via [`DeploymentHashCardProduct::try_new`].
pub fn build_deployment_hash_card_product(
    overrides: DeploymentHashCardConstructorParamsOverrides,
) -> DeploymentHashCardProduct {
    DeploymentHashCardProduct::try_new(build_deployment_hash_card_constructor_params(overrides))
        .expect("built DeploymentHashCardConstructorParams satisfy try_new invariants")
}

/// Optional field overrides for [`build_deployment_hash_card_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeploymentHashCardReceiptParamsOverrides {
    /// Optional replacement accepted [`DeploymentHashCardFormDescriptor`].
    pub accepted_form: Option<DeploymentHashCardFormDescriptor>,
}

/// Builds [`DeploymentHashCardReceiptParams`] taking handed `admitted_release_set` ahead of `overrides`.
pub fn build_deployment_hash_card_receipt_params(
    admitted_release_set: Option<&ReleaseCompatibilitySetProduct>,
    overrides: DeploymentHashCardReceiptParamsOverrides,
) -> DeploymentHashCardReceiptParams<'_> {
    DeploymentHashCardReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic),
        admitted_release_set,
    }
}
