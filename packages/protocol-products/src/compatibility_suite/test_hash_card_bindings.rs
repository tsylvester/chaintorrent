//! Unit tests for [`DeploymentHashCardProduct::try_new`] principal-width, `InitialMlDsa87Anchor`, upstream-attestation, advisory-backlink, ciphertext-locator, and live-sidecar refusals.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use crate::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EvmBytes20PrincipalViewOverrides,
    ParameterSetDigestConstructorParamsOverrides, PrincipalIdConstructorParamsOverrides,
    PrincipalIdFormDescriptor, PrincipalIdView, build_evm_bytes20_principal_view,
    build_parameter_set_digest, build_principal_id,
};
use crate::key_commitment::{
    PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
    build_pq_key_commitment,
};
use crate::merkle_commitment::{
    CommitmentSchemeId, MerkleRootConstructorParamsOverrides, build_merkle_root,
};
use crate::swarm_locators::{
    MerkleStreamLocatorViewOverrides, SwarmCodecKind, SwarmLocatorForm, SwarmLocatorPayloadView,
    SwarmLocatorProductConstructorParamsOverrides, SwarmLocatorTargetView,
    SwarmLocatorViewOverrides, build_merkle_stream_locator_view, build_swarm_locator_product,
    build_swarm_locator_view,
};

use super::{
    CompatibilitySuiteError, DeploymentHashCardConstructorParamsOverrides,
    DeploymentHashCardFormDescriptor, DeploymentHashCardProduct, DeploymentHashCardViewOverrides,
    HashCardAdvisoryBacklinkView, HashCardSidecarBindingViewOverrides,
    HashCardUpstreamAttestationView, MAX_HASH_CARD_LIVE_PARAMETER_SETS,
    MAX_LOCATORS_PER_SWARM_OBJECT, SignedUpstreamAttestationViewOverrides,
    build_deployment_hash_card_constructor_params, build_deployment_hash_card_view,
    build_hash_card_sidecar_binding_view, build_signed_upstream_attestation_view,
};

/// Covers: CR-06@v2, LI-01@v2, XA-01@v2, BRANCH-HASH-CARD-ENCODE-CHAIN-ANCHOR-TERMS-OR-ATTESTATION-REFUSAL@v2, BRANCH-HASH-CARD-ENCODE-LOCATOR-OR-SIDECAR-REFUSAL@v2
/// Contract: DeploymentHashCardProduct::try_new refuses mismatched principal widths, rotated PqKeyCommitment anchors, zero/malformed upstream attestations, zero anchored advisory roots, empty/over-ceiling/duplicate/target-mismatched ciphertext locators, and empty/over-ceiling/duplicate/target-mismatched live sidecars.
/// Arrange: valid DeploymentHashCardView fixtures mutated individually across principal form, rotated PQ anchor, upstream attestation fields, anchored advisory root, ciphertext locators, and live sidecar bindings.
/// Act: invoke DeploymentHashCardProduct::try_new on each violating fixture.
/// Assert: each call returns the exact whole CompatibilitySuiteError variant.
#[test]
fn deployment_hash_card_try_new_refuses_principal_anchor_attestation_advisory_locator_and_sidecar_violations()
 {
    // Arrange
    let evm_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(
            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides::default()),
        )),
    });
    let rotated_anchor = build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
        form_descriptor: Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87),
        view: None,
    });
    let base_view = build_deployment_hash_card_view(DeploymentHashCardViewOverrides::default());
    let first_ct_loc = base_view.ciphertext_locators[0].clone();
    let other_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        bytes: Some([0xFE_u8; BYTES64_IDENTIFIER_BYTES]),
    });
    let wrong_target_ct_loc =
        build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
            form: Some(SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::EvmAbi,
            }),
            view: Some(build_swarm_locator_view(SwarmLocatorViewOverrides {
                target: Some(SwarmLocatorTargetView::DeploymentCiphertext {
                    deployment_id: base_view.deployment_id.clone(),
                    object_root: other_root,
                }),
                addressing: Some(SwarmLocatorPayloadView::MerkleStreamNative(
                    build_merkle_stream_locator_view(MerkleStreamLocatorViewOverrides {
                        relay_hint_uri: Some(None),
                    }),
                )),
            })),
        });
    let first_sidecar = base_view.live_sidecars[0].clone();
    let bad_target_sidecar =
        build_hash_card_sidecar_binding_view(HashCardSidecarBindingViewOverrides {
            parameter_set_digest: Some(first_sidecar.parameter_set_digest.clone()),
            sidecar_root: Some(other_root),
            sidecar_locators: Some(first_sidecar.sidecar_locators.clone()),
        });

    // Act
    let r_principal =
        DeploymentHashCardProduct::try_new(build_deployment_hash_card_constructor_params(
            DeploymentHashCardConstructorParamsOverrides {
                form_descriptor: Some(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic),
                view: Some(build_deployment_hash_card_view(
                    DeploymentHashCardViewOverrides {
                        registry_contract: Some(evm_principal),
                        ..DeploymentHashCardViewOverrides::default()
                    },
                )),
            },
        ));
    let r_rotated_pq =
        DeploymentHashCardProduct::try_new(build_deployment_hash_card_constructor_params(
            DeploymentHashCardConstructorParamsOverrides {
                form_descriptor: Some(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic),
                view: Some(build_deployment_hash_card_view(
                    DeploymentHashCardViewOverrides {
                        authority_pq_key_commitment: Some(rotated_anchor),
                        ..DeploymentHashCardViewOverrides::default()
                    },
                )),
            },
        ));
    let r_zero_src_key =
        DeploymentHashCardProduct::try_new(build_deployment_hash_card_constructor_params(
            DeploymentHashCardConstructorParamsOverrides {
                form_descriptor: Some(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic),
                view: Some(build_deployment_hash_card_view(
                    DeploymentHashCardViewOverrides {
                        upstream_attestation: Some(
                            HashCardUpstreamAttestationView::SignedSourceStatement(
                                build_signed_upstream_attestation_view(
                                    SignedUpstreamAttestationViewOverrides {
                                        source_key_id: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
                                        ..SignedUpstreamAttestationViewOverrides::default()
                                    },
                                ),
                            ),
                        ),
                        ..DeploymentHashCardViewOverrides::default()
                    },
                )),
            },
        ));
    let r_empty_att_payload =
        DeploymentHashCardProduct::try_new(build_deployment_hash_card_constructor_params(
            DeploymentHashCardConstructorParamsOverrides {
                form_descriptor: Some(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic),
                view: Some(build_deployment_hash_card_view(
                    DeploymentHashCardViewOverrides {
                        upstream_attestation: Some(
                            HashCardUpstreamAttestationView::SignedSourceStatement(
                                build_signed_upstream_attestation_view(
                                    SignedUpstreamAttestationViewOverrides {
                                        attested_statement_bytes: Some(Vec::new()),
                                        ..SignedUpstreamAttestationViewOverrides::default()
                                    },
                                ),
                            ),
                        ),
                        ..DeploymentHashCardViewOverrides::default()
                    },
                )),
            },
        ));
    let r_bad_sig_len =
        DeploymentHashCardProduct::try_new(build_deployment_hash_card_constructor_params(
            DeploymentHashCardConstructorParamsOverrides {
                form_descriptor: Some(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic),
                view: Some(build_deployment_hash_card_view(
                    DeploymentHashCardViewOverrides {
                        upstream_attestation: Some(
                            HashCardUpstreamAttestationView::SignedSourceStatement(
                                build_signed_upstream_attestation_view(
                                    SignedUpstreamAttestationViewOverrides {
                                        attestation_scheme: Some(SignatureSchemeId::Ed25519),
                                        signature_bytes: Some(vec![0x11_u8; 65]),
                                        ..SignedUpstreamAttestationViewOverrides::default()
                                    },
                                ),
                            ),
                        ),
                        ..DeploymentHashCardViewOverrides::default()
                    },
                )),
            },
        ));
    let r_zero_sig =
        DeploymentHashCardProduct::try_new(build_deployment_hash_card_constructor_params(
            DeploymentHashCardConstructorParamsOverrides {
                form_descriptor: Some(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic),
                view: Some(build_deployment_hash_card_view(
                    DeploymentHashCardViewOverrides {
                        upstream_attestation: Some(
                            HashCardUpstreamAttestationView::SignedSourceStatement(
                                build_signed_upstream_attestation_view(
                                    SignedUpstreamAttestationViewOverrides {
                                        attestation_scheme: Some(SignatureSchemeId::Ed25519),
                                        signature_bytes: Some(vec![0_u8; 64]),
                                        ..SignedUpstreamAttestationViewOverrides::default()
                                    },
                                ),
                            ),
                        ),
                        ..DeploymentHashCardViewOverrides::default()
                    },
                )),
            },
        ));
    let r_zero_adv =
        DeploymentHashCardProduct::try_new(build_deployment_hash_card_constructor_params(
            DeploymentHashCardConstructorParamsOverrides {
                form_descriptor: Some(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic),
                view: Some(build_deployment_hash_card_view(
                    DeploymentHashCardViewOverrides {
                        advisory_backlink: Some(HashCardAdvisoryBacklinkView::Anchored {
                            advisory_root: [0_u8; BYTES64_IDENTIFIER_BYTES],
                        }),
                        ..DeploymentHashCardViewOverrides::default()
                    },
                )),
            },
        ));
    let r_empty_ct_locs =
        DeploymentHashCardProduct::try_new(build_deployment_hash_card_constructor_params(
            DeploymentHashCardConstructorParamsOverrides {
                form_descriptor: Some(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic),
                view: Some(build_deployment_hash_card_view(
                    DeploymentHashCardViewOverrides {
                        ciphertext_locators: Some(Vec::new()),
                        ..DeploymentHashCardViewOverrides::default()
                    },
                )),
            },
        ));
    let r_dup_ct_locs =
        DeploymentHashCardProduct::try_new(build_deployment_hash_card_constructor_params(
            DeploymentHashCardConstructorParamsOverrides {
                form_descriptor: Some(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic),
                view: Some(build_deployment_hash_card_view(
                    DeploymentHashCardViewOverrides {
                        ciphertext_locators: Some(vec![first_ct_loc.clone(), first_ct_loc]),
                        ..DeploymentHashCardViewOverrides::default()
                    },
                )),
            },
        ));
    let r_bad_ct_target =
        DeploymentHashCardProduct::try_new(build_deployment_hash_card_constructor_params(
            DeploymentHashCardConstructorParamsOverrides {
                form_descriptor: Some(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic),
                view: Some(build_deployment_hash_card_view(
                    DeploymentHashCardViewOverrides {
                        ciphertext_locators: Some(vec![wrong_target_ct_loc]),
                        ..DeploymentHashCardViewOverrides::default()
                    },
                )),
            },
        ));
    let r_empty_sidecars =
        DeploymentHashCardProduct::try_new(build_deployment_hash_card_constructor_params(
            DeploymentHashCardConstructorParamsOverrides {
                form_descriptor: Some(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic),
                view: Some(build_deployment_hash_card_view(
                    DeploymentHashCardViewOverrides {
                        live_sidecars: Some(Vec::new()),
                        ..DeploymentHashCardViewOverrides::default()
                    },
                )),
            },
        ));
    let r_dup_sidecars =
        DeploymentHashCardProduct::try_new(build_deployment_hash_card_constructor_params(
            DeploymentHashCardConstructorParamsOverrides {
                form_descriptor: Some(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic),
                view: Some(build_deployment_hash_card_view(
                    DeploymentHashCardViewOverrides {
                        live_sidecars: Some(vec![first_sidecar.clone(), first_sidecar.clone()]),
                        ..DeploymentHashCardViewOverrides::default()
                    },
                )),
            },
        ));
    let r_bad_sidecar_target =
        DeploymentHashCardProduct::try_new(build_deployment_hash_card_constructor_params(
            DeploymentHashCardConstructorParamsOverrides {
                form_descriptor: Some(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic),
                view: Some(build_deployment_hash_card_view(
                    DeploymentHashCardViewOverrides {
                        live_sidecars: Some(vec![bad_target_sidecar]),
                        ..DeploymentHashCardViewOverrides::default()
                    },
                )),
            },
        ));

    // Assert
    assert_eq!(
        r_principal,
        Err(CompatibilitySuiteError::PrincipalFormMismatch {
            expected_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            actual_form: PrincipalIdFormDescriptor::EvmBytes20,
        })
    );
    assert_eq!(
        r_rotated_pq,
        Err(CompatibilitySuiteError::NonInitialPqAnchorForm {
            actual_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
        })
    );
    assert_eq!(
        r_zero_src_key,
        Err(CompatibilitySuiteError::ZeroUpstreamSourceKeyId)
    );
    assert_eq!(
        r_empty_att_payload,
        Err(CompatibilitySuiteError::InvalidUpstreamAttestationPayload { byte_length: 0 })
    );
    assert_eq!(
        r_bad_sig_len,
        Err(CompatibilitySuiteError::InvalidUpstreamSignatureLength {
            scheme_id: SignatureSchemeId::Ed25519,
            actual_bytes: 65,
        })
    );
    assert_eq!(
        r_zero_sig,
        Err(CompatibilitySuiteError::ZeroUpstreamAttestationSignature)
    );
    assert_eq!(
        r_zero_adv,
        Err(CompatibilitySuiteError::ZeroAnchoredAdvisoryRoot)
    );
    assert_eq!(
        r_empty_ct_locs,
        Err(CompatibilitySuiteError::SwarmLocatorCountOutOfBounds {
            min_locators: 1,
            max_locators: MAX_LOCATORS_PER_SWARM_OBJECT,
            actual_locators: 0,
        })
    );
    assert_eq!(
        r_dup_ct_locs,
        Err(CompatibilitySuiteError::DuplicateSwarmLocator)
    );
    assert_eq!(
        r_bad_ct_target,
        Err(CompatibilitySuiteError::CiphertextLocatorTargetMismatch)
    );
    assert_eq!(
        r_empty_sidecars,
        Err(CompatibilitySuiteError::LiveSidecarCountOutOfBounds {
            min_sidecars: 1,
            max_sidecars: MAX_HASH_CARD_LIVE_PARAMETER_SETS,
            actual_sidecars: 0,
        })
    );
    assert_eq!(
        r_dup_sidecars,
        Err(CompatibilitySuiteError::DuplicateLiveParameterSetSidecar {
            parameter_set_digest: build_parameter_set_digest(
                ParameterSetDigestConstructorParamsOverrides::default()
            ),
        })
    );
    assert_eq!(
        r_bad_sidecar_target,
        Err(CompatibilitySuiteError::SidecarLocatorTargetMismatch {
            parameter_set_digest: first_sidecar.parameter_set_digest,
        })
    );
} // deployment_hash_card_try_new_refuses_principal_anchor_attestation_advisory_locator_and_sidecar_violations
