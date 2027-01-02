//! Static infallible canonical slot-form bundle builders for [`super::FirstFinderStageMemberDeclaration::canonical_bootstrap_declaration`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::capsule_and_key_forms::{
    AES_256_PIECE_GROUP_KEY_BYTES, CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor,
    PieceGroupKeyFormDescriptor, SidecarEntryFormDescriptor, WrappedPieceGroupKeyFormDescriptor,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentAuthorityPosture,
    DeploymentHashCardFormDescriptor, UpstreamAttestationPresence,
};
use protocol_products::credential_forms::{
    BONEH_BOYEN_ISSUANCE_SECRET_ENCODED_BYTES, CredentialProductFormDescriptor,
    IssuanceSecretFormDescriptor, MAX_C12_MP_ISSUANCE_SECRET_ENCODED_BYTES,
    MIN_C12_MP_TRAPDOOR_T0_BYTES, ParameterSetFormDescriptor, ReissueWitnessFormDescriptor,
};
use protocol_products::delivery_statements::DeliveryStatementFormDescriptor;
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, ContentTermsFormDescriptor, DeploymentIdFormDescriptor,
    EntitlementIdFormDescriptor, IntervalIndexFormDescriptor, ParameterSetDigestFormDescriptor,
    PrincipalIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    WrapCoinsFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleRootForm};
use protocol_products::piece_geometry::{
    CounterLayout, ExtentWireWidth, GroupIndexForm, PieceGeometryForm,
};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm};

use super::interface_forms::{
    DeploymentBootstrapInputForm, EscrowKemAndDeliveryInputForm, FirstFinderStageOutputForm,
    ForegroundIngestInputForm, RegistrationAndSeedingInputForm,
};
use super::interface_identifiers::{
    ContentByteLimitPolicy, FirstFinderBootstrapOrigin, FirstFinderRandomnessPolicy,
    MAX_FIRST_FINDER_FRAME_BYTES, MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES,
};

const CANONICAL_ENTROPY_DRAW_BYTES: usize = 32;
const CANONICAL_CIPHER_STATE_BYTES: usize = 48;

const KMAC_WRAPPED_KEYS: [WrappedPieceGroupKeyFormDescriptor; 2] = [
    WrappedPieceGroupKeyFormDescriptor::Kmac256SixtyFourIvSixtyFour,
    WrappedPieceGroupKeyFormDescriptor::Kmac256NinetySixIvThirtyTwo,
];

const BLAKE3_WRAPPED_KEYS: [WrappedPieceGroupKeyFormDescriptor; 2] = [
    WrappedPieceGroupKeyFormDescriptor::Blake3KeyedSixtyFourIvSixtyFour,
    WrappedPieceGroupKeyFormDescriptor::Blake3KeyedNinetySixIvThirtyTwo,
];

struct CanonicalEscrowSuiteSeed {
    parameter_set_form: ParameterSetFormDescriptor,
    issuance_secret_form: IssuanceSecretFormDescriptor,
    issuance_secret_bytes: usize,
    credential_product_form: CredentialProductFormDescriptor,
    reissue_witness_form: ReissueWitnessFormDescriptor,
    capsule_form: CapsuleFormDescriptor,
    encapsulated_key_form: EncapsulatedKeyFormDescriptor,
    wrap_coins_form: WrapCoinsFormDescriptor,
    sidecar_pairs: &'static [(
        SidecarEntryFormDescriptor,
        [WrappedPieceGroupKeyFormDescriptor; 2],
    )],
    mint_statements: &'static [DeliveryStatementFormDescriptor],
}

pub(super) fn canonical_foreground_ingest_forms() -> BTreeSet<ForegroundIngestInputForm> {
    let mut forms = BTreeSet::new();
    for codec_kind in [MerkleCodecKind::FieldFrame, MerkleCodecKind::EvmAbi] {
        for (upstream_attestation_presence, attestation_scheme) in [
            (
                UpstreamAttestationPresence::SignedSourceStatement,
                Some(SignatureSchemeId::EcdsaP256),
            ),
            (UpstreamAttestationPresence::RecordedAbsence, None),
        ] {
            forms.insert(ForegroundIngestInputForm {
                plaintext_root_form: MerkleRootForm::PlaintextPublic { codec_kind },
                upstream_attestation_presence,
                attestation_scheme,
                content_byte_limit_policy: ContentByteLimitPolicy::Unbounded,
                max_verified_slice_bytes: MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES,
                max_frame_bytes: MAX_FIRST_FINDER_FRAME_BYTES,
            });
        }
    }
    forms
}

pub(super) fn canonical_deployment_bootstrap_forms() -> BTreeSet<DeploymentBootstrapInputForm> {
    let mut forms = BTreeSet::new();
    let deployment_id_form = DeploymentIdFormDescriptor::CanonicalBytes64;
    let deployment_id_single_use_form = deployment_id_form.single_use_form_descriptor();
    let entropy_draw_secret_form = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: CANONICAL_ENTROPY_DRAW_BYTES,
    };
    let piece_group_key_secret_form = SecretFormDescriptor::PieceGroupKey {
        declared_byte_length: AES_256_PIECE_GROUP_KEY_BYTES,
    };
    let cipher_state_secret_form = SecretFormDescriptor::CipherState {
        declared_byte_length: CANONICAL_CIPHER_STATE_BYTES,
    };
    let trapdoor_secret = SecretFormDescriptor::TrapdoorSetupIntermediate {
        declared_byte_length: MIN_C12_MP_TRAPDOOR_T0_BYTES,
    };

    for origin in FirstFinderBootstrapOrigin::ALL {
        for (compatibility_statement_form, trapdoor_intermediate_secret_form) in [
            (
                CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                Some(trapdoor_secret),
            ),
            (
                CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
                None,
            ),
        ] {
            for scheme_id in [
                CommitmentSchemeId::CtMerkle512_4kV1,
                CommitmentSchemeId::Blake3Bao1k,
            ] {
                for (counter_layout, piece_group_key_form) in [
                    (
                        CounterLayout::SixtyFourIvSixtyFour,
                        PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
                    ),
                    (
                        CounterLayout::NinetySixIvThirtyTwo,
                        PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo,
                    ),
                ] {
                    for extent_width in [ExtentWireWidth::SixtyFour, ExtentWireWidth::TwoFiftySix] {
                        for (merkle_codec, piece_geometry_form, group_index_form) in [
                            (
                                MerkleCodecKind::FieldFrame,
                                PieceGeometryForm::FieldFrame {
                                    counter_layout,
                                    extent_width,
                                },
                                GroupIndexForm::FieldFrame,
                            ),
                            (
                                MerkleCodecKind::EvmAbi,
                                PieceGeometryForm::EvmAbi {
                                    counter_layout,
                                    extent_width,
                                },
                                GroupIndexForm::EvmAbi,
                            ),
                        ] {
                            forms.insert(DeploymentBootstrapInputForm {
                                origin,
                                compatibility_statement_form,
                                deployment_id_form,
                                deployment_id_single_use_form,
                                piece_geometry_form,
                                group_index_form,
                                ciphertext_root_form: MerkleRootForm::Ciphertext {
                                    scheme_id,
                                    codec_kind: merkle_codec,
                                },
                                sidecar_root_form: MerkleRootForm::Sidecar {
                                    scheme_id,
                                    codec_kind: merkle_codec,
                                },
                                randomness_policy: FirstFinderRandomnessPolicy::CsprngOnly,
                                piece_group_key_form,
                                entropy_draw_secret_form,
                                piece_group_key_secret_form,
                                cipher_state_secret_form,
                                trapdoor_intermediate_secret_form,
                            });
                        }
                    }
                }
            }
        }
    }
    forms
}

pub(super) fn canonical_escrow_kem_and_delivery_forms() -> BTreeSet<EscrowKemAndDeliveryInputForm> {
    let seeds = [
        CanonicalEscrowSuiteSeed {
            parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
            issuance_secret_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
            issuance_secret_bytes: MAX_C12_MP_ISSUANCE_SECRET_ENCODED_BYTES,
            credential_product_form: CredentialProductFormDescriptor::C12MpCat5Asset,
            reissue_witness_form: ReissueWitnessFormDescriptor::C12MpCat5AssetMint,
            capsule_form: CapsuleFormDescriptor::C12MpCat5Asset,
            encapsulated_key_form: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
            wrap_coins_form: WrapCoinsFormDescriptor::C12MpCat5AssetMlwe,
            sidecar_pairs: &[(
                SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
                KMAC_WRAPPED_KEYS,
            )],
            mint_statements: &[
                DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
                DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeAAsset,
            ],
        },
        CanonicalEscrowSuiteSeed {
            parameter_set_form: ParameterSetFormDescriptor::C12MpCat3Asset,
            issuance_secret_form: IssuanceSecretFormDescriptor::C12MpCat3Asset,
            issuance_secret_bytes: MAX_C12_MP_ISSUANCE_SECRET_ENCODED_BYTES,
            credential_product_form: CredentialProductFormDescriptor::C12MpCat3Asset,
            reissue_witness_form: ReissueWitnessFormDescriptor::C12MpCat3AssetMint,
            capsule_form: CapsuleFormDescriptor::C12MpCat3Asset,
            encapsulated_key_form: EncapsulatedKeyFormDescriptor::C12MpCat3Asset,
            wrap_coins_form: WrapCoinsFormDescriptor::C12MpCat3AssetMlwe,
            sidecar_pairs: &[(
                SidecarEntryFormDescriptor::C12MpCat3AssetKmac256,
                KMAC_WRAPPED_KEYS,
            )],
            mint_statements: &[
                DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeBAsset,
                DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeAAsset,
            ],
        },
        CanonicalEscrowSuiteSeed {
            parameter_set_form: ParameterSetFormDescriptor::BonehBoyenBls12_381Asset,
            issuance_secret_form: IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
            issuance_secret_bytes: BONEH_BOYEN_ISSUANCE_SECRET_ENCODED_BYTES,
            credential_product_form: CredentialProductFormDescriptor::BonehBoyenBls12_381Asset,
            reissue_witness_form: ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetMint,
            capsule_form: CapsuleFormDescriptor::BonehBoyenBls12_381Asset,
            encapsulated_key_form: EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset,
            wrap_coins_form: WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal,
            sidecar_pairs: &[
                (
                    SidecarEntryFormDescriptor::BonehBoyenBls12_381AssetKmac256,
                    KMAC_WRAPPED_KEYS,
                ),
                (
                    SidecarEntryFormDescriptor::BonehBoyenBls12_381AssetBlake3Keyed,
                    BLAKE3_WRAPPED_KEYS,
                ),
            ],
            mint_statements: &[DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint],
        },
        CanonicalEscrowSuiteSeed {
            parameter_set_form: ParameterSetFormDescriptor::BonehBoyenBn254Asset,
            issuance_secret_form: IssuanceSecretFormDescriptor::BonehBoyenBn254Asset,
            issuance_secret_bytes: BONEH_BOYEN_ISSUANCE_SECRET_ENCODED_BYTES,
            credential_product_form: CredentialProductFormDescriptor::BonehBoyenBn254Asset,
            reissue_witness_form: ReissueWitnessFormDescriptor::BonehBoyenBn254AssetMint,
            capsule_form: CapsuleFormDescriptor::BonehBoyenBn254Asset,
            encapsulated_key_form: EncapsulatedKeyFormDescriptor::BonehBoyenBn254Asset,
            wrap_coins_form: WrapCoinsFormDescriptor::BonehBoyenBn254AssetElGamal,
            sidecar_pairs: &[
                (
                    SidecarEntryFormDescriptor::BonehBoyenBn254AssetKmac256,
                    KMAC_WRAPPED_KEYS,
                ),
                (
                    SidecarEntryFormDescriptor::BonehBoyenBn254AssetBlake3Keyed,
                    BLAKE3_WRAPPED_KEYS,
                ),
            ],
            mint_statements: &[DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetMint],
        },
    ];

    let mut forms = BTreeSet::new();
    for seed in seeds {
        let credential_form = seed.parameter_set_form.credential_form();
        let finder_envelope_public_key_form = EnvelopePublicKeyFormDescriptor::from_algebra(
            EnvelopeAlgebraIdentifier::for_credential_form(credential_form),
        );
        let self_grant_envelope_form =
            EnvelopeProductFormDescriptor::from_credential_form(credential_form);
        let issuance_secret_custody_form = SingleUseFormDescriptor::AssetScoped {
            secret_form: SecretFormDescriptor::IssuanceSecret {
                declared_byte_length: seed.issuance_secret_bytes,
            },
        };
        for &(sidecar_entry_form, wrapped_keys) in seed.sidecar_pairs {
            for wrapped_piece_group_key_form in wrapped_keys {
                for &self_grant_statement_form in seed.mint_statements {
                    forms.insert(EscrowKemAndDeliveryInputForm {
                        parameter_set_form: seed.parameter_set_form,
                        issuance_secret_form: seed.issuance_secret_form,
                        issuance_secret_custody_form,
                        credential_product_form: seed.credential_product_form,
                        reissue_witness_form: seed.reissue_witness_form,
                        capsule_form: seed.capsule_form,
                        encapsulated_key_form: seed.encapsulated_key_form,
                        wrapped_piece_group_key_form,
                        sidecar_entry_form,
                        finder_envelope_public_key_form,
                        self_grant_envelope_form,
                        self_grant_wrap_coins_form: seed.wrap_coins_form,
                        self_grant_statement_form,
                        self_grant_proof_form: self_grant_statement_form.expected_proof_form(),
                        self_grant_interval_form: IntervalIndexFormDescriptor::GenesisZero,
                    });
                }
            }
        }
    }
    forms
}

fn canonical_locator_pairs() -> [(SwarmLocatorForm, SwarmLocatorForm); 8] {
    [
        (
            SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::FieldFrame,
            },
            SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::FieldFrame,
            },
        ),
        (
            SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::EvmAbi,
            },
            SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::EvmAbi,
            },
        ),
        (
            SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                scheme_id: CommitmentSchemeId::Blake3Bao1k,
                codec_kind: SwarmCodecKind::FieldFrame,
            },
            SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
                scheme_id: CommitmentSchemeId::Blake3Bao1k,
                codec_kind: SwarmCodecKind::FieldFrame,
            },
        ),
        (
            SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                scheme_id: CommitmentSchemeId::Blake3Bao1k,
                codec_kind: SwarmCodecKind::EvmAbi,
            },
            SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
                scheme_id: CommitmentSchemeId::Blake3Bao1k,
                codec_kind: SwarmCodecKind::EvmAbi,
            },
        ),
        (
            SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::FieldFrame,
            },
            SwarmLocatorForm::MerkleStreamDeploymentSidecar {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::FieldFrame,
            },
        ),
        (
            SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::EvmAbi,
            },
            SwarmLocatorForm::MerkleStreamDeploymentSidecar {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::EvmAbi,
            },
        ),
        (
            SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
                scheme_id: CommitmentSchemeId::Blake3Bao1k,
                codec_kind: SwarmCodecKind::FieldFrame,
            },
            SwarmLocatorForm::MerkleStreamDeploymentSidecar {
                scheme_id: CommitmentSchemeId::Blake3Bao1k,
                codec_kind: SwarmCodecKind::FieldFrame,
            },
        ),
        (
            SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
                scheme_id: CommitmentSchemeId::Blake3Bao1k,
                codec_kind: SwarmCodecKind::EvmAbi,
            },
            SwarmLocatorForm::MerkleStreamDeploymentSidecar {
                scheme_id: CommitmentSchemeId::Blake3Bao1k,
                codec_kind: SwarmCodecKind::EvmAbi,
            },
        ),
    ]
}

pub(super) fn canonical_registration_and_seeding_forms() -> BTreeSet<RegistrationAndSeedingInputForm>
{
    let mut forms = BTreeSet::new();
    let locator_pairs = canonical_locator_pairs();
    for (
        principal_form,
        entitlement_form,
        signed_intent_form,
        caip2_namespace,
        handshake_key_commitment_form,
    ) in [
        (
            PrincipalIdFormDescriptor::ProtocolBytes64,
            EntitlementIdFormDescriptor::ProtocolBytes64,
            SignedIntentFormDescriptor::PqNativeMlDsa87,
            Caip2ChainNamespace::ChainPq,
            HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
        ),
        (
            PrincipalIdFormDescriptor::EvmBytes20,
            EntitlementIdFormDescriptor::EvmUint256,
            SignedIntentFormDescriptor::EvmEip712,
            Caip2ChainNamespace::Eip155,
            HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
        ),
    ] {
        for min_settlement_tier in [
            SettlementTierIdentifier::Hard,
            SettlementTierIdentifier::Settled,
        ] {
            for (ciphertext_locator_form, sidecar_locator_form) in locator_pairs {
                for output_slot_custody_mode in [
                    OutputSlotCustodyMode::PublicMultiUse,
                    OutputSlotCustodyMode::EncryptedSingleUseClaimOnce,
                ] {
                    forms.insert(RegistrationAndSeedingInputForm {
                        authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
                        hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                        suite_id_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
                        parameter_set_digest_form:
                            ParameterSetDigestFormDescriptor::CanonicalBytes64,
                        principal_form,
                        entitlement_form,
                        min_settlement_tier,
                        content_terms_form: ContentTermsFormDescriptor::RightsHolder,
                        handshake_key_commitment_form,
                        authority_pq_anchor_form:
                            PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                        signed_intent_form,
                        caip2_namespace,
                        ciphertext_locator_form,
                        sidecar_locator_form,
                        idempotency_scope: ExecutionIdempotencyScopeKind::StageExecution,
                        outcome_record_version: SettlementOutcomeRecordVersion::V1,
                        output_slot_custody_mode,
                    });
                }
            }
        }
    }
    forms
}

pub(super) fn canonical_emitted_output_forms() -> BTreeSet<FirstFinderStageOutputForm> {
    let mut forms = BTreeSet::new();
    for codec_kind in [MerkleCodecKind::FieldFrame, MerkleCodecKind::EvmAbi] {
        for upstream_attestation_presence in [
            UpstreamAttestationPresence::SignedSourceStatement,
            UpstreamAttestationPresence::RecordedAbsence,
        ] {
            forms.insert(FirstFinderStageOutputForm::ForegroundCasServed {
                plaintext_root_form: MerkleRootForm::PlaintextPublic { codec_kind },
                upstream_attestation_presence,
            });
        }
    }

    for (ciphertext_locator_form, sidecar_locator_form) in canonical_locator_pairs() {
        let scheme_id = ciphertext_locator_form.scheme_id();
        let merkle_codec = match ciphertext_locator_form {
            SwarmLocatorForm::BitTorrentV1DeploymentCiphertext { codec_kind, .. }
            | SwarmLocatorForm::MerkleStreamDeploymentCiphertext { codec_kind, .. }
            | SwarmLocatorForm::BitTorrentV1RootOnly { codec_kind, .. }
            | SwarmLocatorForm::BitTorrentV1DeploymentSidecar { codec_kind, .. }
            | SwarmLocatorForm::MerkleStreamRootOnly { codec_kind, .. }
            | SwarmLocatorForm::MerkleStreamDeploymentSidecar { codec_kind, .. } => {
                match codec_kind {
                    SwarmCodecKind::FieldFrame => MerkleCodecKind::FieldFrame,
                    SwarmCodecKind::EvmAbi => MerkleCodecKind::EvmAbi,
                }
            }
        };
        for self_grant_envelope_form in [
            EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
            EnvelopeProductFormDescriptor::C12MpCat3AssetMlwe,
            EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal,
            EnvelopeProductFormDescriptor::BonehBoyenBn254AssetElGamal,
        ] {
            forms.insert(FirstFinderStageOutputForm::BootstrapCompleted {
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                ciphertext_root_form: MerkleRootForm::Ciphertext {
                    scheme_id,
                    codec_kind: merkle_codec,
                },
                sidecar_root_form: MerkleRootForm::Sidecar {
                    scheme_id,
                    codec_kind: merkle_codec,
                },
                ciphertext_locator_form,
                sidecar_locator_form,
                self_grant_envelope_form,
                self_grant_interval_form: IntervalIndexFormDescriptor::GenesisZero,
            });
        }
    }

    for output_slot_custody_mode in [
        OutputSlotCustodyMode::PublicMultiUse,
        OutputSlotCustodyMode::EncryptedMultiUse,
        OutputSlotCustodyMode::PublicSingleUseClaimOnce,
        OutputSlotCustodyMode::EncryptedSingleUseClaimOnce,
    ] {
        forms.insert(FirstFinderStageOutputForm::BootstrapCheckpointRecorded {
            outcome_record_version: SettlementOutcomeRecordVersion::V1,
            idempotency_scope: ExecutionIdempotencyScopeKind::StageExecution,
            output_slot_custody_mode,
        });
    }

    forms
}
