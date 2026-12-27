//! Production default compatibility-statement, geometry, locator, and hash-card builders for [`super::consumption_payloads`].

use protocol_products::compatibility_suite::{
    CompatibilityStatementCommonContext, CompatibilityStatementConstructorParams,
    CompatibilityStatementFormDescriptor, CompatibilityStatementProduct,
    CompatibilityStatementView, DeploymentAuthorityPosture, DeploymentHashCardConstructorParams,
    DeploymentHashCardFormDescriptor, DeploymentHashCardProduct, DeploymentHashCardView,
    HashCardAdvisoryBacklinkView, HashCardSidecarBindingView, HashCardUpstreamAttestationView,
    PayloadCipherIv, PayloadCipherIvConstructorParams, PurePostQuantumCompatibilityStatementView,
    SuiteCanonicalCodecIdentifier, SuiteChainFormsIdentifier, SuiteEnvelopeConstructionIdentifier,
    SuiteKdfIdentifier, SuiteKemConstructionIdentifier, SuitePayloadCipherIdentifier,
    SuiteProofConstructionIdentifier,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope,
};
use protocol_products::delivery_statements::{DeliveryStatementVersion, VerifierForm};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, ContentTermsFormDescriptor,
    ContentTermsPolicyIdentifier, ContentTermsProduct, ContentTermsProductConstructorParams,
    ContentTermsView, DeploymentId, ParameterSetDigest, PrincipalId, PrincipalIdConstructorParams,
    PrincipalIdFormDescriptor, PrincipalIdView, ProtocolBytes64PrincipalView,
    SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;
use protocol_products::key_commitment::{
    InitialPqKeyCommitmentView, PqKeyCommitment, PqKeyCommitmentConstructorParams,
    PqKeyCommitmentFormDescriptor, PqKeyCommitmentView, SignatureSchemeId,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, CtMerkle512Root, PlaintextRootCommitment,
    PlaintextRootCommitmentConstructorParams, PlaintextRootDisclosureMode,
};
use protocol_products::piece_geometry::{
    AddressableExtent, AddressableExtentConstructorParams, CounterLayout,
    EncodePieceGeometryParams, ExtentWireWidth, PieceGeometry, PieceGeometryConstructorParams,
    PieceGeometryForm, PieceGeometryProduct, PieceGeometryView, PieceGroupSize,
    PieceGroupSizeConstructorParams, PieceSize, PieceSizeConstructorParams,
};
use protocol_products::swarm_locators::{
    BTIH_V1_BYTE_LENGTH, BitTorrentV1LocatorView, SwarmCodecKind, SwarmLocatorForm,
    SwarmLocatorPayloadView, SwarmLocatorProduct, SwarmLocatorProductConstructorParams,
    SwarmLocatorTargetView, SwarmLocatorView,
};
use resolution_stage_port::declaration::{
    ResolutionOperatingMode, ResolutionStageDeclarationError,
};

use crate::error::HedgedResolutionError;

use super::remote_payloads::format_magnet_uri;

fn build_err() -> HedgedResolutionError {
    HedgedResolutionError::StageDeclaration(Box::new(
        ResolutionStageDeclarationError::OperatingModePolicyPresenceMismatch {
            operating_mode: ResolutionOperatingMode::DefaultHedged,
        },
    ))
}

pub(super) fn build_default_statement(
    suite_id: CompatibilitySuiteId,
) -> Result<CompatibilityStatementProduct, HedgedResolutionError> {
    CompatibilityStatementProduct::try_new(CompatibilityStatementConstructorParams {
        form_descriptor: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
        view: CompatibilityStatementView::PurePostQuantumLattice(
            PurePostQuantumCompatibilityStatementView {
                common: CompatibilityStatementCommonContext {
                    suite_id,
                    kem_construction: SuiteKemConstructionIdentifier::C12Mp,
                    credential_form: CredentialForm::C12MpCat5Asset,
                    identity_scope: IdentityScope::Asset,
                    capability_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
                    envelope_construction: SuiteEnvelopeConstructionIdentifier::MlweEnvelope,
                    envelope_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
                    proof_construction: SuiteProofConstructionIdentifier::Lnp22Ve,
                    statement_version: DeliveryStatementVersion::UnchainedLnp22,
                    verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
                    payload_cipher: SuitePayloadCipherIdentifier::Aes256Ctr,
                    kdf: SuiteKdfIdentifier::Kmac256,
                    commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                    canonical_codec: SuiteCanonicalCodecIdentifier::EvmAbi,
                    chain_forms: SuiteChainFormsIdentifier::ChainPq,
                },
            },
        ),
    })
    .map_err(|_| build_err())
}

pub(super) fn build_default_geometry() -> Result<PieceGeometryProduct, HedgedResolutionError> {
    let piece_size = PieceSize::try_new(PieceSizeConstructorParams { bytes: 16_384_u32 })
        .map_err(|_| build_err())?;
    let piece_group_size =
        PieceGroupSize::try_new(PieceGroupSizeConstructorParams { bytes: 16_384_u32 })
            .map_err(|_| build_err())?;
    let addressable_extent = AddressableExtent::try_new(AddressableExtentConstructorParams {
        counter_layout: CounterLayout::NinetySixIvThirtyTwo,
        total_bytes: 16_384_u128,
    })
    .map_err(|_| build_err())?;
    let geometry = PieceGeometry::try_new(PieceGeometryConstructorParams {
        piece_size,
        piece_group_size,
        addressable_extent,
    })
    .map_err(|_| build_err())?;
    PieceGeometryProduct::encode(EncodePieceGeometryParams {
        form: PieceGeometryForm::EvmAbi {
            counter_layout: CounterLayout::NinetySixIvThirtyTwo,
            extent_width: ExtentWireWidth::SixtyFour,
        },
        view: PieceGeometryView { geometry },
    })
    .map_err(|_| build_err())
}

pub(super) fn build_deployment_locator(
    root: CtMerkle512Root,
    deployment_id: DeploymentId,
    parameter_set_digest: Option<ParameterSetDigest>,
) -> Result<SwarmLocatorProduct, HedgedResolutionError> {
    let mut btih = [0_u8; BTIH_V1_BYTE_LENGTH];
    btih.copy_from_slice(&root.to_bytes()[..BTIH_V1_BYTE_LENGTH]);
    let (form, target) = match parameter_set_digest {
        None => (
            SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::EvmAbi,
            },
            SwarmLocatorTargetView::DeploymentCiphertext {
                deployment_id,
                object_root: root.into_merkle_root(),
            },
        ),
        Some(digest) => (
            SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::EvmAbi,
            },
            SwarmLocatorTargetView::DeploymentSidecar {
                deployment_id,
                parameter_set_digest: digest,
                object_root: root.into_merkle_root(),
            },
        ),
    };
    SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
        form,
        view: SwarmLocatorView {
            target,
            addressing: SwarmLocatorPayloadView::BitTorrentV1(BitTorrentV1LocatorView {
                btih,
                magnet_uri: format_magnet_uri(btih),
            }),
        },
    })
    .map_err(|_| build_err())
}

pub(super) fn build_default_hash_card(
    target_root: CtMerkle512Root,
    deployment_id: DeploymentId,
    parameter_set_digest: ParameterSetDigest,
    compatibility_statement: CompatibilityStatementProduct,
    piece_geometry: PieceGeometryProduct,
    ciphertext_locator: SwarmLocatorProduct,
    sidecar_locator: SwarmLocatorProduct,
) -> Result<DeploymentHashCardProduct, HedgedResolutionError> {
    let iv = PayloadCipherIv::try_new(PayloadCipherIvConstructorParams {
        counter_layout: CounterLayout::NinetySixIvThirtyTwo,
        bytes: &[0x1a_u8; 12],
    })
    .map_err(|_| build_err())?;
    let plaintext_commitment =
        PlaintextRootCommitment::try_new(PlaintextRootCommitmentConstructorParams {
            disclosure_mode: PlaintextRootDisclosureMode::Public,
            deployment_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            root_bytes: target_root.to_bytes(),
        })
        .map_err(|_| build_err())?;
    let principal = PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
        view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
            bytes: [0x2c_u8; BYTES64_IDENTIFIER_BYTES],
        }),
    })
    .map_err(|_| build_err())?;
    let pq_anchor = PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
        form_descriptor: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        view: PqKeyCommitmentView::InitialAnchor(InitialPqKeyCommitmentView {
            scheme_id: SignatureSchemeId::MlDsa87,
            commitment: [0x2d_u8; BYTES64_IDENTIFIER_BYTES],
        }),
    })
    .map_err(|_| build_err())?;
    let content_terms = ContentTermsProduct::try_new(ContentTermsProductConstructorParams {
        form_descriptor: ContentTermsFormDescriptor::RightsHolder,
        view: ContentTermsView {
            policy: ContentTermsPolicyIdentifier::RightsHolder,
            spdx_or_license_id: "MIT".to_owned(),
            terms_digest: [0x2e_u8; BYTES64_IDENTIFIER_BYTES],
            terms_text: "Rights-holder distribution terms v1.".to_owned(),
            obligates_entitlement_for_use: true,
            obligates_license_per_distributed_copy: true,
        },
    })
    .map_err(|_| build_err())?;
    DeploymentHashCardProduct::try_new(DeploymentHashCardConstructorParams {
        form_descriptor: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
        view: DeploymentHashCardView {
            hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
            authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
            deployment_id,
            compatibility_statement,
            counter_layout: CounterLayout::NinetySixIvThirtyTwo,
            initialization_vector: iv,
            piece_geometry,
            deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            ciphertext_root: target_root.into_merkle_root(),
            plaintext_commitment,
            tau_soft_seconds: 30_u32,
            tau_wallet_seconds: 60_u32,
            is_priced: false,
            min_settlement_tier: SettlementTierIdentifier::Soft,
            registry_contract: principal.clone(),
            entitlement_contract: principal.clone(),
            authority_principal: principal,
            authority_pq_key_commitment: pq_anchor,
            content_terms,
            upstream_attestation: HashCardUpstreamAttestationView::RecordedAbsence,
            advisory_backlink: HashCardAdvisoryBacklinkView::Unanchored,
            ciphertext_locators: vec![ciphertext_locator],
            live_sidecars: vec![HashCardSidecarBindingView {
                parameter_set_digest,
                sidecar_root: target_root.into_merkle_root(),
                sidecar_locators: vec![sidecar_locator],
            }],
        },
    })
    .map_err(|_| build_err())
}
