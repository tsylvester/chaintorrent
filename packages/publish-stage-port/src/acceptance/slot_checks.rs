//! Statement, release-set, geometry, Merkle commitment, content-terms, swarm-locator, payment-asset, seed, suite, delivery, intent, authority, voucher, and key-commitment slot checks for [`super`].

use protocol_products::compatibility_suite::DeploymentAuthorityPosture;
use protocol_products::delivery_statements::DeliveryPurpose;
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRootForm, PlaintextRootDisclosureMode,
};
use protocol_products::swarm_locators::{SwarmLocatorForm, SwarmLocatorKind};

use crate::declaration::{
    PublishStageDeclarationError, PublishStageInputForms, PublishStageInputSlotRole,
    PublishStageMemberDeclaration, PublishStageOutputSlotRole, PublishStagePlanParams,
};

use super::interface::PublishStageCompositionRefusal;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct EmittedSwarmLocatorForms {
    pub(super) ciphertext: SwarmLocatorForm,
    pub(super) sidecar: SwarmLocatorForm,
}

const fn project_emitted_locator_forms(
    input_locator_form: SwarmLocatorForm,
) -> EmittedSwarmLocatorForms {
    let scheme_id = input_locator_form.scheme_id();
    let codec_kind = input_locator_form.codec_kind();
    match input_locator_form.locator_kind() {
        SwarmLocatorKind::BitTorrentV1 => EmittedSwarmLocatorForms {
            ciphertext: SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                scheme_id,
                codec_kind,
            },
            sidecar: SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
                scheme_id,
                codec_kind,
            },
        },
        SwarmLocatorKind::MerkleStreamNative => EmittedSwarmLocatorForms {
            ciphertext: SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
                scheme_id,
                codec_kind,
            },
            sidecar: SwarmLocatorForm::MerkleStreamDeploymentSidecar {
                scheme_id,
                codec_kind,
            },
        },
    }
}

pub(super) fn validate_statement_geometry_commitments_and_pricing(
    declaration: &PublishStageMemberDeclaration,
    plan_params: &PublishStagePlanParams,
    input_forms: &PublishStageInputForms,
) -> Result<EmittedSwarmLocatorForms, PublishStageCompositionRefusal> {
    let expected_statement = plan_params.compatibility_statement_form();
    let actual_statement = input_forms.compatibility_statement_form();
    if actual_statement != expected_statement {
        return Err(
            PublishStageCompositionRefusal::CompatibilityStatementFormMismatch {
                expected_form: expected_statement,
                actual_form: actual_statement,
            },
        );
    }
    let release_set_form = input_forms.release_set_form();
    if !release_set_form.admits_statement_form(expected_statement) {
        return Err(
            PublishStageCompositionRefusal::ReleaseSetDisallowsStatementForm {
                release_set_form,
                statement_form: expected_statement,
            },
        );
    }
    let expected_layout = plan_params
        .key_hierarchy_form()
        .piece_group_key_form()
        .counter_layout();
    let actual_layout = input_forms.piece_geometry_form().counter_layout();
    if actual_layout != expected_layout {
        return Err(PublishStageCompositionRefusal::CounterLayoutMismatch {
            expected_layout,
            actual_layout,
        });
    }
    let expected_group_index = plan_params.key_hierarchy_form().group_index_form();
    let actual_group_index = input_forms.group_index_form();
    if actual_group_index != expected_group_index {
        return Err(PublishStageCompositionRefusal::GroupIndexFormMismatch {
            expected_form: expected_group_index,
            actual_form: actual_group_index,
        });
    }
    let plaintext_root_form = input_forms.plaintext_root_form();
    let actual_mode = match plaintext_root_form {
        MerkleRootForm::PlaintextPublic { .. } => PlaintextRootDisclosureMode::Public,
        MerkleRootForm::PlaintextKeyed { .. } => PlaintextRootDisclosureMode::Keyed,
        MerkleRootForm::PlaintextAbsent { .. } => PlaintextRootDisclosureMode::Absent,
        MerkleRootForm::Ciphertext { .. }
        | MerkleRootForm::Sidecar { .. }
        | MerkleRootForm::ClaimSet { .. } => {
            return Err(PublishStageCompositionRefusal::Declaration(
                PublishStageDeclarationError::InvalidMerkleRootSlotRole {
                    slot: PublishStageInputSlotRole::MerkleCommitments,
                    form: plaintext_root_form,
                },
            ));
        }
    };
    let expected_mode = plan_params.plaintext_disclosure_mode();
    if actual_mode != expected_mode {
        return Err(
            PublishStageCompositionRefusal::PlaintextDisclosureModeMismatch {
                expected_mode,
                actual_mode,
            },
        );
    }
    let ciphertext_root_form = input_forms.ciphertext_root_form();
    let ciphertext_scheme = match ciphertext_root_form {
        MerkleRootForm::Ciphertext { scheme_id, .. } => scheme_id,
        MerkleRootForm::PlaintextPublic { .. }
        | MerkleRootForm::PlaintextKeyed { .. }
        | MerkleRootForm::PlaintextAbsent { .. }
        | MerkleRootForm::Sidecar { .. }
        | MerkleRootForm::ClaimSet { .. } => {
            return Err(PublishStageCompositionRefusal::Declaration(
                PublishStageDeclarationError::InvalidMerkleRootSlotRole {
                    slot: PublishStageInputSlotRole::MerkleCommitments,
                    form: ciphertext_root_form,
                },
            ));
        }
    };
    let capability_choice = plan_params.credential_form().capability_choice();
    if capability_choice.uses_lattice_algebra()
        && ciphertext_scheme != CommitmentSchemeId::CtMerkle512_4kV1
    {
        return Err(
            PublishStageCompositionRefusal::DisallowedCommitmentSchemeForCapability {
                capability_choice,
                actual_scheme: ciphertext_scheme,
            },
        );
    }
    let sidecar_root_form = input_forms.sidecar_root_form();
    let sidecar_scheme = match sidecar_root_form {
        MerkleRootForm::Sidecar { scheme_id, .. } => scheme_id,
        MerkleRootForm::PlaintextPublic { .. }
        | MerkleRootForm::PlaintextKeyed { .. }
        | MerkleRootForm::PlaintextAbsent { .. }
        | MerkleRootForm::Ciphertext { .. }
        | MerkleRootForm::ClaimSet { .. } => {
            return Err(PublishStageCompositionRefusal::Declaration(
                PublishStageDeclarationError::InvalidMerkleRootSlotRole {
                    slot: PublishStageInputSlotRole::MerkleCommitments,
                    form: sidecar_root_form,
                },
            ));
        }
    };
    if sidecar_scheme != ciphertext_scheme {
        return Err(
            PublishStageCompositionRefusal::CommitmentSchemeSlotMismatch {
                slot: PublishStageInputSlotRole::MerkleCommitments,
                expected_scheme: ciphertext_scheme,
                actual_scheme: sidecar_scheme,
            },
        );
    }
    match plaintext_root_form {
        MerkleRootForm::PlaintextKeyed { scheme_id, .. } if scheme_id != ciphertext_scheme => {
            return Err(
                PublishStageCompositionRefusal::CommitmentSchemeSlotMismatch {
                    slot: PublishStageInputSlotRole::MerkleCommitments,
                    expected_scheme: ciphertext_scheme,
                    actual_scheme: scheme_id,
                },
            );
        }
        MerkleRootForm::PlaintextPublic { .. }
        | MerkleRootForm::PlaintextKeyed { .. }
        | MerkleRootForm::PlaintextAbsent { .. }
        | MerkleRootForm::Ciphertext { .. }
        | MerkleRootForm::Sidecar { .. }
        | MerkleRootForm::ClaimSet { .. } => {}
    }
    let input_locator_form = input_forms.swarm_locator_form();
    let locator_scheme = input_locator_form.scheme_id();
    if locator_scheme != ciphertext_scheme {
        return Err(
            PublishStageCompositionRefusal::CommitmentSchemeSlotMismatch {
                slot: PublishStageInputSlotRole::SignedIntentAndLocators,
                expected_scheme: ciphertext_scheme,
                actual_scheme: locator_scheme,
            },
        );
    }
    let expected_terms = plan_params.content_terms_form();
    let actual_terms = input_forms.content_terms_form();
    if actual_terms != expected_terms {
        return Err(PublishStageCompositionRefusal::ContentTermsFormMismatch {
            expected_form: expected_terms,
            actual_form: actual_terms,
        });
    }
    if !declaration
        .accepted_swarm_locator_forms()
        .contains(&input_locator_form)
    {
        return Err(
            PublishStageCompositionRefusal::SwarmLocatorFormNotAccepted {
                slot: PublishStageInputSlotRole::SignedIntentAndLocators,
                form: input_locator_form,
            },
        );
    }
    let emitted = project_emitted_locator_forms(input_locator_form);
    if !declaration
        .accepted_swarm_locator_forms()
        .contains(&emitted.ciphertext)
    {
        return Err(
            PublishStageCompositionRefusal::EmittedSwarmLocatorFormNotAccepted {
                slot: PublishStageOutputSlotRole::CiphertextLocator,
                form: emitted.ciphertext,
            },
        );
    }
    if !declaration
        .accepted_swarm_locator_forms()
        .contains(&emitted.sidecar)
    {
        return Err(
            PublishStageCompositionRefusal::EmittedSwarmLocatorFormNotAccepted {
                slot: PublishStageOutputSlotRole::SidecarLocator,
                form: emitted.sidecar,
            },
        );
    }
    let pricing_tier = plan_params.catalog_pricing_tier();
    match (pricing_tier.is_priced(), input_forms.payment_asset_form()) {
        (false, Some(actual_form)) => {
            return Err(
                PublishStageCompositionRefusal::UnexpectedPaymentAssetForZeroPriceTier {
                    pricing_tier,
                    actual_form,
                },
            );
        }
        (true, None) => {
            return Err(
                PublishStageCompositionRefusal::MissingPaymentAssetForPricedTier { pricing_tier },
            );
        }
        (true, Some(actual_form)) if actual_form.asset_kind().is_none() => {
            return Err(
                PublishStageCompositionRefusal::NonCaip19PaymentAssetRefused {
                    pricing_tier,
                    actual_form,
                },
            );
        }
        (false, None) | (true, Some(_)) => {}
    }
    Ok(emitted)
}

pub(super) fn validate_suite_authority_and_key_commitments(
    declaration: &PublishStageMemberDeclaration,
    plan_params: &PublishStagePlanParams,
    input_forms: &PublishStageInputForms,
) -> Result<(), PublishStageCompositionRefusal> {
    let expected_seed = plan_params.key_hierarchy_form().publisher_seed_form();
    let actual_seed = input_forms.publisher_seed_form();
    if actual_seed != expected_seed {
        return Err(PublishStageCompositionRefusal::PublisherSeedFormMismatch {
            expected_form: expected_seed,
            actual_form: actual_seed,
        });
    }
    let expected_credential = plan_params.credential_form();
    let actual_credential = input_forms.parameter_set_form().credential_form();
    if actual_credential != expected_credential {
        return Err(PublishStageCompositionRefusal::CredentialFormMismatch {
            expected_form: expected_credential,
            actual_form: actual_credential,
        });
    }
    let expected_suite = plan_params.key_hierarchy_form().sidecar_wrap_suite();
    let actual_suite = input_forms.sidecar_entry_form().wrap_suite();
    if actual_suite != expected_suite {
        return Err(PublishStageCompositionRefusal::SidecarWrapSuiteMismatch {
            expected_suite,
            actual_suite,
        });
    }
    let delivery_statement_form = input_forms.delivery_statement_form();
    if !delivery_statement_form.admits_purpose(DeliveryPurpose::Mint) {
        return Err(
            PublishStageCompositionRefusal::DeliveryStatementDisallowsMintIssuance {
                delivery_statement_form,
            },
        );
    }
    let expected_intent = plan_params.expected_signed_intent_form();
    let actual_intent = input_forms.signed_intent_form();
    if actual_intent != expected_intent {
        return Err(PublishStageCompositionRefusal::SignedIntentFormMismatch {
            expected_form: expected_intent,
            actual_form: actual_intent,
        });
    }
    if !declaration
        .accepted_signed_intent_forms()
        .contains(&actual_intent)
    {
        return Err(
            PublishStageCompositionRefusal::SignedIntentFormNotAccepted {
                form: actual_intent,
            },
        );
    }
    let operation = plan_params.operation();
    match plan_params.catalog_pricing_tier().authority_posture() {
        DeploymentAuthorityPosture::ExplicitPublisher => {
            let Some(proof_class) = input_forms.authority_proof_class() else {
                return Err(
                    PublishStageCompositionRefusal::MissingPublisherAuthorityProofClass {
                        operation,
                    },
                );
            };
            if !declaration.accepted_proof_classes().contains(&proof_class) {
                return Err(
                    PublishStageCompositionRefusal::AuthorityProofClassNotAccepted { proof_class },
                );
            }
            if let Some(actual_voucher) = input_forms.claim_voucher_form() {
                let expected_voucher = plan_params.expected_claim_voucher_form();
                if actual_voucher != expected_voucher {
                    return Err(PublishStageCompositionRefusal::ClaimVoucherFormMismatch {
                        expected_form: expected_voucher,
                        actual_form: actual_voucher,
                    });
                }
                if !declaration
                    .accepted_claim_voucher_forms()
                    .contains(&actual_voucher)
                {
                    return Err(
                        PublishStageCompositionRefusal::ClaimVoucherFormNotAccepted {
                            form: actual_voucher,
                        },
                    );
                }
            }
        }
        DeploymentAuthorityPosture::FirstFinderEscrow => {
            if let Some(proof_class) = input_forms.authority_proof_class() {
                return Err(
                    PublishStageCompositionRefusal::UnexpectedPublisherAuthorityProofForEscrow {
                        operation,
                        proof_class,
                    },
                );
            }
            if let Some(voucher_form) = input_forms.claim_voucher_form() {
                return Err(
                    PublishStageCompositionRefusal::UnexpectedClaimVoucherForEscrow {
                        operation,
                        voucher_form,
                    },
                );
            }
        }
    }
    match input_forms.pq_key_commitment_form() {
        PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor => {}
        actual_form @ PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87 => {
            return Err(
                PublishStageCompositionRefusal::NonInitialPqKeyCommitmentForm { actual_form },
            );
        }
    }
    let chain_namespace = plan_params.chain_namespace();
    match (chain_namespace, input_forms.handshake_key_commitment_form()) {
        (
            Caip2ChainNamespace::Eip155,
            HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake
            | HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
        )
        | (
            Caip2ChainNamespace::ChainPq,
            HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
        ) => {}
        (chain_ns, actual_form @ HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner)
        | (
            chain_ns @ Caip2ChainNamespace::ChainPq,
            actual_form @ HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
        ) => {
            return Err(
                PublishStageCompositionRefusal::HandshakeKeyCommitmentDisallowedForChain {
                    chain_namespace: chain_ns,
                    actual_form,
                },
            );
        }
    }
    Ok(())
}
