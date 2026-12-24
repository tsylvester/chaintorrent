//! Deterministic `46`-family `test-support` fixture helpers for [`super`].

#![allow(clippy::expect_used)]

use artifact_verifier_port::declaration::{
    ArtifactVerifierDeclarationConstructorParamsOverrides, build_artifact_verifier_declaration,
};
use at_rest_cipher_port::declaration::{
    AtRestCipherDeclarationConstructorParamsOverrides, build_at_rest_cipher_declaration,
};
use cas_port::declaration::{
    CasMemberDeclarationConstructorParamsOverrides, build_cas_member_declaration,
};
use chain_forms_port::declaration::{
    ChainFormsDeclarationOverrides, build_chain_forms_declaration,
};
use chain_port::declaration::{ChainMemberDeclarationOverrides, build_chain_member_declaration};
use chain_port::ledger_views::{
    ChainIdentifier, SettlementReferenceOverrides, build_settlement_reference,
};
use chain_port::port::{
    ReadServiceDeclarationOutputOverrides, build_read_service_declaration_output,
};
use cipher_port::declaration::{
    CipherMemberDeclarationConstructorParamsOverrides, build_cipher_member_declaration,
};
use claim_stage_port::declaration::{
    ClaimStageMemberDeclarationOverrides, build_claim_stage_member_declaration,
};
use claim_verifier_port::declaration::{
    ClaimVerifierMemberDeclarationConstructorParamsOverrides,
    build_claim_verifier_member_declaration,
};
use clock_port::declaration::{ClockDeclarationOverrides, build_clock_declaration};
use consumption_stage_port::declaration::{
    ConsumptionStageMemberDeclarationConstructorParamsOverrides,
    build_consumption_stage_member_declaration,
};
use credential_store_port::declaration::{
    CredentialStoreDeclarationConstructorParamsOverrides, build_credential_store_declaration,
};
use custody_port::declaration::{
    CustodyMemberDeclarationOverrides, build_custody_member_declaration,
};
use delivery_stage_port::declaration::{
    DeliveryStageMemberDeclarationOverrides, build_delivery_stage_member_declaration,
};
use discovery_port::declaration::{DiscoveryDeclarationOverrides, build_discovery_declaration};
use entropy_port::declaration::{
    EntropyDeclarationConstructorParamsOverrides, build_entropy_declaration,
};
use envelope_port::declaration::{
    EnvelopeMemberDeclarationConstructorParamsOverrides, build_envelope_member_declaration,
};
use filesystem_port::declaration::{FilesystemDeclarationOverrides, build_filesystem_declaration};
use firewall_port::declaration::{
    FirewallMemberDeclarationConstructorParamsOverrides, build_firewall_member_declaration,
};
use first_finder_stage_port::declaration::{
    FirstFinderStageMemberDeclarationOverrides, build_first_finder_stage_member_declaration,
};
use hashing_port::declaration::{
    HashingMemberDeclarationConstructorParamsOverrides, build_hashing_member_declaration,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreDeclarationOverrides, build_idempotency_store_declaration,
};
use identity_port::declaration::{
    IdentityMemberDeclarationConstructorParamsOverrides, build_identity_member_declaration,
};
use identity_stage_port::declaration::{
    IdentityStageMemberDeclarationConstructorParamsOverrides,
    build_identity_stage_member_declaration,
};
use ingest_port::declaration::{
    IngestMemberDeclarationConstructorParamsOverrides, build_ingest_member_declaration,
};
use install_stage_port::declaration::{
    InstallStageMemberDeclarationOverrides, build_install_stage_member_declaration,
};
use ipc_port::declaration::{
    IpcMemberDeclarationConstructorParamsOverrides, build_ipc_member_declaration,
};
use kdf_port::declaration::{
    KdfMemberDeclarationConstructorParamsOverrides, build_kdf_member_declaration,
};
use kem_port::declaration::{
    KemMemberDeclarationConstructorParamsOverrides, build_kem_member_declaration,
};
use lifecycle_port::declaration::{
    LifecycleMemberDeclarationParamsOverrides, build_lifecycle_member_declaration,
};
use operator_escalation_port::declaration::{
    OperatorEscalationMemberDeclarationParamsOverrides,
    build_operator_escalation_member_declaration,
};
use package_host_port::declaration::{
    PackageHostMemberDeclarationConstructorParamsOverrides, build_package_host_member_declaration,
};
use pairing_stage_port::declaration::{
    PairingStageDeclarationConstructorParamsOverrides, build_pairing_stage_declaration,
};
use payment_port::declaration::{
    PaymentMemberDeclarationOverrides, build_payment_member_declaration,
};
use platform_paths_port::declaration::{
    PathSyntaxKind, PlatformPathsIdentifier,
    PlatformPathsMemberDeclarationConstructorParamsOverrides,
    build_platform_paths_member_declaration,
};
use proof_port::declaration::{
    DeliveryProofMemberDeclarationOverrides, build_delivery_proof_member_declaration,
};
use publish_stage_port::declaration::{
    PublishStageMemberDeclarationOverrides, build_publish_stage_member_declaration,
};
use publisher_proof_port::declaration::{
    PublisherProofMemberDeclarationConstructorParamsOverrides,
    build_publisher_proof_member_declaration,
};
use redirect_port::declaration::{
    RedirectMemberDeclarationParamsOverrides, build_redirect_member_declaration,
};
use resolution_stage_port::declaration::{
    ResolutionStageMemberDeclarationConstructorParamsOverrides,
    build_resolution_stage_member_declaration,
};
use seed_host_port::declaration::{SeedHostDeclarationOverrides, build_seed_host_declaration};
use sidecar_stage_port::declaration::{
    SidecarStageMemberDeclarationOverrides, build_sidecar_stage_member_declaration,
};
use signature_port::declaration::{
    SignatureMemberDeclarationParamsOverrides, build_signature_member_declaration,
};
use storage_port::declaration::{
    StorageDeclarationConstructorParamsOverrides, build_storage_declaration,
};
use submission_port::declaration::{
    SubmissionMemberDeclarationConstructorParamsOverrides, build_submission_member_declaration,
};
use transport_port::declaration::{TransportDeclarationOverrides, build_transport_declaration};
use wallet_port::declaration::{
    WalletMemberDeclarationConstructorParamsOverrides, build_wallet_member_declaration,
};

use crate::plan_intake::AdmittedMemberSelection;

use super::interface_envelope::{
    CollectedChainServiceDeclaration, CollectedChainServiceDeclarationConstructorParams,
};
use super::interface_static::StaticMemberDeclaration;

/// Builds a valid deterministic [`StaticMemberDeclaration`] matching any static [`AdmittedMemberSelection`], returning `None` for [`AdmittedMemberSelection::Chain`].
#[must_use]
pub fn build_static_member_declaration_for_selection(
    selection: AdmittedMemberSelection,
) -> Option<StaticMemberDeclaration> {
    let decl = match selection {
        AdmittedMemberSelection::Chain(_) => return None,
        AdmittedMemberSelection::ArtifactVerifier(id) => StaticMemberDeclaration::ArtifactVerifier(
            Box::new(build_artifact_verifier_declaration(
                ArtifactVerifierDeclarationConstructorParamsOverrides {
                    identifier: Some(id),
                    ..ArtifactVerifierDeclarationConstructorParamsOverrides::default()
                },
            )),
        ),
        AdmittedMemberSelection::AtRestCipher(id) => {
            StaticMemberDeclaration::AtRestCipher(Box::new(build_at_rest_cipher_declaration(
                AtRestCipherDeclarationConstructorParamsOverrides {
                    member_identifier: Some(id),
                    ..AtRestCipherDeclarationConstructorParamsOverrides::default()
                },
            )))
        }
        AdmittedMemberSelection::Cas(id) => StaticMemberDeclaration::Cas(Box::new(
            build_cas_member_declaration(CasMemberDeclarationConstructorParamsOverrides {
                identifier: Some(id),
                ..CasMemberDeclarationConstructorParamsOverrides::default()
            }),
        )),
        AdmittedMemberSelection::ChainForms(id) => StaticMemberDeclaration::ChainForms(Box::new(
            build_chain_forms_declaration(ChainFormsDeclarationOverrides {
                identifier: Some(id),
                ..ChainFormsDeclarationOverrides::default()
            }),
        )),
        AdmittedMemberSelection::Cipher(id) => StaticMemberDeclaration::Cipher(Box::new(
            build_cipher_member_declaration(CipherMemberDeclarationConstructorParamsOverrides {
                identifier: Some(id),
                ..CipherMemberDeclarationConstructorParamsOverrides::default()
            }),
        )),
        AdmittedMemberSelection::ClaimStage(id) => StaticMemberDeclaration::ClaimStage(Box::new(
            build_claim_stage_member_declaration(ClaimStageMemberDeclarationOverrides {
                member_id: Some(id),
                ..ClaimStageMemberDeclarationOverrides::default()
            }),
        )),
        AdmittedMemberSelection::ClaimVerifier(id) => StaticMemberDeclaration::ClaimVerifier(
            Box::new(build_claim_verifier_member_declaration(
                ClaimVerifierMemberDeclarationConstructorParamsOverrides {
                    member_id: Some(id),
                    ..ClaimVerifierMemberDeclarationConstructorParamsOverrides::default()
                },
            )),
        ),
        AdmittedMemberSelection::Clock(id) => StaticMemberDeclaration::Clock(Box::new(
            build_clock_declaration(ClockDeclarationOverrides {
                identifier: Some(id),
                ..ClockDeclarationOverrides::default()
            }),
        )),
        AdmittedMemberSelection::ConsumptionStage(id) => StaticMemberDeclaration::ConsumptionStage(
            Box::new(build_consumption_stage_member_declaration(
                ConsumptionStageMemberDeclarationConstructorParamsOverrides {
                    identifier: Some(id),
                    ..ConsumptionStageMemberDeclarationConstructorParamsOverrides::default()
                },
            )),
        ),
        AdmittedMemberSelection::CredentialStore(id) => {
            StaticMemberDeclaration::CredentialStore(Box::new(build_credential_store_declaration(
                CredentialStoreDeclarationConstructorParamsOverrides {
                    identifier: Some(id),
                    ..CredentialStoreDeclarationConstructorParamsOverrides::default()
                },
            )))
        }
        AdmittedMemberSelection::Custody(id) => StaticMemberDeclaration::Custody(Box::new(
            build_custody_member_declaration(CustodyMemberDeclarationOverrides {
                identifier: Some(id),
                ..CustodyMemberDeclarationOverrides::default()
            }),
        )),
        AdmittedMemberSelection::DeliveryStage(id) => {
            StaticMemberDeclaration::DeliveryStage(Box::new(
                build_delivery_stage_member_declaration(DeliveryStageMemberDeclarationOverrides {
                    member_id: Some(id),
                    ..DeliveryStageMemberDeclarationOverrides::default()
                }),
            ))
        }
        AdmittedMemberSelection::Discovery(id) => StaticMemberDeclaration::Discovery(Box::new(
            build_discovery_declaration(DiscoveryDeclarationOverrides {
                identifier: Some(id),
                ..DiscoveryDeclarationOverrides::default()
            }),
        )),
        AdmittedMemberSelection::Entropy(id) => StaticMemberDeclaration::Entropy(Box::new(
            build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides {
                identifier: Some(id),
                ..EntropyDeclarationConstructorParamsOverrides::default()
            }),
        )),
        AdmittedMemberSelection::Envelope(id) => {
            StaticMemberDeclaration::Envelope(Box::new(build_envelope_member_declaration(
                EnvelopeMemberDeclarationConstructorParamsOverrides {
                    identifier: Some(id),
                    ..EnvelopeMemberDeclarationConstructorParamsOverrides::default()
                },
            )))
        }
        AdmittedMemberSelection::Filesystem(id) => StaticMemberDeclaration::Filesystem(Box::new(
            build_filesystem_declaration(FilesystemDeclarationOverrides {
                identifier: Some(id),
                ..FilesystemDeclarationOverrides::default()
            }),
        )),
        AdmittedMemberSelection::Firewall(id) => {
            StaticMemberDeclaration::Firewall(Box::new(build_firewall_member_declaration(
                FirewallMemberDeclarationConstructorParamsOverrides {
                    identifier: Some(id),
                    ..FirewallMemberDeclarationConstructorParamsOverrides::default()
                },
            )))
        }
        AdmittedMemberSelection::FirstFinderStage(id) => StaticMemberDeclaration::FirstFinderStage(
            Box::new(build_first_finder_stage_member_declaration(
                FirstFinderStageMemberDeclarationOverrides {
                    member: Some(id),
                    ..FirstFinderStageMemberDeclarationOverrides::default()
                },
            )),
        ),
        AdmittedMemberSelection::Hashing(id) => StaticMemberDeclaration::Hashing(Box::new(
            build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
                identifier: Some(id),
                ..HashingMemberDeclarationConstructorParamsOverrides::default()
            }),
        )),
        AdmittedMemberSelection::IdempotencyStore(id) => {
            StaticMemberDeclaration::IdempotencyStore(Box::new(
                build_idempotency_store_declaration(IdempotencyStoreDeclarationOverrides {
                    identifier: Some(id),
                    ..IdempotencyStoreDeclarationOverrides::default()
                }),
            ))
        }
        AdmittedMemberSelection::Identity(id) => {
            StaticMemberDeclaration::Identity(Box::new(build_identity_member_declaration(
                IdentityMemberDeclarationConstructorParamsOverrides {
                    identifier: Some(id),
                    ..IdentityMemberDeclarationConstructorParamsOverrides::default()
                },
            )))
        }
        AdmittedMemberSelection::IdentityStage(id) => StaticMemberDeclaration::IdentityStage(
            Box::new(build_identity_stage_member_declaration(
                IdentityStageMemberDeclarationConstructorParamsOverrides {
                    identifier: Some(id),
                    ..IdentityStageMemberDeclarationConstructorParamsOverrides::default()
                },
            )),
        ),
        AdmittedMemberSelection::Ingest(id) => StaticMemberDeclaration::Ingest(Box::new(
            build_ingest_member_declaration(IngestMemberDeclarationConstructorParamsOverrides {
                identifier: Some(id),
                ..IngestMemberDeclarationConstructorParamsOverrides::default()
            }),
        )),
        AdmittedMemberSelection::InstallStage(id) => {
            StaticMemberDeclaration::InstallStage(Box::new(build_install_stage_member_declaration(
                InstallStageMemberDeclarationOverrides {
                    member_id: Some(id),
                    ..InstallStageMemberDeclarationOverrides::default()
                },
            )))
        }
        AdmittedMemberSelection::Ipc(id) => StaticMemberDeclaration::Ipc(Box::new(
            build_ipc_member_declaration(IpcMemberDeclarationConstructorParamsOverrides {
                member_id: Some(id),
                ..IpcMemberDeclarationConstructorParamsOverrides::default()
            }),
        )),
        AdmittedMemberSelection::Kdf(id) => StaticMemberDeclaration::Kdf(Box::new(
            build_kdf_member_declaration(KdfMemberDeclarationConstructorParamsOverrides {
                member: Some(id),
                ..KdfMemberDeclarationConstructorParamsOverrides::default()
            }),
        )),
        AdmittedMemberSelection::Kem(id) => StaticMemberDeclaration::Kem(Box::new(
            build_kem_member_declaration(KemMemberDeclarationConstructorParamsOverrides {
                identifier: Some(id),
                ..KemMemberDeclarationConstructorParamsOverrides::default()
            }),
        )),
        AdmittedMemberSelection::Lifecycle(id) => StaticMemberDeclaration::Lifecycle(Box::new(
            build_lifecycle_member_declaration(LifecycleMemberDeclarationParamsOverrides {
                identifier: Some(id),
                ..LifecycleMemberDeclarationParamsOverrides::default()
            }),
        )),
        AdmittedMemberSelection::OperatorEscalation(id) => {
            StaticMemberDeclaration::OperatorEscalation(Box::new(
                build_operator_escalation_member_declaration(
                    OperatorEscalationMemberDeclarationParamsOverrides {
                        identifier: Some(id),
                        ..OperatorEscalationMemberDeclarationParamsOverrides::default()
                    },
                ),
            ))
        }
        AdmittedMemberSelection::PackageHost(id) => {
            StaticMemberDeclaration::PackageHost(Box::new(build_package_host_member_declaration(
                PackageHostMemberDeclarationConstructorParamsOverrides {
                    identifier: Some(id),
                    ..PackageHostMemberDeclarationConstructorParamsOverrides::default()
                },
            )))
        }
        AdmittedMemberSelection::PairingStage(id) => {
            StaticMemberDeclaration::PairingStage(Box::new(build_pairing_stage_declaration(
                PairingStageDeclarationConstructorParamsOverrides {
                    identifier: Some(id),
                    ..PairingStageDeclarationConstructorParamsOverrides::default()
                },
            )))
        }
        AdmittedMemberSelection::Payment(id) => StaticMemberDeclaration::Payment(Box::new(
            build_payment_member_declaration(PaymentMemberDeclarationOverrides {
                member_id: Some(id),
                ..PaymentMemberDeclarationOverrides::default()
            }),
        )),
        AdmittedMemberSelection::PlatformPaths(id) => {
            let path_syntax = match id {
                PlatformPathsIdentifier::Linux | PlatformPathsIdentifier::Macos => {
                    PathSyntaxKind::PosixAbsolute
                }
                PlatformPathsIdentifier::Windows => PathSyntaxKind::WindowsAbsolute,
            };
            StaticMemberDeclaration::PlatformPaths(Box::new(
                build_platform_paths_member_declaration(
                    PlatformPathsMemberDeclarationConstructorParamsOverrides {
                        member: Some(id),
                        path_syntax: Some(path_syntax),
                        ..PlatformPathsMemberDeclarationConstructorParamsOverrides::default()
                    },
                ),
            ))
        }
        AdmittedMemberSelection::Proof(id) => StaticMemberDeclaration::Proof(Box::new(
            build_delivery_proof_member_declaration(DeliveryProofMemberDeclarationOverrides {
                identifier: Some(id),
                ..DeliveryProofMemberDeclarationOverrides::default()
            }),
        )),
        AdmittedMemberSelection::PublishStage(id) => {
            StaticMemberDeclaration::PublishStage(Box::new(build_publish_stage_member_declaration(
                PublishStageMemberDeclarationOverrides {
                    member_id: Some(id),
                    ..PublishStageMemberDeclarationOverrides::default()
                },
            )))
        }
        AdmittedMemberSelection::PublisherProof(id) => StaticMemberDeclaration::PublisherProof(
            Box::new(build_publisher_proof_member_declaration(
                PublisherProofMemberDeclarationConstructorParamsOverrides {
                    identifier: Some(id),
                    ..PublisherProofMemberDeclarationConstructorParamsOverrides::default()
                },
            )),
        ),
        AdmittedMemberSelection::Redirect(id) => StaticMemberDeclaration::Redirect(Box::new(
            build_redirect_member_declaration(RedirectMemberDeclarationParamsOverrides {
                identifier: Some(id),
                ..RedirectMemberDeclarationParamsOverrides::default()
            }),
        )),
        AdmittedMemberSelection::ResolutionStage(id) => StaticMemberDeclaration::ResolutionStage(
            Box::new(build_resolution_stage_member_declaration(
                ResolutionStageMemberDeclarationConstructorParamsOverrides {
                    member_id: Some(id),
                    ..ResolutionStageMemberDeclarationConstructorParamsOverrides::default()
                },
            )),
        ),
        AdmittedMemberSelection::SeedHost(id) => StaticMemberDeclaration::SeedHost(Box::new(
            build_seed_host_declaration(SeedHostDeclarationOverrides {
                member_id: Some(id),
                ..SeedHostDeclarationOverrides::default()
            }),
        )),
        AdmittedMemberSelection::SidecarStage(id) => {
            StaticMemberDeclaration::SidecarStage(Box::new(build_sidecar_stage_member_declaration(
                SidecarStageMemberDeclarationOverrides {
                    identifier: Some(id),
                    ..SidecarStageMemberDeclarationOverrides::default()
                },
            )))
        }
        AdmittedMemberSelection::Signature(id) => StaticMemberDeclaration::Signature(Box::new(
            build_signature_member_declaration(SignatureMemberDeclarationParamsOverrides {
                member_identifier: Some(id),
                ..SignatureMemberDeclarationParamsOverrides::default()
            }),
        )),
        AdmittedMemberSelection::Storage(id) => StaticMemberDeclaration::Storage(Box::new(
            build_storage_declaration(StorageDeclarationConstructorParamsOverrides {
                member_id: Some(id),
                ..StorageDeclarationConstructorParamsOverrides::default()
            }),
        )),
        AdmittedMemberSelection::Submission(id) => {
            StaticMemberDeclaration::Submission(Box::new(build_submission_member_declaration(
                SubmissionMemberDeclarationConstructorParamsOverrides {
                    identifier: Some(id),
                    ..SubmissionMemberDeclarationConstructorParamsOverrides::default()
                },
            )))
        }
        AdmittedMemberSelection::Transport(id) => StaticMemberDeclaration::Transport(Box::new(
            build_transport_declaration(TransportDeclarationOverrides {
                identifier: Some(id),
                ..TransportDeclarationOverrides::default()
            }),
        )),
        AdmittedMemberSelection::Wallet(id) => StaticMemberDeclaration::Wallet(Box::new(
            build_wallet_member_declaration(WalletMemberDeclarationConstructorParamsOverrides {
                member_id: Some(id),
                ..WalletMemberDeclarationConstructorParamsOverrides::default()
            }),
        )),
    };
    Some(decl)
}

/// Builds a valid deterministic [`CollectedChainServiceDeclaration`] matching `chain_id` (`Base` or `ChainPq`).
#[must_use]
pub fn build_collected_chain_service_declaration_for_chain(
    chain_id: ChainIdentifier,
) -> CollectedChainServiceDeclaration {
    let member_declaration = build_chain_member_declaration(ChainMemberDeclarationOverrides {
        identifier: Some(chain_id),
        ..ChainMemberDeclarationOverrides::default()
    });
    let observed_head_reference = build_settlement_reference(SettlementReferenceOverrides {
        chain_identifier: Some(chain_id),
        ..SettlementReferenceOverrides::default()
    });
    let output = build_read_service_declaration_output(ReadServiceDeclarationOutputOverrides {
        member_declaration: Some(member_declaration),
        observed_head_reference: Some(observed_head_reference),
    });
    CollectedChainServiceDeclaration::try_new(CollectedChainServiceDeclarationConstructorParams {
        stage_id: None,
        expected_chain: chain_id,
        output,
    })
    .expect("built ReadServiceDeclarationOutput matches chain_id")
}
