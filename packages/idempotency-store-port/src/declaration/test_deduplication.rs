//! Unit tests proving external-service deduplication form authority checks and identity validation/projections in [`super`].

#![allow(clippy::expect_used)]

use std::num::NonZeroU64;

use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdFormDescriptor, PrincipalIdConstructorParamsOverrides,
    PrincipalIdFormDescriptor, SettlementTierIdentifier, build_deployment_id, build_entitlement_id,
    build_interval_index, build_principal_id,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, IntentActionKind,
    build_caip2_chain_id, build_intent_nonce, build_voucher_nonce,
};
use protocol_products::key_commitment::{
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier, SignatureSchemeId,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRootConstructorParamsOverrides, build_merkle_root,
};

use super::interface::{
    IdempotencyStoreDeclarationError, MAX_LOCAL_DEDUPLICATION_LABEL_BYTES,
    ServiceDeduplicationForm, ServiceDeduplicationIdentity,
    ServiceDeduplicationIdentityConstructorParams, ValidatedDeduplicationProduct,
};
use super::mock_records::{
    ValidatedDeduplicationIdentityParamsOverrides, build_validated_deduplication_identity_params,
};

/// Covers: XA-03@v2, BRANCH-DEDUP-CAIP2-PRINCIPAL-FORM-MISMATCH, BRANCH-DEDUP-ZERO-VERIFIER-KEY-ID, BRANCH-DEDUP-NON-AUTHORITATIVE-ROTATION-SCHEME, BRANCH-DEDUP-INVALID-REPLAY-KEYING-MODE, BRANCH-DEDUP-ZERO-ROTATION-COUNTER, BRANCH-DEDUP-INVALID-HOST-LABEL, BRANCH-DEDUP-VALID-AND-PROJECTIONS
/// Contract: ServiceDeduplicationForm::validate_authority and ServiceDeduplicationIdentity::try_new enforce CAIP-2 principal-width alignment, non-zero verifier keys, ML-DSA-87 rotation authority, RotationCounter mode, non-zero rotation counters, and clean printable host labels while projecting form_descriptor and replay_keying_mode.
/// Arrange: invalid candidates for each deduplication refusal branch alongside valid candidates across all six ServiceDeduplicationIdentity variants.
/// Act: evaluate validate_authority, ServiceDeduplicationIdentity::try_new, form_descriptor(), and replay_keying_mode().
/// Assert: every invalid candidate fails with its exact typed error and all six valid variants project their exact ServiceDeduplicationForm and Option<ReplayKeyingModeIdentifier>.
#[test]
fn service_deduplication_forms_and_identities_enforce_authority_and_project_metadata() {
    // Arrange
    let non_auth_form = ServiceDeduplicationForm::KeyRotationCounter {
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        pq_commitment_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
        signer_scheme: SignatureSchemeId::Secp256k1,
    };
    let auth_form = ServiceDeduplicationForm::KeyRotationCounter {
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        pq_commitment_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
        signer_scheme: SignatureSchemeId::MlDsa87,
    };
    let eip155_chain = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(Caip2ChainNamespace::Eip155),
        chain_id: Some(8_453),
    });
    let chainpq_chain = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(Caip2ChainNamespace::ChainPq),
        chain_id: Some(512_001),
    });
    let evm_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: None,
    });
    let pq_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: None,
    });

    let invalid_identities = [
        (
            "BRANCH-DEDUP-CAIP2-PRINCIPAL-FORM-MISMATCH: eip155 with 64B principal",
            ServiceDeduplicationIdentityConstructorParams::ChainIntent {
                chain_id: eip155_chain.clone(),
                acting_principal: pq_principal.clone(),
                action_kind: IntentActionKind::Lock,
                intent_nonce: build_intent_nonce(Default::default()),
            },
            IdempotencyStoreDeclarationError::Caip2PrincipalFormMismatch {
                namespace: Caip2ChainNamespace::Eip155,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
        ),
        (
            "BRANCH-DEDUP-CAIP2-PRINCIPAL-FORM-MISMATCH: chainpq with 20B principal",
            ServiceDeduplicationIdentityConstructorParams::ChainIntent {
                chain_id: chainpq_chain.clone(),
                acting_principal: evm_principal.clone(),
                action_kind: IntentActionKind::Lock,
                intent_nonce: build_intent_nonce(Default::default()),
            },
            IdempotencyStoreDeclarationError::Caip2PrincipalFormMismatch {
                namespace: Caip2ChainNamespace::ChainPq,
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
        ),
        (
            "BRANCH-DEDUP-ZERO-VERIFIER-KEY-ID: all-zero verifier_key_id",
            ServiceDeduplicationIdentityConstructorParams::ClaimVoucher {
                chain_id: eip155_chain.clone(),
                verifier_key_id: [0_u8; BYTES64_IDENTIFIER_BYTES],
                voucher_nonce: build_voucher_nonce(Default::default()),
            },
            IdempotencyStoreDeclarationError::ZeroVerifierKeyIdentifier,
        ),
        (
            "BRANCH-DEDUP-NON-AUTHORITATIVE-ROTATION-SCHEME: Secp256k1 rotation",
            ServiceDeduplicationIdentityConstructorParams::KeyRotation {
                acting_principal: evm_principal,
                pq_commitment_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                signer_scheme: SignatureSchemeId::Secp256k1,
                replay_mode: ReplayKeyingModeIdentifier::RotationCounter,
                rotation_counter: 1,
            },
            IdempotencyStoreDeclarationError::NonAuthoritativeRotationScheme {
                signer_scheme: SignatureSchemeId::Secp256k1,
            },
        ),
        (
            "BRANCH-DEDUP-INVALID-REPLAY-KEYING-MODE: IntentCounter on KeyRotation",
            ServiceDeduplicationIdentityConstructorParams::KeyRotation {
                acting_principal: pq_principal.clone(),
                pq_commitment_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                signer_scheme: SignatureSchemeId::MlDsa87,
                replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
                rotation_counter: 1,
            },
            IdempotencyStoreDeclarationError::InvalidReplayKeyingMode {
                expected_mode: ReplayKeyingModeIdentifier::RotationCounter,
                actual_mode: ReplayKeyingModeIdentifier::IntentCounter,
            },
        ),
        (
            "BRANCH-DEDUP-ZERO-ROTATION-COUNTER: rotation_counter 0",
            ServiceDeduplicationIdentityConstructorParams::KeyRotation {
                acting_principal: pq_principal.clone(),
                pq_commitment_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                signer_scheme: SignatureSchemeId::MlDsa87,
                replay_mode: ReplayKeyingModeIdentifier::RotationCounter,
                rotation_counter: 0,
            },
            IdempotencyStoreDeclarationError::ZeroRotationCounter,
        ),
        (
            "BRANCH-DEDUP-INVALID-HOST-LABEL: empty host label",
            ServiceDeduplicationIdentityConstructorParams::HostResource {
                resource_label: String::new(),
            },
            IdempotencyStoreDeclarationError::InvalidHostDeduplicationLabel,
        ),
        (
            "BRANCH-DEDUP-INVALID-HOST-LABEL: oversized host label",
            ServiceDeduplicationIdentityConstructorParams::HostResource {
                resource_label: "x".repeat(MAX_LOCAL_DEDUPLICATION_LABEL_BYTES.saturating_add(1)),
            },
            IdempotencyStoreDeclarationError::InvalidHostDeduplicationLabel,
        ),
        (
            "BRANCH-DEDUP-INVALID-HOST-LABEL: padded whitespace",
            ServiceDeduplicationIdentityConstructorParams::HostResource {
                resource_label: " padded-label".to_owned(),
            },
            IdempotencyStoreDeclarationError::InvalidHostDeduplicationLabel,
        ),
        (
            "BRANCH-DEDUP-INVALID-HOST-LABEL: embedded NUL control byte",
            ServiceDeduplicationIdentityConstructorParams::HostResource {
                resource_label: "bad\0label".to_owned(),
            },
            IdempotencyStoreDeclarationError::InvalidHostDeduplicationLabel,
        ),
    ];

    let valid_identities = [
        (
            ServiceDeduplicationIdentityConstructorParams::ChainIntent {
                chain_id: chainpq_chain,
                acting_principal: pq_principal.clone(),
                action_kind: IntentActionKind::RotatePqKeyCommitment,
                intent_nonce: build_intent_nonce(Default::default()),
            },
            ServiceDeduplicationForm::ChainIntentNonce {
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
            Some(ReplayKeyingModeIdentifier::IntentCounter),
        ),
        (
            ServiceDeduplicationIdentityConstructorParams::ClaimVoucher {
                chain_id: eip155_chain,
                verifier_key_id: [0x99_u8; BYTES64_IDENTIFIER_BYTES],
                voucher_nonce: build_voucher_nonce(Default::default()),
            },
            ServiceDeduplicationForm::ClaimVoucherIdentifier,
            Some(ReplayKeyingModeIdentifier::VoucherIdentifier),
        ),
        (
            ServiceDeduplicationIdentityConstructorParams::KeyRotation {
                acting_principal: pq_principal,
                pq_commitment_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                signer_scheme: SignatureSchemeId::MlDsa87,
                replay_mode: ReplayKeyingModeIdentifier::RotationCounter,
                rotation_counter: 4,
            },
            auth_form,
            Some(ReplayKeyingModeIdentifier::RotationCounter),
        ),
        (
            ServiceDeduplicationIdentityConstructorParams::RegistryDeployment {
                deployment_id: build_deployment_id(Default::default()),
                entitlement_id: Some(build_entitlement_id(Default::default())),
                interval_index: Some(build_interval_index(Default::default())),
                minimum_tier: SettlementTierIdentifier::Hard,
            },
            ServiceDeduplicationForm::RegistryDeploymentAllocation {
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                minimum_tier: SettlementTierIdentifier::Hard,
            },
            None,
        ),
        (
            ServiceDeduplicationIdentityConstructorParams::MerkleArtifact {
                artifact_root: build_merkle_root(MerkleRootConstructorParamsOverrides {
                    scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
                    bytes: None,
                }),
            },
            ServiceDeduplicationForm::MerkleArtifactRoot {
                commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
            },
            None,
        ),
        (
            ServiceDeduplicationIdentityConstructorParams::HostResource {
                resource_label: "redb-custody-handle:01".to_owned(),
            },
            ServiceDeduplicationForm::HostScopedLabel,
            None,
        ),
    ];

    // Act
    let non_auth_outcome = non_auth_form.validate_authority();
    let auth_outcome = auth_form.validate_authority();

    // Assert
    assert_eq!(
        non_auth_outcome,
        Err(
            IdempotencyStoreDeclarationError::NonAuthoritativeRotationScheme {
                signer_scheme: SignatureSchemeId::Secp256k1,
            }
        )
    );
    assert_eq!(auth_outcome, Ok(auth_form));

    for (case_name, candidate, expected_err) in invalid_identities {
        // Act
        let outcome = ServiceDeduplicationIdentity::try_new(candidate);

        // Assert
        assert_eq!(outcome, Err(expected_err), "{case_name}");
    }

    for (candidate, expected_form, expected_replay) in valid_identities {
        // Act
        let form_outcome = expected_form.validate_authority();
        let identity = ServiceDeduplicationIdentity::try_new(candidate)
            .expect("valid deduplication identity admits");

        // Assert
        assert_eq!(form_outcome, Ok(expected_form));
        assert_eq!(identity.form_descriptor(), expected_form);
        assert_eq!(identity.replay_keying_mode(), expected_replay);
    }
} // service_deduplication_forms_and_identities_enforce_authority_and_project_metadata

/// Covers: XA-03@v2, BRANCH-DEDUP-FROM-VALIDATED-PRODUCT
/// Contract: ServiceDeduplicationIdentity::from_validated_product maps RegistryDeployment, MerkleArtifact, and MlDsa87KeyRotation infallibly with MlDsa87 and RotationCounter authority.
/// Arrange: ValidatedDeduplicationProduct instances for RegistryDeployment, MerkleArtifact, and MlDsa87KeyRotation (NonZeroU64(7)).
/// Act: invoke ServiceDeduplicationIdentity::from_validated_product across all three variants.
/// Assert: each mapped identity projects its exact ServiceDeduplicationForm and replay_keying_mode, and MlDsa87KeyRotation carries SignatureSchemeId::MlDsa87, ReplayKeyingModeIdentifier::RotationCounter, and rotation_counter 7.
#[test]
fn service_deduplication_identity_from_validated_product_maps_all_three_variants_infallibly() {
    // Arrange
    let deployment = build_deployment_id(Default::default());
    let merkle_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        bytes: None,
    });
    let principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: None,
    });
    let counter = NonZeroU64::new(7).expect("7 is non-zero");

    // Act
    let reg_id = ServiceDeduplicationIdentity::from_validated_product(
        build_validated_deduplication_identity_params(
            ValidatedDeduplicationIdentityParamsOverrides {
                product: Some(ValidatedDeduplicationProduct::RegistryDeployment {
                    deployment_id: deployment.clone(),
                    entitlement_id: None,
                    interval_index: None,
                    minimum_tier: SettlementTierIdentifier::Hard,
                }),
            },
        ),
    );
    let merkle_id = ServiceDeduplicationIdentity::from_validated_product(
        build_validated_deduplication_identity_params(
            ValidatedDeduplicationIdentityParamsOverrides {
                product: Some(ValidatedDeduplicationProduct::MerkleArtifact {
                    artifact_root: merkle_root,
                }),
            },
        ),
    );
    let rot_id = ServiceDeduplicationIdentity::from_validated_product(
        build_validated_deduplication_identity_params(
            ValidatedDeduplicationIdentityParamsOverrides {
                product: Some(ValidatedDeduplicationProduct::MlDsa87KeyRotation {
                    acting_principal: principal.clone(),
                    pq_commitment_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                    rotation_counter: counter,
                }),
            },
        ),
    );

    // Assert
    assert_eq!(
        reg_id.form_descriptor(),
        ServiceDeduplicationForm::RegistryDeploymentAllocation {
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            minimum_tier: SettlementTierIdentifier::Hard,
        }
    );
    assert_eq!(reg_id.replay_keying_mode(), None);
    assert_eq!(
        merkle_id.form_descriptor(),
        ServiceDeduplicationForm::MerkleArtifactRoot {
            commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        }
    );
    assert_eq!(merkle_id.replay_keying_mode(), None);
    assert_eq!(
        rot_id.form_descriptor(),
        ServiceDeduplicationForm::KeyRotationCounter {
            principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            pq_commitment_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
            signer_scheme: SignatureSchemeId::MlDsa87,
        }
    );
    assert_eq!(
        reg_id,
        ServiceDeduplicationIdentity::RegistryDeployment {
            deployment_id: deployment,
            entitlement_id: None,
            interval_index: None,
            minimum_tier: SettlementTierIdentifier::Hard,
        }
    );
    assert_eq!(
        merkle_id,
        ServiceDeduplicationIdentity::MerkleArtifact {
            artifact_root: merkle_root,
        }
    );
    assert_eq!(
        rot_id,
        ServiceDeduplicationIdentity::KeyRotation {
            acting_principal: principal,
            pq_commitment_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
            signer_scheme: SignatureSchemeId::MlDsa87,
            replay_mode: ReplayKeyingModeIdentifier::RotationCounter,
            rotation_counter: 7,
        }
    );
    assert_eq!(
        rot_id.replay_keying_mode(),
        Some(ReplayKeyingModeIdentifier::RotationCounter)
    );
} // service_deduplication_identity_from_validated_product_maps_all_three_variants_infallibly
