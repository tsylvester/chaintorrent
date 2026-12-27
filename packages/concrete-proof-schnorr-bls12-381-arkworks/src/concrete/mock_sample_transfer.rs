//! Transfer sample builder for [`super::mock_sample_source::SchnorrBls12_381ArkworksValidSampleSource`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use pairing_capability::pairing_trait::{
    GroupBinaryParams, GroupBinaryPayload, GroupScalarMulParams, GroupScalarMulPayload,
    IPairingCapability,
};
use pairing_protocol_capability::elgamal_envelope::SecretScalarMaterialInput;
use pairing_protocol_capability::schnorr_prover::{
    ISchnorrProverCapability, ProveTransferFromBorrowedProductsParams,
    ProveTransferFromBorrowedProductsPayload, ResolveVerificationAnchorParams,
    ResolveVerificationAnchorPayload, SchnorrAssetRootScheme, SchnorrEntitlementBytes,
    SchnorrIdentityScope, SchnorrPqAnchorScheme, SchnorrPrincipalBytes, SchnorrStatementContext,
    SchnorrStatementContextConstructorParams, SchnorrTransferNonceSeeds,
};
use proof_port::declaration::DeliveryProofOperationKind;
use proof_port::port::{
    DeliveryProofAddressingForms, DeliveryProofInvocationEnvelope, ProveTransferInput,
    VerifyDeliveryInput,
};
use protocol_products::credential_forms::{
    BonehBoyenTransferWitnessMaterialView, CredentialForm, PAIRING_SCALAR_BYTES,
    ReissueWitnessFormDescriptor, ReissueWitnessProduct, ReissueWitnessProductConstructorParams,
    ReissueWitnessView,
};
use protocol_products::delivery_statements::{
    ChainedSchnorrTransferStatementView, DeliveryProofConstructorParams,
    DeliveryProofFormDescriptor, DeliveryProofProduct, DeliveryProofView, DeliveryPurpose,
    DeliveryStatementCommonContext, DeliveryStatementConstructorParams,
    DeliveryStatementFormDescriptor, DeliveryStatementProduct, DeliveryStatementView,
    SchnorrG2DirectTransferProofView, VerifierForm,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParams,
    CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdView, EVM_PRINCIPAL_ID_BYTES,
    EVM_UINT256_ENTITLEMENT_ID_BYTES, EntitlementIdFormDescriptor, IntervalIndexFormDescriptor,
    ParameterSetDigest, ParameterSetDigestConstructorParams, ParameterSetDigestFormDescriptor,
    ParameterSetDigestView, PrincipalIdFormDescriptor,
};
use protocol_products::key_commitment::{
    InitialPqKeyCommitmentView, PqKeyCommitment, PqKeyCommitmentConstructorParams,
    PqKeyCommitmentFormDescriptor, PqKeyCommitmentView, SignatureSchemeId,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot, MerkleRootConstructorParams,
};

use super::mock_sample_helpers::{
    build_envelope_keypair, build_parameter_set, build_wrap_coins, build_wrapped_envelope,
    decode_nonzero_scalar, fill_nonzero_bytes, make_evm_entitlement, make_evm_principal,
    make_interval, make_prover, scalar_bytes_from_seed, wrap_scalar,
};
use super::mock_sample_source::scope_for_credential;

pub(super) fn build_transfer_sample(
    operation: DeliveryProofOperationKind,
    purpose: DeliveryPurpose,
    credential_form: CredentialForm,
    seed: u64,
) -> DeliveryProofInvocationEnvelope {
    let prover = make_prover();
    let pairing = prover.pairing();
    let identity_scope = scope_for_credential(credential_form);
    let suite_bytes = fill_nonzero_bytes::<BYTES64_IDENTIFIER_BYTES>(seed, 0x11);
    let digest_bytes = fill_nonzero_bytes::<BYTES64_IDENTIFIER_BYTES>(seed, 0x22);
    let asset_root_bytes = fill_nonzero_bytes::<MERKLE_ROOT_BYTE_LENGTH>(seed, 0x33);
    let source_ent_bytes = fill_nonzero_bytes::<EVM_UINT256_ENTITLEMENT_ID_BYTES>(seed, 0x44);
    let target_ent_bytes = if purpose == DeliveryPurpose::Grant {
        fill_nonzero_bytes::<EVM_UINT256_ENTITLEMENT_ID_BYTES>(seed.wrapping_add(1), 0x45)
    } else {
        source_ent_bytes
    };
    let contract_bytes = fill_nonzero_bytes::<EVM_PRINCIPAL_ID_BYTES>(seed, 0x51);
    let author_bytes = fill_nonzero_bytes::<EVM_PRINCIPAL_ID_BYTES>(seed, 0x52);
    let recipient_bytes = fill_nonzero_bytes::<EVM_PRINCIPAL_ID_BYTES>(seed, 0x53);
    let pq_commit_bytes = fill_nonzero_bytes::<BYTES64_IDENTIFIER_BYTES>(seed, 0x66);
    let author_pk_digest = fill_nonzero_bytes::<BYTES64_IDENTIFIER_BYTES>(seed, 0x71);
    let recipient_pk_digest = fill_nonzero_bytes::<BYTES64_IDENTIFIER_BYTES>(seed, 0x72);
    let prev_env_digest = fill_nonzero_bytes::<BYTES64_IDENTIFIER_BYTES>(seed, 0x79);

    let suite_id = CompatibilitySuiteId::try_new(CompatibilitySuiteIdConstructorParams {
        form_descriptor: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        view: CompatibilitySuiteIdView { bytes: suite_bytes },
    })
    .expect("valid suite_id");
    let digest = ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
        form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        view: ParameterSetDigestView {
            bytes: digest_bytes,
        },
    })
    .expect("valid parameter_set_digest");

    let (parameter_set, alpha_bytes) =
        build_parameter_set(pairing, credential_form, digest.clone(), seed);
    let anchor = prover
        .resolve_verification_anchor(
            ResolveVerificationAnchorParams {
                verifier_form: VerifierForm::SchnorrG2Direct,
                identity_scope,
            },
            ResolveVerificationAnchorPayload {
                parameter_set_product: &parameter_set,
                asset_root_bytes,
                target_entitlement_bytes: match identity_scope {
                    SchnorrIdentityScope::Asset => None,
                    SchnorrIdentityScope::Entitlement => Some(&target_ent_bytes),
                },
            },
        )
        .expect("valid BLS12-381 transfer verification anchor");

    let alpha = decode_nonzero_scalar(pairing, &alpha_bytes);
    let r_old = decode_nonzero_scalar(pairing, &scalar_bytes_from_seed(seed, 4));
    let s_bytes = scalar_bytes_from_seed(seed, 5);
    let s_scalar = decode_nonzero_scalar(pairing, &s_bytes);
    let rho_old_bytes = scalar_bytes_from_seed(seed, 6);
    let sigma_old_bytes = scalar_bytes_from_seed(seed, 7);
    let rho_new_bytes = scalar_bytes_from_seed(seed, 8);
    let sigma_new_bytes = scalar_bytes_from_seed(seed, 9);

    let g1_alpha = pairing.g1_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &anchor.g1,
            scalar: &alpha,
        },
    );
    let fi_r_old = pairing.g1_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &anchor.target_point_f_i_g1,
            scalar: &r_old,
        },
    );
    let a_old = pairing.g1_add(
        GroupBinaryParams,
        GroupBinaryPayload {
            lhs: &g1_alpha,
            rhs: &fi_r_old,
        },
    );
    let b_old = pairing.g2_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &anchor.g2,
            scalar: &r_old,
        },
    );
    let fi_s = pairing.g1_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &anchor.target_point_f_i_g1,
            scalar: &s_scalar,
        },
    );
    let g2_s = pairing.g2_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &anchor.g2,
            scalar: &s_scalar,
        },
    );
    let a_new = pairing.g1_add(
        GroupBinaryParams,
        GroupBinaryPayload {
            lhs: &a_old,
            rhs: &fi_s,
        },
    );
    let b_new = pairing.g2_add(
        GroupBinaryParams,
        GroupBinaryPayload {
            lhs: &b_old,
            rhs: &g2_s,
        },
    );

    let (author_pk, author_sk, pk1_s, pk2_s) =
        build_envelope_keypair(pairing, suite_id.clone(), seed, 10, 11);
    let (recipient_pk, _recipient_sk, pk1_b, pk2_b) =
        build_envelope_keypair(pairing, suite_id.clone(), seed, 12, 13);

    let previous_envelope = build_wrapped_envelope(
        pairing,
        credential_form,
        digest.clone(),
        author_pk_digest,
        &pk1_s,
        &pk2_s,
        &a_old,
        &b_old,
        &rho_old_bytes,
        &sigma_old_bytes,
    );
    let new_envelope = build_wrapped_envelope(
        pairing,
        credential_form,
        digest.clone(),
        recipient_pk_digest,
        &pk1_b,
        &pk2_b,
        &a_new,
        &b_new,
        &rho_new_bytes,
        &sigma_new_bytes,
    );

    let old_val = 1_u64.saturating_add(seed % 10);
    let (new_val, new_form) = match purpose {
        DeliveryPurpose::Grant => (0_u64, IntervalIndexFormDescriptor::GenesisZero),
        DeliveryPurpose::Resale | DeliveryPurpose::Mint | DeliveryPurpose::Replacement => (
            old_val.saturating_add(1),
            IntervalIndexFormDescriptor::PostGenesisPositive,
        ),
    };
    let common = DeliveryStatementCommonContext {
        purpose,
        suite_id,
        chain_id: 8_453_u64,
        entitlement_contract: make_evm_principal(contract_bytes),
        asset_root: MerkleRoot::try_new(MerkleRootConstructorParams {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            bytes: asset_root_bytes,
        })
        .expect("valid asset_root"),
        parameter_set_digest: digest.clone(),
        source_entitlement: make_evm_entitlement(source_ent_bytes),
        target_entitlement: make_evm_entitlement(target_ent_bytes),
        old_interval: make_interval(IntervalIndexFormDescriptor::UnconstrainedU64, old_val),
        new_interval: make_interval(new_form, new_val),
        author_principal: make_evm_principal(author_bytes),
        recipient_principal: make_evm_principal(recipient_bytes),
        recipient_pq_key_commitment: PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
            form_descriptor: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            view: PqKeyCommitmentView::InitialAnchor(InitialPqKeyCommitmentView {
                scheme_id: SignatureSchemeId::MlDsa87,
                commitment: pq_commit_bytes,
            }),
        })
        .expect("valid PQ anchor"),
        expiry_unix_seconds: 1_900_000_000_u64,
    };
    let transfer_view = ChainedSchnorrTransferStatementView {
        verifier_form: VerifierForm::SchnorrG2Direct,
        credential_form,
        common,
        author_envelope_public_key: author_pk,
        recipient_envelope_public_key: recipient_pk,
        previous_envelope_digest: prev_env_digest,
        previous_envelope,
        new_envelope,
    };
    let (stmt_form, stmt_view) = match identity_scope {
        SchnorrIdentityScope::Asset => (
            DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer,
            DeliveryStatementView::ChainedSchnorrBls12_381AssetTransfer(transfer_view),
        ),
        SchnorrIdentityScope::Entitlement => (
            DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementTransfer,
            DeliveryStatementView::ChainedSchnorrBls12_381EntitlementTransfer(transfer_view),
        ),
    };
    let statement = DeliveryStatementProduct::try_new(DeliveryStatementConstructorParams {
        form_descriptor: stmt_form,
        view: stmt_view,
    })
    .expect("valid BLS12-381 transfer statement");

    let witness_inner = BonehBoyenTransferWitnessMaterialView {
        parameter_set_digest: digest.clone(),
        rerandomization_scalar_s: wrap_scalar(
            SecretFormDescriptor::ProtocolWitness {
                declared_byte_length: PAIRING_SCALAR_BYTES,
            },
            s_bytes,
        ),
    };
    let (wit_form, wit_view) = match identity_scope {
        SchnorrIdentityScope::Asset => (
            ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetTransfer,
            ReissueWitnessView::BonehBoyenBls12_381AssetTransfer(witness_inner),
        ),
        SchnorrIdentityScope::Entitlement => (
            ReissueWitnessFormDescriptor::BonehBoyenBls12_381EntitlementTransfer,
            ReissueWitnessView::BonehBoyenBls12_381EntitlementTransfer(witness_inner),
        ),
    };
    let witness = ReissueWitnessProduct::try_new(ReissueWitnessProductConstructorParams {
        form_descriptor: wit_form,
        view: wit_view,
    })
    .expect("valid BLS12-381 transfer witness");
    let wrap_coins = build_wrap_coins(credential_form, digest, rho_new_bytes, sigma_new_bytes);
    let addressing_forms = DeliveryProofAddressingForms::for_purpose(
        PrincipalIdFormDescriptor::EvmBytes20,
        EntitlementIdFormDescriptor::EvmUint256,
        purpose,
    );

    if operation == DeliveryProofOperationKind::Verify {
        let ctx = SchnorrStatementContext::try_new(SchnorrStatementContextConstructorParams {
            verifier_form: VerifierForm::SchnorrG2Direct,
            identity_scope,
            purpose,
            suite_id_bytes: suite_bytes,
            chain_id: 8_453_u64,
            entitlement_contract: SchnorrPrincipalBytes::Evm20(contract_bytes),
            asset_root_scheme: SchnorrAssetRootScheme::CtMerkle512_4kV1,
            asset_root_bytes,
            parameter_set_digest_bytes: digest_bytes,
            source_entitlement: SchnorrEntitlementBytes::EvmUint256(source_ent_bytes),
            target_entitlement: SchnorrEntitlementBytes::EvmUint256(target_ent_bytes),
            old_interval: old_val,
            new_interval: new_val,
            author_principal: SchnorrPrincipalBytes::Evm20(author_bytes),
            recipient_principal: SchnorrPrincipalBytes::Evm20(recipient_bytes),
            pq_anchor_scheme: SchnorrPqAnchorScheme::MlDsa87,
            recipient_pq_key_commitment_bytes: pq_commit_bytes,
            expiry_unix_seconds: 1_900_000_000_u64,
            shared_t3_context_digest: None,
            previous_envelope_digest: Some(prev_env_digest),
        })
        .expect("valid transfer SchnorrStatementContext");
        let n0 = wrap_scalar(
            SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length: PAIRING_SCALAR_BYTES,
            },
            scalar_bytes_from_seed(seed, 31),
        );
        let n1 = wrap_scalar(
            SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length: PAIRING_SCALAR_BYTES,
            },
            scalar_bytes_from_seed(seed, 32),
        );
        let n2 = wrap_scalar(
            SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length: PAIRING_SCALAR_BYTES,
            },
            scalar_bytes_from_seed(seed, 33),
        );
        let n3 = wrap_scalar(
            SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length: PAIRING_SCALAR_BYTES,
            },
            scalar_bytes_from_seed(seed, 34),
        );
        let n4 = wrap_scalar(
            SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length: PAIRING_SCALAR_BYTES,
            },
            scalar_bytes_from_seed(seed, 35),
        );
        let mat = prover
            .prove_transfer_from_borrowed_products(
                ProveTransferFromBorrowedProductsParams,
                ProveTransferFromBorrowedProductsPayload {
                    context: ctx,
                    parameter_set_product: &parameter_set,
                    statement_product: &statement,
                    author_secret_key_product: &author_sk,
                    reissue_witness_product: &witness,
                    wrap_coins_product: &wrap_coins,
                    nonces: SchnorrTransferNonceSeeds {
                        nonce_x_s_seed: SecretScalarMaterialInput::CanonicalSecret(&n0),
                        nonce_y_s_seed: SecretScalarMaterialInput::CanonicalSecret(&n1),
                        nonce_s_seed: SecretScalarMaterialInput::CanonicalSecret(&n2),
                        nonce_rho_seed: SecretScalarMaterialInput::CanonicalSecret(&n3),
                        nonce_sigma_seed: SecretScalarMaterialInput::CanonicalSecret(&n4),
                    },
                },
            )
            .expect("valid BLS12-381 transfer proof material");
        let proof = DeliveryProofProduct::try_new(DeliveryProofConstructorParams {
            form_descriptor: DeliveryProofFormDescriptor::SchnorrG2DirectTransfer,
            view: DeliveryProofView::SchnorrG2DirectTransfer(SchnorrG2DirectTransferProofView {
                purpose,
                schnorr_scalars: mat.scalars_be_bytes,
            }),
        })
        .expect("valid BLS12-381 transfer DeliveryProofProduct");
        return DeliveryProofInvocationEnvelope::Verify(VerifyDeliveryInput {
            parameter_set,
            statement,
            addressing_forms,
            proof,
        });
    }

    DeliveryProofInvocationEnvelope::ProveTransfer(ProveTransferInput {
        parameter_set,
        statement,
        addressing_forms,
        witness,
        witness_single_use_descriptor: None,
        wrap_coins,
        wrap_coins_single_use_descriptor: None,
        author_envelope_secret_key: Some(author_sk),
        author_secret_descriptor: None,
    })
}
