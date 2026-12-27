//! Algebraically valid `BLS12-381` `arkworks` [`SchnorrBls12_381ArkworksValidSampleSource`] implementing [`proof_port::call::IDeliveryProofValidSampleSource`] for [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use pairing_capability::pairing_trait::{
    GroupBinaryParams, GroupBinaryPayload, GroupScalarMulParams, GroupScalarMulPayload,
    IPairingCapability,
};
use pairing_protocol_capability::elgamal_envelope::SecretScalarMaterialInput;
use pairing_protocol_capability::schnorr_prover::{
    ISchnorrProverCapability, ProveMintFromBorrowedProductsParams,
    ProveMintFromBorrowedProductsPayload, ResolveVerificationAnchorParams,
    ResolveVerificationAnchorPayload, SchnorrAssetRootScheme, SchnorrEntitlementBytes,
    SchnorrIdentityScope, SchnorrMintNonceSeeds, SchnorrPqAnchorScheme, SchnorrPrincipalBytes,
    SchnorrStatementContext, SchnorrStatementContextConstructorParams,
};
use proof_port::call::{
    BuildValidEnvelopeParams, BuildValidEnvelopePayload, IDeliveryProofValidSampleSource,
};
use proof_port::declaration::DeliveryProofOperationKind;
use proof_port::port::{
    DeliveryProofAddressingForms, DeliveryProofInvocationEnvelope, ProveMintInput,
    VerifyDeliveryInput,
};
use protocol_products::credential_forms::{
    BonehBoyenMintWitnessMaterialView, CredentialForm, PAIRING_SCALAR_BYTES,
    ReissueWitnessFormDescriptor, ReissueWitnessProduct, ReissueWitnessProductConstructorParams,
    ReissueWitnessView,
};
use protocol_products::delivery_statements::{
    ChainedSchnorrMintStatementView, DeliveryProofConstructorParams, DeliveryProofFormDescriptor,
    DeliveryProofProduct, DeliveryProofView, DeliveryPurpose, DeliveryStatementCommonContext,
    DeliveryStatementConstructorParams, DeliveryStatementFormDescriptor, DeliveryStatementProduct,
    DeliveryStatementView, SchnorrG2DirectMintProofView, VerifierForm,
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
use super::mock_sample_transfer::build_transfer_sample;

/// Algebraically valid `BLS12-381` `arkworks` [`IDeliveryProofValidSampleSource`] generating genuine `ParameterSetProduct`, `DeliveryStatementProduct`, `ReissueWitnessProduct`, `WrapCoinsProduct`, `EnvelopeSecretKeyProduct`, and `DeliveryProofProduct` tuples for `proof-port` contract runners (`CD-01`, `CD-02`, `CD-03`, `CD-08`, `CR-09`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SchnorrBls12_381ArkworksValidSampleSource;

pub(super) fn scope_for_credential(credential_form: CredentialForm) -> SchnorrIdentityScope {
    match credential_form {
        CredentialForm::BonehBoyenBls12_381Entitlement => SchnorrIdentityScope::Entitlement,
        CredentialForm::BonehBoyenBls12_381Asset
        | CredentialForm::BonehBoyenBn254Asset
        | CredentialForm::BonehBoyenBn254Entitlement
        | CredentialForm::C12MpCat5Asset
        | CredentialForm::C12MpCat3Asset
        | CredentialForm::AlternativeDDualEntitlement => SchnorrIdentityScope::Asset,
    }
}

fn build_mint_sample(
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
    let entitlement_bytes = fill_nonzero_bytes::<EVM_UINT256_ENTITLEMENT_ID_BYTES>(seed, 0x44);
    let contract_bytes = fill_nonzero_bytes::<EVM_PRINCIPAL_ID_BYTES>(seed, 0x51);
    let author_bytes = fill_nonzero_bytes::<EVM_PRINCIPAL_ID_BYTES>(seed, 0x52);
    let recipient_bytes = fill_nonzero_bytes::<EVM_PRINCIPAL_ID_BYTES>(seed, 0x53);
    let pq_commit_bytes = fill_nonzero_bytes::<BYTES64_IDENTIFIER_BYTES>(seed, 0x66);
    let pk_digest = fill_nonzero_bytes::<BYTES64_IDENTIFIER_BYTES>(seed, 0x77);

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
                    SchnorrIdentityScope::Entitlement => Some(&entitlement_bytes),
                },
            },
        )
        .expect("valid BLS12-381 verification anchor");

    let r_bytes = scalar_bytes_from_seed(seed, 4);
    let rho_bytes = scalar_bytes_from_seed(seed, 5);
    let sigma_bytes = scalar_bytes_from_seed(seed, 6);
    let alpha = decode_nonzero_scalar(pairing, &alpha_bytes);
    let r = decode_nonzero_scalar(pairing, &r_bytes);
    let g1_alpha = pairing.g1_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &anchor.g1,
            scalar: &alpha,
        },
    );
    let fi_r = pairing.g1_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &anchor.target_point_f_i_g1,
            scalar: &r,
        },
    );
    let cred_a = pairing.g1_add(
        GroupBinaryParams,
        GroupBinaryPayload {
            lhs: &g1_alpha,
            rhs: &fi_r,
        },
    );
    let cred_b = pairing.g2_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &anchor.g2,
            scalar: &r,
        },
    );

    let (recipient_pk, _recipient_sk, pk1_b, pk2_b) =
        build_envelope_keypair(pairing, suite_id.clone(), seed, 7, 8);
    let new_envelope = build_wrapped_envelope(
        pairing,
        credential_form,
        digest.clone(),
        pk_digest,
        &pk1_b,
        &pk2_b,
        &cred_a,
        &cred_b,
        &rho_bytes,
        &sigma_bytes,
    );

    let (old_val, new_val, old_form, new_form) = match purpose {
        DeliveryPurpose::Replacement => {
            let old = 1_u64.saturating_add(seed % 10);
            (
                old,
                old.saturating_add(1),
                IntervalIndexFormDescriptor::UnconstrainedU64,
                IntervalIndexFormDescriptor::PostGenesisPositive,
            )
        }
        DeliveryPurpose::Mint | DeliveryPurpose::Resale | DeliveryPurpose::Grant => (
            0_u64,
            0_u64,
            IntervalIndexFormDescriptor::GenesisZero,
            IntervalIndexFormDescriptor::GenesisZero,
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
        source_entitlement: make_evm_entitlement(entitlement_bytes),
        target_entitlement: make_evm_entitlement(entitlement_bytes),
        old_interval: make_interval(old_form, old_val),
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
    let mint_view = ChainedSchnorrMintStatementView {
        verifier_form: VerifierForm::SchnorrG2Direct,
        credential_form,
        common,
        recipient_envelope_public_key: recipient_pk,
        new_envelope,
    };
    let (stmt_form, stmt_view) = match identity_scope {
        SchnorrIdentityScope::Asset => (
            DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
            DeliveryStatementView::ChainedSchnorrBls12_381AssetMint(mint_view),
        ),
        SchnorrIdentityScope::Entitlement => (
            DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementMint,
            DeliveryStatementView::ChainedSchnorrBls12_381EntitlementMint(mint_view),
        ),
    };
    let statement = DeliveryStatementProduct::try_new(DeliveryStatementConstructorParams {
        form_descriptor: stmt_form,
        view: stmt_view,
    })
    .expect("valid BLS12-381 mint statement");

    let witness_inner = BonehBoyenMintWitnessMaterialView {
        parameter_set_digest: digest.clone(),
        master_scalar_alpha: wrap_scalar(
            SecretFormDescriptor::ProtocolWitness {
                declared_byte_length: PAIRING_SCALAR_BYTES,
            },
            alpha_bytes,
        ),
        issuance_scalar_r: wrap_scalar(
            SecretFormDescriptor::ProtocolWitness {
                declared_byte_length: PAIRING_SCALAR_BYTES,
            },
            r_bytes,
        ),
    };
    let (wit_form, wit_view) = match identity_scope {
        SchnorrIdentityScope::Asset => (
            ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetMint,
            ReissueWitnessView::BonehBoyenBls12_381AssetMint(witness_inner),
        ),
        SchnorrIdentityScope::Entitlement => (
            ReissueWitnessFormDescriptor::BonehBoyenBls12_381EntitlementMint,
            ReissueWitnessView::BonehBoyenBls12_381EntitlementMint(witness_inner),
        ),
    };
    let witness = ReissueWitnessProduct::try_new(ReissueWitnessProductConstructorParams {
        form_descriptor: wit_form,
        view: wit_view,
    })
    .expect("valid BLS12-381 mint witness");
    let wrap_coins = build_wrap_coins(credential_form, digest, rho_bytes, sigma_bytes);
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
            source_entitlement: SchnorrEntitlementBytes::EvmUint256(entitlement_bytes),
            target_entitlement: SchnorrEntitlementBytes::EvmUint256(entitlement_bytes),
            old_interval: old_val,
            new_interval: new_val,
            author_principal: SchnorrPrincipalBytes::Evm20(author_bytes),
            recipient_principal: SchnorrPrincipalBytes::Evm20(recipient_bytes),
            pq_anchor_scheme: SchnorrPqAnchorScheme::MlDsa87,
            recipient_pq_key_commitment_bytes: pq_commit_bytes,
            expiry_unix_seconds: 1_900_000_000_u64,
            shared_t3_context_digest: None,
            previous_envelope_digest: None,
        })
        .expect("valid mint SchnorrStatementContext");
        let n0 = wrap_scalar(
            SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length: PAIRING_SCALAR_BYTES,
            },
            scalar_bytes_from_seed(seed, 21),
        );
        let n1 = wrap_scalar(
            SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length: PAIRING_SCALAR_BYTES,
            },
            scalar_bytes_from_seed(seed, 22),
        );
        let n2 = wrap_scalar(
            SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length: PAIRING_SCALAR_BYTES,
            },
            scalar_bytes_from_seed(seed, 23),
        );
        let n3 = wrap_scalar(
            SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length: PAIRING_SCALAR_BYTES,
            },
            scalar_bytes_from_seed(seed, 24),
        );
        let mat = prover
            .prove_mint_from_borrowed_products(
                ProveMintFromBorrowedProductsParams,
                ProveMintFromBorrowedProductsPayload {
                    context: ctx,
                    parameter_set_product: &parameter_set,
                    statement_product: &statement,
                    reissue_witness_product: &witness,
                    wrap_coins_product: &wrap_coins,
                    nonces: SchnorrMintNonceSeeds {
                        nonce_alpha_seed: SecretScalarMaterialInput::CanonicalSecret(&n0),
                        nonce_r_seed: SecretScalarMaterialInput::CanonicalSecret(&n1),
                        nonce_rho_seed: SecretScalarMaterialInput::CanonicalSecret(&n2),
                        nonce_sigma_seed: SecretScalarMaterialInput::CanonicalSecret(&n3),
                    },
                },
            )
            .expect("valid BLS12-381 mint proof material");
        let proof = DeliveryProofProduct::try_new(DeliveryProofConstructorParams {
            form_descriptor: DeliveryProofFormDescriptor::SchnorrG2DirectMint,
            view: DeliveryProofView::SchnorrG2DirectMint(SchnorrG2DirectMintProofView {
                purpose,
                schnorr_scalars: mat.scalars_be_bytes,
            }),
        })
        .expect("valid BLS12-381 mint DeliveryProofProduct");
        return DeliveryProofInvocationEnvelope::Verify(VerifyDeliveryInput {
            parameter_set,
            statement,
            addressing_forms,
            proof,
        });
    }

    DeliveryProofInvocationEnvelope::ProveMint(ProveMintInput {
        parameter_set,
        statement,
        addressing_forms,
        witness,
        witness_single_use_descriptor: None,
        wrap_coins,
        wrap_coins_single_use_descriptor: None,
    })
}

impl IDeliveryProofValidSampleSource for SchnorrBls12_381ArkworksValidSampleSource {
    fn build_valid_envelope(
        &self,
        params: BuildValidEnvelopeParams,
        payload: BuildValidEnvelopePayload,
    ) -> DeliveryProofInvocationEnvelope {
        let plan = params.plan_params;
        match plan.purpose {
            DeliveryPurpose::Mint | DeliveryPurpose::Replacement => build_mint_sample(
                plan.operation,
                plan.purpose,
                plan.credential_form,
                payload.sample_seed,
            ),
            DeliveryPurpose::Resale | DeliveryPurpose::Grant => build_transfer_sample(
                plan.operation,
                plan.purpose,
                plan.credential_form,
                payload.sample_seed,
            ),
        }
    }
}
