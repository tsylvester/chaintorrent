//! Deterministic product and ledger-state fixture builders for [`super`] unit and contract tests.

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use chain_port::ledger_views::{
    AccountDeviceSignerEntry, AccountDeviceSignerEntryConstructorParams, BFreezeContinuityPosture,
    ChainAccountStateView, ChainAccountStateViewConstructorParams, ChainIdentifier,
    RegisteredEnvelopeKeyRecordViewOverrides, SettlementReference,
    build_registered_envelope_key_record_view,
};
use hashing_port::call::{HashingCallDeps, HashingCallParams, call_hashing};
use hashing_port::declaration::{
    DecodeHashingBytes64DigestParams, HashingByteInputForm, HashingByteInputProduct,
    HashingByteInputProductConstructorParams, HashingByteInputRole, HashingByteInputView,
    HashingCustomizationMode, HashingDigestOutput, HashingDigestSourceInput, HashingDomainTag,
    HashingDomainTagConstructorParams, HashingIdentifier, HashingInput, HashingOutput,
    HashingSecurityTier, HashingStagePlanParams,
};
use hashing_port::port::{HashingInvocationEnvelope, HashingPortPayload};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParams,
    CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdReceiptParams,
    CompatibilitySuiteIdView, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
    PrincipalIdFormDescriptor, PrincipalIdView, ProtocolBytes64PrincipalView,
};
use protocol_products::envelope_and_pop_forms::{
    AlternativeDDualPopStatementView, AlternativeDPublicKeyView, ElGamalBls12_381PublicKeyView,
    ElGamalBn254PublicKeyView, EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProduct,
    EnvelopePublicKeyProductConstructorParams, EnvelopePublicKeyProductReceiptParams,
    EnvelopePublicKeyView, MlweEnvelopePublicKeyView, MlweT1PopStatementView,
    PopStatementFormDescriptor, PopStatementProduct, PopStatementProductConstructorParams,
    PopStatementView, SchnorrBls12_381PopStatementView, SchnorrBn254PopStatementView,
};
use protocol_products::intent_and_voucher_forms::{IntentNonce, IntentNonceConstructorParams};
use protocol_products::key_commitment::{
    AkpDidDocumentAnchorView, DidDocumentAnchor, DidDocumentAnchorConstructorParams,
    DidDocumentAnchorFormDescriptor, DidDocumentAnchorReceiptParams, DidDocumentAnchorView,
    DidKeyAgreementSuiteIdentifier, DidVerificationMethodEncoding, HandshakeKeyCommitment,
    HandshakeKeyCommitmentConstructorParams, HandshakeKeyCommitmentFormDescriptor,
    HandshakeKeyCommitmentView, InitialPqKeyCommitmentView, MULTICODEC_MLDSA87_PUB_CODE,
    MultikeyDidDocumentAnchorView, OnChainDidDocumentAnchorView, PqKeyCommitment,
    PqKeyCommitmentConstructorParams, PqKeyCommitmentFormDescriptor, PqKeyCommitmentReceiptParams,
    PqKeyCommitmentView, ReplayKeyingModeIdentifier, RotationGuardedPqKeyCommitmentView,
    SignatureSchemeId,
};

use signature_port::error::SignatureDisposition;

use super::interface::{
    DID_JCS_ANCHOR_DIGEST_DOMAIN_TAG, ENVELOPE_PUBLIC_KEY_DIGEST_DOMAIN_TAG,
    RFC9964_AKP_THUMBPRINT_DOMAIN_TAG,
};

pub(super) const TEST_AKP_JCS_JSON: &str = "{\"@context\":[\"https://www.w3.org/ns/cid/v1\"],\"authentication\":[\"did:example:pub#auth\"],\"id\":\"did:example:pub\",\"keyAgreement\":[{\"id\":\"did:example:pub#enc\",\"type\":\"ChainTorrentModuleLweEnvelopeKey2026\"}],\"verificationMethod\":[{\"controller\":\"did:example:pub\",\"id\":\"did:example:pub#auth\",\"publicKeyJwk\":{\"alg\":\"ML-DSA-87\",\"kty\":\"AKP\",\"pub\":\"dGVzdC1wdWItbWxkc2E4Nw\"},\"type\":\"JsonWebKey\"}]}";

pub(super) const TEST_AKP_CANONICAL_JWK: &str =
    "{\"alg\":\"ML-DSA-87\",\"kty\":\"AKP\",\"pub\":\"dGVzdC1wdWItbWxkc2E4Nw\"}";

pub(super) const TEST_MULTIKEY_JCS_JSON: &str = "{\"@context\":[\"https://www.w3.org/ns/cid/v1\"],\"authentication\":[\"did:example:pub#auth\"],\"id\":\"did:example:pub\",\"keyAgreement\":[{\"id\":\"did:example:pub#enc\",\"type\":\"ChainTorrentModuleLweEnvelopeKey2026\"}],\"verificationMethod\":[{\"controller\":\"did:example:pub\",\"id\":\"did:example:pub#auth\",\"publicKeyMultibase\":\"z6MktTestMultikeyMlDsa87\",\"type\":\"Multikey\"}]}";

pub(super) fn make_evm_principal(byte: u8) -> PrincipalId {
    PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes: [byte; 20] }),
    })
    .expect("valid EvmBytes20 principal")
}

pub(super) fn make_pq_principal(byte: u8) -> PrincipalId {
    PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
        view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
            bytes: [byte; BYTES64_IDENTIFIER_BYTES],
        }),
    })
    .expect("valid ProtocolBytes64 principal")
}

pub(super) fn make_handshake(byte: u8) -> HandshakeKeyCommitment {
    HandshakeKeyCommitment::try_new(HandshakeKeyCommitmentConstructorParams {
        form_descriptor: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
        view: HandshakeKeyCommitmentView {
            scheme_id: SignatureSchemeId::MlDsa87,
            commitment: [byte; BYTES64_IDENTIFIER_BYTES],
        },
    })
    .expect("valid handshake commitment")
}

pub(super) fn make_initial_pq(byte: u8) -> PqKeyCommitment {
    PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
        form_descriptor: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        view: PqKeyCommitmentView::InitialAnchor(InitialPqKeyCommitmentView {
            scheme_id: SignatureSchemeId::MlDsa87,
            commitment: [byte; BYTES64_IDENTIFIER_BYTES],
        }),
    })
    .expect("valid initial pq commitment")
}

pub(super) fn make_rotated_pq(prev_byte: u8, new_byte: u8) -> PqKeyCommitment {
    PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
        form_descriptor: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
        view: PqKeyCommitmentView::RotationGuarded(RotationGuardedPqKeyCommitmentView {
            scheme_id: SignatureSchemeId::MlDsa87,
            previous_commitment: [prev_byte; BYTES64_IDENTIFIER_BYTES],
            new_commitment: [new_byte; BYTES64_IDENTIFIER_BYTES],
            explicit_rotation_nonce: 1,
            authorizing_mldsa87_public_key: vec![0x61_u8; 2_592],
            mldsa87_self_signature: vec![0x62_u8; 4_627],
        }),
    })
    .expect("valid rotation-guarded pq commitment")
}

pub(super) fn hash_bytes64(
    hashing_deps: &HashingCallDeps,
    domain_tag_bytes: &[u8],
    data: &[u8],
) -> [u8; BYTES64_IDENTIFIER_BYTES] {
    let domain_tag = HashingDomainTag::try_new(HashingDomainTagConstructorParams {
        customization_mode: HashingCustomizationMode::DomainSeparated,
        tag_bytes: domain_tag_bytes.to_vec(),
    })
    .expect("valid domain tag");
    let max_payload_bytes = u32::try_from(data.len().max(1)).expect("data fits u32");
    let byte_input = HashingByteInputProduct::try_new(HashingByteInputProductConstructorParams {
        form: HashingByteInputForm {
            input_role: HashingByteInputRole::DomainMessage,
            max_payload_bytes,
        },
        view: HashingByteInputView {
            input_role: HashingByteInputRole::DomainMessage,
            payload_bytes: data.to_vec(),
        },
    })
    .expect("valid byte input");
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let output = call_hashing(
        hashing_deps,
        HashingCallParams {
            identifier: HashingIdentifier::CtMerkle,
            plan_params: HashingStagePlanParams::DigestBytes64 {
                expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
                domain_tag,
                secret_output_form: None,
            },
        },
        HashingPortPayload {
            idempotency_key: key,
            envelope: HashingInvocationEnvelope::Fresh(HashingInput::DigestBytes64 {
                public_prefix: None,
                source: HashingDigestSourceInput::PublicBytes(byte_input),
            }),
        },
    )
    .expect("real CtMerkle hashing succeeds");
    if let HashingOutput::DigestBytes64 {
        digest: HashingDigestOutput::PublicDigest(product),
    } = output
    {
        product
            .decode_receipt(DecodeHashingBytes64DigestParams {
                accepted_form: product.form(),
            })
            .expect("valid digest receipt")
            .view
            .digest_bytes
    } else {
        panic!("expected DigestBytes64 PublicDigest");
    }
}

pub(super) fn canonical_envelope_pk_preimage(pk: &EnvelopePublicKeyProduct) -> Vec<u8> {
    let form = pk.form_descriptor();
    let view = pk
        .decode_receipt(EnvelopePublicKeyProductReceiptParams {
            accepted_form: form,
        })
        .expect("valid envelope pk");
    let mut bytes = Vec::new();
    bytes.push(form.wire_code());
    match view {
        EnvelopePublicKeyView::ModuleLweCat5Recipient(v)
        | EnvelopePublicKeyView::ModuleLweCat3Recipient(v) => {
            let suite = v
                .suite_id
                .decode_receipt(CompatibilitySuiteIdReceiptParams {
                    accepted_form: v.suite_id.form_descriptor(),
                })
                .expect("valid suite");
            bytes.extend_from_slice(&suite.bytes);
            bytes.extend_from_slice(&v.matrix_seed_b);
            bytes.extend_from_slice(&v.public_vector_t_b);
        }
        EnvelopePublicKeyView::ElGamalBls12_381Recipient(v) => {
            let suite = v
                .suite_id
                .decode_receipt(CompatibilitySuiteIdReceiptParams {
                    accepted_form: v.suite_id.form_descriptor(),
                })
                .expect("valid suite");
            bytes.extend_from_slice(&suite.bytes);
            bytes.extend_from_slice(&v.pk1_g1);
            bytes.extend_from_slice(&v.pk2_g2);
        }
        EnvelopePublicKeyView::ElGamalBn254Recipient(v) => {
            let suite = v
                .suite_id
                .decode_receipt(CompatibilitySuiteIdReceiptParams {
                    accepted_form: v.suite_id.form_descriptor(),
                })
                .expect("valid suite");
            bytes.extend_from_slice(&suite.bytes);
            bytes.extend_from_slice(&v.pk1_g1);
            bytes.extend_from_slice(&v.pk2_g2);
        }
        EnvelopePublicKeyView::AlternativeDDualRecipient(v) => {
            let suite = v
                .suite_id
                .decode_receipt(CompatibilitySuiteIdReceiptParams {
                    accepted_form: v.suite_id.form_descriptor(),
                })
                .expect("valid suite");
            bytes.extend_from_slice(&suite.bytes);
            bytes.extend_from_slice(&v.matrix_seed_b);
            bytes.extend_from_slice(&v.public_vector_t_b);
            bytes.extend_from_slice(&v.pk1_g1);
            bytes.extend_from_slice(&v.pk2_g2);
        }
        EnvelopePublicKeyView::MlKem1024PairwiseEphemeral(_)
        | EnvelopePublicKeyView::MlKem1024P384PairwiseEphemeral(_) => {
            panic!("pairwise envelope key not admitted for publisher authority");
        }
    }
    bytes
}

pub(super) fn build_consistent_did_anchor(
    hashing_deps: &HashingCallDeps,
    form: DidDocumentAnchorFormDescriptor,
) -> (DidDocumentAnchor, [u8; BYTES64_IDENTIFIER_BYTES]) {
    match form {
        DidDocumentAnchorFormDescriptor::OnChainJcsDigest => {
            let digest = hash_bytes64(
                hashing_deps,
                DID_JCS_ANCHOR_DIGEST_DOMAIN_TAG,
                TEST_AKP_JCS_JSON.as_bytes(),
            );
            let anchor = DidDocumentAnchor::try_new(DidDocumentAnchorConstructorParams {
                form_descriptor: form,
                view: DidDocumentAnchorView::OnChainJcsDigest(OnChainDidDocumentAnchorView {
                    jcs_anchor_digest: digest,
                }),
            })
            .expect("valid OnChainJcsDigest anchor");
            (anchor, digest)
        }
        DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile => {
            let digest = hash_bytes64(
                hashing_deps,
                DID_JCS_ANCHOR_DIGEST_DOMAIN_TAG,
                TEST_AKP_JCS_JSON.as_bytes(),
            );
            let thumbprint = hash_bytes64(
                hashing_deps,
                RFC9964_AKP_THUMBPRINT_DOMAIN_TAG,
                TEST_AKP_CANONICAL_JWK.as_bytes(),
            );
            let anchor = DidDocumentAnchor::try_new(DidDocumentAnchorConstructorParams {
                form_descriptor: form,
                view: DidDocumentAnchorView::W3cCidRfc9964AkpProfile(AkpDidDocumentAnchorView {
                    jcs_anchor_digest: digest,
                    authentication_scheme: SignatureSchemeId::MlDsa87,
                    verification_method_encoding: DidVerificationMethodEncoding::JsonWebKeyAkp,
                    akp_sha512_thumbprint: thumbprint,
                    key_agreement_suite:
                        DidKeyAgreementSuiteIdentifier::ChainTorrentModuleLweEnvelopeKey2026,
                    jcs_canonical_utf8_json: TEST_AKP_JCS_JSON.to_owned(),
                }),
            })
            .expect("valid AKP DID anchor");
            (anchor, digest)
        }
        DidDocumentAnchorFormDescriptor::W3cCidMultikeyDocument => {
            let digest = hash_bytes64(
                hashing_deps,
                DID_JCS_ANCHOR_DIGEST_DOMAIN_TAG,
                TEST_MULTIKEY_JCS_JSON.as_bytes(),
            );
            let anchor = DidDocumentAnchor::try_new(DidDocumentAnchorConstructorParams {
                form_descriptor: form,
                view: DidDocumentAnchorView::W3cCidMultikeyDocument(
                    MultikeyDidDocumentAnchorView {
                        jcs_anchor_digest: digest,
                        authentication_scheme: SignatureSchemeId::MlDsa87,
                        verification_method_encoding: DidVerificationMethodEncoding::Multikey,
                        multicodec_prefix: MULTICODEC_MLDSA87_PUB_CODE,
                        key_agreement_suite:
                            DidKeyAgreementSuiteIdentifier::ChainTorrentModuleLweEnvelopeKey2026,
                        jcs_canonical_utf8_json: TEST_MULTIKEY_JCS_JSON.to_owned(),
                    },
                ),
            })
            .expect("valid Multikey DID anchor");
            (anchor, digest)
        }
    }
}

pub(super) fn build_consistent_envelope_and_pop(
    hashing_deps: &HashingCallDeps,
    principal: &PrincipalId,
    handshake: &HandshakeKeyCommitment,
    pk_form: EnvelopePublicKeyFormDescriptor,
    pop_form: PopStatementFormDescriptor,
) -> (
    CompatibilitySuiteId,
    EnvelopePublicKeyProduct,
    PopStatementProduct,
    [u8; BYTES64_IDENTIFIER_BYTES],
) {
    let suite_id = CompatibilitySuiteId::try_new(CompatibilitySuiteIdConstructorParams {
        form_descriptor: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        view: CompatibilitySuiteIdView {
            bytes: [0x24_u8; BYTES64_IDENTIFIER_BYTES],
        },
    })
    .expect("valid suite id");
    let pk_view = match pk_form {
        EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient => {
            EnvelopePublicKeyView::ModuleLweCat5Recipient(MlweEnvelopePublicKeyView {
                suite_id: suite_id.clone(),
                matrix_seed_b: [0x31_u8; 32],
                public_vector_t_b: vec![0x32_u8; 1_024],
            })
        }
        EnvelopePublicKeyFormDescriptor::ModuleLweCat3Recipient => {
            EnvelopePublicKeyView::ModuleLweCat3Recipient(MlweEnvelopePublicKeyView {
                suite_id: suite_id.clone(),
                matrix_seed_b: [0x33_u8; 32],
                public_vector_t_b: vec![0x34_u8; 1_024],
            })
        }
        EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient => {
            EnvelopePublicKeyView::ElGamalBls12_381Recipient(ElGamalBls12_381PublicKeyView {
                suite_id: suite_id.clone(),
                pk1_g1: [0x35_u8; 128],
                pk2_g2: [0x36_u8; 256],
            })
        }
        EnvelopePublicKeyFormDescriptor::ElGamalBn254Recipient => {
            EnvelopePublicKeyView::ElGamalBn254Recipient(ElGamalBn254PublicKeyView {
                suite_id: suite_id.clone(),
                pk1_g1: [0x37_u8; 64],
                pk2_g2: [0x38_u8; 128],
            })
        }
        EnvelopePublicKeyFormDescriptor::AlternativeDDualRecipient => {
            EnvelopePublicKeyView::AlternativeDDualRecipient(AlternativeDPublicKeyView {
                suite_id: suite_id.clone(),
                matrix_seed_b: [0x39_u8; 32],
                public_vector_t_b: vec![0x3A_u8; 1_024],
                pk1_g1: [0x3B_u8; 128],
                pk2_g2: [0x3C_u8; 256],
            })
        }
        EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral
        | EnvelopePublicKeyFormDescriptor::MlKem1024P384PairwiseEphemeral => {
            panic!("pairwise envelope pk not supported here");
        }
    };
    let pk = EnvelopePublicKeyProduct::try_new(EnvelopePublicKeyProductConstructorParams {
        form_descriptor: pk_form,
        view: pk_view,
    })
    .expect("valid envelope public key");
    let digest = hash_bytes64(
        hashing_deps,
        ENVELOPE_PUBLIC_KEY_DIGEST_DOMAIN_TAG,
        &canonical_envelope_pk_preimage(&pk),
    );
    let pop_view = match pop_form {
        PopStatementFormDescriptor::MlweCat5T1ShortKeyPop => {
            PopStatementView::MlweCat5T1ShortKeyPop(MlweT1PopStatementView {
                suite_id: suite_id.clone(),
                recipient_principal: principal.clone(),
                signer_key_commitment: handshake.clone(),
                public_key_digest: digest,
                t1_pop_proof_bytes: vec![0x41_u8; 1_024],
            })
        }
        PopStatementFormDescriptor::MlweCat3T1ShortKeyPop => {
            PopStatementView::MlweCat3T1ShortKeyPop(MlweT1PopStatementView {
                suite_id: suite_id.clone(),
                recipient_principal: principal.clone(),
                signer_key_commitment: handshake.clone(),
                public_key_digest: digest,
                t1_pop_proof_bytes: vec![0x42_u8; 1_024],
            })
        }
        PopStatementFormDescriptor::SchnorrBls12_381Pop => {
            PopStatementView::SchnorrBls12_381Pop(SchnorrBls12_381PopStatementView {
                suite_id: suite_id.clone(),
                recipient_principal: principal.clone(),
                signer_key_commitment: handshake.clone(),
                public_key_digest: digest,
                commitment_r1_g1: [0x43_u8; 128],
                response_s1: [0x44_u8; 32],
                commitment_r2_g2: [0x45_u8; 256],
                response_s2: [0x46_u8; 32],
            })
        }
        PopStatementFormDescriptor::SchnorrBn254Pop => {
            PopStatementView::SchnorrBn254Pop(SchnorrBn254PopStatementView {
                suite_id: suite_id.clone(),
                recipient_principal: principal.clone(),
                signer_key_commitment: handshake.clone(),
                public_key_digest: digest,
                commitment_r1_g1: [0x47_u8; 64],
                response_s1: [0x48_u8; 32],
                commitment_r2_g2: [0x49_u8; 128],
                response_s2: [0x4A_u8; 32],
            })
        }
        PopStatementFormDescriptor::AlternativeDDualPop => {
            PopStatementView::AlternativeDDualPop(AlternativeDDualPopStatementView {
                suite_id: suite_id.clone(),
                recipient_principal: principal.clone(),
                signer_key_commitment: handshake.clone(),
                public_key_digest: digest,
                t1_pop_proof_bytes: vec![0x4B_u8; 1_024],
                commitment_r1_g1: [0x4C_u8; 128],
                response_s1: [0x4D_u8; 32],
                commitment_r2_g2: [0x4E_u8; 256],
                response_s2: [0x4F_u8; 32],
            })
        }
        PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding
        | PopStatementFormDescriptor::MlKem1024P384PairwiseDeviceBinding => {
            panic!("pairwise pop not supported here");
        }
    };
    let pop = PopStatementProduct::try_new(PopStatementProductConstructorParams {
        form_descriptor: pop_form,
        view: pop_view,
    })
    .expect("valid pop statement");
    (suite_id, pk, pop, digest)
}

fn to_on_chain_pq_anchor(pq_commitment: &PqKeyCommitment) -> PqKeyCommitment {
    let commitment = match pq_commitment
        .decode_receipt(PqKeyCommitmentReceiptParams {
            accepted_form: pq_commitment.form_descriptor(),
        })
        .expect("valid test pq commitment")
    {
        PqKeyCommitmentView::InitialAnchor(v) => v.commitment,
        PqKeyCommitmentView::RotationGuarded(v) => v.previous_commitment,
    };
    PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
        form_descriptor: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        view: PqKeyCommitmentView::InitialAnchor(InitialPqKeyCommitmentView {
            scheme_id: SignatureSchemeId::MlDsa87,
            commitment,
        }),
    })
    .expect("valid InitialMlDsa87Anchor")
}

fn to_on_chain_jcs_anchor(did_anchor: &DidDocumentAnchor) -> DidDocumentAnchor {
    let digest = match did_anchor
        .decode_receipt(DidDocumentAnchorReceiptParams {
            accepted_form: did_anchor.form_descriptor(),
        })
        .expect("valid test did anchor")
    {
        DidDocumentAnchorView::OnChainJcsDigest(v) => v.jcs_anchor_digest,
        DidDocumentAnchorView::W3cCidRfc9964AkpProfile(v) => v.jcs_anchor_digest,
        DidDocumentAnchorView::W3cCidMultikeyDocument(v) => v.jcs_anchor_digest,
    };
    DidDocumentAnchor::try_new(DidDocumentAnchorConstructorParams {
        form_descriptor: DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
        view: DidDocumentAnchorView::OnChainJcsDigest(OnChainDidDocumentAnchorView {
            jcs_anchor_digest: digest,
        }),
    })
    .expect("valid OnChainJcsDigest anchor")
}

pub(super) struct AccountStateFixtureParams {
    pub(super) reference: SettlementReference,
    pub(super) principal: PrincipalId,
    pub(super) handshake: HandshakeKeyCommitment,
    pub(super) pq_commitment: PqKeyCommitment,
    pub(super) did_anchor: DidDocumentAnchor,
    pub(super) suite_id: CompatibilitySuiteId,
    pub(super) pk: EnvelopePublicKeyProduct,
    pub(super) pop_form: PopStatementFormDescriptor,
    pub(super) pk_digest: [u8; BYTES64_IDENTIFIER_BYTES],
}

pub(super) fn build_account_state(params: AccountStateFixtureParams) -> ChainAccountStateView {
    let chain = params.reference.chain_identifier();
    let device = AccountDeviceSignerEntry::try_new(AccountDeviceSignerEntryConstructorParams {
        chain_identifier: chain,
        scheme_id: SignatureSchemeId::MlDsa87,
        handshake_key_commitment: params.handshake.clone(),
        role_wire_code: 1,
        permissions_mask: [0xFF_u8; 32],
        has_control_branch_permission: true,
        has_pq_rotation_authority: true,
        admitted_at_unix_seconds: 1_700_000_000,
        revoked_at_unix_seconds: None,
    })
    .expect("valid device signer");
    let registered_key =
        build_registered_envelope_key_record_view(RegisteredEnvelopeKeyRecordViewOverrides {
            account_principal: Some(params.principal.clone()),
            compatibility_suite_id: Some(params.suite_id),
            envelope_algebra: Some(params.pk.form_descriptor().envelope_algebra()),
            public_key: Some(params.pk),
            verified_pop_form: Some(params.pop_form),
            public_key_digest: Some(params.pk_digest),
            registered_at_block_height: Some(params.reference.block_height()),
            ..Default::default()
        });
    let b_freeze = match chain {
        ChainIdentifier::Base => BFreezeContinuityPosture::PreCutoverBaseLive,
        ChainIdentifier::ChainPq => BFreezeContinuityPosture::ImportedHardBFreezeSnapshot,
    };
    ChainAccountStateView::try_new(ChainAccountStateViewConstructorParams {
        settlement_reference: params.reference,
        account_principal: params.principal,
        primary_handshake_key: params.handshake,
        pq_key_commitment: to_on_chain_pq_anchor(&params.pq_commitment),
        did_document_anchor: to_on_chain_jcs_anchor(&params.did_anchor),
        next_intent_nonce: IntentNonce::try_new(IntentNonceConstructorParams {
            replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
            counter: 1,
        })
        .expect("valid intent nonce"),
        b_freeze_continuity: b_freeze,
        device_signers: vec![device],
        registered_envelope_keys: vec![registered_key],
    })
    .expect("valid account state")
}

pub(super) fn block_on_test<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("tokio current_thread runtime builds")
        .block_on(future)
}

pub(super) fn default_sig_rejected_disposition() -> SignatureDisposition {
    SignatureDisposition::ValueRefusal
}
