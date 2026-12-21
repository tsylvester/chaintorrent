//! Multi-sample seeded `proptest` valid-form product builders covering every closed form descriptor, boundary extreme, and interior range for [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use proptest::prelude::{Just, Strategy, any, prop_oneof};
use proptest::sample::select;
use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, HashCardUpstreamAttestationView, MAX_ATTESTED_STATEMENT_BYTES,
    MIN_ATTESTED_STATEMENT_BYTES, MIN_UPSTREAM_SIGNATURE_BYTES, ML_DSA_65_SIGNATURE_BYTES,
    SignedUpstreamAttestationView, SuiteChainFormsIdentifier,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, arb_deployment_id, arb_parameter_set_digest,
    arb_principal_id_for_form,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
    ML_DSA_87_SIGNATURE_BYTES, PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier,
    SignatureSchemeId, arb_did_document_anchor_for_form, arb_handshake_key_commitment_for_form,
    arb_pq_key_commitment_for_form,
};

use super::interface::{
    CapabilityLayerSetStrategy, DidAnchorRecordFormDescriptor,
    EscrowIdentityCommitmentFormDescriptor, Fixed64Strategy, IdentityCapabilityLayer,
    MAX_SOURCE_PROVENANCE_BYTES, PublisherAuthorityBindingFormDescriptor, SourceProvenanceStrategy,
    UpstreamAttestationStrategy,
};
use super::interface_conformance::{
    DidAnchorRecordProductStrategy, EscrowIdentityCommitmentProductStrategy,
    PublisherAuthorityBindingProductStrategy,
};
use super::interface_products::{
    DidAnchorRecordConstructorParams, DidAnchorRecordProduct, DidAnchorRecordView,
    EscrowIdentityCommitmentConstructorParams, EscrowIdentityCommitmentProduct,
    EscrowIdentityCommitmentView, PublisherAuthorityBindingConstructorParams,
    PublisherAuthorityBindingProduct, PublisherAuthorityBindingView,
};
use super::mock::extract_did_anchor_digest;

const RECIPIENT_ENVELOPE_AND_POP_PAIRS: [(
    EnvelopePublicKeyFormDescriptor,
    PopStatementFormDescriptor,
); 5] = [
    (
        EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
        PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
    ),
    (
        EnvelopePublicKeyFormDescriptor::ModuleLweCat3Recipient,
        PopStatementFormDescriptor::MlweCat3T1ShortKeyPop,
    ),
    (
        EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient,
        PopStatementFormDescriptor::SchnorrBls12_381Pop,
    ),
    (
        EnvelopePublicKeyFormDescriptor::ElGamalBn254Recipient,
        PopStatementFormDescriptor::SchnorrBn254Pop,
    ),
    (
        EnvelopePublicKeyFormDescriptor::AlternativeDDualRecipient,
        PopStatementFormDescriptor::AlternativeDDualPop,
    ),
];

const RECIPIENT_ENVELOPE_FORMS: [EnvelopePublicKeyFormDescriptor; 5] = [
    EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
    EnvelopePublicKeyFormDescriptor::ModuleLweCat3Recipient,
    EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient,
    EnvelopePublicKeyFormDescriptor::ElGamalBn254Recipient,
    EnvelopePublicKeyFormDescriptor::AlternativeDDualRecipient,
];

fn arb_non_zero_bytes64() -> Fixed64Strategy {
    prop_oneof![
        1 => Just([0x01_u8; BYTES64_IDENTIFIER_BYTES]),
        1 => Just([0xFF_u8; BYTES64_IDENTIFIER_BYTES]),
        3 => (any::<[u8; BYTES64_IDENTIFIER_BYTES]>(), 0_usize..BYTES64_IDENTIFIER_BYTES, 1_u8..=u8::MAX)
            .prop_map(|(mut buf, idx, nz)| {
                if buf.iter().all(|&b| b == 0) {
                    buf[idx] = nz;
                }
                buf
            }),
    ]
    .boxed()
}

fn arb_capability_layer_set() -> CapabilityLayerSetStrategy {
    prop_oneof![
        1 => select(IdentityCapabilityLayer::ALL.to_vec()).prop_map(|layer| BTreeSet::from([layer])),
        1 => Just(BTreeSet::from(IdentityCapabilityLayer::ALL)),
        3 => (1_u8..128_u8).prop_map(|mask| {
            let mut set = BTreeSet::new();
            for (idx, &layer) in IdentityCapabilityLayer::ALL.iter().enumerate() {
                if (mask & (1_u8 << idx)) != 0 {
                    set.insert(layer);
                }
            }
            if set.is_empty() {
                set.insert(IdentityCapabilityLayer::PrincipalAccount);
            }
            set
        }),
    ]
    .boxed()
}

fn arb_source_provenance() -> SourceProvenanceStrategy {
    prop_oneof![
        1 => Just("a".to_owned()),
        1 => Just("p".repeat(MAX_SOURCE_PROVENANCE_BYTES)),
        3 => (1_usize..=64_usize, 0x21_u8..=0x7E_u8).prop_map(|(len, ch)| {
            let mut s = String::with_capacity(len);
            for i in 0..len {
                let offset = u8::try_from(i % 93).unwrap_or(0_u8);
                let code = 0x21_u8 + ((ch.wrapping_add(offset)) % 93);
                s.push(char::from(code));
            }
            s
        }),
    ]
    .boxed()
}

fn sig_len_for_scheme(scheme: SignatureSchemeId) -> usize {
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

fn arb_upstream_attestation() -> UpstreamAttestationStrategy {
    let signed = (
        arb_non_zero_bytes64(),
        select(vec![
            SignatureSchemeId::MlDsa87,
            SignatureSchemeId::MlDsa65,
            SignatureSchemeId::Ed25519,
            SignatureSchemeId::EcdsaP256,
            SignatureSchemeId::EcdsaP384,
            SignatureSchemeId::Secp256k1,
            SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512,
            SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512,
        ]),
        prop_oneof![
            1 => Just(vec![0xAB_u8; MIN_ATTESTED_STATEMENT_BYTES]),
            1 => Just(vec![0xCD_u8; MAX_ATTESTED_STATEMENT_BYTES]),
            3 => (1_usize..=128_usize, 1_u8..=u8::MAX).prop_map(|(len, fill)| vec![fill; len]),
        ],
        1_u8..=u8::MAX,
    )
        .prop_map(|(source_key_id, scheme, statement, sig_fill)| {
            let sig_len = sig_len_for_scheme(scheme);
            HashCardUpstreamAttestationView::SignedSourceStatement(SignedUpstreamAttestationView {
                source_key_id,
                attestation_scheme: scheme,
                attested_statement_bytes: statement,
                signature_bytes: vec![sig_fill; sig_len],
            })
        });
    prop_oneof![
        1 => Just(HashCardUpstreamAttestationView::RecordedAbsence),
        2 => signed,
    ]
    .boxed()
}

/// Multi-sample seeded `proptest` builder emitting valid [`PublisherAuthorityBindingProduct`] instances for `form_descriptor`.
pub fn arb_publisher_authority_binding_product_for_form(
    form_descriptor: PublisherAuthorityBindingFormDescriptor,
) -> PublisherAuthorityBindingProductStrategy {
    let chain_forms = form_descriptor.chain_forms();
    let principal_strat = arb_principal_id_for_form(form_descriptor.principal_form());
    let handshake_strat = if form_descriptor.requires_post_quantum_or_hybrid_handshake() {
        arb_handshake_key_commitment_for_form(
            HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
        )
    } else {
        prop_oneof![
            arb_handshake_key_commitment_for_form(
                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            ),
            arb_handshake_key_commitment_for_form(
                HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
            ),
        ]
        .boxed()
    };
    let pq_strat = prop_oneof![
        arb_pq_key_commitment_for_form(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
        arb_pq_key_commitment_for_form(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87),
    ];
    let did_strat = prop_oneof![
        arb_did_document_anchor_for_form(DidDocumentAnchorFormDescriptor::OnChainJcsDigest),
        arb_did_document_anchor_for_form(DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile),
        arb_did_document_anchor_for_form(DidDocumentAnchorFormDescriptor::W3cCidMultikeyDocument),
    ];
    (
        principal_strat,
        handshake_strat,
        pq_strat,
        did_strat,
        select(RECIPIENT_ENVELOPE_AND_POP_PAIRS.to_vec()),
        arb_non_zero_bytes64(),
        arb_capability_layer_set(),
        select(vec![
            ReplayKeyingModeIdentifier::IntentCounter,
            ReplayKeyingModeIdentifier::VoucherIdentifier,
            ReplayKeyingModeIdentifier::RotationCounter,
        ]),
    )
        .prop_map(
            move |(
                principal_id,
                handshake_key_commitment,
                pq_key_commitment,
                did_document_anchor,
                (envelope_public_key_form, pop_statement_form),
                envelope_public_key_digest,
                capability_layers,
                replay_keying_mode,
            )| {
                PublisherAuthorityBindingProduct::try_new(
                    PublisherAuthorityBindingConstructorParams {
                        form_descriptor,
                        view: PublisherAuthorityBindingView {
                            authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
                            chain_forms,
                            principal_id,
                            handshake_key_commitment,
                            pq_key_commitment,
                            did_document_anchor,
                            envelope_public_key_form,
                            pop_statement_form,
                            envelope_public_key_digest,
                            capability_layers,
                            replay_keying_mode,
                        },
                    },
                )
                .expect("seeded PublisherAuthorityBindingProduct satisfies try_new invariants")
            },
        )
        .boxed()
}

/// Multi-sample seeded `proptest` builder covering every closed [`PublisherAuthorityBindingFormDescriptor`] variant.
pub fn arb_publisher_authority_binding_product() -> PublisherAuthorityBindingProductStrategy {
    select(PublisherAuthorityBindingFormDescriptor::ALL.to_vec())
        .prop_flat_map(arb_publisher_authority_binding_product_for_form)
        .boxed()
}

/// Multi-sample seeded `proptest` builder emitting valid [`EscrowIdentityCommitmentProduct`] instances for `form_descriptor`.
pub fn arb_escrow_identity_commitment_product_for_form(
    form_descriptor: EscrowIdentityCommitmentFormDescriptor,
) -> EscrowIdentityCommitmentProductStrategy {
    (
        select(vec![
            SuiteChainFormsIdentifier::Evm,
            SuiteChainFormsIdentifier::ChainPq,
        ]),
        arb_deployment_id(),
        arb_non_zero_bytes64(),
        arb_parameter_set_digest(),
        arb_source_provenance(),
        arb_upstream_attestation(),
        arb_non_zero_bytes64(),
    )
        .prop_map(
            move |(
                chain_forms,
                deployment_id,
                asset_root,
                escrow_parameter_set,
                source_provenance,
                upstream_attestation,
                mut candidate_dead_root,
            )| {
                let superseded_dead_root = if form_descriptor.requires_superseded_dead_root() {
                    if candidate_dead_root == asset_root {
                        candidate_dead_root[0] ^= 0xFF;
                        if candidate_dead_root.iter().all(|&b| b == 0) {
                            candidate_dead_root[1] = 0x01;
                        }
                    }
                    Some(candidate_dead_root)
                } else {
                    None
                };
                EscrowIdentityCommitmentProduct::try_new(
                    EscrowIdentityCommitmentConstructorParams {
                        form_descriptor,
                        view: EscrowIdentityCommitmentView {
                            authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
                            chain_forms,
                            deployment_id,
                            asset_root,
                            escrow_parameter_set,
                            source_provenance,
                            upstream_attestation,
                            superseded_dead_root,
                        },
                    },
                )
                .expect("seeded EscrowIdentityCommitmentProduct satisfies try_new invariants")
            },
        )
        .boxed()
}

/// Multi-sample seeded `proptest` builder covering every closed [`EscrowIdentityCommitmentFormDescriptor`] variant.
pub fn arb_escrow_identity_commitment_product() -> EscrowIdentityCommitmentProductStrategy {
    select(EscrowIdentityCommitmentFormDescriptor::ALL.to_vec())
        .prop_flat_map(arb_escrow_identity_commitment_product_for_form)
        .boxed()
}

/// Multi-sample seeded `proptest` builder emitting valid [`DidAnchorRecordProduct`] instances for `form_descriptor`.
pub fn arb_did_anchor_record_product_for_form(
    form_descriptor: DidAnchorRecordFormDescriptor,
) -> DidAnchorRecordProductStrategy {
    let chain_forms = form_descriptor.chain_forms();
    let principal_strat = arb_principal_id_for_form(form_descriptor.principal_form());
    let did_strat = arb_did_document_anchor_for_form(form_descriptor.did_document_anchor_form());
    let pq_strat = prop_oneof![
        arb_pq_key_commitment_for_form(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
        arb_pq_key_commitment_for_form(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87),
    ];
    (
        principal_strat,
        did_strat,
        pq_strat,
        select(RECIPIENT_ENVELOPE_FORMS.to_vec()),
    )
        .prop_map(
            move |(
                principal_id,
                did_document_anchor,
                pq_anchor_commitment,
                envelope_public_key_form,
            )| {
                let on_chain_jcs_digest = extract_did_anchor_digest(&did_document_anchor);
                DidAnchorRecordProduct::try_new(DidAnchorRecordConstructorParams {
                    form_descriptor,
                    view: DidAnchorRecordView {
                        chain_forms,
                        principal_id,
                        did_document_anchor,
                        on_chain_jcs_digest,
                        pq_anchor_commitment,
                        envelope_public_key_form,
                    },
                })
                .expect("seeded DidAnchorRecordProduct satisfies try_new invariants")
            },
        )
        .boxed()
}

/// Multi-sample seeded `proptest` builder covering every closed [`DidAnchorRecordFormDescriptor`] variant.
pub fn arb_did_anchor_record_product() -> DidAnchorRecordProductStrategy {
    select(DidAnchorRecordFormDescriptor::ALL.to_vec())
        .prop_flat_map(arb_did_anchor_record_product_for_form)
        .boxed()
}
