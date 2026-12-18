//! Concrete-free [`ProtocolProductsValidSampleSource`] composing `ParameterSetDigest`-aligned [`protocol_products`] fixtures across all seven [`DeliveryProofIdentifier`] members and every admitted stage combination.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::MIN_SECRET_BYTE_LENGTH;
use boundary_wrappers::single_use_wrapper::{MIN_SINGLE_USE_BYTE_LENGTH, SingleUseFormDescriptor};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::credential_forms::{
    AlternativeDParameterSetMaterialView, BLS12_381_EIP2537_G1_BYTES, BLS12_381_EIP2537_G2_BYTES,
    BN254_EIP196_G1_BYTES, BN254_EIP197_G2_BYTES, BonehBoyenBls12_381ParameterSetMaterialView,
    BonehBoyenBn254ParameterSetMaterialView, C12MpParameterSetMaterialView, EIP2537_FP_WORD_BYTES,
    EIP2537_FP_ZERO_PAD_BYTES, MAX_C12_MP_HINT_Z_PUB_BYTES, MAX_C12_MP_MATRIX_A_BYTES,
    MAX_C12_MP_SYNDROME_U_BYTES, MIN_C12_MP_HINT_Z_PUB_BYTES, MIN_C12_MP_MATRIX_A_BYTES,
    MIN_C12_MP_SYNDROME_U_BYTES, ParameterSetFormDescriptor, ParameterSetProduct,
    ParameterSetProductConstructorParams, ParameterSetView,
};
use protocol_products::delivery_statements::DeliveryPurpose;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParams,
    CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdView, ParameterSetDigest,
    ParameterSetDigestConstructorParams, ParameterSetDigestFormDescriptor, ParameterSetDigestView,
};

use crate::declaration::{
    DeliveryProofAuthorSecretSlotExpectation, DeliveryProofIdentifier,
    DeliveryProofMemberDeclaration, DeliveryProofOperationKind, DeliveryProofStagePlanParams,
    DeliveryProofWitnessSlotExpectation, DeliveryProofWrapCoinsSlotExpectation,
};
use crate::port::{
    DeliveryProofAddressingForms, DeliveryProofInvocationEnvelope, ProveMintInput,
    ProveTransferInput, VerifyDeliveryInput,
};

use super::interface::{
    BuildValidEnvelopeParams, BuildValidEnvelopePayload, IDeliveryProofValidSampleSource,
    ProtocolProductsValidSampleSource,
};
use super::mock_sample_products::{
    build_author_secret_for_form, build_proof_product_for_form_and_binding, build_witness_for_form,
    build_wrap_coins_for_form,
};
use super::mock_sample_statements::build_statement_for_profile;

#[derive(Clone, Copy)]
pub(super) struct SeedCursor {
    state: u64,
}

impl SeedCursor {
    pub(super) const fn new(seed: u64) -> Self {
        Self {
            state: seed.wrapping_add(0x9E37_79B9_7F4A_7C15_u64),
        }
    }

    pub(super) fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15_u64);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9_u64);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB_u64);
        z ^ (z >> 31)
    }

    pub(super) fn next_non_zero_byte(&mut self) -> u8 {
        let raw = u8::try_from(self.next_u64() % 255_u64).expect("modulo 255 fits in u8");
        raw.saturating_add(1_u8)
    }

    pub(super) fn next_distinct_non_zero_byte(&mut self, avoid: u8) -> u8 {
        let candidate = self.next_non_zero_byte();
        if candidate == avoid {
            if candidate == u8::MAX {
                1_u8
            } else {
                candidate.saturating_add(1_u8)
            }
        } else {
            candidate
        }
    }
}

pub(super) fn canonical_declaration_for_member(
    identifier: DeliveryProofIdentifier,
) -> DeliveryProofMemberDeclaration {
    DeliveryProofMemberDeclaration::try_new(
        identifier
            .declaration_params()
            .expect("canonical declaration_params succeed for every DeliveryProofIdentifier"),
    )
    .expect("canonical DeliveryProofMemberDeclaration::try_new succeeds for every member")
}

pub(super) fn admitted_stages_for_declaration(
    declaration: &DeliveryProofMemberDeclaration,
) -> Vec<DeliveryProofStagePlanParams> {
    let mut stages = Vec::new();
    for operation in DeliveryProofOperationKind::ALL {
        for purpose in DeliveryPurpose::ALL {
            for &verifier_form in declaration.admitted_verifier_forms() {
                for &credential_form in declaration.admitted_credential_forms() {
                    if !verifier_form.admits_credential_form(credential_form) {
                        continue;
                    }
                    if !operation.admits_purpose(purpose, credential_form.identity_scope()) {
                        continue;
                    }
                    for &chain_forms in declaration.admitted_chain_forms() {
                        stages.push(DeliveryProofStagePlanParams {
                            operation,
                            purpose,
                            verifier_form,
                            credential_form,
                            chain_forms,
                        });
                    }
                }
            }
        }
    }
    stages
}

pub(super) fn default_admitted_stage_for_member(
    identifier: DeliveryProofIdentifier,
) -> DeliveryProofStagePlanParams {
    let declaration = canonical_declaration_for_member(identifier);
    let stages = admitted_stages_for_declaration(&declaration);
    stages
        .iter()
        .copied()
        .find(|stage| stage.chain_forms == SuiteChainFormsIdentifier::ChainPq)
        .or_else(|| stages.into_iter().next())
        .expect("every DeliveryProofIdentifier admits at least one stage combination")
}

pub(super) fn select_bounded_length(
    min_len: usize,
    max_len: usize,
    mode_slot: u64,
    cursor: &mut SeedCursor,
) -> usize {
    if min_len >= max_len {
        return min_len;
    }
    match mode_slot {
        0 => min_len,
        1 => max_len,
        _ => {
            let span_cap = max_len.saturating_sub(min_len).min(1_024_usize);
            let divisor = u64::try_from(span_cap)
                .expect("span_cap <= 1024 fits in u64")
                .saturating_add(1_u64);
            let rem = cursor.next_u64().checked_rem(divisor).unwrap_or(0_u64);
            let offset = usize::try_from(rem).expect("bounded offset fits in usize");
            min_len.saturating_add(offset).min(max_len)
        }
    }
}

pub(super) fn canonical_eip2537_g1(fill: u8) -> [u8; BLS12_381_EIP2537_G1_BYTES] {
    let mut out = [0_u8; BLS12_381_EIP2537_G1_BYTES];
    let nz = fill.max(1_u8);
    for word in out.as_chunks_mut::<EIP2537_FP_WORD_BYTES>().0 {
        word[EIP2537_FP_ZERO_PAD_BYTES..].fill(nz);
    }
    out
}

pub(super) fn canonical_eip2537_g2(fill: u8) -> [u8; BLS12_381_EIP2537_G2_BYTES] {
    let mut out = [0_u8; BLS12_381_EIP2537_G2_BYTES];
    let nz = fill.max(1_u8);
    for word in out.as_chunks_mut::<EIP2537_FP_WORD_BYTES>().0 {
        word[EIP2537_FP_ZERO_PAD_BYTES..].fill(nz);
    }
    out
}

pub(super) fn build_digest_with_byte(byte: u8) -> ParameterSetDigest {
    ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
        form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        view: ParameterSetDigestView {
            bytes: [byte.max(1_u8); BYTES64_IDENTIFIER_BYTES],
        },
    })
    .expect("non-zero bytes64 construct a valid ParameterSetDigest")
}

pub(super) fn build_parameter_set_for_form(
    form: ParameterSetFormDescriptor,
    digest: &ParameterSetDigest,
    mode_slot: u64,
    cursor: &mut SeedCursor,
) -> ParameterSetProduct {
    let fill = cursor.next_non_zero_byte();
    let matrix_len = select_bounded_length(
        MIN_C12_MP_MATRIX_A_BYTES,
        MAX_C12_MP_MATRIX_A_BYTES,
        mode_slot,
        cursor,
    );
    let syndrome_len = select_bounded_length(
        MIN_C12_MP_SYNDROME_U_BYTES,
        MAX_C12_MP_SYNDROME_U_BYTES,
        mode_slot,
        cursor,
    );
    let hint_len = select_bounded_length(
        MIN_C12_MP_HINT_Z_PUB_BYTES,
        MAX_C12_MP_HINT_Z_PUB_BYTES,
        mode_slot,
        cursor,
    );
    let view = match form {
        ParameterSetFormDescriptor::C12MpCat5Asset => {
            ParameterSetView::C12MpCat5Asset(C12MpParameterSetMaterialView {
                parameter_set_digest: digest.clone(),
                matrix_a_bytes: vec![fill; matrix_len],
                target_syndrome_u_bytes: vec![fill; syndrome_len],
                public_hint_z_pub_bytes: vec![fill; hint_len],
            })
        }
        ParameterSetFormDescriptor::C12MpCat3Asset => {
            ParameterSetView::C12MpCat3Asset(C12MpParameterSetMaterialView {
                parameter_set_digest: digest.clone(),
                matrix_a_bytes: vec![fill; matrix_len],
                target_syndrome_u_bytes: vec![fill; syndrome_len],
                public_hint_z_pub_bytes: vec![fill; hint_len],
            })
        }
        ParameterSetFormDescriptor::BonehBoyenBls12_381Asset => {
            let g1 = canonical_eip2537_g1(fill);
            let g2 = canonical_eip2537_g2(fill);
            ParameterSetView::BonehBoyenBls12_381Asset(
                BonehBoyenBls12_381ParameterSetMaterialView {
                    parameter_set_digest: digest.clone(),
                    g1,
                    u0: g1,
                    u1: g1,
                    g2,
                    hpub: g2,
                },
            )
        }
        ParameterSetFormDescriptor::BonehBoyenBls12_381Entitlement => {
            let g1 = canonical_eip2537_g1(fill);
            let g2 = canonical_eip2537_g2(fill);
            ParameterSetView::BonehBoyenBls12_381Entitlement(
                BonehBoyenBls12_381ParameterSetMaterialView {
                    parameter_set_digest: digest.clone(),
                    g1,
                    u0: g1,
                    u1: g1,
                    g2,
                    hpub: g2,
                },
            )
        }
        ParameterSetFormDescriptor::BonehBoyenBn254Asset => {
            ParameterSetView::BonehBoyenBn254Asset(BonehBoyenBn254ParameterSetMaterialView {
                parameter_set_digest: digest.clone(),
                g1: [fill; BN254_EIP196_G1_BYTES],
                u0: [fill; BN254_EIP196_G1_BYTES],
                u1: [fill; BN254_EIP196_G1_BYTES],
                g2: [fill; BN254_EIP197_G2_BYTES],
                hpub: [fill; BN254_EIP197_G2_BYTES],
            })
        }
        ParameterSetFormDescriptor::BonehBoyenBn254Entitlement => {
            ParameterSetView::BonehBoyenBn254Entitlement(BonehBoyenBn254ParameterSetMaterialView {
                parameter_set_digest: digest.clone(),
                g1: [fill; BN254_EIP196_G1_BYTES],
                u0: [fill; BN254_EIP196_G1_BYTES],
                u1: [fill; BN254_EIP196_G1_BYTES],
                g2: [fill; BN254_EIP197_G2_BYTES],
                hpub: [fill; BN254_EIP197_G2_BYTES],
            })
        }
        ParameterSetFormDescriptor::AlternativeDDualEntitlement => {
            let g1 = canonical_eip2537_g1(fill);
            let g2 = canonical_eip2537_g2(fill);
            ParameterSetView::AlternativeDDualEntitlement(AlternativeDParameterSetMaterialView {
                parameter_set_digest: digest.clone(),
                matrix_a_bytes: vec![fill; matrix_len],
                target_syndrome_u_bytes: vec![fill; syndrome_len],
                public_hint_z_pub_bytes: vec![fill; hint_len],
                g1,
                u0: g1,
                u1: g1,
                g2,
                hpub: g2,
            })
        }
    };
    ParameterSetProduct::try_new(ParameterSetProductConstructorParams {
        form_descriptor: form,
        view,
    })
    .expect("valid ParameterSetView constructs ParameterSetProduct")
}

fn optional_witness_descriptor_for_mode(
    slot: DeliveryProofWitnessSlotExpectation,
    mode_slot: u64,
    cursor: &mut SeedCursor,
) -> Option<SingleUseFormDescriptor> {
    match mode_slot {
        0 => Some(slot.expected_single_use_form(MIN_SINGLE_USE_BYTE_LENGTH)),
        1 => Some(slot.expected_single_use_form(slot.max_encoded_bytes)),
        2 => None,
        _ => {
            let len = select_bounded_length(
                MIN_SINGLE_USE_BYTE_LENGTH,
                slot.max_encoded_bytes,
                mode_slot,
                cursor,
            );
            Some(slot.expected_single_use_form(len))
        }
    }
}

fn optional_wrap_coins_descriptor_for_mode(
    slot: DeliveryProofWrapCoinsSlotExpectation,
    mode_slot: u64,
    cursor: &mut SeedCursor,
) -> Option<SingleUseFormDescriptor> {
    match mode_slot {
        0 => Some(slot.expected_single_use_form(MIN_SINGLE_USE_BYTE_LENGTH)),
        1 => Some(slot.expected_single_use_form(slot.max_encoded_bytes)),
        2 => None,
        _ => {
            let len = select_bounded_length(
                MIN_SINGLE_USE_BYTE_LENGTH,
                slot.max_encoded_bytes,
                mode_slot,
                cursor,
            );
            Some(slot.expected_single_use_form(len))
        }
    }
}

fn optional_author_secret_descriptor_for_mode(
    slot: DeliveryProofAuthorSecretSlotExpectation,
    mode_slot: u64,
    cursor: &mut SeedCursor,
) -> Option<boundary_wrappers::secret_wrapper::SecretFormDescriptor> {
    match mode_slot {
        0 => Some(slot.expected_secret_form(MIN_SECRET_BYTE_LENGTH)),
        1 => Some(slot.expected_secret_form(slot.max_encoded_bytes)),
        2 => None,
        _ => {
            let len = select_bounded_length(
                MIN_SECRET_BYTE_LENGTH,
                slot.max_encoded_bytes,
                mode_slot,
                cursor,
            );
            Some(slot.expected_secret_form(len))
        }
    }
}

impl IDeliveryProofValidSampleSource for ProtocolProductsValidSampleSource {
    fn build_valid_envelope(
        &self,
        params: BuildValidEnvelopeParams,
        payload: BuildValidEnvelopePayload,
    ) -> DeliveryProofInvocationEnvelope {
        let declaration = canonical_declaration_for_member(params.identifier);
        let profile = match declaration.resolve_slot_profile(params.plan_params) {
            Ok(resolved) => resolved,
            Err(_) => {
                let fallback_stage = default_admitted_stage_for_member(params.identifier);
                declaration
                    .resolve_slot_profile(fallback_stage)
                    .expect("default admitted stage resolves cleanly")
            }
        };
        let mode_slot = payload.sample_seed % 5_u64;
        let mut cursor = SeedCursor::new(
            payload
                .sample_seed
                .wrapping_mul(0x517C_C1B7_2722_0A95_u64)
                .wrapping_add(u64::from(params.identifier.wire_code())),
        );
        let suite_id = CompatibilitySuiteId::try_new(CompatibilitySuiteIdConstructorParams {
            form_descriptor: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
            view: CompatibilitySuiteIdView {
                bytes: [cursor.next_non_zero_byte(); BYTES64_IDENTIFIER_BYTES],
            },
        })
        .expect("non-zero bytes64 construct CompatibilitySuiteId");
        let digest = build_digest_with_byte(cursor.next_non_zero_byte());
        let shared_t3 = [cursor.next_non_zero_byte(); BYTES64_IDENTIFIER_BYTES];
        let parameter_set = build_parameter_set_for_form(
            profile.parameter_set_form,
            &digest,
            mode_slot,
            &mut cursor,
        );
        let statement = build_statement_for_profile(
            &profile,
            &suite_id,
            &digest,
            shared_t3,
            mode_slot,
            &mut cursor,
        );
        let addressing_forms = DeliveryProofAddressingForms {
            principal_form: profile.principal_form,
            entitlement_form: profile.entitlement_form,
            interval_forms: profile.interval_forms,
        };
        match profile.plan_params.operation {
            DeliveryProofOperationKind::ProveMint => {
                let witness_slot = profile
                    .witness_slot
                    .expect("ProveMint profile carries witness_slot");
                let wrap_slot = profile
                    .wrap_coins_slot
                    .expect("ProveMint profile carries wrap_coins_slot");
                DeliveryProofInvocationEnvelope::ProveMint(ProveMintInput {
                    parameter_set,
                    statement,
                    addressing_forms,
                    witness: build_witness_for_form(
                        witness_slot.witness_form,
                        &digest,
                        mode_slot,
                        &mut cursor,
                    ),
                    witness_single_use_descriptor: optional_witness_descriptor_for_mode(
                        witness_slot,
                        mode_slot,
                        &mut cursor,
                    ),
                    wrap_coins: build_wrap_coins_for_form(
                        wrap_slot.wrap_coins_form,
                        &digest,
                        mode_slot,
                        &mut cursor,
                    ),
                    wrap_coins_single_use_descriptor: optional_wrap_coins_descriptor_for_mode(
                        wrap_slot,
                        mode_slot,
                        &mut cursor,
                    ),
                })
            }
            DeliveryProofOperationKind::ProveTransfer => {
                let witness_slot = profile
                    .witness_slot
                    .expect("ProveTransfer profile carries witness_slot");
                let wrap_slot = profile
                    .wrap_coins_slot
                    .expect("ProveTransfer profile carries wrap_coins_slot");
                let (author_envelope_secret_key, author_secret_descriptor) =
                    match profile.author_secret_key_slot {
                        None => (None, None),
                        Some(author_slot) => (
                            Some(build_author_secret_for_form(
                                author_slot.secret_key_form,
                                &suite_id,
                                mode_slot,
                                &mut cursor,
                            )),
                            optional_author_secret_descriptor_for_mode(
                                author_slot,
                                mode_slot,
                                &mut cursor,
                            ),
                        ),
                    };
                DeliveryProofInvocationEnvelope::ProveTransfer(ProveTransferInput {
                    parameter_set,
                    statement,
                    addressing_forms,
                    witness: build_witness_for_form(
                        witness_slot.witness_form,
                        &digest,
                        mode_slot,
                        &mut cursor,
                    ),
                    witness_single_use_descriptor: optional_witness_descriptor_for_mode(
                        witness_slot,
                        mode_slot,
                        &mut cursor,
                    ),
                    wrap_coins: build_wrap_coins_for_form(
                        wrap_slot.wrap_coins_form,
                        &digest,
                        mode_slot,
                        &mut cursor,
                    ),
                    wrap_coins_single_use_descriptor: optional_wrap_coins_descriptor_for_mode(
                        wrap_slot,
                        mode_slot,
                        &mut cursor,
                    ),
                    author_envelope_secret_key,
                    author_secret_descriptor,
                })
            }
            DeliveryProofOperationKind::Verify => {
                let proof_form = profile
                    .delivery_proof_input_form
                    .expect("Verify profile carries delivery_proof_input_form");
                DeliveryProofInvocationEnvelope::Verify(VerifyDeliveryInput {
                    parameter_set,
                    statement,
                    addressing_forms,
                    proof: build_proof_product_for_form_and_binding(
                        proof_form,
                        profile.plan_params.purpose,
                        shared_t3,
                        mode_slot,
                        &mut cursor,
                    ),
                })
            }
        }
    }
}
