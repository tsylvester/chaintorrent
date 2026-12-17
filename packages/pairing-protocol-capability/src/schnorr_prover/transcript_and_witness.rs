//! Injective big-endian Fiat–Shamir challenge transcript builders (`build_mint_challenge_transcript`, `build_transfer_challenge_transcript`) for [`super`].

use hash_to_scalar_capability::scalar_hash_trait::{
    HashBytesToScalarParams, HashBytesToScalarPayload, IHashToScalarCapability,
    ScalarHashDomainTag, ScalarHashDomainTagConstructorParams,
};
use pairing_capability::pairing_trait::{
    DecodeScalarParams, DecodeScalarPayload, EncodeScalarParams, IPairingCapability,
    ScalarInspectPayload, ScalarZeroPolicy,
};
use protocol_products::delivery_statements::DeliveryPurpose;
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use super::capability_and_hygiene::checked_transcript_step;
use super::interface::{
    InternalBytesReturn, InternalProverReturn, InternalUnitReturn,
    SCHNORR_MINT_DELIVERY_CHALLENGE_DOMAIN_TAG, SCHNORR_TRANSFER_DELIVERY_CHALLENGE_DOMAIN_TAG,
    SHARED_T3_DIGEST_ABSENT_TAG, SHARED_T3_DIGEST_PRESENT_TAG, SchnorrContextField,
    SchnorrStatementContext,
};
use super::interface_capability::{
    BuildChallengeTranscriptReturn, BuildMintChallengeTranscriptParams,
    BuildMintChallengeTranscriptPayload, BuildTransferChallengeTranscriptParams,
    BuildTransferChallengeTranscriptPayload,
};
use super::interface_error::SchnorrProverError;
use super::interface_material::{
    SchnorrChallengeTranscriptOutput, SchnorrMintStatementMaterial, SchnorrProverCapability,
    SchnorrTransferStatementMaterial, SchnorrVerificationAnchor,
};

fn checked_add_bytes(current: usize, extra: usize) -> InternalProverReturn<usize> {
    current
        .checked_add(extra)
        .ok_or(SchnorrProverError::TranscriptLengthOverflow {
            component_byte_length: extra,
        })
}

fn serialize_statement_context_prefix(
    curve_tag: u8,
    ctx: &SchnorrStatementContext,
    point_slices: &[&[u8]],
    extra_raw_bytes: usize,
) -> InternalBytesReturn {
    let mut cap = 0_usize;
    cap = checked_add_bytes(cap, 1_usize)?; // curve.tag()
    cap = checked_add_bytes(cap, 2_usize)?; // statement_version.wire_code()
    cap = checked_add_bytes(cap, 3_usize)?; // verifier_form, credential_form, credential_identity_scope
    cap = checked_add_bytes(cap, 2_usize)?; // purpose.wire_code()
    cap = checked_add_bytes(cap, ctx.suite_id_bytes().len())?;
    cap = checked_add_bytes(cap, 8_usize)?; // chain_id
    cap = checked_add_bytes(cap, 3_usize)?; // contract tag + u16be
    cap = checked_add_bytes(cap, ctx.entitlement_contract().as_bytes().len())?;
    cap = checked_add_bytes(cap, 1_usize)?; // asset_root_scheme.wire_code()
    cap = checked_add_bytes(cap, ctx.asset_root_bytes().len())?;
    cap = checked_add_bytes(cap, ctx.parameter_set_digest_bytes().len())?;
    cap = checked_add_bytes(cap, 3_usize)?; // source_entitlement tag + u16be
    cap = checked_add_bytes(cap, ctx.source_entitlement().as_bytes().len())?;
    cap = checked_add_bytes(cap, 3_usize)?; // target_entitlement tag + u16be
    cap = checked_add_bytes(cap, ctx.target_entitlement().as_bytes().len())?;
    cap = checked_add_bytes(cap, 16_usize)?; // old_interval + new_interval
    cap = checked_add_bytes(cap, 3_usize)?; // author_principal tag + u16be
    cap = checked_add_bytes(cap, ctx.author_principal().as_bytes().len())?;
    cap = checked_add_bytes(cap, 3_usize)?; // recipient_principal tag + u16be
    cap = checked_add_bytes(cap, ctx.recipient_principal().as_bytes().len())?;
    cap = checked_add_bytes(cap, 2_usize)?; // pq_anchor_scheme.wire_code()
    cap = checked_add_bytes(cap, ctx.recipient_pq_key_commitment_bytes().len())?;
    cap = checked_add_bytes(cap, 8_usize)?; // expiry_unix_seconds
    cap = checked_add_bytes(
        cap,
        match ctx.shared_t3_context_digest() {
            None => 1_usize,
            Some(d) => checked_add_bytes(1_usize, d.len())?,
        },
    )?;
    cap = checked_add_bytes(cap, extra_raw_bytes)?;
    for slice in point_slices {
        cap = checked_transcript_step(cap, slice.len())?.next_total;
    }

    let mut out = Vec::with_capacity(cap);
    out.push(curve_tag);
    out.extend_from_slice(&ctx.statement_version().wire_code().to_be_bytes());
    out.extend_from_slice(&[
        ctx.verifier_form().wire_code(),
        ctx.credential_form().wire_code(),
        ctx.credential_identity_scope().wire_code(),
    ]);
    out.extend_from_slice(&ctx.purpose().wire_code().to_be_bytes());
    out.extend_from_slice(&ctx.suite_id_bytes());
    out.extend_from_slice(&ctx.chain_id().to_be_bytes());
    out.push(ctx.entitlement_contract().frame_tag());
    out.extend_from_slice(&ctx.entitlement_contract().byte_length_u16().to_be_bytes());
    out.extend_from_slice(ctx.entitlement_contract().as_bytes());
    out.push(ctx.asset_root_scheme().wire_code());
    out.extend_from_slice(&ctx.asset_root_bytes());
    out.extend_from_slice(&ctx.parameter_set_digest_bytes());

    out.push(ctx.source_entitlement().frame_tag());
    out.extend_from_slice(&ctx.source_entitlement().byte_length_u16().to_be_bytes());
    out.extend_from_slice(ctx.source_entitlement().as_bytes());
    out.push(ctx.target_entitlement().frame_tag());
    out.extend_from_slice(&ctx.target_entitlement().byte_length_u16().to_be_bytes());
    out.extend_from_slice(ctx.target_entitlement().as_bytes());
    out.extend_from_slice(&ctx.old_interval().to_be_bytes());
    out.extend_from_slice(&ctx.new_interval().to_be_bytes());
    out.push(ctx.author_principal().frame_tag());
    out.extend_from_slice(&ctx.author_principal().byte_length_u16().to_be_bytes());
    out.extend_from_slice(ctx.author_principal().as_bytes());
    out.push(ctx.recipient_principal().frame_tag());
    out.extend_from_slice(&ctx.recipient_principal().byte_length_u16().to_be_bytes());
    out.extend_from_slice(ctx.recipient_principal().as_bytes());
    out.extend_from_slice(&ctx.pq_anchor_scheme().wire_code().to_be_bytes());
    out.extend_from_slice(&ctx.recipient_pq_key_commitment_bytes());
    out.extend_from_slice(&ctx.expiry_unix_seconds().to_be_bytes());
    match ctx.shared_t3_context_digest() {
        None => out.push(SHARED_T3_DIGEST_ABSENT_TAG),
        Some(t3_digest) => {
            out.push(SHARED_T3_DIGEST_PRESENT_TAG);
            out.extend_from_slice(&t3_digest);
        }
    }
    Ok(out)
}

fn append_u32be_slice(out: &mut Vec<u8>, slice: &[u8]) -> InternalUnitReturn {
    let len_u32 =
        u32::try_from(slice.len()).map_err(|_| SchnorrProverError::TranscriptLengthOverflow {
            component_byte_length: slice.len(),
        })?;
    out.extend_from_slice(&len_u32.to_be_bytes());
    out.extend_from_slice(slice);
    Ok(())
}

impl<P: IPairingCapability, H: IHashToScalarCapability + 'static> SchnorrProverCapability<P, H> {
    pub(super) fn validate_mint_anchor_and_statement(
        &self,
        anchor: &SchnorrVerificationAnchor<P::G1Element, P::G2Element>,
        statement: &SchnorrMintStatementMaterial<P::G1Element, P::G2Element>,
    ) -> InternalUnitReturn {
        let ctx = &statement.context;
        if !ctx.verifier_form().uses_pairing_verifier() {
            return Err(SchnorrProverError::NonPairingVerifierForm {
                verifier_form: ctx.verifier_form(),
            });
        }
        if !self.declaration.admits_statement_context(ctx) {
            return Err(SchnorrProverError::VerifierFormIncompatibleWithCurve {
                curve: self.declaration.curve(),
                verifier_form: ctx.verifier_form(),
            });
        }
        if ctx.purpose().chains_previous_envelope_in_schnorr() {
            return Err(SchnorrProverError::RelationModeDisagreesWithPurpose {
                expected_chained_transfer: false,
                purpose: ctx.purpose(),
            });
        }
        self.validate_anchor_hygiene(anchor)?;
        if anchor.verifier_form != ctx.verifier_form() {
            return Err(SchnorrProverError::VerifierFormDisagreement {
                expected_form: ctx.verifier_form(),
                actual_form: anchor.verifier_form,
            });
        }
        if anchor.identity_scope != ctx.identity_scope() {
            return Err(SchnorrProverError::IdentityScopeDisagreement {
                expected_scope: ctx.identity_scope(),
                actual_scope: anchor.identity_scope,
            });
        }
        if anchor.parameter_set_digest_bytes != ctx.parameter_set_digest_bytes() {
            return Err(SchnorrProverError::ParameterSetDigestDisagreement);
        }
        self.validate_public_key_points(&statement.recipient_public_key)?;
        self.validate_envelope_points(&statement.new_envelope)?;
        Ok(())
    }

    pub(super) fn validate_transfer_anchor_and_statement(
        &self,
        anchor: &SchnorrVerificationAnchor<P::G1Element, P::G2Element>,
        statement: &SchnorrTransferStatementMaterial<P::G1Element, P::G2Element>,
    ) -> InternalUnitReturn {
        let ctx = &statement.context;
        if ctx.purpose() == DeliveryPurpose::Grant
            && !ctx.identity_scope().admits_holder_assisted_grant()
        {
            return Err(SchnorrProverError::HolderAssistedGrantRefusedForScope {
                identity_scope: ctx.identity_scope(),
            });
        }
        if !ctx.verifier_form().uses_pairing_verifier() {
            return Err(SchnorrProverError::NonPairingVerifierForm {
                verifier_form: ctx.verifier_form(),
            });
        }
        if !self.declaration.admits_statement_context(ctx) {
            return Err(SchnorrProverError::VerifierFormIncompatibleWithCurve {
                curve: self.declaration.curve(),
                verifier_form: ctx.verifier_form(),
            });
        }
        if !ctx.purpose().chains_previous_envelope_in_schnorr() {
            return Err(SchnorrProverError::RelationModeDisagreesWithPurpose {
                expected_chained_transfer: true,
                purpose: ctx.purpose(),
            });
        }
        if statement.previous_envelope_digest == [0_u8; BYTES64_IDENTIFIER_BYTES] {
            return Err(SchnorrProverError::ZeroContextComponent {
                field: SchnorrContextField::PreviousEnvelopeDigest,
            });
        }
        if ctx.previous_envelope_digest() != Some(statement.previous_envelope_digest) {
            return Err(SchnorrProverError::StatementContextDisagreesWithProduct);
        }
        self.validate_anchor_hygiene(anchor)?;
        if anchor.verifier_form != ctx.verifier_form() {
            return Err(SchnorrProverError::VerifierFormDisagreement {
                expected_form: ctx.verifier_form(),
                actual_form: anchor.verifier_form,
            });
        }
        if anchor.identity_scope != ctx.identity_scope() {
            return Err(SchnorrProverError::IdentityScopeDisagreement {
                expected_scope: ctx.identity_scope(),
                actual_scope: anchor.identity_scope,
            });
        }
        if anchor.parameter_set_digest_bytes != ctx.parameter_set_digest_bytes() {
            return Err(SchnorrProverError::ParameterSetDigestDisagreement);
        }
        self.validate_public_key_points(&statement.author_public_key)?;
        self.validate_public_key_points(&statement.recipient_public_key)?;
        self.validate_envelope_points(&statement.previous_envelope)?;
        self.validate_envelope_points(&statement.new_envelope)?;
        if statement.previous_envelope == statement.new_envelope {
            return Err(SchnorrProverError::UnchangedChainedEnvelope);
        }
        Ok(())
    }

    fn hash_transcript_to_challenge(
        &self,
        domain_tag_str: &str,
        transcript_bytes: Vec<u8>,
    ) -> BuildChallengeTranscriptReturn<P::Scalar> {
        let domain_tag = ScalarHashDomainTag::try_new(ScalarHashDomainTagConstructorParams {
            tag: String::from(domain_tag_str),
        })
        .map_err(SchnorrProverError::ScalarHash)?;
        let hashed = self
            .scalar_hash()
            .hash_bytes_to_scalar(
                HashBytesToScalarParams {
                    modulus_id: self.declaration.scalar_modulus_id(),
                    domain_tag,
                },
                HashBytesToScalarPayload {
                    bytes: &transcript_bytes,
                },
            )
            .map_err(SchnorrProverError::ScalarHash)?;
        let p = self.pairing();
        let challenge_c = p
            .decode_scalar(
                DecodeScalarParams {
                    zero_policy: ScalarZeroPolicy::Reject,
                },
                DecodeScalarPayload {
                    bytes: hashed.scalar.as_be_bytes(),
                },
            )
            .map_err(SchnorrProverError::PairingCapability)?;
        let challenge_c_be_bytes = p
            .encode_scalar(
                EncodeScalarParams,
                ScalarInspectPayload {
                    scalar: &challenge_c,
                },
            )
            .bytes;
        Ok(SchnorrChallengeTranscriptOutput {
            transcript_bytes,
            challenge_c,
            challenge_c_be_bytes,
        })
    }

    pub(super) fn build_mint_challenge_transcript_impl(
        &self,
        _params: BuildMintChallengeTranscriptParams,
        payload: BuildMintChallengeTranscriptPayload<'_, P::G1Element, P::G2Element>,
    ) -> BuildChallengeTranscriptReturn<P::Scalar> {
        self.validate_mint_anchor_and_statement(payload.anchor, payload.statement)?;
        self.validate_mint_first_messages(payload.first_messages)?;

        let point_slices: [&[u8]; 15] = [
            &payload.anchor.g1_evm_bytes,
            &payload.anchor.g2_evm_bytes,
            &payload.anchor.hpub_g2_evm_bytes,
            &payload.anchor.target_point_f_i_g1_evm_bytes,
            &payload.statement.recipient_public_key.pk1_g1_evm_bytes,
            &payload.statement.recipient_public_key.pk2_g2_evm_bytes,
            &payload.statement.new_envelope.c1_g1_evm_bytes,
            &payload.statement.new_envelope.c2_g1_evm_bytes,
            &payload.statement.new_envelope.d1_g2_evm_bytes,
            &payload.statement.new_envelope.d2_g2_evm_bytes,
            &payload.first_messages.r_c1_g1_evm_bytes,
            &payload.first_messages.r_c2_g1_evm_bytes,
            &payload.first_messages.r_hpub_g2_evm_bytes,
            &payload.first_messages.r_d1_g2_evm_bytes,
            &payload.first_messages.r_d2_g2_evm_bytes,
        ];
        let mut transcript = serialize_statement_context_prefix(
            self.declaration.curve().tag(),
            &payload.statement.context,
            &point_slices,
            0_usize,
        )?;
        for slice in point_slices {
            append_u32be_slice(&mut transcript, slice)?;
        }
        self.hash_transcript_to_challenge(SCHNORR_MINT_DELIVERY_CHALLENGE_DOMAIN_TAG, transcript)
    }

    pub(super) fn build_transfer_challenge_transcript_impl(
        &self,
        _params: BuildTransferChallengeTranscriptParams,
        payload: BuildTransferChallengeTranscriptPayload<'_, P::G1Element, P::G2Element>,
    ) -> BuildChallengeTranscriptReturn<P::Scalar> {
        self.validate_transfer_anchor_and_statement(payload.anchor, payload.statement)?;
        self.validate_transfer_first_messages(payload.first_messages)?;

        let pre_digest_slices: [&[u8]; 6] = [
            &payload.anchor.g1_evm_bytes,
            &payload.anchor.g2_evm_bytes,
            &payload.anchor.hpub_g2_evm_bytes,
            &payload.anchor.target_point_f_i_g1_evm_bytes,
            &payload.statement.author_public_key.pk1_g1_evm_bytes,
            &payload.statement.author_public_key.pk2_g2_evm_bytes,
        ];
        let post_digest_slices: [&[u8]; 16] = [
            &payload.statement.previous_envelope.c1_g1_evm_bytes,
            &payload.statement.previous_envelope.c2_g1_evm_bytes,
            &payload.statement.previous_envelope.d1_g2_evm_bytes,
            &payload.statement.previous_envelope.d2_g2_evm_bytes,
            &payload.statement.recipient_public_key.pk1_g1_evm_bytes,
            &payload.statement.recipient_public_key.pk2_g2_evm_bytes,
            &payload.statement.new_envelope.c1_g1_evm_bytes,
            &payload.statement.new_envelope.c2_g1_evm_bytes,
            &payload.statement.new_envelope.d1_g2_evm_bytes,
            &payload.statement.new_envelope.d2_g2_evm_bytes,
            &payload.first_messages.r_pk1_g1_evm_bytes,
            &payload.first_messages.r_c1_g1_evm_bytes,
            &payload.first_messages.r_c2_g1_evm_bytes,
            &payload.first_messages.r_pk2_g2_evm_bytes,
            &payload.first_messages.r_d1_g2_evm_bytes,
            &payload.first_messages.r_d2_g2_evm_bytes,
        ];
        let mut all_slices: Vec<&[u8]> = Vec::with_capacity(22);
        all_slices.extend_from_slice(&pre_digest_slices);
        all_slices.extend_from_slice(&post_digest_slices);

        let mut transcript = serialize_statement_context_prefix(
            self.declaration.curve().tag(),
            &payload.statement.context,
            &all_slices,
            payload.statement.previous_envelope_digest.len(),
        )?;
        for slice in pre_digest_slices {
            append_u32be_slice(&mut transcript, slice)?;
        }
        transcript.extend_from_slice(&payload.statement.previous_envelope_digest);
        for slice in post_digest_slices {
            append_u32be_slice(&mut transcript, slice)?;
        }
        self.hash_transcript_to_challenge(
            SCHNORR_TRANSFER_DELIVERY_CHALLENGE_DOMAIN_TAG,
            transcript,
        )
    }
}
