//! [`SchnorrVerifierCapability::try_new`], [`SchnorrVerifierCapability::from_prover`], collaborator accessors, and anchor/statement/proof hygiene checks for [`super`].

use hash_to_scalar_capability::scalar_hash_trait::IHashToScalarCapability;
use pairing_capability::pairing_trait::{
    BN254_G2_EVM_BYTES, DecodeScalarParams, DecodeScalarPayload, EncodePointParams,
    EncodeScalarParams, GroupConstantParams, GroupConstantPayload, GroupInspectParams,
    GroupInspectPayload, IPairingCapability, PairingGroupIdentifier, SCALAR_CANONICAL_BYTES,
    ScalarInspectPayload, ScalarZeroPolicy, SourceGroupEncodingFormat,
};
use protocol_products::delivery_statements::BN254_G2_FIRST_MESSAGE_COUNT;
use subtle::ConstantTimeEq;

use crate::schnorr_prover::{
    ISchnorrProverCapability, SchnorrContextField, SchnorrEnvelopePoints,
    SchnorrMintStatementMaterial, SchnorrProverCapability,
    SchnorrProverCapabilityConstructorParams, SchnorrProverError, SchnorrPublicKeyPoints,
    SchnorrSuiteDeclarationParams, SchnorrSuiteDeclarationPayload,
    SchnorrTransferStatementMaterial, SchnorrVerificationAnchor,
};

use super::interface::{
    InternalUnitReturn, InternalVerifierReturn, SHARED_T3_CONTEXT_DIGEST_BYTES,
    SchnorrFirstMessageSlot, SchnorrVerifierSuiteDeclaration,
};
use super::interface_error::SchnorrVerifierError;
use super::interface_material::{
    SchnorrVerifierCapability, SchnorrVerifierCapabilityConstructorParams,
    SchnorrVerifierCapabilityFromProverParams, SchnorrVerifierCapabilityTryNewReturn,
};

pub(super) const MINT_BN254_G2_SLOTS: [SchnorrFirstMessageSlot; BN254_G2_FIRST_MESSAGE_COUNT] = [
    SchnorrFirstMessageSlot::MintMasterHpubG2,
    SchnorrFirstMessageSlot::MintCiphertextD1G2,
    SchnorrFirstMessageSlot::MintCiphertextD2G2,
];

pub(super) const TRANSFER_BN254_G2_SLOTS: [SchnorrFirstMessageSlot; BN254_G2_FIRST_MESSAGE_COUNT] = [
    SchnorrFirstMessageSlot::TransferAuthorPk2G2,
    SchnorrFirstMessageSlot::TransferCiphertextD1G2,
    SchnorrFirstMessageSlot::TransferChainedD2G2,
];

impl<P: IPairingCapability, H: IHashToScalarCapability + 'static> SchnorrVerifierCapability<P, H> {
    /// Admits `params.pairing` and `params.scalar_hash` via [`SchnorrProverCapability::try_new`] without requiring `Clone` on `P` or `H`, and constructs [`SchnorrVerifierCapability`].
    pub fn try_new(
        params: SchnorrVerifierCapabilityConstructorParams<P, H>,
    ) -> SchnorrVerifierCapabilityTryNewReturn<P, H> {
        let prover = SchnorrProverCapability::try_new(SchnorrProverCapabilityConstructorParams {
            expected_curve: params.expected_curve,
            expected_scalar_hash_algorithm: params.expected_scalar_hash_algorithm,
            pairing: params.pairing,
            scalar_hash: params.scalar_hash,
        })
        .map_err(SchnorrVerifierError::SchnorrProver)?;
        Ok(Self::from_prover(
            SchnorrVerifierCapabilityFromProverParams { prover },
        ))
    }

    /// Constructs [`SchnorrVerifierCapability`] infallibly from an already-admitted [`SchnorrProverCapability`] wrapped inside [`SchnorrVerifierCapabilityFromProverParams`].
    #[must_use]
    pub fn from_prover(params: SchnorrVerifierCapabilityFromProverParams<P, H>) -> Self {
        let prover_declaration = params.prover.suite_declaration(
            SchnorrSuiteDeclarationParams,
            SchnorrSuiteDeclarationPayload,
        );
        Self {
            declaration: SchnorrVerifierSuiteDeclaration { prover_declaration },
            prover: params.prover,
        }
    }

    /// Borrows the underlying `IPairingCapability` collaborator.
    #[must_use]
    pub const fn pairing(&self) -> &P {
        self.prover.pairing()
    }

    /// Borrows the underlying `IHashToScalarCapability` collaborator.
    #[must_use]
    pub const fn scalar_hash(&self) -> &H {
        self.prover.scalar_hash()
    }

    /// Borrows the owned [`SchnorrProverCapability`] collaborator.
    #[must_use]
    pub const fn prover(&self) -> &SchnorrProverCapability<P, H> {
        &self.prover
    }

    pub(super) fn decode_verified_scalar(
        &self,
        bytes: &[u8; SCALAR_CANONICAL_BYTES],
    ) -> InternalVerifierReturn<P::Scalar> {
        self.pairing()
            .decode_scalar(
                DecodeScalarParams {
                    zero_policy: ScalarZeroPolicy::Reject,
                },
                DecodeScalarPayload { bytes },
            )
            .map_err(SchnorrVerifierError::PairingCapability)
    }

    pub(super) fn validate_scalar_pair(
        &self,
        raw_bytes: &[u8; SCALAR_CANONICAL_BYTES],
        field_scalar: &P::Scalar,
    ) -> InternalUnitReturn {
        let decoded = self.decode_verified_scalar(raw_bytes)?;
        let encoded = self
            .pairing()
            .encode_scalar(
                EncodeScalarParams,
                ScalarInspectPayload {
                    scalar: field_scalar,
                },
            )
            .bytes;
        if !bool::from(decoded.ct_eq(field_scalar)) || encoded != *raw_bytes {
            return Err(SchnorrVerifierError::InconsistentProofMaterialEncoding);
        }
        Ok(())
    }

    pub(super) fn validate_bn254_g2_proof_triplet(
        &self,
        is_chained_transfer: bool,
        points: &[P::G2Element; BN254_G2_FIRST_MESSAGE_COUNT],
        evm_bytes: &[[u8; BN254_G2_EVM_BYTES]; BN254_G2_FIRST_MESSAGE_COUNT],
    ) -> InternalUnitReturn {
        let slots = if is_chained_transfer {
            TRANSFER_BN254_G2_SLOTS
        } else {
            MINT_BN254_G2_SLOTS
        };
        let p = self.pairing();
        let fmt = EncodePointParams {
            format: SourceGroupEncodingFormat::EvmPrecompile,
        };
        for ((slot, pt), raw_evm) in slots.into_iter().zip(points.iter()).zip(evm_bytes.iter()) {
            if p.g2_is_identity(GroupInspectParams, GroupInspectPayload { element: pt }) {
                return Err(SchnorrVerifierError::IdentityProofFirstMessage { slot });
            }
            let decoded = self.decode_bn254_g2_slot(slot, raw_evm)?;
            let encoded = p.encode_g2(fmt, GroupInspectPayload { element: pt }).bytes;
            if decoded != *pt || encoded.as_slice() != raw_evm.as_slice() {
                return Err(SchnorrVerifierError::InconsistentProofMaterialEncoding);
            }
        }
        Ok(())
    }

    pub(super) fn validate_anchor_hygiene(
        &self,
        anchor: &SchnorrVerificationAnchor<P::G1Element, P::G2Element>,
    ) -> InternalUnitReturn {
        let suite_curve = self.declaration.curve();
        if anchor.curve != suite_curve {
            return Err(SchnorrVerifierError::SchnorrProver(
                SchnorrProverError::CurveDisagreement {
                    expected_curve: suite_curve,
                    actual_curve: anchor.curve,
                },
            ));
        }
        if !anchor.verifier_form.uses_pairing_verifier() {
            return Err(SchnorrVerifierError::SchnorrProver(
                SchnorrProverError::NonPairingVerifierForm {
                    verifier_form: anchor.verifier_form,
                },
            ));
        }
        if !self.declaration.admits_verifier_form(anchor.verifier_form) {
            return Err(SchnorrVerifierError::SchnorrProver(
                SchnorrProverError::VerifierFormIncompatibleWithCurve {
                    curve: suite_curve,
                    verifier_form: anchor.verifier_form,
                },
            ));
        }
        let _ = anchor
            .identity_scope
            .resolve_credential_form(anchor.verifier_form)
            .map_err(SchnorrVerifierError::SchnorrProver)?;
        if anchor.parameter_set_digest_bytes == [0_u8; SHARED_T3_CONTEXT_DIGEST_BYTES] {
            return Err(SchnorrVerifierError::SchnorrProver(
                SchnorrProverError::ZeroContextComponent {
                    field: SchnorrContextField::ParameterSetDigest,
                },
            ));
        }
        let p = self.pairing();
        if p.g1_is_identity(
            GroupInspectParams,
            GroupInspectPayload {
                element: &anchor.g1,
            },
        ) {
            return Err(SchnorrVerifierError::SchnorrProver(
                SchnorrProverError::IdentityAnchorElement {
                    group: PairingGroupIdentifier::G1,
                },
            ));
        }
        if anchor.g1 != p.g1_generator(GroupConstantParams, GroupConstantPayload) {
            return Err(SchnorrVerifierError::SchnorrProver(
                SchnorrProverError::ParameterSetGeneratorMismatch {
                    group: PairingGroupIdentifier::G1,
                },
            ));
        }
        if p.g2_is_identity(
            GroupInspectParams,
            GroupInspectPayload {
                element: &anchor.g2,
            },
        ) {
            return Err(SchnorrVerifierError::SchnorrProver(
                SchnorrProverError::IdentityAnchorElement {
                    group: PairingGroupIdentifier::G2,
                },
            ));
        }
        if anchor.g2 != p.g2_generator(GroupConstantParams, GroupConstantPayload) {
            return Err(SchnorrVerifierError::SchnorrProver(
                SchnorrProverError::ParameterSetGeneratorMismatch {
                    group: PairingGroupIdentifier::G2,
                },
            ));
        }
        if p.g2_is_identity(
            GroupInspectParams,
            GroupInspectPayload {
                element: &anchor.hpub_g2,
            },
        ) {
            return Err(SchnorrVerifierError::SchnorrProver(
                SchnorrProverError::IdentityAnchorElement {
                    group: PairingGroupIdentifier::G2,
                },
            ));
        }
        if p.g1_is_identity(
            GroupInspectParams,
            GroupInspectPayload {
                element: &anchor.target_point_f_i_g1,
            },
        ) {
            return Err(SchnorrVerifierError::SchnorrProver(
                SchnorrProverError::IdentityTargetPointIsIdentity,
            ));
        }
        let fmt = EncodePointParams {
            format: SourceGroupEncodingFormat::EvmPrecompile,
        };
        if p.encode_g1(
            fmt,
            GroupInspectPayload {
                element: &anchor.g1,
            },
        )
        .bytes
            != anchor.g1_evm_bytes
            || p.encode_g2(
                fmt,
                GroupInspectPayload {
                    element: &anchor.g2,
                },
            )
            .bytes
                != anchor.g2_evm_bytes
            || p.encode_g2(
                fmt,
                GroupInspectPayload {
                    element: &anchor.hpub_g2,
                },
            )
            .bytes
                != anchor.hpub_g2_evm_bytes
            || p.encode_g1(
                fmt,
                GroupInspectPayload {
                    element: &anchor.target_point_f_i_g1,
                },
            )
            .bytes
                != anchor.target_point_f_i_g1_evm_bytes
        {
            return Err(SchnorrVerifierError::SchnorrProver(
                SchnorrProverError::InconsistentMaterialEncoding,
            ));
        }
        Ok(())
    }

    pub(super) fn validate_public_key_points(
        &self,
        pk: &SchnorrPublicKeyPoints<P::G1Element, P::G2Element>,
    ) -> InternalUnitReturn {
        if pk.curve != self.declaration.curve() {
            return Err(SchnorrVerifierError::SchnorrProver(
                SchnorrProverError::CurveDisagreement {
                    expected_curve: self.declaration.curve(),
                    actual_curve: pk.curve,
                },
            ));
        }
        let p = self.pairing();
        if p.g1_is_identity(
            GroupInspectParams,
            GroupInspectPayload {
                element: &pk.pk1_g1,
            },
        ) {
            return Err(SchnorrVerifierError::SchnorrProver(
                SchnorrProverError::IdentityPublicKeyElement {
                    group: PairingGroupIdentifier::G1,
                },
            ));
        }
        if p.g2_is_identity(
            GroupInspectParams,
            GroupInspectPayload {
                element: &pk.pk2_g2,
            },
        ) {
            return Err(SchnorrVerifierError::SchnorrProver(
                SchnorrProverError::IdentityPublicKeyElement {
                    group: PairingGroupIdentifier::G2,
                },
            ));
        }
        let fmt = EncodePointParams {
            format: SourceGroupEncodingFormat::EvmPrecompile,
        };
        if p.encode_g1(
            fmt,
            GroupInspectPayload {
                element: &pk.pk1_g1,
            },
        )
        .bytes
            != pk.pk1_g1_evm_bytes
            || p.encode_g2(
                fmt,
                GroupInspectPayload {
                    element: &pk.pk2_g2,
                },
            )
            .bytes
                != pk.pk2_g2_evm_bytes
        {
            return Err(SchnorrVerifierError::SchnorrProver(
                SchnorrProverError::InconsistentMaterialEncoding,
            ));
        }
        Ok(())
    }

    pub(super) fn validate_envelope_points(
        &self,
        env: &SchnorrEnvelopePoints<P::G1Element, P::G2Element>,
    ) -> InternalUnitReturn {
        if env.curve != self.declaration.curve() {
            return Err(SchnorrVerifierError::SchnorrProver(
                SchnorrProverError::CurveDisagreement {
                    expected_curve: self.declaration.curve(),
                    actual_curve: env.curve,
                },
            ));
        }
        let p = self.pairing();
        if p.g1_is_identity(
            GroupInspectParams,
            GroupInspectPayload {
                element: &env.c1_g1,
            },
        ) || p.g1_is_identity(
            GroupInspectParams,
            GroupInspectPayload {
                element: &env.c2_g1,
            },
        ) {
            return Err(SchnorrVerifierError::SchnorrProver(
                SchnorrProverError::IdentityEnvelopeElement {
                    group: PairingGroupIdentifier::G1,
                },
            ));
        }
        if p.g2_is_identity(
            GroupInspectParams,
            GroupInspectPayload {
                element: &env.d1_g2,
            },
        ) || p.g2_is_identity(
            GroupInspectParams,
            GroupInspectPayload {
                element: &env.d2_g2,
            },
        ) {
            return Err(SchnorrVerifierError::SchnorrProver(
                SchnorrProverError::IdentityEnvelopeElement {
                    group: PairingGroupIdentifier::G2,
                },
            ));
        }
        let fmt = EncodePointParams {
            format: SourceGroupEncodingFormat::EvmPrecompile,
        };
        if p.encode_g1(
            fmt,
            GroupInspectPayload {
                element: &env.c1_g1,
            },
        )
        .bytes
            != env.c1_g1_evm_bytes
            || p.encode_g1(
                fmt,
                GroupInspectPayload {
                    element: &env.c2_g1,
                },
            )
            .bytes
                != env.c2_g1_evm_bytes
            || p.encode_g2(
                fmt,
                GroupInspectPayload {
                    element: &env.d1_g2,
                },
            )
            .bytes
                != env.d1_g2_evm_bytes
            || p.encode_g2(
                fmt,
                GroupInspectPayload {
                    element: &env.d2_g2,
                },
            )
            .bytes
                != env.d2_g2_evm_bytes
        {
            return Err(SchnorrVerifierError::SchnorrProver(
                SchnorrProverError::InconsistentMaterialEncoding,
            ));
        }
        Ok(())
    }

    pub(super) fn validate_mint_anchor_and_statement_hygiene(
        &self,
        anchor: &SchnorrVerificationAnchor<P::G1Element, P::G2Element>,
        statement: &SchnorrMintStatementMaterial<P::G1Element, P::G2Element>,
    ) -> InternalUnitReturn {
        let ctx = &statement.context;
        self.validate_anchor_hygiene(anchor)?;
        if anchor.verifier_form != ctx.verifier_form() {
            return Err(SchnorrVerifierError::SchnorrProver(
                SchnorrProverError::VerifierFormDisagreement {
                    expected_form: ctx.verifier_form(),
                    actual_form: anchor.verifier_form,
                },
            ));
        }
        if anchor.identity_scope != ctx.identity_scope() {
            return Err(SchnorrVerifierError::SchnorrProver(
                SchnorrProverError::IdentityScopeDisagreement {
                    expected_scope: ctx.identity_scope(),
                    actual_scope: anchor.identity_scope,
                },
            ));
        }
        if anchor.parameter_set_digest_bytes != ctx.parameter_set_digest_bytes() {
            return Err(SchnorrVerifierError::SchnorrProver(
                SchnorrProverError::ParameterSetDigestDisagreement,
            ));
        }
        self.validate_public_key_points(&statement.recipient_public_key)?;
        self.validate_envelope_points(&statement.new_envelope)?;
        Ok(())
    }

    pub(super) fn validate_transfer_anchor_and_statement_hygiene(
        &self,
        anchor: &SchnorrVerificationAnchor<P::G1Element, P::G2Element>,
        statement: &SchnorrTransferStatementMaterial<P::G1Element, P::G2Element>,
    ) -> InternalUnitReturn {
        let ctx = &statement.context;
        if statement.previous_envelope_digest == [0_u8; SHARED_T3_CONTEXT_DIGEST_BYTES] {
            return Err(SchnorrVerifierError::SchnorrProver(
                SchnorrProverError::ZeroContextComponent {
                    field: SchnorrContextField::PreviousEnvelopeDigest,
                },
            ));
        }
        if ctx.previous_envelope_digest() != Some(statement.previous_envelope_digest) {
            return Err(SchnorrVerifierError::SchnorrProver(
                SchnorrProverError::StatementContextDisagreesWithProduct,
            ));
        }
        if statement.previous_envelope == statement.new_envelope {
            return Err(SchnorrVerifierError::SchnorrProver(
                SchnorrProverError::UnchangedChainedEnvelope,
            ));
        }
        self.validate_anchor_hygiene(anchor)?;
        if anchor.verifier_form != ctx.verifier_form() {
            return Err(SchnorrVerifierError::SchnorrProver(
                SchnorrProverError::VerifierFormDisagreement {
                    expected_form: ctx.verifier_form(),
                    actual_form: anchor.verifier_form,
                },
            ));
        }
        if anchor.identity_scope != ctx.identity_scope() {
            return Err(SchnorrVerifierError::SchnorrProver(
                SchnorrProverError::IdentityScopeDisagreement {
                    expected_scope: ctx.identity_scope(),
                    actual_scope: anchor.identity_scope,
                },
            ));
        }
        if anchor.parameter_set_digest_bytes != ctx.parameter_set_digest_bytes() {
            return Err(SchnorrVerifierError::SchnorrProver(
                SchnorrProverError::ParameterSetDigestDisagreement,
            ));
        }
        self.validate_public_key_points(&statement.author_public_key)?;
        self.validate_public_key_points(&statement.recipient_public_key)?;
        self.validate_envelope_points(&statement.previous_envelope)?;
        self.validate_envelope_points(&statement.new_envelope)?;
        Ok(())
    }
}
