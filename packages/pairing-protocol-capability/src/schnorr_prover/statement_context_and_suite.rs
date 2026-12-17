//! Addressing byte projections (`SchnorrPrincipalBytes`, `SchnorrEntitlementBytes`), [`SchnorrStatementContext::try_new`] and value accessors, and [`SchnorrProverSuiteDeclaration`] methods for [`super`].

use hash_to_scalar_capability::scalar_hash_trait::{HashToScalarAlgorithmId, ScalarFieldModulusId};
use pairing_capability::pairing_trait::{
    PairingCurveIdentifier, PairingVerifierFormIdentifier, TargetGroupEncodingIdentifier,
};
use protocol_products::credential_forms::{CredentialForm, IdentityScope};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryPurpose, DeliveryStatementFormDescriptor,
    DeliveryStatementVersion, VerifierForm,
};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;
use protocol_products::merkle_commitment::MERKLE_ROOT_BYTE_LENGTH;

use crate::elgamal_envelope::{
    EVM_PRINCIPAL_BYTE_LENGTH_U16, EVM_PRINCIPAL_FRAME_TAG, PROTOCOL_PRINCIPAL_BYTE_LENGTH_U16,
    PROTOCOL_PRINCIPAL_FRAME_TAG,
};

use super::interface::{
    EVM_ENTITLEMENT_FRAME_TAG, EVM_UINT256_ENTITLEMENT_BYTE_LENGTH_U16,
    PROTOCOL_ENTITLEMENT_BYTE_LENGTH_U16, PROTOCOL_ENTITLEMENT_FRAME_TAG, SchnorrAssetRootScheme,
    SchnorrContextField, SchnorrEntitlementBytes, SchnorrIdentityScope, SchnorrPqAnchorScheme,
    SchnorrPrincipalBytes, SchnorrProverSuiteDeclaration, SchnorrStatementContext,
    SchnorrStatementContextConstructorParams, SchnorrStatementContextTryNewReturn,
};
use super::interface_error::SchnorrProverError;

impl SchnorrPrincipalBytes {
    /// Distinct nonzero transcript framing tag (`1_u8` on `Evm20`; `2_u8` on `Protocol64`).
    #[must_use]
    pub const fn frame_tag(self) -> u8 {
        match self {
            Self::Evm20(_) => EVM_PRINCIPAL_FRAME_TAG,
            Self::Protocol64(_) => PROTOCOL_PRINCIPAL_FRAME_TAG,
        }
    }

    /// Exact big-endian `u16` byte width (`20_u16` on `Evm20`; `64_u16` on `Protocol64`).
    #[must_use]
    pub const fn byte_length_u16(self) -> u16 {
        match self {
            Self::Evm20(_) => EVM_PRINCIPAL_BYTE_LENGTH_U16,
            Self::Protocol64(_) => PROTOCOL_PRINCIPAL_BYTE_LENGTH_U16,
        }
    }

    /// Borrows the principal byte slice.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Evm20(bytes) => bytes.as_slice(),
            Self::Protocol64(bytes) => bytes.as_slice(),
        }
    }

    /// Returns `true` iff every byte in `self` equals `0_u8`.
    #[must_use]
    pub fn is_all_zero(&self) -> bool {
        self.as_bytes().iter().all(|&byte| byte == 0_u8)
    }
}

impl SchnorrEntitlementBytes {
    /// Distinct nonzero transcript framing tag (`1_u8` on `EvmUint256`; `2_u8` on `Protocol64`).
    #[must_use]
    pub const fn frame_tag(self) -> u8 {
        match self {
            Self::EvmUint256(_) => EVM_ENTITLEMENT_FRAME_TAG,
            Self::Protocol64(_) => PROTOCOL_ENTITLEMENT_FRAME_TAG,
        }
    }

    /// Exact big-endian `u16` byte width (`32_u16` on `EvmUint256`; `64_u16` on `Protocol64`).
    #[must_use]
    pub const fn byte_length_u16(self) -> u16 {
        match self {
            Self::EvmUint256(_) => EVM_UINT256_ENTITLEMENT_BYTE_LENGTH_U16,
            Self::Protocol64(_) => PROTOCOL_ENTITLEMENT_BYTE_LENGTH_U16,
        }
    }

    /// Borrows the entitlement byte slice.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8] {
        match self {
            Self::EvmUint256(bytes) => bytes.as_slice(),
            Self::Protocol64(bytes) => bytes.as_slice(),
        }
    }

    /// Returns `true` iff every byte in `self` equals `0_u8`.
    #[must_use]
    pub fn is_all_zero(&self) -> bool {
        self.as_bytes().iter().all(|&byte| byte == 0_u8)
    }
}

impl SchnorrStatementContext {
    /// Validates pairing verifier, scope, grant policy, non-zero components, uniform addressing widths, per-purpose transitions, and `T3`/`E_o` digest presence.
    pub fn try_new(
        params: SchnorrStatementContextConstructorParams,
    ) -> SchnorrStatementContextTryNewReturn {
        if !params.verifier_form.uses_pairing_verifier() {
            return Err(SchnorrProverError::NonPairingVerifierForm {
                verifier_form: params.verifier_form,
            });
        }
        let credential_form = params
            .identity_scope
            .resolve_credential_form(params.verifier_form)?;
        if params.purpose == DeliveryPurpose::Grant
            && !params.identity_scope.admits_holder_assisted_grant()
        {
            return Err(SchnorrProverError::HolderAssistedGrantRefusedForScope {
                identity_scope: params.identity_scope,
            });
        }
        let expected_statement_form = DeliveryStatementFormDescriptor::resolve(
            params.verifier_form,
            credential_form,
            params.purpose,
        )
        .map_err(SchnorrProverError::DeliveryStatements)?;
        let expected_proof_form =
            DeliveryProofFormDescriptor::resolve(params.verifier_form, params.purpose)
                .map_err(SchnorrProverError::DeliveryStatements)?;

        if params.chain_id == 0 {
            return Err(SchnorrProverError::ZeroChainId);
        }
        if params.expiry_unix_seconds == 0 {
            return Err(SchnorrProverError::ZeroSettlementExpiry);
        }
        if params.suite_id_bytes == [0_u8; BYTES64_IDENTIFIER_BYTES] {
            return Err(SchnorrProverError::ZeroContextComponent {
                field: SchnorrContextField::SuiteId,
            });
        }
        if params.entitlement_contract.is_all_zero() {
            return Err(SchnorrProverError::ZeroContextComponent {
                field: SchnorrContextField::EntitlementContract,
            });
        }
        if params.asset_root_bytes == [0_u8; MERKLE_ROOT_BYTE_LENGTH] {
            return Err(SchnorrProverError::ZeroContextComponent {
                field: SchnorrContextField::AssetRoot,
            });
        }
        if params.parameter_set_digest_bytes == [0_u8; BYTES64_IDENTIFIER_BYTES] {
            return Err(SchnorrProverError::ZeroContextComponent {
                field: SchnorrContextField::ParameterSetDigest,
            });
        }
        if params.source_entitlement.is_all_zero() {
            return Err(SchnorrProverError::ZeroContextComponent {
                field: SchnorrContextField::SourceEntitlement,
            });
        }
        if params.target_entitlement.is_all_zero() {
            return Err(SchnorrProverError::ZeroContextComponent {
                field: SchnorrContextField::TargetEntitlement,
            });
        }
        if params.author_principal.is_all_zero() {
            return Err(SchnorrProverError::ZeroContextComponent {
                field: SchnorrContextField::AuthorPrincipal,
            });
        }
        if params.recipient_principal.is_all_zero() {
            return Err(SchnorrProverError::ZeroContextComponent {
                field: SchnorrContextField::RecipientPrincipal,
            });
        }
        if params.recipient_pq_key_commitment_bytes == [0_u8; BYTES64_IDENTIFIER_BYTES] {
            return Err(SchnorrProverError::ZeroContextComponent {
                field: SchnorrContextField::RecipientPqKeyCommitment,
            });
        }
        if let Some(shared_t3) = params.shared_t3_context_digest
            && shared_t3 == [0_u8; BYTES64_IDENTIFIER_BYTES]
        {
            return Err(SchnorrProverError::ZeroContextComponent {
                field: SchnorrContextField::SharedT3ContextDigest,
            });
        }
        if let Some(prev_env) = params.previous_envelope_digest
            && prev_env == [0_u8; BYTES64_IDENTIFIER_BYTES]
        {
            return Err(SchnorrProverError::ZeroContextComponent {
                field: SchnorrContextField::PreviousEnvelopeDigest,
            });
        }

        let contract_tag = params.entitlement_contract.frame_tag();
        if params.author_principal.frame_tag() != contract_tag
            || params.recipient_principal.frame_tag() != contract_tag
        {
            return Err(SchnorrProverError::PrincipalWidthDisagreement);
        }
        let source_ent_tag = params.source_entitlement.frame_tag();
        if params.target_entitlement.frame_tag() != source_ent_tag {
            return Err(SchnorrProverError::EntitlementWidthDisagreement);
        }
        if !matches!((contract_tag, source_ent_tag), (1_u8, 1_u8) | (2_u8, 2_u8)) {
            return Err(SchnorrProverError::IncompatiblePrincipalAndEntitlementWidths);
        }

        if (params.source_entitlement != params.target_entitlement)
            != params.purpose.requires_distinct_entitlements()
        {
            return Err(SchnorrProverError::EntitlementTransitionViolation {
                purpose: params.purpose,
            });
        }
        let valid_interval = match params.purpose {
            DeliveryPurpose::Mint => params.old_interval == 0 && params.new_interval == 0,
            DeliveryPurpose::Grant => params.new_interval == 0,
            DeliveryPurpose::Resale | DeliveryPurpose::Replacement => {
                params.old_interval.checked_add(1_u64) == Some(params.new_interval)
            }
        };
        if !valid_interval {
            return Err(SchnorrProverError::IntervalTransitionViolation {
                purpose: params.purpose,
                old_interval: params.old_interval,
                new_interval: params.new_interval,
            });
        }
        if params.purpose.requires_distinct_principals()
            && params.author_principal == params.recipient_principal
        {
            return Err(SchnorrProverError::SelfTransferPrincipalDisallowed {
                purpose: params.purpose,
            });
        }
        if params.shared_t3_context_digest.is_some() != params.verifier_form.is_conjunctive_hybrid()
        {
            return Err(SchnorrProverError::SharedT3ContextDigestPresenceMismatch {
                verifier_form: params.verifier_form,
            });
        }
        if params.previous_envelope_digest.is_some()
            != params.purpose.chains_previous_envelope_in_schnorr()
        {
            return Err(SchnorrProverError::PreviousEnvelopeDigestPresenceMismatch {
                purpose: params.purpose,
            });
        }

        Ok(Self {
            verifier_form: params.verifier_form,
            identity_scope: params.identity_scope,
            credential_form,
            purpose: params.purpose,
            expected_statement_form,
            expected_proof_form,
            suite_id_bytes: params.suite_id_bytes,
            chain_id: params.chain_id,
            entitlement_contract: params.entitlement_contract,
            asset_root_scheme: params.asset_root_scheme,
            asset_root_bytes: params.asset_root_bytes,
            parameter_set_digest_bytes: params.parameter_set_digest_bytes,
            source_entitlement: params.source_entitlement,
            target_entitlement: params.target_entitlement,
            old_interval: params.old_interval,
            new_interval: params.new_interval,
            author_principal: params.author_principal,
            recipient_principal: params.recipient_principal,
            pq_anchor_scheme: params.pq_anchor_scheme,
            recipient_pq_key_commitment_bytes: params.recipient_pq_key_commitment_bytes,
            expiry_unix_seconds: params.expiry_unix_seconds,
            shared_t3_context_digest: params.shared_t3_context_digest,
            previous_envelope_digest: params.previous_envelope_digest,
        })
    }

    /// Projects [`DeliveryStatementVersion`].
    #[must_use]
    pub const fn statement_version(&self) -> DeliveryStatementVersion {
        self.verifier_form.statement_version()
    }

    /// Projects [`VerifierForm`].
    #[must_use]
    pub const fn verifier_form(&self) -> VerifierForm {
        self.verifier_form
    }

    /// Projects [`SchnorrIdentityScope`].
    #[must_use]
    pub const fn identity_scope(&self) -> SchnorrIdentityScope {
        self.identity_scope
    }

    /// Projects [`IdentityScope`].
    #[must_use]
    pub const fn credential_identity_scope(&self) -> IdentityScope {
        self.identity_scope.to_credential_identity_scope()
    }

    /// Projects [`CredentialForm`].
    #[must_use]
    pub const fn credential_form(&self) -> CredentialForm {
        self.credential_form
    }

    /// Projects [`EnvelopeAlgebraIdentifier`].
    #[must_use]
    pub const fn envelope_algebra(&self) -> EnvelopeAlgebraIdentifier {
        self.verifier_form.envelope_algebra()
    }

    /// Projects [`DeliveryPurpose`].
    #[must_use]
    pub const fn purpose(&self) -> DeliveryPurpose {
        self.purpose
    }

    /// Projects the resolved [`DeliveryStatementFormDescriptor`].
    #[must_use]
    pub const fn expected_statement_form(&self) -> DeliveryStatementFormDescriptor {
        self.expected_statement_form
    }

    /// Projects the resolved [`DeliveryProofFormDescriptor`].
    #[must_use]
    pub const fn expected_proof_form(&self) -> DeliveryProofFormDescriptor {
        self.expected_proof_form
    }

    /// Projects `suite_id_bytes`.
    #[must_use]
    pub const fn suite_id_bytes(&self) -> [u8; BYTES64_IDENTIFIER_BYTES] {
        self.suite_id_bytes
    }

    /// Projects `chain_id`.
    #[must_use]
    pub const fn chain_id(&self) -> u64 {
        self.chain_id
    }

    /// Projects `entitlement_contract`.
    #[must_use]
    pub const fn entitlement_contract(&self) -> SchnorrPrincipalBytes {
        self.entitlement_contract
    }

    /// Projects `asset_root_scheme`.
    #[must_use]
    pub const fn asset_root_scheme(&self) -> SchnorrAssetRootScheme {
        self.asset_root_scheme
    }

    /// Projects `asset_root_bytes`.
    #[must_use]
    pub const fn asset_root_bytes(&self) -> [u8; MERKLE_ROOT_BYTE_LENGTH] {
        self.asset_root_bytes
    }

    /// Projects `parameter_set_digest_bytes`.
    #[must_use]
    pub const fn parameter_set_digest_bytes(&self) -> [u8; BYTES64_IDENTIFIER_BYTES] {
        self.parameter_set_digest_bytes
    }

    /// Projects `source_entitlement`.
    #[must_use]
    pub const fn source_entitlement(&self) -> SchnorrEntitlementBytes {
        self.source_entitlement
    }

    /// Projects `target_entitlement`.
    #[must_use]
    pub const fn target_entitlement(&self) -> SchnorrEntitlementBytes {
        self.target_entitlement
    }

    /// Projects `old_interval`.
    #[must_use]
    pub const fn old_interval(&self) -> u64 {
        self.old_interval
    }

    /// Projects `new_interval`.
    #[must_use]
    pub const fn new_interval(&self) -> u64 {
        self.new_interval
    }

    /// Projects `author_principal`.
    #[must_use]
    pub const fn author_principal(&self) -> SchnorrPrincipalBytes {
        self.author_principal
    }

    /// Projects `recipient_principal`.
    #[must_use]
    pub const fn recipient_principal(&self) -> SchnorrPrincipalBytes {
        self.recipient_principal
    }

    /// Projects `pq_anchor_scheme`.
    #[must_use]
    pub const fn pq_anchor_scheme(&self) -> SchnorrPqAnchorScheme {
        self.pq_anchor_scheme
    }

    /// Projects `recipient_pq_key_commitment_bytes`.
    #[must_use]
    pub const fn recipient_pq_key_commitment_bytes(&self) -> [u8; BYTES64_IDENTIFIER_BYTES] {
        self.recipient_pq_key_commitment_bytes
    }

    /// Projects `expiry_unix_seconds`.
    #[must_use]
    pub const fn expiry_unix_seconds(&self) -> u64 {
        self.expiry_unix_seconds
    }

    /// Projects `shared_t3_context_digest`.
    #[must_use]
    pub const fn shared_t3_context_digest(&self) -> Option<[u8; BYTES64_IDENTIFIER_BYTES]> {
        self.shared_t3_context_digest
    }

    /// Projects `previous_envelope_digest`.
    #[must_use]
    pub const fn previous_envelope_digest(&self) -> Option<[u8; BYTES64_IDENTIFIER_BYTES]> {
        self.previous_envelope_digest
    }
}

impl SchnorrProverSuiteDeclaration {
    /// Projects the validated [`PairingCurveIdentifier`].
    #[must_use]
    pub const fn curve(&self) -> PairingCurveIdentifier {
        self.curve
    }

    /// Projects the validated [`PairingVerifierFormIdentifier`].
    #[must_use]
    pub const fn pairing_verifier_form(&self) -> PairingVerifierFormIdentifier {
        self.pairing_verifier_form
    }

    /// Projects the validated [`TargetGroupEncodingIdentifier`].
    #[must_use]
    pub const fn target_group_encoding(&self) -> TargetGroupEncodingIdentifier {
        self.target_group_encoding
    }

    /// Projects the validated [`ScalarFieldModulusId`].
    #[must_use]
    pub const fn scalar_modulus_id(&self) -> ScalarFieldModulusId {
        self.scalar_modulus_id
    }

    /// Projects the validated [`HashToScalarAlgorithmId`].
    #[must_use]
    pub const fn scalar_hash_algorithm(&self) -> HashToScalarAlgorithmId {
        self.scalar_hash_algorithm
    }

    /// Returns `true` iff `verifier_form` is a pairing verifier supported on `self.curve`.
    #[must_use]
    pub const fn admits_verifier_form(&self, verifier_form: VerifierForm) -> bool {
        match (self.curve, verifier_form) {
            (
                PairingCurveIdentifier::Bls12_381,
                VerifierForm::SchnorrG2Direct
                | VerifierForm::AlternativeDConjunctiveRegimeB
                | VerifierForm::AlternativeDConjunctiveRegimeA,
            )
            | (PairingCurveIdentifier::Bn254, VerifierForm::SchnorrBn254G2FirstMessage) => true,
            (PairingCurveIdentifier::Bls12_381, VerifierForm::SchnorrBn254G2FirstMessage)
            | (
                PairingCurveIdentifier::Bn254,
                VerifierForm::SchnorrG2Direct
                | VerifierForm::AlternativeDConjunctiveRegimeB
                | VerifierForm::AlternativeDConjunctiveRegimeA,
            )
            | (
                PairingCurveIdentifier::Bls12_381 | PairingCurveIdentifier::Bn254,
                VerifierForm::Lnp22VeCat5RegimeB
                | VerifierForm::Lnp22VeCat5RegimeA
                | VerifierForm::Lnp22VeCat3RegimeB
                | VerifierForm::Lnp22VeCat3RegimeA,
            ) => false,
        }
    }

    /// Returns `true` iff `context.verifier_form()` is admitted by `self`.
    #[must_use]
    pub const fn admits_statement_context(&self, context: &SchnorrStatementContext) -> bool {
        self.admits_verifier_form(context.verifier_form())
    }
}
