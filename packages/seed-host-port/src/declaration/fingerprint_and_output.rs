//! Implementations for [`super::SeedHostInput`], [`super::SeedHostInvocationEnvelope`], pre-effect `KMAC256` fingerprinting and deduplication-identity derivation, and [`super::SeedHostOutput`].

use boundary_wrappers::idempotency_primitives::{
    ChildIdempotencyKeyParams, CompositeInputFingerprintParams, IdempotencyScopeKind,
    InputFingerprint,
};
use protocol_products::deployment_identity::{DeploymentId, ParameterSetDigest};
use protocol_products::merkle_commitment::{
    MerkleOutboardProduct, MerkleRootProduct, MerkleVerifiedSliceProduct,
};
use protocol_products::piece_geometry::PieceGeometryProduct;
use protocol_products::swarm_locators::SwarmLocatorProduct;

use super::fingerprint_framing::{
    frame_challenge, frame_deployment_id, frame_locator, frame_merkle_root, frame_outboard,
    frame_parameter_set_digest, frame_piece_geometry, frame_verified_slice,
};
use super::interface::{
    SEED_HOST_DEDUP_CUSTOMIZATION, SEED_HOST_FINGERPRINT_CUSTOMIZATION, SeedHostDeclarationError,
    SeedHostDeduplicationIdentity, SeedHostDeduplicationIdentityConstructorParams,
    SeedHostDeduplicationIdentityReturn, SeedHostDeduplicationParams, SeedHostFingerprintParams,
    SeedHostInput, SeedHostInputConstructorParams, SeedHostInputFingerprintReturn,
    SeedHostInputForm, SeedHostInputFormConstructorParams, SeedHostInputTryNewReturn,
    SeedHostMoveRecoveryError, SeedHostMoveRecoveryParts, SeedHostOperationKind,
    SeedHostOperationPayload, SeedHostSingleUseTicket, SeedHostTicketDigestParams,
};

impl SeedHostOperationPayload {
    pub(super) const fn operation_kind(&self) -> SeedHostOperationKind {
        match self {
            Self::PinCustody(_) => SeedHostOperationKind::PinCustody,
            Self::Settlement(req) => req.operation(),
            Self::UpdateHoldingPolicy(_) => SeedHostOperationKind::UpdateHoldingPolicy,
            Self::EvictVoluntary(_) => SeedHostOperationKind::EvictVoluntary,
            Self::ChallengeCustody(_) => SeedHostOperationKind::ChallengeCustody,
            Self::InspectArchive(_) => SeedHostOperationKind::InspectArchive,
        }
    }

    pub(super) fn project_input_form_params(&self) -> SeedHostInputFormConstructorParams {
        match self {
            Self::PinCustody(req) => SeedHostInputFormConstructorParams {
                target_root_form: Some(req.target_root().form()),
                deployment_id_form: req.deployment_id().map(DeploymentId::form_descriptor),
                parameter_set_digest_form: req
                    .parameter_set_digest()
                    .map(ParameterSetDigest::form_descriptor),
                piece_geometry_form: req.piece_geometry().map(PieceGeometryProduct::form),
                outboard_form: req.outboard().map(MerkleOutboardProduct::form),
                verified_slice_form: req
                    .verified_slices()
                    .first()
                    .map(MerkleVerifiedSliceProduct::form),
                locator_form: req.locators().first().map(SwarmLocatorProduct::form),
                challenge_request_form: None,
                single_use_ticket_form: req
                    .single_use_ticket()
                    .map(SeedHostSingleUseTicket::single_use_form_descriptor),
            },
            Self::Settlement(req) => SeedHostInputFormConstructorParams {
                target_root_form: Some(req.target_root().form()),
                deployment_id_form: None,
                parameter_set_digest_form: None,
                piece_geometry_form: None,
                outboard_form: None,
                verified_slice_form: None,
                locator_form: None,
                challenge_request_form: None,
                single_use_ticket_form: None,
            },
            Self::UpdateHoldingPolicy(req) => SeedHostInputFormConstructorParams {
                target_root_form: Some(req.target_root().form()),
                deployment_id_form: req.deployment_id().map(DeploymentId::form_descriptor),
                parameter_set_digest_form: req
                    .parameter_set_digest()
                    .map(ParameterSetDigest::form_descriptor),
                piece_geometry_form: req.piece_geometry().map(PieceGeometryProduct::form),
                outboard_form: None,
                verified_slice_form: None,
                locator_form: req.locators().first().map(SwarmLocatorProduct::form),
                challenge_request_form: None,
                single_use_ticket_form: req
                    .single_use_ticket()
                    .map(SeedHostSingleUseTicket::single_use_form_descriptor),
            },
            Self::EvictVoluntary(req) => SeedHostInputFormConstructorParams {
                target_root_form: req.target_root().map(MerkleRootProduct::form),
                deployment_id_form: None,
                parameter_set_digest_form: None,
                piece_geometry_form: None,
                outboard_form: None,
                verified_slice_form: None,
                locator_form: None,
                challenge_request_form: None,
                single_use_ticket_form: req
                    .single_use_ticket()
                    .map(SeedHostSingleUseTicket::single_use_form_descriptor),
            },
            Self::ChallengeCustody(req) => SeedHostInputFormConstructorParams {
                target_root_form: Some(req.target_root().form()),
                deployment_id_form: None,
                parameter_set_digest_form: None,
                piece_geometry_form: None,
                outboard_form: None,
                verified_slice_form: None,
                locator_form: req.locators().first().map(SwarmLocatorProduct::form),
                challenge_request_form: Some(req.challenge_request().form()),
                single_use_ticket_form: None,
            },
            Self::InspectArchive(req) => SeedHostInputFormConstructorParams {
                target_root_form: req.target_root().map(MerkleRootProduct::form),
                deployment_id_form: req.deployment_id().map(DeploymentId::form_descriptor),
                parameter_set_digest_form: None,
                piece_geometry_form: None,
                outboard_form: None,
                verified_slice_form: None,
                locator_form: None,
                challenge_request_form: None,
                single_use_ticket_form: None,
            },
        }
    }

    pub(super) fn into_single_use_ticket(self) -> Option<SeedHostSingleUseTicket> {
        match self {
            Self::PinCustody(req) => req.into_single_use_ticket(),
            Self::UpdateHoldingPolicy(req) => req.into_single_use_ticket(),
            Self::EvictVoluntary(req) => req.into_single_use_ticket(),
            Self::Settlement(_) | Self::ChallengeCustody(_) | Self::InspectArchive(_) => None,
        }
    }
}

impl SeedHostInput {
    /// Derives [`SeedHostInputForm`] strictly from product wrapper form descriptors without reading payload bytes.
    pub fn try_new(params: SeedHostInputConstructorParams) -> SeedHostInputTryNewReturn {
        let form_params = params.payload.project_input_form_params();
        match SeedHostInputForm::try_new(form_params) {
            Ok(input_form) => Ok(Self {
                payload: Box::new(params.payload),
                input_form,
            }),
            Err(reason) => Err(SeedHostMoveRecoveryError::new(SeedHostMoveRecoveryParts {
                reason,
                unconsumed_ticket: params.payload.into_single_use_ticket(),
            })),
        }
    }

    /// Returns the stage [`SeedHostOperationKind`].
    #[must_use]
    pub fn operation_kind(&self) -> SeedHostOperationKind {
        self.payload.operation_kind()
    }

    /// Borrows the per-operation request payload.
    #[must_use]
    pub fn payload(&self) -> &SeedHostOperationPayload {
        &self.payload
    }

    /// Returns the descriptor-derived [`SeedHostInputForm`].
    #[must_use]
    pub const fn input_form(&self) -> SeedHostInputForm {
        self.input_form
    }

    /// Extracts any move-only public single-use stage ticket by value.
    #[must_use]
    pub fn into_single_use_ticket(self) -> Option<SeedHostSingleUseTicket> {
        (*self.payload).into_single_use_ticket()
    }

    /// Computes the pre-effect domain-separated `NIST SP 800-185` `KMAC256` [`InputFingerprint`] across decoded slots and any single-use ticket.
    pub fn compute_input_fingerprint(
        &self,
        params: SeedHostFingerprintParams<'_>,
    ) -> SeedHostInputFingerprintReturn {
        let mut stage_header = Vec::with_capacity(106);
        stage_header.push(params.stage_key.scope_kind().tag());
        stage_header.extend_from_slice(params.stage_key.correlation_id());
        stage_header.extend_from_slice(params.stage_key.stage_identity_digest());
        stage_header.extend_from_slice(&params.stage_key.issued_at_unix_millis().to_le_bytes());
        stage_header.push(self.operation_kind().wire_code());

        let mut transcript = stage_header.clone();
        let mut secret_digests = Vec::new();
        match &*self.payload {
            SeedHostOperationPayload::PinCustody(req) => {
                transcript.push(req.object_role().wire_code());
                transcript.push(req.holding_kind().wire_code());
                transcript.push(req.seeding_directive().wire_code());
                frame_merkle_root(&mut transcript, req.target_root())?;
                match req.deployment_id() {
                    Some(dep) => {
                        transcript.push(1_u8);
                        frame_deployment_id(&mut transcript, dep)?;
                    }
                    None => transcript.push(0_u8),
                }
                match req.parameter_set_digest() {
                    Some(psd) => {
                        transcript.push(1_u8);
                        frame_parameter_set_digest(&mut transcript, psd)?;
                    }
                    None => transcript.push(0_u8),
                }
                match req.piece_geometry() {
                    Some(geom) => {
                        transcript.push(1_u8);
                        frame_piece_geometry(&mut transcript, geom)?;
                    }
                    None => transcript.push(0_u8),
                }
                match req.outboard() {
                    Some(ob) => {
                        transcript.push(1_u8);
                        frame_outboard(&mut transcript, params.digest_key, ob)?;
                    }
                    None => transcript.push(0_u8),
                }
                let slice_count = u32::try_from(req.verified_slices().len()).unwrap_or(u32::MAX);
                transcript.extend_from_slice(&slice_count.to_le_bytes());
                for slice in req.verified_slices() {
                    frame_verified_slice(&mut transcript, params.digest_key, slice)?;
                }
                let locator_count = u32::try_from(req.locators().len()).unwrap_or(u32::MAX);
                transcript.extend_from_slice(&locator_count.to_le_bytes());
                for locator in req.locators() {
                    frame_locator(&mut transcript, locator)?;
                }
                if let Some(ticket) = req.single_use_ticket() {
                    transcript.push(1_u8);
                    secret_digests.push(ticket.keyed_digest(SeedHostTicketDigestParams {
                        secret: params.secret,
                        digest_key: params.digest_key,
                        context: &stage_header,
                    })?);
                } else {
                    transcript.push(0_u8);
                }
            }
            SeedHostOperationPayload::Settlement(req) => {
                transcript.push(req.object_role().wire_code());
                frame_merkle_root(&mut transcript, req.target_root())?;
            }
            SeedHostOperationPayload::UpdateHoldingPolicy(req) => {
                transcript.push(req.object_role().wire_code());
                transcript.push(req.holding_kind().wire_code());
                transcript.push(req.seeding_directive().wire_code());
                frame_merkle_root(&mut transcript, req.target_root())?;
                match req.deployment_id() {
                    Some(dep) => {
                        transcript.push(1_u8);
                        frame_deployment_id(&mut transcript, dep)?;
                    }
                    None => transcript.push(0_u8),
                }
                match req.parameter_set_digest() {
                    Some(psd) => {
                        transcript.push(1_u8);
                        frame_parameter_set_digest(&mut transcript, psd)?;
                    }
                    None => transcript.push(0_u8),
                }
                match req.piece_geometry() {
                    Some(geom) => {
                        transcript.push(1_u8);
                        frame_piece_geometry(&mut transcript, geom)?;
                    }
                    None => transcript.push(0_u8),
                }
                let locator_count = u32::try_from(req.locators().len()).unwrap_or(u32::MAX);
                transcript.extend_from_slice(&locator_count.to_le_bytes());
                for locator in req.locators() {
                    frame_locator(&mut transcript, locator)?;
                }
                if let Some(ticket) = req.single_use_ticket() {
                    transcript.push(1_u8);
                    secret_digests.push(ticket.keyed_digest(SeedHostTicketDigestParams {
                        secret: params.secret,
                        digest_key: params.digest_key,
                        context: &stage_header,
                    })?);
                } else {
                    transcript.push(0_u8);
                }
            }
            SeedHostOperationPayload::EvictVoluntary(req) => {
                match req.target_root() {
                    Some(root) => {
                        transcript.push(1_u8);
                        frame_merkle_root(&mut transcript, root)?;
                    }
                    None => transcript.push(0_u8),
                }
                if let Some(ticket) = req.single_use_ticket() {
                    transcript.push(1_u8);
                    secret_digests.push(ticket.keyed_digest(SeedHostTicketDigestParams {
                        secret: params.secret,
                        digest_key: params.digest_key,
                        context: &stage_header,
                    })?);
                } else {
                    transcript.push(0_u8);
                }
            }
            SeedHostOperationPayload::ChallengeCustody(req) => {
                transcript.push(req.object_role().wire_code());
                frame_merkle_root(&mut transcript, req.target_root())?;
                frame_challenge(&mut transcript, params.digest_key, req.challenge_request())?;
                let locator_count = u32::try_from(req.locators().len()).unwrap_or(u32::MAX);
                transcript.extend_from_slice(&locator_count.to_le_bytes());
                for locator in req.locators() {
                    frame_locator(&mut transcript, locator)?;
                }
            }
            SeedHostOperationPayload::InspectArchive(req) => {
                match req.object_role() {
                    Some(role) => {
                        transcript.push(1_u8);
                        transcript.push(role.wire_code());
                    }
                    None => transcript.push(0_u8),
                }
                match req.target_root() {
                    Some(root) => {
                        transcript.push(1_u8);
                        frame_merkle_root(&mut transcript, root)?;
                    }
                    None => transcript.push(0_u8),
                }
                match req.deployment_id() {
                    Some(dep) => {
                        transcript.push(1_u8);
                        frame_deployment_id(&mut transcript, dep)?;
                    }
                    None => transcript.push(0_u8),
                }
                match req.holding_kind() {
                    Some(hk) => {
                        transcript.push(1_u8);
                        transcript.push(hk.wire_code());
                    }
                    None => transcript.push(0_u8),
                }
            }
        }

        InputFingerprint::from_components(CompositeInputFingerprintParams {
            digest_key: params.digest_key,
            customization: SEED_HOST_FINGERPRINT_CUSTOMIZATION,
            public_input_bytes: &transcript,
            secret_digests: &secret_digests,
        })
        .map_err(SeedHostDeclarationError::IdempotencyPrimitive)
    }

    /// Derives the non-zero `64`-byte pre-effect external service deduplication identity from `params.stage_key`.
    pub fn derive_deduplication_identity(
        &self,
        params: SeedHostDeduplicationParams<'_>,
    ) -> SeedHostDeduplicationIdentityReturn {
        let child_key = params
            .stage_key
            .derive_child(ChildIdempotencyKeyParams {
                child_scope_kind: IdempotencyScopeKind::InnerFamilyCall,
                child_identity_label: SEED_HOST_DEDUP_CUSTOMIZATION,
                issued_at_unix_millis: params.stage_key.issued_at_unix_millis(),
            })
            .map_err(SeedHostDeclarationError::IdempotencyPrimitive)?;
        SeedHostDeduplicationIdentity::try_new(SeedHostDeduplicationIdentityConstructorParams {
            bytes: *child_key.stage_identity_digest(),
        })
    }
}
