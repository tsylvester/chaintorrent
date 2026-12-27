//! Constructor and receipt validator for [`ObjectSeedingTransferEnvelope`].

use protocol_products::merkle_commitment::MerkleOutboardProduct;
use protocol_products::swarm_locators::{
    CandidatePeerForm, CandidatePeerPolicy, CandidatePeerProduct, SwarmLocatorProduct,
};

use super::envelopes_and_outputs::{
    validate_candidate_peer_set, validate_locator_set, validate_outboard_for_target,
    verify_candidate_peer_set, verify_outboard_for_target,
};
use super::interface::TransportTransferEnvelopeForm;
use super::interface_declaration::{InternalUnitReturn, TransportDeclarationError};
use super::interface_envelopes::{
    ObjectSeedingEnvelopeConstructorParams, ObjectSeedingEnvelopeTryNewReturn,
    ObjectSeedingEnvelopeView, ObjectSeedingTransferEnvelope, ValidateObjectSeedingEnvelopeParams,
    ValidateObjectSeedingEnvelopeReturn,
};
use super::interface_products::{
    SwarmObjectTarget, ValidateSwarmObjectTargetParams, VerifiedPieceBatchPayload,
};

fn verify_seeding_envelope_parts(
    form: TransportTransferEnvelopeForm,
    target: &SwarmObjectTarget,
    locators: &[SwarmLocatorProduct],
    outboard: &MerkleOutboardProduct,
    verified_payload: &VerifiedPieceBatchPayload,
    candidate_peers: &[CandidatePeerProduct],
) -> InternalUnitReturn {
    let TransportTransferEnvelopeForm::StageVerifiedObjectForSeeding {
        target_form,
        locator_kind,
        swarm_codec_kind,
        candidate_peer_policy,
    } = form
    else {
        let fallback_expected = TransportTransferEnvelopeForm::StageVerifiedObjectForSeeding {
            target_form: form.target_form(),
            locator_kind: form.locator_form().locator_kind(),
            swarm_codec_kind: form.locator_form().codec_kind(),
            candidate_peer_policy: CandidatePeerPolicy::GlobalUnicastAdmitted,
        };
        return Err(TransportDeclarationError::TransferEnvelopeFormMismatch {
            expected_form: fallback_expected,
            actual_form: form,
        });
    };
    if candidate_peer_policy == CandidatePeerPolicy::ObservedUnfiltered {
        return Err(TransportDeclarationError::UnfilteredCandidatePeerPolicyForbidden);
    }
    let target_view = target.validate_receipt(ValidateSwarmObjectTargetParams {
        accepted_form: target_form,
    })?;
    let expected_locator_form =
        target_form.expected_swarm_locator_form(locator_kind, swarm_codec_kind);
    let _ = validate_locator_set(locators, expected_locator_form, &target_view)?;
    verify_outboard_for_target(outboard, &target_view)?;
    let _ = verified_payload.verify_with_decoded_target(&target_view, target_form)?;
    let peer_form = match candidate_peer_policy {
        CandidatePeerPolicy::LocalNetworkAdmitted => CandidatePeerForm::LocalNetworkAdmitted {
            scheme_id: target_form.commitment_scheme_id,
            codec_kind: swarm_codec_kind,
        },
        CandidatePeerPolicy::GlobalUnicastAdmitted => CandidatePeerForm::GlobalUnicastAdmitted {
            scheme_id: target_form.commitment_scheme_id,
            codec_kind: swarm_codec_kind,
        },
        CandidatePeerPolicy::ObservedUnfiltered => {
            return Err(TransportDeclarationError::UnfilteredCandidatePeerPolicyForbidden);
        }
    };
    verify_candidate_peer_set(candidate_peers, peer_form, target_view.object_root)
}

fn validate_seeding_envelope_parts(
    form: TransportTransferEnvelopeForm,
    target: &SwarmObjectTarget,
    locators: &[SwarmLocatorProduct],
    outboard: &MerkleOutboardProduct,
    verified_payload: &VerifiedPieceBatchPayload,
    candidate_peers: &[CandidatePeerProduct],
) -> ValidateObjectSeedingEnvelopeReturn {
    let TransportTransferEnvelopeForm::StageVerifiedObjectForSeeding {
        target_form,
        locator_kind,
        swarm_codec_kind,
        candidate_peer_policy,
    } = form
    else {
        let fallback_expected = TransportTransferEnvelopeForm::StageVerifiedObjectForSeeding {
            target_form: form.target_form(),
            locator_kind: form.locator_form().locator_kind(),
            swarm_codec_kind: form.locator_form().codec_kind(),
            candidate_peer_policy: CandidatePeerPolicy::GlobalUnicastAdmitted,
        };
        return Err(TransportDeclarationError::TransferEnvelopeFormMismatch {
            expected_form: fallback_expected,
            actual_form: form,
        });
    };
    if candidate_peer_policy == CandidatePeerPolicy::ObservedUnfiltered {
        return Err(TransportDeclarationError::UnfilteredCandidatePeerPolicyForbidden);
    }
    let target_view = target.validate_receipt(ValidateSwarmObjectTargetParams {
        accepted_form: target_form,
    })?;
    let expected_locator_form =
        target_form.expected_swarm_locator_form(locator_kind, swarm_codec_kind);
    let locator_views = validate_locator_set(locators, expected_locator_form, &target_view)?;
    let outboard_view = validate_outboard_for_target(outboard, &target_view)?;
    let payload_view = verified_payload.validate_with_decoded_target(&target_view, target_form)?;
    let peer_form = match candidate_peer_policy {
        CandidatePeerPolicy::LocalNetworkAdmitted => CandidatePeerForm::LocalNetworkAdmitted {
            scheme_id: target_form.commitment_scheme_id,
            codec_kind: swarm_codec_kind,
        },
        CandidatePeerPolicy::GlobalUnicastAdmitted => CandidatePeerForm::GlobalUnicastAdmitted {
            scheme_id: target_form.commitment_scheme_id,
            codec_kind: swarm_codec_kind,
        },
        CandidatePeerPolicy::ObservedUnfiltered => {
            return Err(TransportDeclarationError::UnfilteredCandidatePeerPolicyForbidden);
        }
    };
    let peer_views =
        validate_candidate_peer_set(candidate_peers, peer_form, target_view.object_root)?;

    Ok(ObjectSeedingEnvelopeView {
        form,
        target: target_view,
        locators: locator_views,
        outboard: outboard_view,
        verified_payload: payload_view,
        candidate_peers: peer_views,
    })
}

impl ObjectSeedingTransferEnvelope {
    /// Validates seeding form, peer dial policy, locators, outboard, verified piece batch, and candidate peers and constructs [`ObjectSeedingTransferEnvelope`].
    pub fn try_new(
        params: ObjectSeedingEnvelopeConstructorParams,
    ) -> ObjectSeedingEnvelopeTryNewReturn {
        verify_seeding_envelope_parts(
            params.form,
            &params.target,
            &params.locators,
            &params.outboard,
            &params.verified_payload,
            &params.candidate_peers,
        )?;
        Ok(Self {
            form: params.form,
            target: params.target,
            locators: params.locators,
            outboard: params.outboard,
            verified_payload: params.verified_payload,
            candidate_peers: params.candidate_peers,
        })
    }

    pub(super) fn verify_receipt(
        &self,
        accepted_form: TransportTransferEnvelopeForm,
    ) -> InternalUnitReturn {
        if self.form != accepted_form {
            return Err(TransportDeclarationError::TransferEnvelopeFormMismatch {
                expected_form: accepted_form,
                actual_form: self.form,
            });
        }
        verify_seeding_envelope_parts(
            self.form,
            &self.target,
            &self.locators,
            &self.outboard,
            &self.verified_payload,
            &self.candidate_peers,
        )
    }

    /// Validates `self.form == params.accepted_form`, re-verifies all constituent slots, and projects [`ObjectSeedingEnvelopeView`].
    pub fn validate_receipt(
        &self,
        params: ValidateObjectSeedingEnvelopeParams,
    ) -> ValidateObjectSeedingEnvelopeReturn {
        if self.form != params.accepted_form {
            return Err(TransportDeclarationError::TransferEnvelopeFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form,
            });
        }
        validate_seeding_envelope_parts(
            self.form,
            &self.target,
            &self.locators,
            &self.outboard,
            &self.verified_payload,
            &self.candidate_peers,
        )
    }

    /// Returns the closed [`TransportTransferEnvelopeForm`].
    #[must_use]
    pub const fn form(&self) -> TransportTransferEnvelopeForm {
        self.form
    }

    /// Borrows the [`SwarmObjectTarget`].
    #[must_use]
    pub const fn target(&self) -> &SwarmObjectTarget {
        &self.target
    }

    /// Borrows the deduplicated compatible [`SwarmLocatorProduct`] slice.
    #[must_use]
    pub fn locators(&self) -> &[SwarmLocatorProduct] {
        &self.locators
    }

    /// Borrows the [`MerkleOutboardProduct`].
    #[must_use]
    pub const fn outboard(&self) -> &MerkleOutboardProduct {
        &self.outboard
    }

    /// Borrows the full or resumed incremental [`VerifiedPieceBatchPayload`].
    #[must_use]
    pub const fn verified_payload(&self) -> &VerifiedPieceBatchPayload {
        &self.verified_payload
    }

    /// Borrows the deduplicated [`CandidatePeerProduct`] slice.
    #[must_use]
    pub fn candidate_peers(&self) -> &[CandidatePeerProduct] {
        &self.candidate_peers
    }
}
