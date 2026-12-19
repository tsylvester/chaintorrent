//! [`ValidatedSidecarGateView::completed_phases`] and [`ValidatedSidecarGateProduct`] strict 4-phase pre-decapsulation validator (`try_new`) and `form` projection for [`super`].

use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, CompatibilityStatementReceiptParams,
    DeploymentHashCardReceiptParams, ReleaseCompatibilitySetReceiptParams,
};
use protocol_products::credential_forms::{
    ParameterSetFormDescriptor, ParameterSetProductReceiptParams,
};
use protocol_products::piece_geometry::{DecodePieceGeometryReceiptParams, ResolveGroupSpanParams};
use protocol_products::swarm_locators::DecodeSwarmLocatorParams;

use super::canonical_wire::{
    decode_deployment_id_bytes, decode_parameter_set_digest_bytes, decode_suite_id_bytes,
    encode_sidecar_root_subframe,
};
use super::gate_decode::verify_view_internal_invariants;
use super::interface::{
    MAX_SIDECAR_GROUPS_PER_BUILD, SidecarReleaseAdmissionPolicy, SidecarStageDeclarationError,
    SidecarValidationPhase, SidecarValidationTargetScope, ValidatedSidecarGateConstructorParams,
    ValidatedSidecarGateForm, ValidatedSidecarGateProduct, ValidatedSidecarGateTryNewReturn,
    ValidatedSidecarGateView,
};

impl ValidatedSidecarGateView {
    /// Returns all four pre-decapsulation [`SidecarValidationPhase`] stages completed ahead of credential exercise.
    #[must_use]
    pub const fn completed_phases(&self) -> [SidecarValidationPhase; 4] {
        SidecarValidationPhase::ALL
    }
}

impl ValidatedSidecarGateProduct {
    /// Executes [`SidecarValidationPhase::ALL`] (`ReleaseAndHashCardAdmission` → `ManifestGeometryAndExtentBounds` → `LiveParameterSetAndSidecarRoot` → `EntryAndCapsuleWellFormedness`) in strict fail-closed sequence ahead of any credential exercise (`CR-06`, `EC-01`).
    pub fn try_new(
        params: ValidatedSidecarGateConstructorParams<'_>,
    ) -> ValidatedSidecarGateTryNewReturn {
        params.form.validate()?;

        // Phase 1: ReleaseAndHashCardAdmission
        match (
            params.form.release_admission_policy,
            params.admitted_release_set,
        ) {
            (
                SidecarReleaseAdmissionPolicy::EnforceReleaseSet(expected_rel_form),
                Some(rel_set),
            ) => {
                let _rel_view = rel_set
                    .decode_receipt(ReleaseCompatibilitySetReceiptParams {
                        accepted_form: expected_rel_form,
                    })
                    .map_err(SidecarStageDeclarationError::CompatibilitySuite)?;
            }
            (SidecarReleaseAdmissionPolicy::StandaloneStatement, None) => {}
            (SidecarReleaseAdmissionPolicy::EnforceReleaseSet(_), None)
            | (SidecarReleaseAdmissionPolicy::StandaloneStatement, Some(_)) => {
                return Err(
                    SidecarStageDeclarationError::ValidationPhaseInvariantFailed {
                        phase: SidecarValidationPhase::ReleaseAndHashCardAdmission,
                    },
                );
            }
        }
        let hash_card_view = params
            .hash_card
            .decode_receipt(DeploymentHashCardReceiptParams {
                accepted_form: params.form.hash_card_form,
                admitted_release_set: params.admitted_release_set,
            })
            .map_err(SidecarStageDeclarationError::CompatibilitySuite)?;
        let expected_stmt_form = CompatibilityStatementFormDescriptor::from_capability_choice(
            params.form.credential_form().capability_choice(),
        );
        let stmt_view = hash_card_view
            .compatibility_statement
            .decode_receipt(CompatibilityStatementReceiptParams {
                accepted_form: expected_stmt_form,
            })
            .map_err(SidecarStageDeclarationError::CompatibilitySuite)?;
        let _dep_bytes = decode_deployment_id_bytes(&params.view.deployment_id)?;
        let _suite_bytes = decode_suite_id_bytes(&params.view.compatibility_suite_id)?;
        if hash_card_view.authority_posture != params.form.authority_posture()
            || hash_card_view.deployment_commitment_scheme
                != params.form.deployment_commitment_scheme
            || hash_card_view.plaintext_commitment.disclosure_mode()
                != params.form.plaintext_disclosure_mode
            || stmt_view.credential_form() != params.form.credential_form()
            || !stmt_view
                .kdf()
                .admits_capability_choice(params.form.credential_form().capability_choice())
            || hash_card_view.deployment_id != params.view.deployment_id
            || stmt_view.suite_id() != &params.view.compatibility_suite_id
        {
            return Err(
                SidecarStageDeclarationError::ValidationPhaseInvariantFailed {
                    phase: SidecarValidationPhase::ReleaseAndHashCardAdmission,
                },
            );
        }

        // Phase 2: ManifestGeometryAndExtentBounds
        let view_geom = params
            .view
            .piece_geometry
            .decode_receipt(DecodePieceGeometryReceiptParams {
                accepted_form: params.form.piece_geometry_form,
            })
            .map_err(SidecarStageDeclarationError::PieceGeometry)?;
        let hc_geom = hash_card_view
            .piece_geometry
            .decode_receipt(DecodePieceGeometryReceiptParams {
                accepted_form: hash_card_view.piece_geometry.form(),
            })
            .map_err(SidecarStageDeclarationError::PieceGeometry)?;
        if hash_card_view.counter_layout != params.form.counter_layout()
            || view_geom.geometry != hc_geom.geometry
        {
            return Err(
                SidecarStageDeclarationError::ValidationPhaseInvariantFailed {
                    phase: SidecarValidationPhase::ManifestGeometryAndExtentBounds,
                },
            );
        }
        match params.form.target_scope {
            SidecarValidationTargetScope::FullSidecarBundle => {
                if params.view.target_group_index.is_some() {
                    return Err(
                        SidecarStageDeclarationError::ValidationPhaseInvariantFailed {
                            phase: SidecarValidationPhase::ManifestGeometryAndExtentBounds,
                        },
                    );
                }
                let max_groups_u64 = u64::try_from(MAX_SIDECAR_GROUPS_PER_BUILD).map_err(|_| {
                    SidecarStageDeclarationError::SidecarCanonicalByteLengthOverflow
                })?;
                if view_geom.geometry.group_count() > max_groups_u64 {
                    return Err(
                        SidecarStageDeclarationError::ValidationPhaseInvariantFailed {
                            phase: SidecarValidationPhase::ManifestGeometryAndExtentBounds,
                        },
                    );
                }
            }
            SidecarValidationTargetScope::SingleGroupVerifiedSlice => {
                let Some(target_idx) = params.view.target_group_index else {
                    return Err(
                        SidecarStageDeclarationError::ValidationPhaseInvariantFailed {
                            phase: SidecarValidationPhase::ManifestGeometryAndExtentBounds,
                        },
                    );
                };
                if view_geom
                    .geometry
                    .resolve_group(ResolveGroupSpanParams {
                        group_index: target_idx,
                    })
                    .is_err()
                {
                    return Err(
                        SidecarStageDeclarationError::ValidationPhaseInvariantFailed {
                            phase: SidecarValidationPhase::ManifestGeometryAndExtentBounds,
                        },
                    );
                }
            }
        }

        // Phase 3: LiveParameterSetAndSidecarRoot
        let _param_digest_bytes =
            decode_parameter_set_digest_bytes(&params.view.parameter_set_digest)?;
        let param_set_view = params
            .parameter_set
            .decode_receipt(ParameterSetProductReceiptParams {
                accepted_form: ParameterSetFormDescriptor::from_credential_form(
                    params.form.credential_form(),
                ),
            })
            .map_err(SidecarStageDeclarationError::CredentialForms)?;
        if param_set_view.parameter_set_digest() != &params.view.parameter_set_digest {
            return Err(
                SidecarStageDeclarationError::ValidationPhaseInvariantFailed {
                    phase: SidecarValidationPhase::LiveParameterSetAndSidecarRoot,
                },
            );
        }
        let Some(live_binding) = hash_card_view
            .live_sidecars
            .iter()
            .find(|b| b.parameter_set_digest == params.view.parameter_set_digest)
        else {
            return Err(
                SidecarStageDeclarationError::ValidationPhaseInvariantFailed {
                    phase: SidecarValidationPhase::LiveParameterSetAndSidecarRoot,
                },
            );
        };
        let encoded_sidecar_root = encode_sidecar_root_subframe(
            params.form.sidecar_root_form(),
            &params.view.sidecar_root,
        )?;
        if encoded_sidecar_root.root != live_binding.sidecar_root {
            return Err(
                SidecarStageDeclarationError::ValidationPhaseInvariantFailed {
                    phase: SidecarValidationPhase::LiveParameterSetAndSidecarRoot,
                },
            );
        }
        let mut live_card_locator_views = Vec::with_capacity(live_binding.sidecar_locators.len());
        for card_loc in &live_binding.sidecar_locators {
            let decoded_loc = card_loc
                .decode_receipt(DecodeSwarmLocatorParams {
                    accepted_form: card_loc.form(),
                })
                .map_err(SidecarStageDeclarationError::SwarmLocators)?;
            live_card_locator_views.push(decoded_loc.view);
        }

        // Remaining Phase 3 locator parity + Phase 4 EntryAndCapsuleWellFormedness + V1 encoding
        let encoding = verify_view_internal_invariants(
            params.form,
            &params.view,
            Some(&live_card_locator_views),
        )?;
        Ok(Self {
            form: params.form,
            encoding,
        })
    }

    /// Returns the closed [`ValidatedSidecarGateForm`] of this gate product without exposing private encoding bytes.
    #[must_use]
    pub const fn form(&self) -> ValidatedSidecarGateForm {
        self.form
    }
}
