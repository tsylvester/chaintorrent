//! Deployment-scoped `(IV, counter)` nonce disjointness, deployment hash-card alignment, and borrow-only single-use deployment binding verification on [`DerivationContext`].

use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, ReceiptInspectionParams, SingleUseFormDescriptor,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementReceiptParams, DeploymentHashCardReceiptParams, PayloadCipherIv,
    PayloadCipherIvConstructorParams,
};
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdReceiptParams,
    DeploymentIdFormDescriptor, DeploymentIdReceiptParams, ParameterSetDigest,
    ParameterSetDigestConstructorParams, ParameterSetDigestFormDescriptor,
    ParameterSetDigestReceiptParams,
};
use protocol_products::piece_geometry::DecodePieceGeometryReceiptParams;

use super::interface::{
    DeploymentHashCardAlignmentReceipt, DeploymentInvariantField, DerivationContext,
    DerivationContextError, DerivationScopeView, NonceDisjointnessClassification,
    SingleUseDeploymentBindingReceipt, VerifyHashCardAlignmentParams,
    VerifyHashCardAlignmentReturn, VerifyNonceDisjointnessReturn,
    VerifySingleUseDeploymentBindingParams, VerifySingleUseDeploymentBindingReturn,
};
use super::interface_error::{DeploymentScopeSnapshot, DeploymentScopeSnapshotReturn};

impl DerivationContext {
    fn deployment_scope_snapshot(&self) -> DeploymentScopeSnapshotReturn {
        let authority_posture = self.authority_posture();
        let credential_form = self.form.credential_form();
        let suite_kdf = self.form.suite_kdf();
        let Some(counter_layout) = self.form.counter_layout() else {
            return Err(DerivationContextError::NonDeploymentScopedContext {
                tier: self.scope_tier(),
            });
        };
        let Some(deployment_commitment_scheme) = self.form.deployment_commitment_scheme() else {
            return Err(DerivationContextError::NonDeploymentScopedContext {
                tier: self.scope_tier(),
            });
        };
        match &self.scope_view {
            DerivationScopeView::PublisherHierarchyRoot { .. }
            | DerivationScopeView::AssetSetup { .. } => {
                Err(DerivationContextError::NonDeploymentScopedContext {
                    tier: self.scope_tier(),
                })
            }
            DerivationScopeView::DeploymentGroupKey {
                compatibility_suite_id,
                deployment_id,
                ciphertext_root,
                plaintext_commitment,
                initialization_vector,
                piece_geometry,
                group_index,
                group_span,
                ..
            } => Ok(DeploymentScopeSnapshot {
                deployment_id: *deployment_id,
                compatibility_suite_id: *compatibility_suite_id,
                authority_posture,
                credential_form,
                suite_kdf,
                counter_layout,
                initialization_vector: *initialization_vector,
                piece_geometry: *piece_geometry,
                deployment_commitment_scheme,
                ciphertext_root: *ciphertext_root,
                plaintext_commitment: *plaintext_commitment,
                group_index: *group_index,
                group_span: *group_span,
                parameter_set_digest: None,
            }),
            DerivationScopeView::ParameterSetGroup {
                compatibility_suite_id,
                parameter_set_digest,
                deployment_id,
                ciphertext_root,
                plaintext_commitment,
                initialization_vector,
                piece_geometry,
                group_index,
                group_span,
                ..
            } => Ok(DeploymentScopeSnapshot {
                deployment_id: *deployment_id,
                compatibility_suite_id: *compatibility_suite_id,
                authority_posture,
                credential_form,
                suite_kdf,
                counter_layout,
                initialization_vector: *initialization_vector,
                piece_geometry: *piece_geometry,
                deployment_commitment_scheme,
                ciphertext_root: *ciphertext_root,
                plaintext_commitment: *plaintext_commitment,
                group_index: *group_index,
                group_span: *group_span,
                parameter_set_digest: Some(*parameter_set_digest),
            }),
        }
    }

    /// Verifies `(IV, counter)` and capsule-coin slot uniqueness across two deployment-scoped [`DerivationContext`] instances.
    pub fn verify_nonce_disjointness(
        &self,
        other: &DerivationContext,
    ) -> VerifyNonceDisjointnessReturn {
        let left = self.deployment_scope_snapshot()?;
        let right = other.deployment_scope_snapshot()?;
        if left.deployment_id != right.deployment_id {
            return Ok(NonceDisjointnessClassification::DistinctDeployments);
        }
        if left.compatibility_suite_id != right.compatibility_suite_id
            || left.suite_kdf != right.suite_kdf
        {
            return Err(DerivationContextError::DeploymentNonceInvariantConflict {
                conflict_field: DeploymentInvariantField::CompatibilitySuite,
            });
        }
        if left.authority_posture != right.authority_posture {
            return Err(DerivationContextError::DeploymentNonceInvariantConflict {
                conflict_field: DeploymentInvariantField::AuthorityPosture,
            });
        }
        if left.credential_form != right.credential_form {
            return Err(DerivationContextError::DeploymentNonceInvariantConflict {
                conflict_field: DeploymentInvariantField::CredentialForm,
            });
        }
        if left.counter_layout != right.counter_layout {
            return Err(DerivationContextError::DeploymentNonceInvariantConflict {
                conflict_field: DeploymentInvariantField::CounterLayout,
            });
        }
        if left.initialization_vector != right.initialization_vector {
            return Err(DerivationContextError::DeploymentNonceInvariantConflict {
                conflict_field: DeploymentInvariantField::InitializationVector,
            });
        }
        if left.piece_geometry != right.piece_geometry {
            return Err(DerivationContextError::DeploymentNonceInvariantConflict {
                conflict_field: DeploymentInvariantField::Geometry,
            });
        }
        if left.deployment_commitment_scheme != right.deployment_commitment_scheme {
            return Err(DerivationContextError::DeploymentNonceInvariantConflict {
                conflict_field: DeploymentInvariantField::CommitmentScheme,
            });
        }
        if left.ciphertext_root != right.ciphertext_root {
            return Err(DerivationContextError::DeploymentNonceInvariantConflict {
                conflict_field: DeploymentInvariantField::CiphertextRoot,
            });
        }
        if left.plaintext_commitment != right.plaintext_commitment {
            return Err(DerivationContextError::DeploymentNonceInvariantConflict {
                conflict_field: DeploymentInvariantField::PlaintextCommitment,
            });
        }

        if left.group_index != right.group_index {
            if left.group_span.ending_block_index < right.group_span.starting_block_index
                || right.group_span.ending_block_index < left.group_span.starting_block_index
            {
                return Ok(NonceDisjointnessClassification::DisjointGroupCounterSpans);
            }
            return Err(DerivationContextError::OverlappingGroupCounterSpans {
                left_group: left.group_index,
                right_group: right.group_index,
            });
        }

        if self.role() == other.role() && left.parameter_set_digest == right.parameter_set_digest {
            return Err(DerivationContextError::DuplicateDerivationSlot {
                role: self.role(),
                group_index: Some(left.group_index),
            });
        }

        Ok(NonceDisjointnessClassification::SeparatedRoleOrParameterSet)
    }

    /// Receipt-decodes `params.hash_card` (with optional `admitted_release_set` verification) and enforces alignment across `deployment_id`, every deployment-fixed invariant field, and live parameter-set sidecar membership.
    pub fn verify_hash_card_alignment(
        &self,
        params: VerifyHashCardAlignmentParams<'_>,
    ) -> VerifyHashCardAlignmentReturn {
        let self_dep = self.deployment_scope_snapshot()?;
        let card_view = params
            .hash_card
            .decode_receipt(DeploymentHashCardReceiptParams {
                accepted_form: params.accepted_hash_card_form,
                admitted_release_set: params.admitted_release_set,
            })
            .map_err(DerivationContextError::CompatibilitySuite)?;
        let card_deployment_view = card_view
            .deployment_id
            .decode_receipt(DeploymentIdReceiptParams {
                accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            })
            .map_err(DerivationContextError::DeploymentIdentity)?;
        if card_deployment_view != self_dep.deployment_id {
            return Err(DerivationContextError::HashCardDeploymentIdMismatch);
        }

        let stmt_view = card_view
            .compatibility_statement
            .decode_receipt(CompatibilityStatementReceiptParams {
                accepted_form: card_view.compatibility_statement.form_descriptor(),
            })
            .map_err(DerivationContextError::CompatibilitySuite)?;
        let card_suite_view = stmt_view
            .suite_id()
            .decode_receipt(CompatibilitySuiteIdReceiptParams {
                accepted_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
            })
            .map_err(DerivationContextError::DeploymentIdentity)?;
        if card_suite_view != self_dep.compatibility_suite_id
            || stmt_view.kdf() != self_dep.suite_kdf
        {
            return Err(DerivationContextError::HashCardBindingMismatch {
                mismatch_field: DeploymentInvariantField::CompatibilitySuite,
            });
        }
        if card_view.authority_posture != self_dep.authority_posture {
            return Err(DerivationContextError::HashCardBindingMismatch {
                mismatch_field: DeploymentInvariantField::AuthorityPosture,
            });
        }
        if stmt_view.credential_form() != self_dep.credential_form {
            return Err(DerivationContextError::HashCardBindingMismatch {
                mismatch_field: DeploymentInvariantField::CredentialForm,
            });
        }
        if card_view.counter_layout != self_dep.counter_layout {
            return Err(DerivationContextError::HashCardBindingMismatch {
                mismatch_field: DeploymentInvariantField::CounterLayout,
            });
        }
        if card_view.initialization_vector != self_dep.initialization_vector {
            return Err(DerivationContextError::HashCardBindingMismatch {
                mismatch_field: DeploymentInvariantField::InitializationVector,
            });
        }
        let card_geometry = card_view
            .piece_geometry
            .decode_receipt(DecodePieceGeometryReceiptParams {
                accepted_form: card_view.piece_geometry.form(),
            })
            .map_err(DerivationContextError::PieceGeometry)?
            .geometry;
        if card_geometry != self_dep.piece_geometry {
            return Err(DerivationContextError::HashCardBindingMismatch {
                mismatch_field: DeploymentInvariantField::Geometry,
            });
        }
        if card_view.deployment_commitment_scheme != self_dep.deployment_commitment_scheme
            || stmt_view.commitment_scheme() != self_dep.deployment_commitment_scheme
        {
            return Err(DerivationContextError::HashCardBindingMismatch {
                mismatch_field: DeploymentInvariantField::CommitmentScheme,
            });
        }
        if card_view.ciphertext_root != self_dep.ciphertext_root {
            return Err(DerivationContextError::HashCardBindingMismatch {
                mismatch_field: DeploymentInvariantField::CiphertextRoot,
            });
        }
        if card_view.plaintext_commitment != self_dep.plaintext_commitment {
            return Err(DerivationContextError::HashCardBindingMismatch {
                mismatch_field: DeploymentInvariantField::PlaintextCommitment,
            });
        }

        if let Some(target_param_digest_view) = self_dep.parameter_set_digest {
            let mut found = false;
            for binding in &card_view.live_sidecars {
                let decoded_binding_digest = binding
                    .parameter_set_digest
                    .decode_receipt(ParameterSetDigestReceiptParams {
                        accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                    })
                    .map_err(DerivationContextError::DeploymentIdentity)?;
                if decoded_binding_digest == target_param_digest_view {
                    found = true;
                    break;
                }
            }
            if !found {
                let parameter_set_digest =
                    ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
                        form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                        view: target_param_digest_view,
                    })
                    .map_err(DerivationContextError::DeploymentIdentity)?;
                return Err(DerivationContextError::HashCardMissingParameterSetSidecar {
                    parameter_set_digest,
                });
            }
        }

        Ok(DeploymentHashCardAlignmentReceipt {
            deployment_id: card_view.deployment_id,
            compatibility_suite_id: stmt_view.suite_id().clone(),
            live_sidecar_count: card_view.live_sidecars.len(),
        })
    }

    /// Borrow-inspects `params.single_use_deployment_id` and optional `params.single_use_initialization_vector` against `self` without consuming single-use custody.
    pub fn verify_single_use_deployment_binding(
        &self,
        params: VerifySingleUseDeploymentBindingParams<'_>,
    ) -> VerifySingleUseDeploymentBindingReturn {
        let self_dep = self.deployment_scope_snapshot()?;
        let decoded_dep = params
            .single_use_deployment_id
            .decode_receipt(DeploymentIdReceiptParams {
                accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            })
            .map_err(DerivationContextError::DeploymentIdentity)?;
        if decoded_dep != self_dep.deployment_id {
            return Err(DerivationContextError::SingleUseDeploymentIdMismatch);
        }
        let deployment_id_form = params.single_use_deployment_id.single_use_form_descriptor();

        let initialization_vector_form = match params.single_use_initialization_vector {
            None => None,
            Some(iv_wrapper) => {
                let actual_form = iv_wrapper.form_descriptor();
                if actual_form.public_material_kind()
                    != Some(PublicSingleUseMaterialKind::PayloadCipherIv)
                {
                    return Err(DerivationContextError::SingleUseIvMaterialKindMismatch {
                        actual_kind: actual_form.public_material_kind(),
                    });
                }
                let expected_iv_form = SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::PayloadCipherIv,
                    declared_byte_length: self_dep.initialization_vector.as_bytes().len(),
                };
                let inspected_bytes = iv_wrapper
                    .inspect_for_receipt(ReceiptInspectionParams {
                        accepted_form: expected_iv_form,
                    })
                    .map_err(DerivationContextError::SingleUseWrapper)?;
                let decoded_iv = PayloadCipherIv::try_new(PayloadCipherIvConstructorParams {
                    counter_layout: self_dep.counter_layout,
                    bytes: inspected_bytes,
                })
                .map_err(DerivationContextError::CompatibilitySuite)?;
                if decoded_iv != self_dep.initialization_vector {
                    return Err(DerivationContextError::SingleUseInitializationVectorMismatch);
                }
                Some(expected_iv_form)
            }
        };

        Ok(SingleUseDeploymentBindingReceipt {
            deployment_id_form,
            initialization_vector_form,
        })
    }
}
