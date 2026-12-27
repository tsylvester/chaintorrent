//! Pre-effect execution-context, receipt acceptance, borrow-only product decoding, and payload fingerprinting helpers for [`super`].

use boundary_wrappers::idempotency_primitives::{ExecutionStageIdempotencyKey, InputFingerprint};
use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::{ReceiptInspectionParams, SingleUseWrapper};
use cas_port::acceptance::{
    CasAcceptanceDeps, CasAcceptanceParams, CasAcceptancePayload, CasCompositionRefusal,
    accept_cas_forms,
};
use cas_port::declaration::{
    CasCommitProvenanceForm, CasInputSlotForms, CasInputSlotName, CasMemberDeclaration,
    CasOperationKind, CasPinFormDescriptor, CasRootFormDescriptor, CasStagePlanParams,
    CasTarballByteLimit,
};
use cas_port::error::{
    CasError, CasPreEffectDisposition, CasPreEffectRefusalErrorParams,
    CasReadOnlyResumeRefusalErrorParams, CasTicketEligibleRefusalDetail,
};
use cas_port::port::{
    CasCallPayload, CasCommitProvenanceInput, CasInput, CasInputFingerprintParams,
    CasInvocationEnvelope, CasOperationInput, CasPreEffectContextRefusal,
    CasVerifyPreDecodeReceiptParams,
};
use protocol_products::deployment_identity::DeploymentIdReceiptParams;
use protocol_products::merkle_commitment::{
    CtMerkle512Root, DecodeMerkleOutboardParams, DecodeMerkleRootParams,
    DecodeMerkleVerifiedSliceParams, MerkleOutboardForm, MerkleRoot, MerkleRootNarrowing,
    MerkleRootProduct, MerkleRootView, MerkleVerifiedSliceForm,
};

use crate::declaration::FILESYSTEM_CAS_IDENTIFIER;

use super::interface::{FILESYSTEM_CAS_FINGERPRINT_CONTEXT, FILESYSTEM_CAS_TRACING_TARGET};

/// Decoded borrow-validated fields extracted from a `Fresh` [`CasInput`] ahead of single-use consumption or disk mutation.
pub(super) struct DecodedFreshCommit {
    pub(super) verified_root: CtMerkle512Root,
    pub(super) root_form: CasRootFormDescriptor,
    pub(super) outboard_root: MerkleRoot,
    pub(super) outboard_total_bytes: u64,
    pub(super) outboard_bytes: Vec<u8>,
    pub(super) slices: Vec<DecodedPlaintextSlice>,
    pub(super) requires_non_reauthorizable_warning: bool,
}

/// Decoded `PlaintextPublic` verified slice view extracted ahead of hashing verification.
pub(super) struct DecodedPlaintextSlice {
    pub(super) root: MerkleRoot,
    pub(super) total_byte_length: u64,
    pub(super) slice_start: u64,
    pub(super) slice_bytes: Vec<u8>,
}

/// Decoded target root pair extracted ahead of operation execution.
#[derive(Clone, Copy, Debug)]
pub(super) struct DecodedTargetRoot {
    pub(super) verified_root: CtMerkle512Root,
    pub(super) root_form: CasRootFormDescriptor,
}

/// Maps all `31` closed [`CasCompositionRefusal`] variants exhaustively (zero wildcard arms) onto [`CasTicketEligibleRefusalDetail`].
pub(super) fn map_composition_refusal_detail(
    refusal: CasCompositionRefusal,
    plan_params: CasStagePlanParams,
    member_limit: CasTarballByteLimit,
) -> CasTicketEligibleRefusalDetail {
    match refusal {
        CasCompositionRefusal::SymlinkPolicyViolation { .. }
        | CasCompositionRefusal::CiphertextStoreCoupling { .. }
        | CasCompositionRefusal::HitRequiresRemoteOrAuthorization { .. } => {
            CasTicketEligibleRefusalDetail::PolicyViolation {
                symlink_policy: plan_params.symlink_policy,
                ciphertext_isolation: plan_params.ciphertext_isolation,
                hit_access_boundary: plan_params.hit_access_boundary,
            }
        }
        CasCompositionRefusal::UnacceptedExecutionScope {
            requested_scope, ..
        } => CasTicketEligibleRefusalDetail::InvalidIdempotencyScope {
            actual_scope: requested_scope,
        },
        CasCompositionRefusal::SecretSingleUseTicketForbidden { secret_form, .. } => {
            CasTicketEligibleRefusalDetail::SecretMaterialForbiddenInPlaintextCas { secret_form }
        }
        CasCompositionRefusal::NonPlaintextPublicCtMerkle512RootForm { actual_form, .. } => {
            CasTicketEligibleRefusalDetail::NonPlaintextPublicRootRejected { actual_form }
        }
        CasCompositionRefusal::UnacceptedAuthorizedDeploymentIdForm { deployment_id_form } => {
            CasTicketEligibleRefusalDetail::DeploymentProvenanceRefusal { deployment_id_form }
        }
        CasCompositionRefusal::DeclaredTarballCeilingExceedsProtocolMaximum {
            declared_bytes,
            ..
        } => CasTicketEligibleRefusalDetail::TarballByteLengthExceedsLimit {
            actual_bytes: declared_bytes,
            max_tarball_bytes: member_limit,
        },
        CasCompositionRefusal::DeclaredTarballCeilingExceedsMemberLimit {
            declared_limit,
            member_limit: limit,
        } => CasTicketEligibleRefusalDetail::TarballByteLengthExceedsLimit {
            actual_bytes: declared_limit.get(),
            max_tarball_bytes: limit,
        },
        CasCompositionRefusal::ZeroDeclaredTarballByteCeiling => {
            CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                expected_slot: CasInputSlotName::TargetRoot,
            }
        }
        CasCompositionRefusal::BoundedQuotaBelowTarballCeiling {
            quota_bytes,
            tarball_ceiling,
        } => CasTicketEligibleRefusalDetail::QuotaExceeded {
            quota_ceiling: quota_bytes,
            pinned_bytes: 0,
            required_bytes: tarball_ceiling.get(),
            available_evictable_bytes: 0,
        },
        CasCompositionRefusal::UnexpectedInputSlot { slot, .. }
        | CasCompositionRefusal::MissingRequiredInputSlot { slot, .. } => {
            CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                expected_slot: slot,
            }
        }
        CasCompositionRefusal::SingleUseTicketByteLengthOutOfBounds { .. }
        | CasCompositionRefusal::PublicSingleUseTicketNotAdmittedByMember { .. } => {
            CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                expected_slot: CasInputSlotName::SingleUseTicket,
            }
        }
        CasCompositionRefusal::UnacceptedRootForm { .. } => {
            CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                expected_slot: CasInputSlotName::TargetRoot,
            }
        }
        CasCompositionRefusal::CommitArtifactSlotCodecOrRoleMismatch { .. } => {
            CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                expected_slot: CasInputSlotName::TarballOutboard,
            }
        }
        CasCompositionRefusal::UnacceptedCommitProvenanceKind { .. } => {
            CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                expected_slot: CasInputSlotName::CommitProvenance,
            }
        }
        CasCompositionRefusal::InvalidOperationPinForm { .. }
        | CasCompositionRefusal::UnacceptedPinForm { .. } => {
            CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                expected_slot: CasInputSlotName::ProjectPin,
            }
        }
        CasCompositionRefusal::UnacceptedQuotaMode { .. }
        | CasCompositionRefusal::UnacceptedEvictionForm { .. }
        | CasCompositionRefusal::ReadOnlyOperationRequestsFinality { .. }
        | CasCompositionRefusal::ReadOnlyOperationWiresSagaHandlers { .. }
        | CasCompositionRefusal::MissingIrreversibleFinalityMode { .. }
        | CasCompositionRefusal::TerminalFinalityForbidden { .. }
        | CasCompositionRefusal::UnacceptedOperationFinalityMode { .. }
        | CasCompositionRefusal::PostEffectRefusalRequiresCompensableStage { .. }
        | CasCompositionRefusal::CompensableStageMissingSagaWiring { .. }
        | CasCompositionRefusal::ResumableStageWiresCompensableHandlers { .. }
        | CasCompositionRefusal::UnadmittedCrashRepetition { .. } => {
            CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                expected_slot: CasInputSlotName::TargetRoot,
            }
        }
    }
}

/// Builds baseline [`CasInputSlotForms`] for `ResumeByKey` acceptance checks when no `Fresh` input is present.
fn baseline_resume_slot_forms(
    declaration: &CasMemberDeclaration,
    operation: CasOperationKind,
) -> CasInputSlotForms {
    let primary_root = declaration
        .accepted_root_forms()
        .iter()
        .next()
        .copied()
        .unwrap_or(CasRootFormDescriptor::CtMerkle512PlaintextPublic {
            codec_kind: protocol_products::merkle_commitment::MerkleCodecKind::FieldFrame,
        });
    let codec_kind = primary_root.codec_kind();
    let root_form = Some(primary_root.into_merkle_root_form());
    match operation {
        CasOperationKind::CommitArtifact => CasInputSlotForms {
            target_root_form: root_form,
            tarball_outboard_form: Some(MerkleOutboardForm::PlaintextPublic { codec_kind }),
            tarball_verified_slice_form: Some(MerkleVerifiedSliceForm::PlaintextPublic {
                codec_kind,
            }),
            commit_provenance_form: Some(CasCommitProvenanceForm::PublicUpstreamIngest),
            project_pin_form: Some(CasPinFormDescriptor::Unpinned),
            single_use_ticket_form: None,
        },
        CasOperationKind::FinalizeCommit
        | CasOperationKind::CompensateCommit
        | CasOperationKind::ServeHit => CasInputSlotForms {
            target_root_form: root_form,
            tarball_outboard_form: None,
            tarball_verified_slice_form: None,
            commit_provenance_form: None,
            project_pin_form: None,
            single_use_ticket_form: None,
        },
        CasOperationKind::PinProject => CasInputSlotForms {
            target_root_form: root_form,
            tarball_outboard_form: None,
            tarball_verified_slice_form: None,
            commit_provenance_form: None,
            project_pin_form: Some(CasPinFormDescriptor::LiveProjectPinned),
            single_use_ticket_form: None,
        },
        CasOperationKind::UnpinProject => CasInputSlotForms {
            target_root_form: root_form,
            tarball_outboard_form: None,
            tarball_verified_slice_form: None,
            commit_provenance_form: None,
            project_pin_form: Some(CasPinFormDescriptor::LiveProjectUnpin),
            single_use_ticket_form: None,
        },
        CasOperationKind::EnforceQuotaEviction | CasOperationKind::InspectCachePolicy => {
            CasInputSlotForms {
                target_root_form: None,
                tarball_outboard_form: None,
                tarball_verified_slice_form: None,
                commit_provenance_form: None,
                project_pin_form: None,
                single_use_ticket_form: None,
            }
        }
    }
}

/// Emits a secret-free structured pre-effect refusal event and constructs the corresponding [`CasError`].
pub(super) fn emit_pre_effect_refusal(
    operation: CasOperationKind,
    detail: CasTicketEligibleRefusalDetail,
    ticket: Option<SingleUseWrapper>,
) -> Box<CasError> {
    let err = CasError::from_pre_effect_refusal(CasPreEffectRefusalErrorParams {
        disposition: CasPreEffectDisposition::ValueRefusal,
        operation,
        member: Some(FILESYSTEM_CAS_IDENTIFIER),
        detail,
        unconsumed_single_use_ticket: ticket,
    });
    tracing::warn!(
        target: FILESYSTEM_CAS_TRACING_TARGET,
        member_id = FILESYSTEM_CAS_IDENTIFIER.name(),
        operation = operation.name(),
        disposition = err.disposition().name(),
        recovery_action = err.recovery_action().name(),
        "cas pre-effect refusal",
    );
    Box::new(err)
}

/// Validates execution context, pre-decode receipt, and `accept_cas_forms` ahead of any product decode or inner-port call.
pub(super) fn validate_context_and_acceptance(
    declaration: &CasMemberDeclaration,
    plan_params: CasStagePlanParams,
    payload: &CasCallPayload,
) -> Result<ExecutionStageIdempotencyKey, Box<CasPreEffectContextOrAcceptanceRefusal>> {
    let op_decl = declaration.operation_declaration(plan_params.operation);
    let execution_key = match payload.validate_execution_context(
        cas_port::port::CasValidateExecutionContextParams {
            operation_declaration: op_decl,
        },
    ) {
        Ok(key) => key,
        Err(ctx_refusal) => {
            return Err(Box::new(CasPreEffectContextOrAcceptanceRefusal::Context(
                *ctx_refusal,
            )));
        }
    };

    let input_forms = match &payload.envelope {
        CasInvocationEnvelope::Fresh(input) => {
            match input.verify_pre_decode_receipt(CasVerifyPreDecodeReceiptParams {
                expected_operation: plan_params.operation,
            }) {
                Ok(forms) => forms,
                Err(detail) => {
                    return Err(Box::new(
                        CasPreEffectContextOrAcceptanceRefusal::TicketEligible(*detail),
                    ));
                }
            }
        }
        CasInvocationEnvelope::ResumeByKey => {
            baseline_resume_slot_forms(declaration, plan_params.operation)
        }
    };

    let accept_deps = CasAcceptanceDeps {};
    if let Err(composition_refusal) = accept_cas_forms(
        &accept_deps,
        CasAcceptanceParams {
            declaration: declaration.clone(),
            plan_params,
        },
        CasAcceptancePayload {
            input_forms,
            requested_execution_scope: Some(execution_key.scope_kind()),
        },
    ) {
        let detail = map_composition_refusal_detail(
            composition_refusal,
            plan_params,
            declaration.max_tarball_byte_length(),
        );
        return Err(Box::new(
            CasPreEffectContextOrAcceptanceRefusal::TicketEligible(detail),
        ));
    }

    Ok(execution_key)
}

/// Internal refusal enum separating read-only resume refusal from ticket-eligible refusals before consuming `CasCallPayload`.
pub(super) enum CasPreEffectContextOrAcceptanceRefusal {
    Context(CasPreEffectContextRefusal),
    TicketEligible(CasTicketEligibleRefusalDetail),
}

impl CasPreEffectContextOrAcceptanceRefusal {
    pub(super) fn into_cas_error(
        self,
        operation: CasOperationKind,
        payload: CasCallPayload,
    ) -> Box<CasError> {
        match self {
            Self::Context(CasPreEffectContextRefusal::ReadOnlyResume { operation: ro_op }) => {
                let err =
                    CasError::from_read_only_resume_refusal(CasReadOnlyResumeRefusalErrorParams {
                        disposition: CasPreEffectDisposition::ValueRefusal,
                        operation: ro_op,
                        member: Some(FILESYSTEM_CAS_IDENTIFIER),
                    });
                tracing::warn!(
                    target: FILESYSTEM_CAS_TRACING_TARGET,
                    member_id = FILESYSTEM_CAS_IDENTIFIER.name(),
                    operation = operation.name(),
                    disposition = err.disposition().name(),
                    recovery_action = err.recovery_action().name(),
                    "cas read-only resume refusal",
                );
                Box::new(err)
            }
            Self::Context(CasPreEffectContextRefusal::TicketEligible(detail))
            | Self::TicketEligible(detail) => emit_pre_effect_refusal(
                operation,
                detail,
                payload.into_unconsumed_single_use_ticket(),
            ),
        }
    }
}

/// Decodes a `MerkleRootProduct` strictly as `PlaintextPublic` `CT-MERKLE-512-4K-V1`.
pub(super) fn decode_plaintext_root(
    target_root: &MerkleRootProduct,
) -> Result<DecodedTargetRoot, Box<CasTicketEligibleRefusalDetail>> {
    let root_form =
        CasRootFormDescriptor::try_from_merkle_root_form(target_root.form()).map_err(|_| {
            Box::new(
                CasTicketEligibleRefusalDetail::NonPlaintextPublicRootRejected {
                    actual_form: target_root.form(),
                },
            )
        })?;
    let decoded = target_root
        .decode_receipt(DecodeMerkleRootParams {
            accepted_form: root_form.into_merkle_root_form(),
        })
        .map_err(|_| {
            Box::new(CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                expected_slot: CasInputSlotName::TargetRoot,
            })
        })?;
    let root = match decoded.view {
        MerkleRootView::PlaintextPublic { root } => root,
        MerkleRootView::PlaintextKeyed { .. }
        | MerkleRootView::PlaintextAbsent
        | MerkleRootView::Ciphertext { .. }
        | MerkleRootView::Sidecar { .. }
        | MerkleRootView::ClaimSet { .. } => {
            return Err(Box::new(
                CasTicketEligibleRefusalDetail::NonPlaintextPublicRootRejected {
                    actual_form: target_root.form(),
                },
            ));
        }
    };
    let verified_root = match root.into_narrowing() {
        MerkleRootNarrowing::CtMerkle512_4kV1(ct_root) => ct_root,
        MerkleRootNarrowing::Blake3Bao1k(_) => {
            return Err(Box::new(
                CasTicketEligibleRefusalDetail::NonPlaintextPublicRootRejected {
                    actual_form: target_root.form(),
                },
            ));
        }
    };
    Ok(DecodedTargetRoot {
        verified_root,
        root_form,
    })
}

/// Validates all borrow-only product receipts on a `Fresh` [`CasInput`] and computes its [`InputFingerprint`].
pub(super) fn validate_products_and_fingerprint(
    input: &CasInput,
    plan_params: &CasStagePlanParams,
    fingerprint_key: &SecretWrapper,
) -> Result<(InputFingerprint, DecodedFreshInput), Box<CasTicketEligibleRefusalDetail>> {
    if let Some(ticket) = input.single_use_ticket.as_ref()
        && (ticket
            .inspect_for_receipt(ReceiptInspectionParams {
                accepted_form: ticket.form_descriptor(),
            })
            .is_err()
            || ticket.expose_for_custody().is_err())
    {
        return Err(Box::new(
            CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                expected_slot: CasInputSlotName::SingleUseTicket,
            },
        ));
    }

    let decoded_input = match &input.operation_input {
        CasOperationInput::CommitArtifact(commit) => {
            let root = decode_plaintext_root(&commit.target_root)?;
            let codec_kind = root.root_form.codec_kind();
            let decoded_outboard = commit
                .tarball_outboard
                .decode_receipt(DecodeMerkleOutboardParams {
                    accepted_form: MerkleOutboardForm::PlaintextPublic { codec_kind },
                })
                .map_err(|_| {
                    Box::new(CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                        expected_slot: CasInputSlotName::TarballOutboard,
                    })
                })?;
            let outboard_root = decoded_outboard.view.root;
            let outboard_total_bytes = decoded_outboard.view.total_byte_length;
            let outboard_bytes = decoded_outboard.view.outboard_bytes;

            let mut slices = Vec::with_capacity(commit.tarball_slices.len());
            for slice_product in &commit.tarball_slices {
                let decoded_slice = slice_product
                    .decode_receipt(DecodeMerkleVerifiedSliceParams {
                        accepted_form: MerkleVerifiedSliceForm::PlaintextPublic { codec_kind },
                    })
                    .map_err(|_| {
                        Box::new(CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                            expected_slot: CasInputSlotName::TarballVerifiedSlice,
                        })
                    })?;
                slices.push(DecodedPlaintextSlice {
                    root: decoded_slice.view.root,
                    total_byte_length: decoded_slice.view.total_byte_length,
                    slice_start: decoded_slice.view.slice_start,
                    slice_bytes: decoded_slice.view.slice_bytes,
                });
            }

            if let CasCommitProvenanceInput::AuthorizedCiphertextDecryption {
                deployment_id, ..
            } = &commit.commit_provenance
            {
                let dep_form = deployment_id.form_descriptor();
                deployment_id
                    .decode_receipt(DeploymentIdReceiptParams {
                        accepted_form: dep_form,
                    })
                    .map_err(|_| {
                        Box::new(
                            CasTicketEligibleRefusalDetail::DeploymentProvenanceRefusal {
                                deployment_id_form: dep_form,
                            },
                        )
                    })?;
            }

            DecodedFreshInput::CommitArtifact(Box::new(DecodedFreshCommit {
                verified_root: root.verified_root,
                root_form: root.root_form,
                outboard_root,
                outboard_total_bytes,
                outboard_bytes,
                slices,
                requires_non_reauthorizable_warning: commit
                    .commit_provenance
                    .requires_non_reauthorizable_eviction_warning(),
            }))
        }
        CasOperationInput::FinalizeCommit(fin) => {
            DecodedFreshInput::TargetRoot(decode_plaintext_root(&fin.target_root)?)
        }
        CasOperationInput::CompensateCommit(comp) => {
            DecodedFreshInput::TargetRoot(decode_plaintext_root(&comp.target_root)?)
        }
        CasOperationInput::ServeHit(serve) => {
            DecodedFreshInput::TargetRoot(decode_plaintext_root(&serve.target_root)?)
        }
        CasOperationInput::PinProject(pin) => {
            DecodedFreshInput::TargetRoot(decode_plaintext_root(&pin.target_root)?)
        }
        CasOperationInput::UnpinProject(unpin) => {
            DecodedFreshInput::TargetRoot(decode_plaintext_root(&unpin.target_root)?)
        }
        CasOperationInput::EnforceQuotaEviction(_) | CasOperationInput::InspectCachePolicy(_) => {
            DecodedFreshInput::Rootless
        }
    };

    let fingerprint = input
        .input_fingerprint(CasInputFingerprintParams {
            plan_params,
            secret_key: fingerprint_key,
            digest_key: fingerprint_key.expose_secret_bytes(),
            caller_context: FILESYSTEM_CAS_FINGERPRINT_CONTEXT,
        })
        .map_err(|_| {
            Box::new(CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                expected_slot: CasInputSlotName::TargetRoot,
            })
        })?;

    Ok((fingerprint, decoded_input))
}

/// Decoded product view carried forward from [`validate_products_and_fingerprint`].
pub(super) enum DecodedFreshInput {
    CommitArtifact(Box<DecodedFreshCommit>),
    TargetRoot(DecodedTargetRoot),
    Rootless,
}
