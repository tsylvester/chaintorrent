//! Implementations of [`super::CasOutputSlotForms`] and domain-separated `KMAC256` fingerprinting for [`super::CasStagePlanParams`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    InputFingerprint, InputFingerprintConstructorParams,
};
use boundary_wrappers::secret_wrapper::KeyedDigestParams;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::merkle_commitment::{
    MerkleOutboardForm, MerkleRootForm, MerkleVerifiedSliceForm,
};

use super::interface::{
    CAS_DECLARATION_DIGEST_CUSTOMIZATION, CAS_FINGERPRINT_FRAME_VERSION_V1,
    CasAdmittedOutputFormsParams, CasCachePolicyReportFormDescriptor, CasCiphertextIsolationForm,
    CasCommitProvenanceForm, CasCommitProvenanceKind, CasDeclarationError,
    CasHitAccessBoundaryForm, CasInheritedProperty, CasInputSlotName, CasOperationKind,
    CasOutputSlotForms, CasOutputSlotFormsConstructorParams, CasOutputSlotFormsTryNewReturn,
    CasOutputSlotName, CasPinFormDescriptor, CasPinOperationKind, CasPinOutcomeFormDescriptor,
    CasPlanFingerprintParams, CasPlanFingerprintReturn, CasQuotaFormDescriptor, CasQuotaMode,
    CasRootFormDescriptor, CasServedArtifactFormDescriptor, CasSlotInheritanceRule,
    CasStagePlanParams, CasSymlinkPolicyForm, MAX_CAS_FINGERPRINT_CONTEXT_BYTES,
};

const FIXED_FINGERPRINT_HEADER_BYTES: usize = 55;

fn canonical_inheritance_rules(operation: CasOperationKind) -> BTreeSet<CasSlotInheritanceRule> {
    match operation {
        CasOperationKind::CommitArtifact => BTreeSet::from([
            CasSlotInheritanceRule {
                output_slot: CasOutputSlotName::CommittedRoot,
                source_input_slot: CasInputSlotName::TargetRoot,
                inherited_property: CasInheritedProperty::CommitmentSchemeAndCodec,
            },
            CasSlotInheritanceRule {
                output_slot: CasOutputSlotName::CommittedRoot,
                source_input_slot: CasInputSlotName::TargetRoot,
                inherited_property: CasInheritedProperty::PlaintextPublicDisclosure,
            },
            CasSlotInheritanceRule {
                output_slot: CasOutputSlotName::CachePolicyReport,
                source_input_slot: CasInputSlotName::CommitProvenance,
                inherited_property: CasInheritedProperty::ReauthorizationClass,
            },
        ]),
        CasOperationKind::FinalizeCommit => BTreeSet::from([
            CasSlotInheritanceRule {
                output_slot: CasOutputSlotName::CommittedRoot,
                source_input_slot: CasInputSlotName::TargetRoot,
                inherited_property: CasInheritedProperty::CommitmentSchemeAndCodec,
            },
            CasSlotInheritanceRule {
                output_slot: CasOutputSlotName::CommittedRoot,
                source_input_slot: CasInputSlotName::TargetRoot,
                inherited_property: CasInheritedProperty::PlaintextPublicDisclosure,
            },
        ]),
        CasOperationKind::ServeHit => BTreeSet::from([
            CasSlotInheritanceRule {
                output_slot: CasOutputSlotName::ServedTarball,
                source_input_slot: CasInputSlotName::TargetRoot,
                inherited_property: CasInheritedProperty::CommitmentSchemeAndCodec,
            },
            CasSlotInheritanceRule {
                output_slot: CasOutputSlotName::ServedTarball,
                source_input_slot: CasInputSlotName::TargetRoot,
                inherited_property: CasInheritedProperty::PlaintextPublicDisclosure,
            },
        ]),
        CasOperationKind::PinProject | CasOperationKind::UnpinProject => BTreeSet::from([
            CasSlotInheritanceRule {
                output_slot: CasOutputSlotName::PinState,
                source_input_slot: CasInputSlotName::TargetRoot,
                inherited_property: CasInheritedProperty::CommitmentSchemeAndCodec,
            },
            CasSlotInheritanceRule {
                output_slot: CasOutputSlotName::PinState,
                source_input_slot: CasInputSlotName::ProjectPin,
                inherited_property: CasInheritedProperty::PinDisposition,
            },
        ]),
        CasOperationKind::CompensateCommit
        | CasOperationKind::EnforceQuotaEviction
        | CasOperationKind::InspectCachePolicy => BTreeSet::new(),
    }
}

const fn policy_report_is_compliant(report: CasCachePolicyReportFormDescriptor) -> bool {
    matches!(report.symlink_policy, CasSymlinkPolicyForm::ZeroSymlinks)
        && matches!(
            report.ciphertext_isolation,
            CasCiphertextIsolationForm::IndependentFromSeedHostObligations
        )
}

const fn served_artifact_is_compliant(served: CasServedArtifactFormDescriptor) -> bool {
    matches!(
        served.hit_access_boundary,
        CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth
    ) && matches!(served.symlink_policy, CasSymlinkPolicyForm::ZeroSymlinks)
}

const fn slots_match_operation(params: &CasOutputSlotFormsConstructorParams) -> bool {
    match params.operation {
        CasOperationKind::CommitArtifact => {
            if params.committed_root_form.is_none()
                || params.served_tarball_form.is_some()
                || params.pin_state_form.is_some()
            {
                return false;
            }
            match params.cache_policy_report_form {
                Some(report) => policy_report_is_compliant(report),
                None => false,
            }
        }
        CasOperationKind::FinalizeCommit => {
            params.committed_root_form.is_some()
                && params.served_tarball_form.is_none()
                && params.pin_state_form.is_none()
                && params.cache_policy_report_form.is_none()
        }
        CasOperationKind::CompensateCommit => {
            params.committed_root_form.is_none()
                && params.served_tarball_form.is_none()
                && params.pin_state_form.is_none()
                && params.cache_policy_report_form.is_none()
        }
        CasOperationKind::ServeHit => {
            if params.committed_root_form.is_some()
                || params.pin_state_form.is_some()
                || params.cache_policy_report_form.is_some()
            {
                return false;
            }
            match params.served_tarball_form {
                Some(served) => served_artifact_is_compliant(served),
                None => false,
            }
        }
        CasOperationKind::PinProject => {
            if params.committed_root_form.is_some()
                || params.served_tarball_form.is_some()
                || params.cache_policy_report_form.is_some()
            {
                return false;
            }
            match params.pin_state_form {
                Some(pin) => matches!(pin.pin_form, CasPinFormDescriptor::LiveProjectPinned),
                None => false,
            }
        }
        CasOperationKind::UnpinProject => {
            if params.committed_root_form.is_some()
                || params.served_tarball_form.is_some()
                || params.cache_policy_report_form.is_some()
            {
                return false;
            }
            match params.pin_state_form {
                Some(pin) => matches!(pin.pin_form, CasPinFormDescriptor::LiveProjectUnpin),
                None => false,
            }
        }
        CasOperationKind::EnforceQuotaEviction | CasOperationKind::InspectCachePolicy => {
            if params.committed_root_form.is_some()
                || params.served_tarball_form.is_some()
                || params.pin_state_form.is_some()
            {
                return false;
            }
            match params.cache_policy_report_form {
                Some(report) => policy_report_is_compliant(report),
                None => false,
            }
        }
    }
}

impl CasOutputSlotForms {
    /// Infallibly constructs a compliant [`CasOutputSlotForms`] bundle and canonical inheritance set from admitted parameters.
    #[must_use]
    pub fn from_admitted(params: CasAdmittedOutputFormsParams) -> Self {
        match params {
            CasAdmittedOutputFormsParams::Commit(commit) => Self {
                operation: CasOperationKind::CommitArtifact,
                committed_root_form: Some(commit.root_form),
                served_tarball_form: None,
                pin_state_form: None,
                cache_policy_report_form: Some(CasCachePolicyReportFormDescriptor {
                    quota_mode: commit.quota_mode,
                    eviction_form: commit.eviction_form,
                    symlink_policy: CasSymlinkPolicyForm::ZeroSymlinks,
                    ciphertext_isolation:
                        CasCiphertextIsolationForm::IndependentFromSeedHostObligations,
                    exposes_eviction_warnings: commit.exposes_eviction_warnings,
                }),
                inheritance_rules: canonical_inheritance_rules(CasOperationKind::CommitArtifact),
            },
            CasAdmittedOutputFormsParams::Finalize(finalize) => Self {
                operation: CasOperationKind::FinalizeCommit,
                committed_root_form: Some(finalize.root_form),
                served_tarball_form: None,
                pin_state_form: None,
                cache_policy_report_form: None,
                inheritance_rules: canonical_inheritance_rules(CasOperationKind::FinalizeCommit),
            },
            CasAdmittedOutputFormsParams::Compensate => Self {
                operation: CasOperationKind::CompensateCommit,
                committed_root_form: None,
                served_tarball_form: None,
                pin_state_form: None,
                cache_policy_report_form: None,
                inheritance_rules: canonical_inheritance_rules(CasOperationKind::CompensateCommit),
            },
            CasAdmittedOutputFormsParams::ServeHit(serve) => Self {
                operation: CasOperationKind::ServeHit,
                committed_root_form: None,
                served_tarball_form: Some(CasServedArtifactFormDescriptor {
                    root_form: serve.root_form,
                    hit_access_boundary: CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth,
                    symlink_policy: CasSymlinkPolicyForm::ZeroSymlinks,
                }),
                pin_state_form: None,
                cache_policy_report_form: None,
                inheritance_rules: canonical_inheritance_rules(CasOperationKind::ServeHit),
            },
            CasAdmittedOutputFormsParams::PinOrUnpin(pin) => {
                let operation = pin.operation.into_operation_kind();
                let pin_form = match pin.operation {
                    CasPinOperationKind::PinProject => CasPinFormDescriptor::LiveProjectPinned,
                    CasPinOperationKind::UnpinProject => CasPinFormDescriptor::LiveProjectUnpin,
                };
                Self {
                    operation,
                    committed_root_form: None,
                    served_tarball_form: None,
                    pin_state_form: Some(CasPinOutcomeFormDescriptor {
                        root_form: pin.root_form,
                        pin_form,
                    }),
                    cache_policy_report_form: None,
                    inheritance_rules: canonical_inheritance_rules(operation),
                }
            }
            CasAdmittedOutputFormsParams::EvictOrInspectPolicy(policy) => {
                let operation = policy.operation.into_operation_kind();
                Self {
                    operation,
                    committed_root_form: None,
                    served_tarball_form: None,
                    pin_state_form: None,
                    cache_policy_report_form: Some(CasCachePolicyReportFormDescriptor {
                        quota_mode: policy.quota_mode,
                        eviction_form: policy.eviction_form,
                        symlink_policy: CasSymlinkPolicyForm::ZeroSymlinks,
                        ciphertext_isolation:
                            CasCiphertextIsolationForm::IndependentFromSeedHostObligations,
                        exposes_eviction_warnings: policy.exposes_eviction_warnings,
                    }),
                    inheritance_rules: canonical_inheritance_rules(operation),
                }
            }
        }
    }

    /// Validates an unvalidated boundary output-slot bundle against `params.operation`'s slot, policy, and inheritance contract.
    pub fn try_new(params: CasOutputSlotFormsConstructorParams) -> CasOutputSlotFormsTryNewReturn {
        if !slots_match_operation(&params) {
            return Err(CasDeclarationError::InvalidOutputSlotCombination {
                operation: params.operation,
            });
        }
        let expected_rules = canonical_inheritance_rules(params.operation);
        if params.inheritance_rules != expected_rules {
            return Err(CasDeclarationError::InvalidOutputInheritanceSet {
                operation: params.operation,
            });
        }
        Ok(Self {
            operation: params.operation,
            committed_root_form: params.committed_root_form,
            served_tarball_form: params.served_tarball_form,
            pin_state_form: params.pin_state_form,
            cache_policy_report_form: params.cache_policy_report_form,
            inheritance_rules: params.inheritance_rules,
        })
    }

    /// Returns the operation kind governing this output-slot bundle.
    #[must_use]
    pub const fn operation(&self) -> CasOperationKind {
        self.operation
    }

    /// Returns the optional committed root output slot form.
    #[must_use]
    pub const fn committed_root_form(&self) -> Option<CasRootFormDescriptor> {
        self.committed_root_form
    }

    /// Returns the optional served tarball output slot form.
    #[must_use]
    pub const fn served_tarball_form(&self) -> Option<CasServedArtifactFormDescriptor> {
        self.served_tarball_form
    }

    /// Returns the optional pin state output slot form.
    #[must_use]
    pub const fn pin_state_form(&self) -> Option<CasPinOutcomeFormDescriptor> {
        self.pin_state_form
    }

    /// Returns the optional cache policy report output slot form.
    #[must_use]
    pub const fn cache_policy_report_form(&self) -> Option<CasCachePolicyReportFormDescriptor> {
        self.cache_policy_report_form
    }

    /// Borrows the canonical set of output-to-input slot inheritance rules.
    #[must_use]
    pub const fn inheritance_rules(&self) -> &BTreeSet<CasSlotInheritanceRule> {
        &self.inheritance_rules
    }
}

const fn encode_root_form_slot(slot: Option<MerkleRootForm>) -> [u8; 3] {
    match slot {
        None => [0, 0, 0],
        Some(MerkleRootForm::PlaintextPublic { codec_kind }) => [1, 0, codec_kind.wire_code()],
        Some(MerkleRootForm::PlaintextKeyed {
            scheme_id,
            codec_kind,
        }) => [2, scheme_id.wire_code(), codec_kind.wire_code()],
        Some(MerkleRootForm::PlaintextAbsent { codec_kind }) => [3, 0, codec_kind.wire_code()],
        Some(MerkleRootForm::Ciphertext {
            scheme_id,
            codec_kind,
        }) => [4, scheme_id.wire_code(), codec_kind.wire_code()],
        Some(MerkleRootForm::Sidecar {
            scheme_id,
            codec_kind,
        }) => [5, scheme_id.wire_code(), codec_kind.wire_code()],
        Some(MerkleRootForm::ClaimSet { codec_kind }) => [6, 0, codec_kind.wire_code()],
    }
}

const fn encode_outboard_form_slot(slot: Option<MerkleOutboardForm>) -> [u8; 3] {
    match slot {
        None => [0, 0, 0],
        Some(MerkleOutboardForm::PlaintextPublic { codec_kind }) => [1, 0, codec_kind.wire_code()],
        Some(MerkleOutboardForm::PlaintextKeyed {
            scheme_id,
            codec_kind,
        }) => [2, scheme_id.wire_code(), codec_kind.wire_code()],
        Some(MerkleOutboardForm::Ciphertext {
            scheme_id,
            codec_kind,
        }) => [3, scheme_id.wire_code(), codec_kind.wire_code()],
        Some(MerkleOutboardForm::Sidecar {
            scheme_id,
            codec_kind,
        }) => [4, scheme_id.wire_code(), codec_kind.wire_code()],
    }
}

const fn encode_verified_slice_form_slot(slot: Option<MerkleVerifiedSliceForm>) -> [u8; 3] {
    match slot {
        None => [0, 0, 0],
        Some(MerkleVerifiedSliceForm::PlaintextPublic { codec_kind }) => {
            [1, 0, codec_kind.wire_code()]
        }
        Some(MerkleVerifiedSliceForm::PlaintextKeyed {
            scheme_id,
            codec_kind,
        }) => [2, scheme_id.wire_code(), codec_kind.wire_code()],
        Some(MerkleVerifiedSliceForm::Ciphertext {
            scheme_id,
            codec_kind,
        }) => [3, scheme_id.wire_code(), codec_kind.wire_code()],
        Some(MerkleVerifiedSliceForm::Sidecar {
            scheme_id,
            codec_kind,
        }) => [4, scheme_id.wire_code(), codec_kind.wire_code()],
    }
}

const fn encode_provenance_form_slot(slot: Option<CasCommitProvenanceForm>) -> [u8; 3] {
    match slot {
        None => [0, 0, 0],
        Some(CasCommitProvenanceForm::PublicUpstreamIngest) => [
            CasCommitProvenanceKind::PublicUpstreamIngest.wire_code(),
            0,
            0,
        ],
        Some(CasCommitProvenanceForm::AuthorizedCiphertextDecryption {
            deployment_id_form,
            reauthorizable_after_eviction,
        }) => [
            CasCommitProvenanceKind::AuthorizedCiphertextDecryption.wire_code(),
            deployment_id_form.wire_code(),
            if reauthorizable_after_eviction { 1 } else { 0 },
        ],
    }
}

impl CasStagePlanParams {
    /// Computes a deterministic `64`-byte domain-separated `NIST SP 800-185` `KMAC256` [`InputFingerprint`] over `self`, `params.input_forms`, and `params.caller_context`.
    pub fn input_fingerprint(
        &self,
        params: CasPlanFingerprintParams<'_>,
    ) -> CasPlanFingerprintReturn {
        if params.caller_context.len() > MAX_CAS_FINGERPRINT_CONTEXT_BYTES {
            return Err(CasDeclarationError::FingerprintContextExceedsMaximum {
                actual_byte_length: params.caller_context.len(),
                max_byte_length: MAX_CAS_FINGERPRINT_CONTEXT_BYTES,
            });
        }
        let validated_single_use = params.input_forms.validate_single_use_slot()?;
        let caller_context_len_u32 = u32::try_from(params.caller_context.len())
            .map_err(|_| CasDeclarationError::TranscriptLengthOverflow)?;
        let total_len = FIXED_FINGERPRINT_HEADER_BYTES
            .checked_add(params.caller_context.len())
            .ok_or(CasDeclarationError::TranscriptLengthOverflow)?;
        let mut frame = Vec::with_capacity(total_len);
        frame.push(CAS_FINGERPRINT_FRAME_VERSION_V1);
        frame.push(self.operation.wire_code());
        frame.push(match self.requested_finality {
            None => 0,
            Some(mode) => mode.wire_code(),
        });
        frame.push(u8::from(self.finalizer_wired));
        frame.push(u8::from(self.compensation_wired));
        frame.push(u8::from(self.admit_crash_repetition));
        match self.quota_form {
            CasQuotaFormDescriptor::UnboundedRetention => {
                frame.push(CasQuotaMode::UnboundedRetention.wire_code());
                frame.extend_from_slice(&0_u64.to_le_bytes());
            }
            CasQuotaFormDescriptor::BoundedBytes { max_retained_bytes } => {
                frame.push(CasQuotaMode::BoundedBytes.wire_code());
                frame.extend_from_slice(&max_retained_bytes.get().to_le_bytes());
            }
        }
        frame.push(self.eviction_form.wire_code());
        frame.push(self.symlink_policy.wire_code());
        frame.push(self.ciphertext_isolation.wire_code());
        frame.push(self.hit_access_boundary.wire_code());
        match self.declared_tarball_byte_ceiling {
            None => {
                frame.push(0);
                frame.extend_from_slice(&0_u64.to_le_bytes());
            }
            Some(ceiling) => {
                frame.push(1);
                frame.extend_from_slice(&ceiling.to_le_bytes());
            }
        }
        frame.extend_from_slice(&encode_root_form_slot(params.input_forms.target_root_form));
        frame.extend_from_slice(&encode_outboard_form_slot(
            params.input_forms.tarball_outboard_form,
        ));
        frame.extend_from_slice(&encode_verified_slice_form_slot(
            params.input_forms.tarball_verified_slice_form,
        ));
        frame.extend_from_slice(&encode_provenance_form_slot(
            params.input_forms.commit_provenance_form,
        ));
        frame.push(match params.input_forms.project_pin_form {
            None => 0,
            Some(pin) => pin.wire_code(),
        });
        match validated_single_use {
            None => {
                frame.push(0);
                frame.push(0);
                frame.extend_from_slice(&0_u64.to_le_bytes());
            }
            Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind,
                declared_byte_length,
            }) => {
                let len_u64 = u64::try_from(declared_byte_length)
                    .map_err(|_| CasDeclarationError::TranscriptLengthOverflow)?;
                frame.push(1);
                frame.push(material_kind.tag());
                frame.extend_from_slice(&len_u64.to_le_bytes());
            }
            Some(
                actual_form @ (SingleUseFormDescriptor::Unscoped { .. }
                | SingleUseFormDescriptor::AssetScoped { .. }
                | SingleUseFormDescriptor::EntitlementScoped { .. }),
            ) => {
                return Err(CasDeclarationError::SecretSingleUseFormForbiddenInCas { actual_form });
            }
        }
        frame.extend_from_slice(&caller_context_len_u32.to_le_bytes());
        frame.extend_from_slice(params.caller_context);

        let digest = params
            .secret_key
            .keyed_digest(KeyedDigestParams {
                digest_key: params.digest_key,
                customization: CAS_DECLARATION_DIGEST_CUSTOMIZATION,
                context: &frame,
            })
            .map_err(CasDeclarationError::SecretWrapper)?;
        InputFingerprint::try_new(InputFingerprintConstructorParams { digest })
            .map_err(CasDeclarationError::IdempotencyPrimitive)
    }
}
