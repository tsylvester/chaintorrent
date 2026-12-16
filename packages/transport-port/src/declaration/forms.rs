//! Closed bounded form-descriptor `ALL` arrays, slot projections, and explicit input-slot inheritance projections for [`super`].

use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleObjectRole, MerkleOutboardForm, MerkleRootForm,
    MerkleVerifiedSliceForm,
};
use protocol_products::piece_geometry::PieceGeometryForm;
use protocol_products::swarm_locators::{
    CandidatePeerForm, CandidatePeerPolicy, SwarmCodecKind, SwarmLocatorForm, SwarmLocatorKind,
    SwarmLocatorScope,
};

use super::interface::{
    TransportFieldOrigin, TransportInputSlot, TransportLocatorTranslationForm, TransportObjectKind,
    TransportObjectTargetForm, TransportOperationKind, TransportOutputFieldInheritance,
    TransportTransferEnvelopeForm, TransportVerifiedOutputForm,
};
use super::interface_products::SwarmObjectIdentity;

const fn build_all_target_forms() -> [TransportObjectTargetForm; 96] {
    let placeholder = TransportObjectTargetForm {
        object_kind: TransportObjectKind::DeploymentCiphertext,
        commitment_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        merkle_codec_kind: MerkleCodecKind::FieldFrame,
        geometry_form: PieceGeometryForm::ALL[0],
    };
    let mut out = [placeholder; 96];
    let mut write_idx: usize = 0;
    let mut ok_idx: usize = 0;
    while ok_idx < TransportObjectKind::ALL.len() {
        let mut cs_idx: usize = 0;
        while cs_idx < CommitmentSchemeId::ALL.len() {
            let mut mc_idx: usize = 0;
            while mc_idx < MerkleCodecKind::ALL.len() {
                let mut pg_idx: usize = 0;
                while pg_idx < PieceGeometryForm::ALL.len() {
                    out[write_idx] = TransportObjectTargetForm {
                        object_kind: TransportObjectKind::ALL[ok_idx],
                        commitment_scheme_id: CommitmentSchemeId::ALL[cs_idx],
                        merkle_codec_kind: MerkleCodecKind::ALL[mc_idx],
                        geometry_form: PieceGeometryForm::ALL[pg_idx],
                    };
                    let Some(next_write) = write_idx.checked_add(1) else {
                        break;
                    };
                    write_idx = next_write;
                    let Some(next_pg) = pg_idx.checked_add(1) else {
                        break;
                    };
                    pg_idx = next_pg;
                }
                let Some(next_mc) = mc_idx.checked_add(1) else {
                    break;
                };
                mc_idx = next_mc;
            }
            let Some(next_cs) = cs_idx.checked_add(1) else {
                break;
            };
            cs_idx = next_cs;
        }
        let Some(next_ok) = ok_idx.checked_add(1) else {
            break;
        };
        ok_idx = next_ok;
    }
    out
}

const fn build_all_translation_forms() -> [TransportLocatorTranslationForm; 384] {
    let placeholder = TransportLocatorTranslationForm {
        target_form: TransportObjectTargetForm::ALL[0],
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        swarm_codec_kind: SwarmCodecKind::FieldFrame,
    };
    let mut out = [placeholder; 384];
    let mut write_idx: usize = 0;
    let mut tf_idx: usize = 0;
    while tf_idx < TransportObjectTargetForm::ALL.len() {
        let mut lk_idx: usize = 0;
        while lk_idx < SwarmLocatorKind::ALL.len() {
            let mut sc_idx: usize = 0;
            while sc_idx < SwarmCodecKind::ALL.len() {
                out[write_idx] = TransportLocatorTranslationForm {
                    target_form: TransportObjectTargetForm::ALL[tf_idx],
                    locator_kind: SwarmLocatorKind::ALL[lk_idx],
                    swarm_codec_kind: SwarmCodecKind::ALL[sc_idx],
                };
                let Some(next_write) = write_idx.checked_add(1) else {
                    break;
                };
                write_idx = next_write;
                let Some(next_sc) = sc_idx.checked_add(1) else {
                    break;
                };
                sc_idx = next_sc;
            }
            let Some(next_lk) = lk_idx.checked_add(1) else {
                break;
            };
            lk_idx = next_lk;
        }
        let Some(next_tf) = tf_idx.checked_add(1) else {
            break;
        };
        tf_idx = next_tf;
    }
    out
}

const fn build_all_verified_output_forms() -> [TransportVerifiedOutputForm; 1_152] {
    let placeholder =
        TransportVerifiedOutputForm::LocatorTranslation(TransportLocatorTranslationForm::ALL[0]);
    let mut out = [placeholder; 1_152];
    let mut write_idx: usize = 0;
    let mut idx: usize = 0;
    while idx < TransportLocatorTranslationForm::ALL.len() {
        out[write_idx] = TransportVerifiedOutputForm::LocatorTranslation(
            TransportLocatorTranslationForm::ALL[idx],
        );
        let Some(next_write) = write_idx.checked_add(1) else {
            break;
        };
        write_idx = next_write;
        let Some(next_idx) = idx.checked_add(1) else {
            break;
        };
        idx = next_idx;
    }
    let mut idx_b: usize = 0;
    while idx_b < TransportLocatorTranslationForm::ALL.len() {
        let item = TransportLocatorTranslationForm::ALL[idx_b];
        out[write_idx] = TransportVerifiedOutputForm::VerifiedPieceBatch {
            target_form: item.target_form,
            locator_kind: item.locator_kind,
            swarm_codec_kind: item.swarm_codec_kind,
        };
        let Some(next_write) = write_idx.checked_add(1) else {
            break;
        };
        write_idx = next_write;
        let Some(next_idx) = idx_b.checked_add(1) else {
            break;
        };
        idx_b = next_idx;
    }
    let mut idx_c: usize = 0;
    while idx_c < TransportLocatorTranslationForm::ALL.len() {
        let item = TransportLocatorTranslationForm::ALL[idx_c];
        out[write_idx] = TransportVerifiedOutputForm::StagedSeedReceipt {
            target_form: item.target_form,
            locator_kind: item.locator_kind,
            swarm_codec_kind: item.swarm_codec_kind,
        };
        let Some(next_write) = write_idx.checked_add(1) else {
            break;
        };
        write_idx = next_write;
        let Some(next_idx) = idx_c.checked_add(1) else {
            break;
        };
        idx_c = next_idx;
    }
    out
}

impl TransportObjectTargetForm {
    /// Complete ordered array of all `96` closed [`TransportObjectTargetForm`] combinations.
    pub const ALL: [Self; 96] = build_all_target_forms();

    /// Projects the optional [`DeploymentIdFormDescriptor`] required by `self.object_kind`.
    #[must_use]
    pub const fn deployment_id_form(self) -> Option<DeploymentIdFormDescriptor> {
        match self.object_kind {
            TransportObjectKind::DeploymentCiphertext | TransportObjectKind::HeaderSidecar => {
                Some(DeploymentIdFormDescriptor::CanonicalBytes64)
            }
            TransportObjectKind::RootScopedCiphertext => None,
        }
    }

    /// Projects the optional [`ParameterSetDigestFormDescriptor`] required strictly on `HeaderSidecar`.
    #[must_use]
    pub const fn parameter_set_digest_form(self) -> Option<ParameterSetDigestFormDescriptor> {
        match self.object_kind {
            TransportObjectKind::HeaderSidecar => {
                Some(ParameterSetDigestFormDescriptor::CanonicalBytes64)
            }
            TransportObjectKind::DeploymentCiphertext
            | TransportObjectKind::RootScopedCiphertext => None,
        }
    }

    /// Projects the expected [`MerkleRootForm`] (`Ciphertext` or `Sidecar`).
    #[must_use]
    pub const fn merkle_root_form(self) -> MerkleRootForm {
        match self.object_kind.merkle_object_role() {
            MerkleObjectRole::Ciphertext
            | MerkleObjectRole::Plaintext
            | MerkleObjectRole::ClaimSet => MerkleRootForm::Ciphertext {
                scheme_id: self.commitment_scheme_id,
                codec_kind: self.merkle_codec_kind,
            },
            MerkleObjectRole::Sidecar => MerkleRootForm::Sidecar {
                scheme_id: self.commitment_scheme_id,
                codec_kind: self.merkle_codec_kind,
            },
        }
    }

    /// Projects the expected [`MerkleOutboardForm`] (`Ciphertext` or `Sidecar`).
    #[must_use]
    pub const fn merkle_outboard_form(self) -> MerkleOutboardForm {
        match self.object_kind.merkle_object_role() {
            MerkleObjectRole::Ciphertext
            | MerkleObjectRole::Plaintext
            | MerkleObjectRole::ClaimSet => MerkleOutboardForm::Ciphertext {
                scheme_id: self.commitment_scheme_id,
                codec_kind: self.merkle_codec_kind,
            },
            MerkleObjectRole::Sidecar => MerkleOutboardForm::Sidecar {
                scheme_id: self.commitment_scheme_id,
                codec_kind: self.merkle_codec_kind,
            },
        }
    }

    /// Projects the expected [`MerkleVerifiedSliceForm`] (`Ciphertext` or `Sidecar`).
    #[must_use]
    pub const fn merkle_verified_slice_form(self) -> MerkleVerifiedSliceForm {
        match self.object_kind.merkle_object_role() {
            MerkleObjectRole::Ciphertext
            | MerkleObjectRole::Plaintext
            | MerkleObjectRole::ClaimSet => MerkleVerifiedSliceForm::Ciphertext {
                scheme_id: self.commitment_scheme_id,
                codec_kind: self.merkle_codec_kind,
            },
            MerkleObjectRole::Sidecar => MerkleVerifiedSliceForm::Sidecar {
                scheme_id: self.commitment_scheme_id,
                codec_kind: self.merkle_codec_kind,
            },
        }
    }

    /// Projects the expected [`SwarmLocatorForm`] for `(locator_kind, swarm_codec_kind)`.
    #[must_use]
    pub const fn expected_swarm_locator_form(
        self,
        locator_kind: SwarmLocatorKind,
        swarm_codec_kind: SwarmCodecKind,
    ) -> SwarmLocatorForm {
        match (locator_kind, self.object_kind.locator_scope()) {
            (SwarmLocatorKind::BitTorrentV1, SwarmLocatorScope::RootOnly) => {
                SwarmLocatorForm::BitTorrentV1RootOnly {
                    scheme_id: self.commitment_scheme_id,
                    codec_kind: swarm_codec_kind,
                }
            }
            (SwarmLocatorKind::BitTorrentV1, SwarmLocatorScope::DeploymentCiphertext) => {
                SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                    scheme_id: self.commitment_scheme_id,
                    codec_kind: swarm_codec_kind,
                }
            }
            (SwarmLocatorKind::BitTorrentV1, SwarmLocatorScope::DeploymentSidecar) => {
                SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
                    scheme_id: self.commitment_scheme_id,
                    codec_kind: swarm_codec_kind,
                }
            }
            (SwarmLocatorKind::MerkleStreamNative, SwarmLocatorScope::RootOnly) => {
                SwarmLocatorForm::MerkleStreamRootOnly {
                    scheme_id: self.commitment_scheme_id,
                    codec_kind: swarm_codec_kind,
                }
            }
            (SwarmLocatorKind::MerkleStreamNative, SwarmLocatorScope::DeploymentCiphertext) => {
                SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
                    scheme_id: self.commitment_scheme_id,
                    codec_kind: swarm_codec_kind,
                }
            }
            (SwarmLocatorKind::MerkleStreamNative, SwarmLocatorScope::DeploymentSidecar) => {
                SwarmLocatorForm::MerkleStreamDeploymentSidecar {
                    scheme_id: self.commitment_scheme_id,
                    codec_kind: swarm_codec_kind,
                }
            }
        }
    }
}

impl TransportLocatorTranslationForm {
    /// Complete ordered array of all `384` closed [`TransportLocatorTranslationForm`] combinations.
    pub const ALL: [Self; 384] = build_all_translation_forms();

    /// Projects the emitted [`SwarmLocatorForm`].
    #[must_use]
    pub const fn swarm_locator_form(self) -> SwarmLocatorForm {
        self.target_form
            .expected_swarm_locator_form(self.locator_kind, self.swarm_codec_kind)
    }

    /// Projects explicit input-slot and plan-parameter field inheritance.
    #[must_use]
    pub const fn field_inheritance(self) -> TransportOutputFieldInheritance {
        let target_slot = TransportFieldOrigin::InputSlot(TransportInputSlot::ObjectTarget);
        TransportOutputFieldInheritance {
            object_kind_origin: target_slot,
            commitment_scheme_origin: target_slot,
            merkle_codec_origin: target_slot,
            geometry_form_origin: target_slot,
            locator_kind_origin: TransportFieldOrigin::StagePlanParams,
            swarm_codec_origin: TransportFieldOrigin::StagePlanParams,
        }
    }
}

impl TransportTransferEnvelopeForm {
    /// Projects the [`TransportOperationKind`] of this transfer envelope form.
    #[must_use]
    pub const fn operation_kind(self) -> TransportOperationKind {
        match self {
            Self::TranslateRootToLocator { .. } => TransportOperationKind::TranslateRootToLocator,
            Self::AcquireVerifiedPieces { .. } => TransportOperationKind::AcquireVerifiedPieces,
            Self::StageVerifiedObjectForSeeding { .. } => {
                TransportOperationKind::StageVerifiedObjectForSeeding
            }
        }
    }

    /// Projects the [`TransportObjectTargetForm`] of this transfer envelope form.
    #[must_use]
    pub const fn target_form(self) -> TransportObjectTargetForm {
        match self {
            Self::TranslateRootToLocator { target_form, .. }
            | Self::AcquireVerifiedPieces { target_form, .. }
            | Self::StageVerifiedObjectForSeeding { target_form, .. } => target_form,
        }
    }

    /// Projects the expected or emitted [`SwarmLocatorForm`].
    #[must_use]
    pub const fn locator_form(self) -> SwarmLocatorForm {
        match self {
            Self::TranslateRootToLocator {
                target_form,
                emitted_locator_kind,
                emitted_swarm_codec_kind,
            } => target_form
                .expected_swarm_locator_form(emitted_locator_kind, emitted_swarm_codec_kind),
            Self::AcquireVerifiedPieces {
                target_form,
                accepted_locator_kind,
                swarm_codec_kind,
                ..
            } => target_form.expected_swarm_locator_form(accepted_locator_kind, swarm_codec_kind),
            Self::StageVerifiedObjectForSeeding {
                target_form,
                locator_kind,
                swarm_codec_kind,
                ..
            } => target_form.expected_swarm_locator_form(locator_kind, swarm_codec_kind),
        }
    }

    /// Projects the optional [`CandidatePeerForm`] (`None` on `TranslateRootToLocator`).
    #[must_use]
    pub const fn candidate_peer_form(self) -> Option<CandidatePeerForm> {
        match self {
            Self::TranslateRootToLocator { .. } => None,
            Self::AcquireVerifiedPieces {
                target_form,
                swarm_codec_kind,
                candidate_peer_policy,
                ..
            }
            | Self::StageVerifiedObjectForSeeding {
                target_form,
                swarm_codec_kind,
                candidate_peer_policy,
                ..
            } => Some(match candidate_peer_policy {
                CandidatePeerPolicy::ObservedUnfiltered => CandidatePeerForm::ObservedUnfiltered {
                    scheme_id: target_form.commitment_scheme_id,
                    codec_kind: swarm_codec_kind,
                },
                CandidatePeerPolicy::LocalNetworkAdmitted => {
                    CandidatePeerForm::LocalNetworkAdmitted {
                        scheme_id: target_form.commitment_scheme_id,
                        codec_kind: swarm_codec_kind,
                    }
                }
                CandidatePeerPolicy::GlobalUnicastAdmitted => {
                    CandidatePeerForm::GlobalUnicastAdmitted {
                        scheme_id: target_form.commitment_scheme_id,
                        codec_kind: swarm_codec_kind,
                    }
                }
            }),
        }
    }
}

impl TransportVerifiedOutputForm {
    /// Complete ordered array of all `1_152` closed [`TransportVerifiedOutputForm`] combinations.
    pub const ALL: [Self; 1_152] = build_all_verified_output_forms();

    /// Projects the [`TransportOperationKind`] of this verified output form.
    #[must_use]
    pub const fn operation_kind(self) -> TransportOperationKind {
        match self {
            Self::LocatorTranslation(_) => TransportOperationKind::TranslateRootToLocator,
            Self::VerifiedPieceBatch { .. } => TransportOperationKind::AcquireVerifiedPieces,
            Self::StagedSeedReceipt { .. } => TransportOperationKind::StageVerifiedObjectForSeeding,
        }
    }

    /// Projects the [`TransportObjectTargetForm`] of this verified output form.
    #[must_use]
    pub const fn target_form(self) -> TransportObjectTargetForm {
        match self {
            Self::LocatorTranslation(inner) => inner.target_form,
            Self::VerifiedPieceBatch { target_form, .. }
            | Self::StagedSeedReceipt { target_form, .. } => target_form,
        }
    }

    /// Projects the [`SwarmLocatorForm`] of this verified output form.
    #[must_use]
    pub const fn locator_form(self) -> SwarmLocatorForm {
        match self {
            Self::LocatorTranslation(inner) => inner.swarm_locator_form(),
            Self::VerifiedPieceBatch {
                target_form,
                locator_kind,
                swarm_codec_kind,
            }
            | Self::StagedSeedReceipt {
                target_form,
                locator_kind,
                swarm_codec_kind,
            } => target_form.expected_swarm_locator_form(locator_kind, swarm_codec_kind),
        }
    }

    /// Projects explicit input-slot and plan-parameter field inheritance.
    #[must_use]
    pub const fn field_inheritance(self) -> TransportOutputFieldInheritance {
        match self {
            Self::LocatorTranslation(inner) => inner.field_inheritance(),
            Self::VerifiedPieceBatch { .. } | Self::StagedSeedReceipt { .. } => {
                let target_slot = TransportFieldOrigin::InputSlot(TransportInputSlot::ObjectTarget);
                let locator_slot =
                    TransportFieldOrigin::InputSlot(TransportInputSlot::SwarmLocators);
                TransportOutputFieldInheritance {
                    object_kind_origin: target_slot,
                    commitment_scheme_origin: target_slot,
                    merkle_codec_origin: target_slot,
                    geometry_form_origin: target_slot,
                    locator_kind_origin: locator_slot,
                    swarm_codec_origin: locator_slot,
                }
            }
        }
    }
}

impl SwarmObjectIdentity {
    /// Projects the [`TransportObjectKind`] corresponding to this identity variant.
    #[must_use]
    pub const fn object_kind(&self) -> TransportObjectKind {
        match self {
            Self::DeploymentCiphertext { .. } => TransportObjectKind::DeploymentCiphertext,
            Self::HeaderSidecar { .. } => TransportObjectKind::HeaderSidecar,
            Self::RootScopedCiphertext => TransportObjectKind::RootScopedCiphertext,
        }
    }
}
