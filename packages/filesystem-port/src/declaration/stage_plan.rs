//! Stage plan validation and injective domain-separated `KMAC256` [`super::FilesystemStagePlanParams::derive_input_fingerprint`] implementation for [`super`].

use boundary_wrappers::idempotency_primitives::{
    CompositeInputFingerprintParams, InputFingerprint,
};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::merkle_commitment::MerkleRootForm;

use super::interface::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptor, CheckedFingerprintTranscript,
    CheckedFingerprintTranscriptReturn, DerivePlanFingerprintParams,
    FILESYSTEM_DECLARATION_FINGERPRINT_CUSTOMIZATION, FilesystemDeclarationError,
    FilesystemEffectDeclaration, FilesystemFinalityMode, FilesystemHolderScope,
    FilesystemInputSlotForms, FilesystemOperationKind, FilesystemPathFormDescriptor,
    FilesystemPlanFingerprintReturn, FilesystemStagePlanParams,
    FilesystemStagePlanParamsConstructorParams, FilesystemStagePlanParamsReturn,
    MAX_ATOMIC_WRITE_PAYLOAD_BYTES, MAX_FILESYSTEM_CALL_DEADLINE_MILLIS,
    MAX_FILESYSTEM_FINGERPRINT_CONTEXT_BYTES, MIN_ATOMIC_WRITE_MAX_BYTES,
    MIN_FILESYSTEM_CALL_DEADLINE_MILLIS, PayloadPersistenceClass,
};

/// Fixed canonical header byte width (`99`, including the trailing `4`-byte `u32` `public_context` length prefix) framed ahead of `public_context` in [`FilesystemStagePlanParams::derive_input_fingerprint`].
pub(super) const FIXED_PLAN_FINGERPRINT_HEADER_BYTES: usize = 99;

/// Verifies that `context_len` fits in `u32` and `plan_header_bytes + context_len` does not overflow `usize`.
pub(super) fn checked_fingerprint_transcript_dimensions(
    plan_header_bytes: usize,
    context_len: usize,
) -> CheckedFingerprintTranscriptReturn {
    let Ok(context_len_u32) = u32::try_from(context_len) else {
        return Err(FilesystemDeclarationError::FingerprintTranscriptOverflow);
    };
    let Some(capacity) = plan_header_bytes.checked_add(context_len) else {
        return Err(FilesystemDeclarationError::FingerprintTranscriptOverflow);
    };
    Ok(CheckedFingerprintTranscript {
        context_len_u32,
        capacity,
    })
}

/// Encodes [`FilesystemPathFormDescriptor`] into an injective `6`-byte wire-code array.
const fn encode_path_form_bytes(path_form: FilesystemPathFormDescriptor) -> [u8; 6] {
    let kind_code = path_form.kind().wire_code();
    let scope_code = path_form.holder_scope().wire_code();
    match path_form {
        FilesystemPathFormDescriptor::RootDirectory {
            includes_same_volume_staging_dir,
            ..
        } => [
            kind_code,
            scope_code,
            if includes_same_volume_staging_dir {
                1_u8
            } else {
                0_u8
            },
            0_u8,
            0_u8,
            0_u8,
        ],
        FilesystemPathFormDescriptor::NamedRelativeEntry {
            max_relative_depth, ..
        } => [kind_code, scope_code, max_relative_depth, 0_u8, 0_u8, 0_u8],
        FilesystemPathFormDescriptor::IdentityPartitioned {
            principal_form,
            optional_deployment_form,
            max_relative_depth,
            ..
        } => {
            let deploy_code = match optional_deployment_form {
                Some(deploy) => deploy.wire_code(),
                None => 0_u8,
            };
            [
                kind_code,
                scope_code,
                principal_form.wire_code(),
                deploy_code,
                max_relative_depth,
                0_u8,
            ]
        }
        FilesystemPathFormDescriptor::ContentAddressedMerkle {
            object_role,
            commitment_scheme,
            sharding_layout,
            ..
        } => [
            kind_code,
            scope_code,
            object_role.wire_code(),
            commitment_scheme.wire_code(),
            sharding_layout.wire_code(),
            0_u8,
        ],
        FilesystemPathFormDescriptor::SameVolumeStagingTemp { scope_kind, .. } => {
            [kind_code, scope_code, scope_kind.tag(), 0_u8, 0_u8, 0_u8]
        }
    }
}

/// Encodes `Option<SingleUseFormDescriptor>` into an injective `12`-byte wire-code and little-endian byte-width array.
fn encode_optional_single_use_bytes(form: Option<SingleUseFormDescriptor>) -> [u8; 12] {
    match form {
        None => [0_u8; 12],
        Some(su) => {
            let material_tag = match su {
                SingleUseFormDescriptor::Unscoped { secret_form }
                | SingleUseFormDescriptor::AssetScoped { secret_form }
                | SingleUseFormDescriptor::EntitlementScoped { secret_form } => {
                    secret_form.material_kind().tag()
                }
                SingleUseFormDescriptor::PublicUnscoped { material_kind, .. } => {
                    material_kind.tag()
                }
            };
            let len_le = u64::try_from(su.declared_byte_length())
                .unwrap_or(u64::MAX)
                .to_le_bytes();
            [
                1_u8,
                su.scope().tag(),
                su.payload_kind().tag(),
                material_tag,
                len_le[0],
                len_le[1],
                len_le[2],
                len_le[3],
                len_le[4],
                len_le[5],
                len_le[6],
                len_le[7],
            ]
        }
    }
}

/// Encodes `Option<MerkleRootForm>` into an injective `5`-byte wire-code array.
const fn encode_optional_merkle_root_bytes(form: Option<MerkleRootForm>) -> [u8; 5] {
    match form {
        None => [0_u8; 5],
        Some(root_form) => {
            let disclosure_code = match root_form.disclosure_mode() {
                Some(mode) => mode.wire_code(),
                None => 0_u8,
            };
            let scheme_code = match root_form.scheme_id() {
                Some(scheme) => scheme.wire_code(),
                None => 0_u8,
            };
            [
                1_u8,
                root_form.role().wire_code(),
                disclosure_code,
                scheme_code,
                root_form.codec_kind().wire_code(),
            ]
        }
    }
}

/// Encodes `Option<AtomicWriteFormDescriptor>` into an injective `40`-byte wire-code and little-endian bound array.
fn encode_optional_atomic_write_bytes(form: Option<AtomicWriteFormDescriptor>) -> [u8; 40] {
    match form {
        None => [0_u8; 40],
        Some(w) => {
            let mut out = [0_u8; 40];
            let (secret_tag, secret_len_le) = match w.payload_persistence() {
                PayloadPersistenceClass::PublicOrAtRestCiphertext => (0_u8, [0_u8; 8]),
                PayloadPersistenceClass::CustodyProtectedSecret { secret_form } => (
                    secret_form.material_kind().tag(),
                    u64::try_from(secret_form.declared_byte_length())
                        .unwrap_or(u64::MAX)
                        .to_le_bytes(),
                ),
            };
            out[0] = 1_u8;
            out[1] = w.holder_scope().wire_code();
            out[2] = w.target_permission().wire_code();
            out[3] = w.replacement_policy().wire_code();
            out[4] = w.payload_persistence().kind().wire_code();
            out[5] = secret_tag;
            out[6..14].copy_from_slice(&secret_len_le);
            out[14..26].copy_from_slice(&encode_optional_single_use_bytes(
                w.optional_single_use_input(),
            ));
            out[26..31].copy_from_slice(&encode_optional_merkle_root_bytes(
                w.required_merkle_root_form(),
            ));
            out[31] = w.settled_output_custody().tag();
            out[32..40].copy_from_slice(&w.max_payload_bytes().to_le_bytes());
            out
        }
    }
}

/// Encodes [`FilesystemEffectDeclaration`] into an injective `12`-byte wire-code array.
const fn encode_effect_declaration_bytes(effect: FilesystemEffectDeclaration) -> [u8; 12] {
    match effect {
        FilesystemEffectDeclaration::ReadOnly {
            can_refuse_after_admission,
        } => [
            1_u8,
            if can_refuse_after_admission {
                1_u8
            } else {
                0_u8
            },
            0_u8,
            0_u8,
            0_u8,
            0_u8,
            0_u8,
            0_u8,
            0_u8,
            0_u8,
            0_u8,
            0_u8,
        ],
        FilesystemEffectDeclaration::Irreversible(finality) => {
            let wiring = match finality.compensable_wiring() {
                None => [0_u8; 5],
                Some(w) => [
                    1_u8,
                    w.finalizer_scope().tag(),
                    w.finalizer_action().wire_code(),
                    w.compensation_scope().tag(),
                    w.compensation_action().wire_code(),
                ],
            };
            [
                2_u8,
                if finality.can_refuse_after_admission() {
                    1_u8
                } else {
                    0_u8
                },
                finality.finality_mode().wire_code(),
                wiring[0],
                wiring[1],
                wiring[2],
                wiring[3],
                wiring[4],
                finality.crash_repetition_policy().wire_code(),
                finality.outcome_record_version().tag(),
                if finality.refusal_can_follow_effect() {
                    1_u8
                } else {
                    0_u8
                },
                0_u8,
            ]
        }
    }
}

impl FilesystemStagePlanParams {
    /// Validates scope alignment, operation-versus-effect posture, write-form exclusivity, compensable `ProvisionalBackupSwap`, I/O byte bounds, and positive bounded call deadlines.
    pub fn try_new(
        params: FilesystemStagePlanParamsConstructorParams,
    ) -> FilesystemStagePlanParamsReturn {
        let slot_scope = params
            .expected_input_forms
            .target_path_form()
            .holder_scope();
        if params.holder_scope != slot_scope {
            return Err(FilesystemDeclarationError::PlanHolderScopeMismatch {
                plan_scope: params.holder_scope,
                slot_scope,
            });
        }
        if !params.operation_kind.is_irreversible_mutation()
            && params.effect_declaration.is_irreversible()
        {
            return Err(FilesystemDeclarationError::ReadOnlyOperationCarriesIrreversibleFinality);
        }
        if params.operation_kind.is_irreversible_mutation()
            && !params.effect_declaration.is_irreversible()
        {
            return Err(
                FilesystemDeclarationError::MutatingOperationRequiresIrreversibleFinality {
                    operation_kind: params.operation_kind,
                },
            );
        }
        if params.operation_kind == FilesystemOperationKind::AtomicTempThenRenameWrite
            && params.expected_input_forms.atomic_write_form().is_none()
        {
            return Err(FilesystemDeclarationError::AtomicWriteOperationMissingWriteForm);
        }
        if params.operation_kind != FilesystemOperationKind::AtomicTempThenRenameWrite
            && params.expected_input_forms.atomic_write_form().is_some()
        {
            return Err(
                FilesystemDeclarationError::NonWriteOperationCarriesAtomicWriteForm {
                    operation_kind: params.operation_kind,
                },
            );
        }
        if params.operation_kind == FilesystemOperationKind::AtomicTempThenRenameWrite
            && let Some(finality) = params.effect_declaration.finality()
            && finality.finality_mode() == FilesystemFinalityMode::Compensable
            && let Some(write_form) = params.expected_input_forms.atomic_write_form()
            && write_form.replacement_policy()
                != AtomicTargetReplacementPolicy::ProvisionalBackupSwap
        {
            return Err(FilesystemDeclarationError::CompensableWriteRequiresProvisionalBackupSwap);
        }
        let io_out_of_bounds = params.max_io_bytes > MAX_ATOMIC_WRITE_PAYLOAD_BYTES
            || (matches!(
                params.operation_kind,
                FilesystemOperationKind::ReadCommittedEntry
                    | FilesystemOperationKind::AtomicTempThenRenameWrite
            ) && params.max_io_bytes < MIN_ATOMIC_WRITE_MAX_BYTES)
            || params
                .expected_input_forms
                .atomic_write_form()
                .is_some_and(|write_form| params.max_io_bytes != write_form.max_payload_bytes());
        if io_out_of_bounds {
            return Err(FilesystemDeclarationError::MaxIoBytesOutOfBounds {
                actual_bytes: params.max_io_bytes,
                max_bytes: MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
            });
        }
        if params.call_deadline_millis < MIN_FILESYSTEM_CALL_DEADLINE_MILLIS
            || params.call_deadline_millis > MAX_FILESYSTEM_CALL_DEADLINE_MILLIS
        {
            return Err(FilesystemDeclarationError::CallDeadlineOutOfBounds {
                actual_millis: params.call_deadline_millis,
                min_millis: MIN_FILESYSTEM_CALL_DEADLINE_MILLIS,
                max_millis: MAX_FILESYSTEM_CALL_DEADLINE_MILLIS,
            });
        }
        Ok(Self {
            holder_scope: params.holder_scope,
            operation_kind: params.operation_kind,
            expected_input_forms: params.expected_input_forms,
            effect_declaration: params.effect_declaration,
            admits_crash_repetition: params.admits_crash_repetition,
            max_io_bytes: params.max_io_bytes,
            call_deadline_millis: params.call_deadline_millis,
        })
    }

    /// Derives a domain-separated `NIST SP 800-185` `KMAC256` [`InputFingerprint`] over an injective fixed-width wire-code and little-endian bound transcript for `self`, `u32`-length-prefixed `params.public_context`, and `params.secret_digests`.
    pub fn derive_input_fingerprint(
        &self,
        params: DerivePlanFingerprintParams<'_>,
    ) -> FilesystemPlanFingerprintReturn {
        if params.public_context.len() > MAX_FILESYSTEM_FINGERPRINT_CONTEXT_BYTES {
            return Err(
                FilesystemDeclarationError::FingerprintContextExceedsMaximum {
                    actual_bytes: params.public_context.len(),
                    max_bytes: MAX_FILESYSTEM_FINGERPRINT_CONTEXT_BYTES,
                },
            );
        }
        let dims = checked_fingerprint_transcript_dimensions(
            FIXED_PLAN_FINGERPRINT_HEADER_BYTES,
            params.public_context.len(),
        )?;
        let slots = self.expected_input_forms;
        let mut transcript = Vec::with_capacity(dims.capacity);
        transcript.push(self.holder_scope.wire_code());
        transcript.push(self.operation_kind.wire_code());
        transcript.extend_from_slice(&encode_path_form_bytes(slots.target_path_form()));
        transcript.push(slots.principal_permission_form().wire_code());
        transcript.extend_from_slice(&encode_optional_atomic_write_bytes(
            slots.atomic_write_form(),
        ));
        transcript.extend_from_slice(&encode_optional_single_use_bytes(
            slots.single_use_input_form(),
        ));
        transcript.extend_from_slice(&encode_optional_merkle_root_bytes(slots.merkle_root_form()));
        transcript.extend_from_slice(&encode_effect_declaration_bytes(self.effect_declaration));
        transcript.push(u8::from(self.admits_crash_repetition));
        transcript.extend_from_slice(&self.max_io_bytes.to_le_bytes());
        transcript.extend_from_slice(&self.call_deadline_millis.to_le_bytes());
        transcript.extend_from_slice(&dims.context_len_u32.to_le_bytes());
        transcript.extend_from_slice(params.public_context);

        InputFingerprint::from_components(CompositeInputFingerprintParams {
            digest_key: params.digest_key,
            customization: FILESYSTEM_DECLARATION_FINGERPRINT_CUSTOMIZATION,
            public_input_bytes: &transcript,
            secret_digests: params.secret_digests,
        })
        .map_err(FilesystemDeclarationError::IdempotencyPrimitive)
    }

    /// Returns the stage's least-authority [`FilesystemHolderScope`].
    #[must_use]
    pub const fn holder_scope(&self) -> FilesystemHolderScope {
        self.holder_scope
    }

    /// Returns the stage's [`FilesystemOperationKind`].
    #[must_use]
    pub const fn operation_kind(&self) -> FilesystemOperationKind {
        self.operation_kind
    }

    /// Returns the stage's validated [`FilesystemInputSlotForms`].
    #[must_use]
    pub const fn expected_input_forms(&self) -> FilesystemInputSlotForms {
        self.expected_input_forms
    }

    /// Returns the stage's [`FilesystemEffectDeclaration`].
    #[must_use]
    pub const fn effect_declaration(&self) -> FilesystemEffectDeclaration {
        self.effect_declaration
    }

    /// Returns whether this stage plan admits post-crash target-convergence repetition at fold time.
    #[must_use]
    pub const fn admits_crash_repetition(&self) -> bool {
        self.admits_crash_repetition
    }

    /// Returns the stage's maximum I/O byte ceiling.
    #[must_use]
    pub const fn max_io_bytes(&self) -> u64 {
        self.max_io_bytes
    }

    /// Returns the stage's bounded process-boundary call deadline in milliseconds.
    #[must_use]
    pub const fn call_deadline_millis(&self) -> u64 {
        self.call_deadline_millis
    }
}
